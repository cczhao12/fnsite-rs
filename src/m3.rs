
//! M3：DNS 凭据 CRUD/测试、ACME DNS-01 单订单多 SAN 签发（含裸域+泛域）、agent 本机通道与限流。
use axum::body::Bytes;
use axum::extract::{Extension, Path, State as AxState};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use instant_acme::{Account, ChallengeType, Identifier, NewAccount, NewOrder, RetryPolicy};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::watch;

use crate::admin::{err_resp, json_resp, ok_json, AppState, User};
use crate::cert::CertManager;
use crate::core::core_call;
use crate::dns::{self, DnsClient};
use crate::eventlog::Event;
use crate::model::{self, Certificate, Credential, Settings, TestResult};
use crate::util;

#[derive(Default)]
pub struct AgentCtl {
    pub shutdown: Option<watch::Sender<bool>>,
    pub task: Option<tokio::task::JoinHandle<()>>,
    pub addr: String,
    pub last_error: String,
}

pub fn token_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn new_token() -> String {
    let mut raw = [0u8; 32]; OsRng.fill_bytes(&mut raw);
    format!("fns_{}", URL_SAFE_NO_PAD.encode(raw))
}

pub async fn agent_state_json(app: &AppState, st: &model::State) -> Value {
    let masked = app.secrets.get_blob("agent-token").ok().map(|b| crate::secret::mask(&String::from_utf8_lossy(&b))).unwrap_or_default();
    let (running, listen_addr, last_error) = {
        let g = app.agent_ctl.lock().await;
        (!g.addr.is_empty(), g.addr.clone(), g.last_error.clone())
    };
    json!({"enabled": st.settings.agent_api, "port": st.settings.agent_port, "running": running, "token_masked": masked, "listen_addr": listen_addr, "last_error": last_error})
}

pub async fn agent_state(AxState(app): AxState<Arc<AppState>>) -> Response {
    let (st, _) = app.store.load().unwrap_or_default();
    ok_json(agent_state_json(&app, &st).await)
}

pub async fn agent_rotate(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>) -> Response {
    let token = new_token();
    if let Err(e) = app.secrets.put_blob("agent-token", token.as_bytes()) { return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("保存 token 失败：{}", e)); }
    let _ = app.store.events.add(&Event::new(&user.name, "agent.token_rotate", "", "", "ok"));
    let (st, _) = app.store.load().unwrap_or_default();
    ok_json(json!({"token": token, "masked": crate::secret::mask(&token), "warning": "这串 token 只显示这一次，请立刻保存；旧 token 已失效", "state": agent_state_json(&app, &st).await}))
}

pub async fn reconcile_agent(app: Arc<AppState>) {
    let (st, _) = match app.store.load() { Ok(v) => v, Err(_) => return };
    let (old_tx, old_task) = {
        let mut g = app.agent_ctl.lock().await;
        (g.shutdown.take(), g.task.take())
    };
    if let Some(tx) = old_tx { let _ = tx.send(true); }
    if let Some(h) = old_task { let _ = tokio::time::timeout(Duration::from_secs(3), h).await; }
    {
        let mut g = app.agent_ctl.lock().await;
        g.addr.clear();
        if !st.settings.agent_api { g.last_error.clear(); return; }
    }
    let addr = format!("127.0.0.1:{}", st.settings.agent_port);
    let ln = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            let mut g = app.agent_ctl.lock().await;
            g.last_error = format!("监听 {} 失败：{}", addr, e);
            let _ = app.store.events.add(&Event::new("system", "agent.listen_error", &addr, &e.to_string(), "error"));
            return;
        }
    };
    let (tx, mut rx) = watch::channel(false);
    let router = crate::admin::build_agent_router(app.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(ln, router).with_graceful_shutdown(async move { let _ = rx.changed().await; }).await;
    });
    let mut g = app.agent_ctl.lock().await;
    g.shutdown = Some(tx); g.task = Some(handle); g.addr = addr.clone(); g.last_error.clear();
}

// ---- 凭据 API ----

const CRED_KEYS: &[&str] = &["id", "name", "provider", "fields", "last_test", "created_at", "updated_at"];

fn parse_credential_body(body: &[u8]) -> Result<(Value, BTreeMap<String, String>, bool), String> {
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("请求 JSON 解析失败：{}", e))?;
    if let Value::Object(map) = &val {
        for k in map.keys() {
            if !CRED_KEYS.contains(&k.as_str()) {
                return Err(format!("凭据含不认识的顶层字段 {:?}：凭据字段必须放在 fields 对象里（例如 \"fields\": {{\"api_token\":\"...\"}}），不能直接平铺", k));
            }
        }
    }
    match val.get("fields") {
        Some(Value::Object(m)) => {
            let mut out = BTreeMap::new();
            for (k, v) in m { out.insert(k.clone(), v.as_str().unwrap_or("").to_string()); }
            Ok((val, out, true))
        }
        Some(_) => Err("fields 必须是对象（如 {\"api_token\":\"...\"}）".into()),
        None => Ok((val, BTreeMap::new(), false)),
    }
}

fn cred_public_local(app: &AppState, c: &Credential) -> Value {
    let masked: BTreeMap<String, String> = app.secrets.get_credential(&c.id).map(|m| m.into_iter().map(|(k, v)| (k, crate::secret::mask(&v))).collect()).unwrap_or_default();
    json!({"id": c.id, "name": c.name, "provider": c.provider, "last_test": c.last_test, "masked": masked})
}

pub async fn cred_create(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, body: Bytes) -> Response {
    let (val, fields, has_fields) = match parse_credential_body(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    if !has_fields { return err_resp(StatusCode::BAD_REQUEST, "缺少 fields 对象：凭据字段必须放在 fields 对象里"); }
    let name = val.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let provider = val.get("provider").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if name.is_empty() { return err_resp(StatusCode::BAD_REQUEST, "凭据名称不能为空"); }
    if let Err(e) = dns::validate_credential(&provider, &fields) { return err_resp(StatusCode::BAD_REQUEST, e); }
    let id = util::next_id();
    if let Err(e) = app.secrets.put_credential(&id, &fields) { return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("加密保存凭据失败：{}", e)); }
    let now = Utc::now();
    let cred = Credential { id: id.clone(), name: name.clone(), provider: provider.clone(), last_test: None, created_at: now, updated_at: now };
    let cred_c = cred.clone();
    match crate::admin::mutate(&app, &user.name, &format!("新建 DNS 凭据 {}", name), |st| { st.credentials.push(cred_c); Ok(()) }).await {
        Ok(_) => {
            let _ = app.store.events.add(&Event::new(&user.name, "credential.create", &name, &provider, "ok"));
            ok_json(cred_public_local(&app, &cred))
        }
        Err((c, e)) => err_resp(c, e),
    }
}

pub async fn cred_update(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>, body: Bytes) -> Response {
    let (val, fields, has_fields) = match parse_credential_body(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    let (st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let Some(cur) = st.credentials.iter().find(|c| c.id == id).cloned() else { return err_resp(StatusCode::NOT_FOUND, "凭据不存在"); };
    let name = val.get("name").and_then(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or(cur.name.clone());
    let provider = val.get("provider").and_then(Value::as_str).map(|s| s.to_string()).unwrap_or(cur.provider.clone());
    let final_fields = if has_fields && !fields.is_empty() { fields } else { app.secrets.get_credential(&id).unwrap_or_default() };
    if let Err(e) = dns::validate_credential(&provider, &final_fields) { return err_resp(StatusCode::BAD_REQUEST, e); }
    if has_fields { if let Err(e) = app.secrets.put_credential(&id, &final_fields) { return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e); } }
    let mut updated = cur.clone(); updated.name = name.clone(); updated.provider = provider.clone(); updated.updated_at = Utc::now();
    if has_fields { updated.last_test = None; }
    let upd_c = updated.clone();
    match crate::admin::mutate(&app, &user.name, &format!("修改 DNS 凭据 {}", name), |st| {
        if let Some(p) = st.credentials.iter_mut().find(|c| c.id == id) { *p = upd_c; } else { return Err("凭据不存在".into()); }
        Ok(())
    }).await {
        Ok(_) => { let _ = app.store.events.add(&Event::new(&user.name, "credential.update", &name, &provider, "ok")); ok_json(cred_public_local(&app, &updated)) }
        Err((c, e)) => err_resp(c, e),
    }
}

pub async fn cred_delete(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>) -> Response {
    let res = crate::admin::mutate(&app, &user.name, "删除 DNS 凭据", move |st| {
        if st.certificates.iter().any(|c| c.credential_id == id) { return Err("有证书正在使用该凭据，请先删除或修改相关证书".into()); }
        let Some(i) = st.credentials.iter().position(|c| c.id == id) else { return Err("凭据不存在".into()); };
        let name = st.credentials[i].name.clone(); st.credentials.remove(i); Ok(name)
    }).await;
    match res {
        Ok(name) => { let _ = app.store.events.add(&Event::new(&user.name, "credential.delete", &name, "", "ok")); ok_json(json!({"ok": true})) }
        Err((c, e)) => err_resp(c, e),
    }
}

pub async fn cred_test(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>, body: Bytes) -> Response {
    let (st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let Some(c) = st.credentials.iter().find(|c| c.id == id) else { return err_resp(StatusCode::NOT_FOUND, "凭据不存在"); };
    let fields = match app.secrets.get_credential(&id) { Ok(f) => f, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    if let Err(e) = dns::validate_credential(&c.provider, &fields) { return err_resp(StatusCode::BAD_REQUEST, e); }
    let body_v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let domain = body_v.get("domain").and_then(Value::as_str).unwrap_or("").to_string();
    if domain.trim().is_empty() { return err_resp(StatusCode::BAD_REQUEST, "请提供用于 TXT 写入测试的 domain（测试记录 _fnsite-selftest.<domain>，测完立即删除）"); }
    let client = DnsClient::new(&c.provider, fields);
    let (ok, msg, ms) = client.test_credential(&domain).await;
    let tr = TestResult { ok, message: msg.clone(), latency_ms: ms, at: Utc::now() };
    {
        let _g = app.mutate_mu.lock().await;
        if let Ok((mut st2, _)) = app.store.load() {
            if let Some(p) = st2.credentials.iter_mut().find(|x| x.id == id) { p.last_test = Some(tr.clone()); p.updated_at = Utc::now(); }
            let _ = app.store.save(&mut st2, "凭据测试结果", &user.name, true);
        }
    }
    let _ = app.store.events.add(&Event::new(&user.name, "credential.test", &c.name, &msg, if ok { "ok" } else { "error" }));
    ok_json(json!({"ok": ok, "message": msg, "latency_ms": ms, "at": tr.at, "last_test": tr}))
}

// ---- ACME 证书签发与任务调度 ----

async fn allow_issue_by_agent(app: &AppState, settings: &Settings) -> bool {
    let mut limit = settings.agent_issue_per_hour as i64;
    if limit < 0 { return true; }
    if limit == 0 { limit = 5; }
    let cutoff = Utc::now() - chrono::Duration::hours(1);
    let mut times = app.issue_times.lock().await;
    times.retain(|t| *t > cutoff);
    if times.len() as i64 >= limit { return false; }
    times.push(Utc::now());
    true
}

pub async fn enqueue_issue(app: &Arc<AppState>, cert_id: &str) -> bool {
    {
        let mut jobs = app.jobs.lock().await;
        if jobs.contains(cert_id) { return false; }
        jobs.insert(cert_id.to_string());
    }
    let app_c = app.clone(); let cid = cert_id.to_string();
    tokio::spawn(async move {
        run_issue_job(app_c.clone(), cid.clone()).await;
        app_c.jobs.lock().await.remove(&cid);
    });
    true
}

async fn save_cert_quiet<F: FnOnce(&mut Certificate)>(app: &AppState, cert_id: &str, note: &str, f: F) -> Result<(), String> {
    {
        let _g = app.mutate_mu.lock().await;
        let (mut st, _) = app.store.load()?;
        if let Some(c) = st.certificates.iter_mut().find(|c| c.id == cert_id) { f(c); c.updated_at = Utc::now(); }
        app.store.save(&mut st, note, "system", true)?;
    }
    let _ = core_call(&app.core_endpoint, "reload").await;
    Ok(())
}

pub async fn cert_issue(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, body: Bytes) -> Response {
    const ISSUE_KEYS: &[&str] = &["name", "names", "credential_id", "credential", "provider", "ca", "publish_share"];
    let val: Value = match serde_json::from_slice(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("JSON 解析失败：{}", e)) };
    if let Value::Object(map) = &val {
        for k in map.keys() { if !ISSUE_KEYS.contains(&k.as_str()) { return issue_unknown_field(k); } }
    }
    let name = val.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if name.is_empty() { return err_resp(StatusCode::BAD_REQUEST, "证书名称不能为空"); }
    let raw_names: Vec<String> = val.get("names").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default();
    let names = model::normalize_names(&raw_names);
    if names.is_empty() { return err_resp(StatusCode::BAD_REQUEST, "至少填写一个域名"); }
    for n in &names { if let Err(e) = model::validate_name(n) { return err_resp(StatusCode::BAD_REQUEST, e); } }
    let (st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    if user.id == "agent" && !allow_issue_by_agent(&app, &st.settings).await {
        return err_resp(StatusCode::TOO_MANY_REQUESTS, format!("agent 证书申请已达每小时上限（{} 次/小时）", st.settings.agent_issue_per_hour));
    }
    let cred_hint = val.get("credential_id").and_then(Value::as_str).or_else(|| val.get("credential").and_then(Value::as_str)).unwrap_or("").to_string();
    let prov_hint = val.get("provider").and_then(Value::as_str).unwrap_or("");
    let cred = st.credentials.iter().find(|c| c.id == cred_hint || (!prov_hint.is_empty() && c.provider == prov_hint) || (cred_hint.is_empty() && prov_hint.is_empty() && st.credentials.len() == 1));
    let Some(cred) = cred else { return err_resp(StatusCode::BAD_REQUEST, "未找到对应的 DNS 凭据：请传 credential_id（并确认凭据已创建）"); };
    let ca = val.get("ca").and_then(Value::as_str).unwrap_or("").to_string();
    let publish_share = val.get("publish_share").and_then(Value::as_bool).unwrap_or(false);
    let cred_id = cred.id.clone();
    let existing_id = st.certificates.iter().find(|c| c.name == name && c.source == model::SOURCE_ACME).map(|c| c.id.clone());
    let cert_id = existing_id.clone().unwrap_or_else(|| util::next_id());
    let names_c = names.clone();
    let cert_id_c = cert_id.clone();
    let name_c = name.clone();
    let res = crate::admin::mutate(&app, &user.name, &format!("申请 ACME 证书 {}", name), move |st| {
        if let Some(i) = st.certificates.iter().position(|c| c.id == cert_id_c) {
            st.certificates[i].names = names_c; st.certificates[i].credential_id = cred_id;
            st.certificates[i].status = model::CERT_PENDING.into(); st.certificates[i].last_error.clear();
            if publish_share { st.certificates[i].publish_share = true; }
        } else {
            let now = Utc::now();
            st.certificates.push(Certificate { id: cert_id_c.clone(), name: name_c.clone(), source: model::SOURCE_ACME.into(), names: names_c, credential_id: cred_id, ca: ca.clone(), status: model::CERT_PENDING.into(), not_before: now, not_after: now, san_actual: Vec::new(), san_ok: false, publish_share, last_error: String::new(), created_at: now, updated_at: now });
        }
        Ok(())
    }).await;
    match res {
        Ok(_) => {
            enqueue_issue(&app, &cert_id).await;
            let _ = app.store.events.add(&Event::new(&user.name, "certificate.issue_submit", &name, &names.join(","), "ok"));
            json_resp(StatusCode::ACCEPTED, json!({"id": cert_id, "status": "pending"}))
        }
        Err((c, e)) => err_resp(c, e),
    }
}

fn issue_unknown_field(k: &str) -> axum::response::Response { err_resp(StatusCode::BAD_REQUEST, format!("JSON 含不认识的字段 {:?}", k)) }

pub async fn cert_retry(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>) -> Response {
    let (st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let Some(c) = st.certificates.iter().find(|c| c.id == id) else { return err_resp(StatusCode::NOT_FOUND, "证书不存在"); };
    if c.source != model::SOURCE_ACME { return err_resp(StatusCode::BAD_REQUEST, "只有 ACME 证书可以重试签发"); }
    if user.id == "agent" && !allow_issue_by_agent(&app, &st.settings).await {
        return err_resp(StatusCode::TOO_MANY_REQUESTS, "agent 证书申请已达每小时上限");
    }
    enqueue_issue(&app, &id).await;
    let _ = app.store.events.add(&Event::new(&user.name, "certificate.retry", &c.name, "", "ok"));
    json_resp(StatusCode::ACCEPTED, json!({"id": id, "status": "pending"}))
}

fn directory_url(staging: bool) -> String {
    if std::env::var("FNSITE_ACME_DIRECTORY").is_ok() { return std::env::var("FNSITE_ACME_DIRECTORY").unwrap(); }
    if staging { "https://acme-staging-v02.api.letsencrypt.org/directory".into() } else { "https://acme-v02.api.letsencrypt.org/directory".into() }
}

async fn load_or_create_account(app: &AppState, staging: bool, email: &str) -> Result<Account, String> {
    let blob = format!("acme-account-{}", if staging { "staging" } else { "prod" });
    let builder = Account::builder().map_err(|e| format!("初始化 ACME 客户端失败：{}", e))?;
    if let Ok(raw) = app.secrets.get_blob(&blob) {
        if let Ok(creds) = serde_json::from_slice::<instant_acme::AccountCredentials>(&raw) {
            if let Ok(acct) = builder.from_credentials(creds).await { return Ok(acct); }
        }
    }
    let builder = Account::builder().map_err(|e| format!("初始化 ACME 客户端失败：{}", e))?;
    let mail = format!("mailto:{}", email.trim());
    let contacts: Vec<&str> = if email.trim().contains('@') { vec![mail.as_str()] } else { Vec::new() };
    let (acct, creds) = builder.create(&NewAccount { contact: contacts.as_slice(), terms_of_service_agreed: true, only_return_existing: false }, directory_url(staging), None).await.map_err(|e| format!("创建 ACME 账户失败：{}", e))?;
    if let Ok(bytes) = serde_json::to_vec(&creds) { let _ = app.secrets.put_blob(&blob, &bytes); }
    Ok(acct)
}

async fn do_issue(app: &Arc<AppState>, cert_id: &str, cert: &Certificate, cred_fields: &BTreeMap<String, String>, cred_provider: &str, settings: &Settings) -> Result<(), String> {
    let dns = DnsClient::new(cred_provider, cred_fields.clone());
    let account = load_or_create_account(app, settings.acme_staging, &settings.acme_email).await?;
    let identifiers: Vec<Identifier> = cert.names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(|e| format!("创建 ACME 订单失败：{}", e))?;

    let mut created_txt: Vec<(String, String)> = Vec::new();
    {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut authz = a.map_err(|e| format!("获取 ACME 授权失败：{}", e))?;
            let mut ch = authz.challenge(ChallengeType::Dns01).ok_or_else(|| "ACME 授权中缺少 dns-01 挑战".to_string())?;
            let fqdn = {
                let ai = ch.identifier();
                match ai.identifier { Identifier::Dns(d) => format!("_acme-challenge.{}", d.trim_start_matches("*.").trim_end_matches('.')), other => return Err(format!("非 DNS 标识不支持 DNS-01：{:?}", other)) }
            };
            let value = ch.key_authorization().dns_value();
            dns.ensure_txt(&fqdn, &value).await.map_err(|e| format!("写入 DNS TXT {} 失败：{}", fqdn, e))?;
            created_txt.push((fqdn.clone(), value.clone()));
            ch.set_ready().await.map_err(|e| format!("通知 ACME 挑战就绪失败：{}", e))?;
        }
    }

    let prop_timeout: u64 = std::env::var("FNSITE_DNS_PROP_TIMEOUT").ok().and_then(|s| s.parse().ok()).unwrap_or(180);
    for (fqdn, value) in &created_txt {
        dns::wait_for_txt(fqdn, value, prop_timeout).await?;
    }

    let policy = RetryPolicy::new().initial_delay(Duration::from_secs(2)).timeout(Duration::from_secs(180));
    let st_ready = order.poll_ready(&policy).await.map_err(|e| format!("等待 ACME 授权完成超时/失败：{}", e))?;
    if !format!("{:?}", st_ready).contains("Ready") { return Err(format!("ACME 订单未进入 ready 状态：{:?}", st_ready)); }

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| format!("生成证书私钥失败：{}", e))?;
    let params = rcgen::CertificateParams::new(cert.names.clone()).map_err(|e| format!("构造 CSR 域名参数失败：{}", e))?;
    let csr = params.serialize_request(&key_pair).map_err(|e| format!("生成 CSR 失败：{}", e))?;
    let csr_der: &[u8] = csr.der().as_ref();
    order.finalize_csr(csr_der).await.map_err(|e| format!("提交 CSR 失败：{}", e))?;
    let chain_pem = order.poll_certificate(&RetryPolicy::new().initial_delay(Duration::from_secs(3)).timeout(Duration::from_secs(120))).await.map_err(|e| format!("下载证书链失败：{}", e))?;

    // CertManager::save 内部先做 SAN 全量核对（缺一即报错且不写文件），再原子落盘 fullchain/privkey
    let mgr = CertManager { cert_root: &app.store.certs_dir(), secrets: &app.secrets };
    let saved = mgr.save(cert_id, chain_pem.as_bytes(), key_pair.serialize_pem().as_bytes(), &cert.names)?;
    let _ = saved; Ok(())
}

async fn run_issue_job(app: Arc<AppState>, cert_id: String) {
    let (st, _) = match app.store.load() { Ok(v) => v, Err(_e) => { app.jobs.lock().await.remove(&cert_id); return; } };
    let Some(cert) = st.certificates.iter().find(|c| c.id == cert_id).cloned() else { app.jobs.lock().await.remove(&cert_id); return; };
    let cred = st.credentials.iter().find(|c| c.id == cert.credential_id);
    let fields_res = match cred { Some(c) => app.secrets.get_credential(&c.id), None => Err("证书关联的 DNS 凭据不存在".into()) };
    let (fields, prov) = match fields_res {
        Ok(f) => (f, cred.map(|c| c.provider.as_str()).unwrap_or("")),
        Err(e) => {
            finish_job_error(&app, &cert_id, &e, false).await;
            app.jobs.lock().await.remove(&cert_id);
            return;
        }
    };
    let is_renew = cert.status == model::CERT_VALID;
    let result = do_issue(&app, &cert_id, &cert, &fields, prov, &st.settings).await;
    match result {
        Ok(_) => {
            let id_c = cert_id.clone();
            let _ = save_cert_quiet(&app, &cert_id, &format!("ACME 签发成功 {}", cert.name), move |c| {
                let _ = &id_c;
                c.status = model::CERT_VALID.into(); c.san_ok = true; c.last_error.clear();
            }).await;
            // save 已经解析真实 not_before/not_after，下面重新从 cert 文件回填准确有效期
            let dir = app.store.certs_dir().join(&cert_id);
            if let Ok(chain) = std::fs::read_to_string(dir.join("fullchain.pem")) {
                if let Ok(blocks) = crate::cert::parse_pem_blocks(&chain) {
                    if let Some((_, der)) = blocks.first() {
                        if let Ok(leaf) = crate::cert::parse_leaf(der) {
                            let nb = chrono::DateTime::from_timestamp(leaf.validity().not_before.timestamp(), 0).unwrap_or_else(Utc::now);
                            let na = chrono::DateTime::from_timestamp(leaf.validity().not_after.timestamp(), 0).unwrap_or_else(Utc::now);
                            let names_for_actual = cert.names.clone();
                            let _ = save_cert_quiet(&app, &cert_id, "更新 ACME 证书有效期", move |c| {
                                c.not_before = nb; c.not_after = na;
                                c.san_actual = names_for_actual;
                            }).await;
                        }
                    }
                }
            }
            crate::maint::sync_share(&app);
            let _ = app.store.events.add(&Event::new("system", if is_renew { "certificate.renew" } else { "certificate.issue" }, &cert.name, &cert.names.join(","), "ok"));
            if !is_renew || st.settings.notify.on_renew { crate::maint::notify(&app, &format!("证书签发成功：{}", cert.name), &format!("域名：{}\n证书已热加载生效", cert.names.join(", "))).await; }
        }
        Err(e) => finish_job_error(&app, &cert_id, &e, st.settings.notify.on_fail).await,
    }
    app.jobs.lock().await.remove(&cert_id);
}

async fn finish_job_error(app: &Arc<AppState>, cert_id: &str, err: &str, notify_on: bool) {
    let short: String = err.chars().take(600).collect();
    let _ = save_cert_quiet(app, cert_id, "ACME 签发失败", { let s = short.clone(); move |c| { c.status = model::CERT_ERROR.into(); c.last_error = s; } }).await;
    let _ = app.store.events.add(&Event::new("system", "certificate.issue_error", cert_id, &short, "error"));
    if notify_on { crate::maint::notify(app, "证书签发失败提醒", &format!("证书 {}：{}", cert_id, short)).await; }
}

// ---- clientconfig（对齐 Go api.go 配网片段）----

pub async fn client_config(AxState(app): AxState<Arc<AppState>>, req: axum::extract::Request) -> Response {
    let (st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let q = req.uri().query().unwrap_or("");
    let mut nas_ip = "127.0.0.1".to_string();
    for kv in q.split('&') {
        let mut it = kv.splitn(2, '=');
        if it.next() == Some("nas_ip") { if let Some(v) = it.next() { nas_ip = urlencoding_decode(v); } }
    }
    let mut agh = String::new(); let mut rules = String::new(); let mut policy = String::new(); let mut hosts = Vec::new();
    for s in &st.sites {
        if !s.enabled { continue; }
        hosts.push(s.host.clone());
        agh.push_str(&format!("    - domain: {}\n      answer: {}\n      enabled: true\n", s.host, nas_ip));
        rules.push_str(&format!("  - \"DOMAIN,{},DIRECT\"\n", s.host));
        policy.push_str(&format!("    \"{}\": {}\n", s.host, nas_ip));
    }
    ok_json(json!({
        "hosts": hosts,
        "adguard_rewrites": format!("filtering:\n  rewrites:   # 注意：该键在 filtering 下只允许出现一次\n{}", agh),
        "mihomo": format!("rules:\n{}\ndns:\n  nameserver-policy:\n{}", rules, policy),
        "note": "两条都要配：只加 DIRECT 规则不够，代理内核仍会用公共 DNS 解析域名，内网域名会 NXDOMAIN。",
    }))
}

fn urlencoding_decode(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes()).map(|(k, _)| k.into_owned()).next().unwrap_or_else(|| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_constant_time_and_format() {
        let t = new_token();
        assert!(t.starts_with("fns_") && t.len() > 30);
        assert!(token_eq(&t, &t));
        assert!(!token_eq(&t, &format!("{}x", t)));
    }
    #[test]
    fn credential_flat_top_level_rejected_with_fields_hint() {
        let err = parse_credential_body(b"{\"name\":\"x\",\"provider\":\"cloudflare\",\"api_token\":\"dummy\"}").unwrap_err();
        assert!(err.contains("fields") && err.contains("api_token"), "{}", err);
        let (_, map, present) = parse_credential_body(b"{\"name\":\"x\",\"provider\":\"cloudflare\",\"fields\":{\"api_token\":\"tok\"}}").unwrap();
        assert!(present && map.get("api_token").map(String::as_str) == Some("tok"));
    }

    #[tokio::test]
    #[ignore]
    async fn acme_live_staging_account_and_wildcard_order() {
        use crate::store::Store;
        use crate::secret::Secrets;
        let dir = std::env::temp_dir().join(format!("fnsite-acme-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Arc::new(Store::new(&dir).unwrap());
        let secrets = Arc::new(Secrets::new(&dir).unwrap());
        let app = AppState { store, secrets: secrets.clone(), mutate_mu: tokio::sync::Mutex::new(()), core_endpoint: dir.join("core.sock"), prod_socket: false, base_path: String::new(), jobs: tokio::sync::Mutex::new(std::collections::HashSet::new()), agent_ctl: tokio::sync::Mutex::new(AgentCtl::default()), issue_times: tokio::sync::Mutex::new(Vec::new()) };
        let _acct1 = load_or_create_account(&app, true, "").await.expect("live staging create account");
        assert!(secrets.get_blob("acme-account-staging").map(|b| b.len() > 100).unwrap_or(false), "ACME 账户凭据应加密落盘");
        let acct2 = load_or_create_account(&app, true, "").await.expect("live staging restore account");
        let ids = vec![Identifier::Dns("fnsite-rs-probe-2026.net".into()), Identifier::Dns("*.fnsite-rs-probe-2026.net".into())];
        let mut order = acct2.new_order(&NewOrder::new(&ids)).await.expect("live staging mixed wildcard+bare order");
        let mut seen = Vec::new();
        { let mut auths = order.authorizations(); while let Some(a) = auths.next().await {
            let mut authz = a.unwrap();
            let ch = authz.challenge(ChallengeType::Dns01).expect("dns-01 offered");
            seen.push((ch.identifier().to_string(), ch.identifier().wildcard));
        } }
        eprintln!("LIVE_STAGING_AUTHZS={:?}", seen);
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().any(|(_, w)| *w) && seen.iter().any(|(_, w)| !*w));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
