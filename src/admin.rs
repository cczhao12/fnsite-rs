//! 管理面 HTTP API（对齐 Go admin 的模型校验、响应包装、mutate 事务、鉴权与审计行为）。
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, Request, State as AxState};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, watch};

use crate::cert::{CertManager, export_zip, safe_file_name};
use crate::core::{EffectiveConfig, core_call};
use crate::eventlog::{Event, clear_access_logs};
use crate::model::{self, Certificate, Settings, Site};
use crate::secret::{Secrets, mask};
use crate::store::Store;
use crate::{VERSION, util};

#[derive(Debug, Clone)]
pub struct User { pub id: String, pub name: String, pub admin: bool }

pub struct AppState {
    pub store: Arc<Store>,
    pub secrets: Arc<Secrets>,
    pub mutate_mu: Mutex<()>,
    pub core_endpoint: PathBuf,
    pub prod_socket: bool,
    pub base_path: String,
    pub jobs: Mutex<std::collections::HashSet<String>>,
    pub agent_ctl: Mutex<crate::m3::AgentCtl>,
    pub issue_times: Mutex<Vec<chrono::DateTime<Utc>>>,
}

pub(crate) fn json_resp(code: StatusCode, v: Value) -> Response {
    (code, Json(v)).into_response()
}
pub(crate) fn ok_json(v: Value) -> Response { json_resp(StatusCode::OK, v) }
pub(crate) fn err_resp(code: StatusCode, msg: impl Into<String>) -> Response { json_resp(code, json!({"error": msg.into()})) }

fn strict_json<T: DeserializeOwned>(body: &[u8], allowed: &[&str]) -> Result<T, String> {
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("请求 JSON 解析失败：{}", e))?;
    if let Value::Object(map) = &val {
        for k in map.keys() {
            if !allowed.contains(&k.as_str()) { return Err(format!("JSON 含不认识的字段 {:?}（请检查字段名是否拼写正确）", k)); }
        }
    }
    serde_json::from_value(val).map_err(|e| format!("请求 JSON 字段类型错误：{}", e))
}

const SITE_KEYS: &[&str] = &["id","name","enabled","host","port","http_port","upstreams","lb","health","tls","hsts","hsts_max_age","hsts_subdomains","body_limit_mb","client_ip_header","ws","routes","acl","rate_limit","created_at","updated_at"];
const SETTINGS_KEYS: &[&str] = &["acme_email","acme_staging","renew_days","log_keep_days","publish_share","agent_api","agent_port","agent_issue_per_hour","notify"];

pub async fn mutate<T, F>(app: &AppState, actor: &str, note: &str, f: F) -> Result<T, (StatusCode, String)>
where F: FnOnce(&mut model::State) -> Result<T, String> {
    let _guard = app.mutate_mu.lock().await;
    let (mut prev, _, _) = app.store.load_with_raw().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut next = prev.clone();
    let out = f(&mut next).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    app.store.save(&mut next, note, actor, false).map_err(|e| {
        if e.contains("失败") && (e.contains("写入") || e.contains("替换") || e.contains("序列化")) { (StatusCode::INTERNAL_SERVER_ERROR, e) } else { (StatusCode::BAD_REQUEST, e) }
    })?;
    match core_call(&app.core_endpoint, "reload").await {
        Ok(r) if r.ok => Ok(out),
        other => {
            let cause = match other { Ok(r) => r.error, Err(e) => e };
            let rb = app.store.save(&mut prev, "配置重载失败自动回滚", actor, true);
            let rb_reload = core_call(&app.core_endpoint, "reload").await;
            if rb.is_err() || !matches!(&rb_reload, Ok(r) if r.ok) {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("配置被转发进程拒绝：{}（且自动回滚后重载失败，请到历史版本手动回滚）", cause)));
            }
            Err((StatusCode::INTERNAL_SERVER_ERROR, format!("配置被转发进程拒绝，已自动回滚：{}", cause)))
        }
    }
}

fn check_port_free(st: &model::State, port: i32, exclude_id: &str) -> Result<(), String> {
    if port <= 0 || port > 65535 { return Err(format!("端口 {} 越界", port)); }
    let mut held_by_site = false;
    for site in &st.sites {
        if site.id == exclude_id || !site.enabled { continue; }
        let same_host = if !exclude_id.is_empty() { st.sites.iter().any(|ex| ex.id == exclude_id && ex.host.eq_ignore_ascii_case(&site.host)) } else { false };
        if same_host && site.port == port { return Err(format!("端口 {} 已被站点 {} 使用（同域名不能重复监听）", port, site.host)); }
        if same_host && site.http_port == port { return Err(format!("端口 {} 已被站点 {} 的跳转监听使用", port, site.host)); }
        if !same_host && (site.port == port || site.http_port == port) { held_by_site = true; }
    }
    if !held_by_site {
        if std::net::TcpListener::bind(("0.0.0.0", port as u16)).is_err() {
            return Err(format!("端口 {} 无法监听（可能被系统或其它程序占用）", port));
        }
    }
    Ok(())
}

fn cred_public(app: &AppState, c: &model::Credential) -> Value {
    let masked: BTreeMap<String, String> = app.secrets.get_credential(&c.id).map(|m| m.into_iter().map(|(k, v)| (k, mask(&v))).collect()).unwrap_or_default();
    json!({"id": c.id, "name": c.name, "provider": c.provider, "last_test": c.last_test, "masked": masked})
}

fn preview_config(app: &AppState, st: &model::State) -> Result<String, String> {
    let cfg = EffectiveConfig::build(st, &app.store.certs_dir())?;
    serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())
}

fn dry_run_of(q: &HashMap<String, String>) -> bool {
    matches!(q.get("dry_run").map(|s| s.to_ascii_lowercase()).as_deref(), Some("1") | Some("true") | Some("yes"))
}

async fn auth_mw(AxState(app): AxState<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    let user = if app.prod_socket {
        let h = req.headers();
        let uid = h.get("x-trim-userid").and_then(|v| v.to_str().ok()).unwrap_or("");
        let name = h.get("x-trim-username").and_then(|v| v.to_str().ok()).unwrap_or("");
        if uid.is_empty() || name.is_empty() { return err_resp(StatusCode::FORBIDDEN, "未经过飞牛统一网关，拒绝访问"); }
        let admin = h.get("x-trim-isadmin").and_then(|v| v.to_str().ok()) == Some("true");
        if !admin && req.method() != Method::GET && req.method() != Method::HEAD {
            return err_resp(StatusCode::FORBIDDEN, "当前 fnOS 用户没有管理员权限，只能查看");
        }
        User { id: uid.into(), name: name.into(), admin }
    } else { User { id: "dev".into(), name: "本地调试".into(), admin: true } };
    req.extensions_mut().insert(user);
    next.run(req).await
}

pub(crate) fn api_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ping", get(ping))
        .route("/overview", get(overview))
        .route("/state", get(get_state))
        .route("/providers", get(providers))
        .route("/sites", get(sites_list).post(site_create))
        .route("/sites/by-host/{host}", put(site_by_host))
        .route("/sites/{id}", put(site_update).delete(site_delete))
        .route("/sites/{id}/toggle", post(site_toggle))
        .route("/sites/{id}/probe", post(site_probe))
        .route("/credentials", get(cred_list).post(crate::m3::cred_create))
        .route("/credentials/{id}", put(crate::m3::cred_update).delete(crate::m3::cred_delete))
        .route("/credentials/{id}/test", post(crate::m3::cred_test))
        .route("/certificates", get(cert_list).post(crate::m3::cert_issue))
        .route("/certificates/selfsigned", post(cert_selfsigned))
        .route("/certificates/import", post(cert_import))
        .route("/certificates/{id}/retry", post(crate::m3::cert_retry))
        .route("/certificates/{id}", delete(cert_delete))
        .route("/certificates/{id}/export", get(cert_export))
        .route("/selfca.pem", get(selfca_pem))
        .route("/snapshots", get(snapshot_list))
        .route("/snapshots/{id}/restore", post(snapshot_restore))
        .route("/logs/access", get(logs_access))
        .route("/logs/events", get(logs_events))
        .route("/logs/clear", post(logs_clear))
        .route("/settings", put(settings_update))
        .route("/agent", get(crate::m3::agent_state))
        .route("/agent/rotate", post(crate::m3::agent_rotate))
        .route("/clientconfig", get(client_config_handler))
}

async fn client_config_handler(AxState(app): AxState<Arc<AppState>>, req: Request) -> Response {
    crate::m3::client_config(AxState(app), req).await
}

pub fn build_router(app: Arc<AppState>) -> Router {
    let api = api_routes().layer(middleware::from_fn_with_state(app.clone(), auth_mw));
    let mut root = Router::new();
    if app.prod_socket {
        root = root.nest(&format!("{}/api/v1", app.base_path), api);
    } else {
        root = root.nest("/api/v1", api.clone());
        if !app.base_path.is_empty() { root = root.nest(&format!("{}/api/v1", app.base_path), api); }
    }
    root.fallback(crate::webui::fallback).with_state(app).layer(axum::extract::DefaultBodyLimit::max(4 << 20))
}

async fn agent_mw(AxState(app): AxState<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    let h = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    let token = h.get(..7).filter(|p| p.eq_ignore_ascii_case("bearer ")).map(|_| h.get(7..).unwrap_or("").trim()).unwrap_or("");
    if token.is_empty() { return err_resp(StatusCode::UNAUTHORIZED, "缺少 Authorization: Bearer <token>"); }
    let expected = app.secrets.get_blob("agent-token").ok().map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    if expected.is_empty() || !crate::m3::token_eq(&expected, token) {
        return err_resp(StatusCode::UNAUTHORIZED, "token 不正确（在「设置 → 本机 agent 接口」里重新生成）");
    }
    let p = req.uri().path().to_string();
    if p.contains("/certificates/") && p.ends_with("/export") {
        let why = "agent 通道不允许导出证书私钥，请在界面里手动导出";
        let _ = app.store.events.add(&Event::new("agent", "agent.denied", &p, why, "error"));
        return err_resp(StatusCode::FORBIDDEN, why);
    }
    let raw_name = req.headers().get("x-agent-name").and_then(|v| v.to_str().ok()).unwrap_or("unnamed").trim().to_string();
    let filtered: String = raw_name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(64).collect();
    let agent_name = if filtered.is_empty() { "unnamed".into() } else { filtered };
    req.extensions_mut().insert(User { id: "agent".into(), name: format!("agent:{}", agent_name), admin: true });
    next.run(req).await
}

pub fn build_agent_router(app: Arc<AppState>) -> Router {
    let api = api_routes().layer(middleware::from_fn_with_state(app.clone(), agent_mw));
    Router::new().nest("/api/v1", api).with_state(app).layer(axum::extract::DefaultBodyLimit::max(4 << 20))
}

async fn ping() -> Response { ok_json(json!({"app": "fnsite", "version": VERSION, "time": Utc::now()})) }

async fn overview(AxState(app): AxState<Arc<AppState>>) -> Response {
    let (st, restored, _) = match app.store.load_with_raw() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let core_res = core_call(&app.core_endpoint, "status").await;
    let (core_ok, core_err, listen) = match &core_res {
        Ok(r) => (r.ok, r.error.clone(), r.listen.clone()),
        Err(e) => (false, e.clone(), Vec::new()),
    };
    let now = Utc::now();
    let mut pending = Vec::<String>::new();
    let mut sites = Vec::new();
    for site in &st.sites {
        let mut cert_ok = false; let mut cert_name = String::new(); let mut expires_in = 0i64;
        for c in &st.certificates {
            if c.status != model::CERT_VALID { continue; }
            if !c.names.iter().any(|n| model::covers(n, &site.host) >= 0) { continue; }
            if site.tls.mode == "pinned" && !site.tls.cert_id.is_empty() && c.id != site.tls.cert_id { continue; }
            cert_ok = true; cert_name = c.name.clone();
            expires_in = (c.not_after - now).num_hours() / 24;
            break;
        }
        if site.enabled && !cert_ok { pending.push(format!("站点 {} 没有可用证书，客户端会报证书错误", site.host)); }
        sites.push(json!({"id": site.id, "name": site.name, "host": site.host, "port": site.port, "enabled": site.enabled, "cert_ok": cert_ok, "cert_name": cert_name, "expires_in": expires_in, "upstreams": site.upstreams}));
    }
    if st.settings.acme_email.trim().is_empty() && st.certificates.iter().any(|c| c.source == model::SOURCE_ACME) {
        pending.push("未填写 ACME 邮箱：证书到期/吊销通知收不到（设置 → 基础设置）".into());
    }
    let mut certs = Vec::new();
    for c in &st.certificates {
        let days = (c.not_after - now).num_hours() / 24;
        if c.status == model::CERT_VALID {
            if days < 0 { pending.push(format!("证书 {} 已过期", c.name)); }
            else if days <= 7 { pending.push(format!("证书 {} 仅剩 {} 天", c.name, days)); }
            else if days <= st.settings.renew_days as i64 { pending.push(format!("证书 {} 将在 {} 天后到期，等待自动续期", c.name, days)); }
        } else if c.status == model::CERT_ERROR { pending.push(format!("证书 {} 签发/续期失败：{}", c.name, c.last_error)); }
        certs.push(json!({"id": c.id, "name": c.name, "source": c.source, "status": c.status, "names": c.names, "not_after": c.not_after, "days_left": days, "san_ok": c.san_ok, "last_error": c.last_error}));
    }
    ok_json(json!({"version": VERSION, "core_ok": core_ok, "core_error": core_err, "listen": listen, "state_restored": restored, "settings": st.settings, "sites": sites, "certificates": certs, "pending": pending, "now": now}))
}

async fn get_state(AxState(app): AxState<Arc<AppState>>) -> Response {
    match app.store.load() {
        Ok((st, _)) => {
            let creds: Vec<Value> = st.credentials.iter().map(|c| cred_public(&app, c)).collect();
            ok_json(json!({"settings": st.settings, "credentials": creds, "sites": st.sites, "certificates": st.certificates}))
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn providers() -> Response {
    ok_json(json!({"providers": [
        {"name":"cloudflare","label":"Cloudflare","doc_hint":"建议用 scoped API Token（cfat_ 开头），权限 Zone → DNS → Edit，区域限定到目标域。","fields":[{"key":"api_token","label":"API Token","secret":true,"required":true,"hint":"Zone → DNS → Edit"}]},
        {"name":"aliyun","label":"阿里云","doc_hint":"RAM 子账号即可，权限 AliyunDNSFullAccess（或只授目标域解析记录读写）。","fields":[{"key":"access_key_id","label":"AccessKey ID","secret":false,"required":true,"hint":""},{"key":"access_key_secret","label":"AccessKey Secret","secret":true,"required":true,"hint":""}]},
        {"name":"tencentcloud","label":"腾讯云 DNSPod","doc_hint":"使用 DNSPod 的 SecretId / SecretKey，建议只授目标域名解析权限。","fields":[{"key":"secret_id","label":"SecretId","secret":false,"required":true,"hint":""},{"key":"secret_key","label":"SecretKey","secret":true,"required":true,"hint":""}]}
    ]}))
}

async fn sites_list(AxState(app): AxState<Arc<AppState>>) -> Response {
    match app.store.load() { Ok((st, _)) => ok_json(json!({"sites": st.sites})), Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) }
}

async fn site_create(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, q: Query<HashMap<String, String>>, body: Bytes) -> Response {
    let mut site: Site = match strict_json(&body, SITE_KEYS) { Ok(s) => s, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    site.id = util::next_id(); let now = Utc::now(); site.created_at = now; site.updated_at = now;
    if dry_run_of(&q) {
        let (mut st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
        if let Err(e) = apply_site_create(&mut st, &site) { return err_resp(StatusCode::BAD_REQUEST, e); }
        st.normalize();
        return match preview_config(&app, &st) {
            Ok(cfg) => ok_json(json!({"dry_run": true, "config": cfg, "note": "只做模型校验与配置生成，未加载到转发进程、未落盘"})),
            Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
        };
    }
    let site_c = site.clone();
    match mutate(&app, &user.name, &format!("新建站点 {}", site.name), move |st| { apply_site_create(st, &site_c)?; Ok(()) }).await {
        Ok(_) => { let _ = app.store.events.add(&Event::new(&user.name, "site.create", &site.host, "", "ok")); ok_json(json!({"site": site})) }
        Err((c, e)) => err_resp(c, e),
    }
}

fn apply_site_create(st: &mut model::State, site: &Site) -> Result<(), String> {
    if st.sites.iter().any(|x| x.host.eq_ignore_ascii_case(&site.host) && x.port == site.port) { return Err(format!("已有站点使用 {}:{}", site.host, site.port)); }
    let mut probe = st.clone();
    probe.sites.push(site.clone()); probe.normalize();
    check_port_free(&probe, site.port, "")?;
    if site.http_port > 0 { check_port_free(&probe, site.http_port, "")?; }
    st.sites.push(site.clone()); Ok(())
}

async fn site_update(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>, q: Query<HashMap<String, String>>, body: Bytes) -> Response {
    let patch: Site = match strict_json(&body, SITE_KEYS) { Ok(s) => s, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    let dry = dry_run_of(&q);
    if dry {
        let (mut st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
        return match apply_site_update(&mut st, &id, &patch).and_then(|_| preview_config(&app, &st)) {
            Ok(cfg) => ok_json(json!({"dry_run": true, "config": cfg, "note": "只做模型校验与配置生成，未加载到转发进程、未落盘"})),
            Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
        };
    }
    match mutate(&app, &user.name, &format!("修改站点 {}", patch.name), move |st| apply_site_update(st, &id, &patch)).await {
        Ok(s) => { let _ = app.store.events.add(&Event::new(&user.name, "site.update", &s.host, "", "ok")); ok_json(json!({"site": s})) }
        Err((c, e)) => err_resp(c, e),
    }
}

fn apply_site_update(st: &mut model::State, id: &str, patch: &Site) -> Result<Site, String> {
    let Some(idx) = st.sites.iter().position(|s| s.id == id) else { return Err("站点不存在".into()); };
    let cur = st.sites[idx].clone(); let old_port = cur.port;
    let mut p = patch.clone(); p.id = cur.id.clone(); p.created_at = cur.created_at; p.updated_at = Utc::now();
    if st.sites.iter().any(|x| x.id != id && x.host.eq_ignore_ascii_case(&p.host) && x.port == p.port) { return Err(format!("已有站点使用 {}:{}", p.host, p.port)); }
    let mut probe = st.clone(); probe.sites[idx] = p.clone(); probe.normalize();
    if p.port != old_port { check_port_free(&probe, p.port, id)?; }
    if p.http_port > 0 { check_port_free(&probe, p.http_port, id)?; }
    st.sites[idx] = p.clone(); Ok(p)
}

async fn site_by_host(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(host): Path<String>, q: Query<HashMap<String, String>>, body: Bytes) -> Response {
    let host = host.trim().to_lowercase();
    if host.is_empty() { return err_resp(StatusCode::BAD_REQUEST, "路径里缺少域名"); }
    let mut patch: Site = match strict_json(&body, SITE_KEYS) { Ok(s) => s, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    patch.host = host.clone();
    fn apply_by_host(st: &mut model::State, host: &str, patch: &Site) -> Result<(Site, bool), String> {
        let existing = st.sites.iter().position(|s| s.host.eq_ignore_ascii_case(host));
        let mut p = patch.clone(); p.host = host.to_string(); p.updated_at = Utc::now();
        let created = existing.is_none();
        match existing {
            None => {
                p.id = util::next_id(); p.created_at = Utc::now();
                let mut probe = st.clone(); probe.sites.push(p.clone()); probe.normalize();
                check_port_free(&probe, p.port, "")?; if p.http_port > 0 { check_port_free(&probe, p.http_port, "")?; }
                st.sites.push(p.clone());
            }
            Some(i) => {
                let cur = st.sites[i].clone(); p.id = cur.id.clone(); p.created_at = cur.created_at;
                let mut probe = st.clone(); probe.sites[i] = p.clone(); probe.normalize();
                if p.port != cur.port { check_port_free(&probe, p.port, &cur.id)?; }
                if p.http_port > 0 { check_port_free(&probe, p.http_port, &cur.id)?; }
                st.sites[i] = p.clone();
            }
        }
        Ok((p, created))
    }
    let dry = dry_run_of(&q);
    if dry {
        let (mut st, _) = match app.store.load() { Ok(v) => v, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
        return match apply_by_host(&mut st, &host, &patch).and_then(|_| preview_config(&app, &st)) {
            Ok(cfg) => ok_json(json!({"dry_run": true, "host": host, "config": cfg, "note": "只做模型校验与配置生成，未加载到转发进程、未落盘"})),
            Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
        };
    }
    let created_pre = app.store.load().map(|(s, _)| !s.sites.iter().any(|x| x.host.eq_ignore_ascii_case(&host))).unwrap_or(true);
    let note = format!("{} {}", if created_pre { "新建站点" } else { "更新站点" }, host);
    let host_c = host.clone();
    match mutate(&app, &user.name, &note, move |st| apply_by_host(st, &host_c, &patch)).await {
        Ok((saved, created)) => {
            let action = if created { "site.create" } else { "site.update" };
            let _ = app.store.events.add(&Event::new(&user.name, action, &host, "by-host upsert", "ok"));
            ok_json(json!({"site": saved, "created": created}))
        }
        Err((c, e)) => err_resp(c, e),
    }
}

async fn site_delete(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>) -> Response {
    let res = mutate(&app, &user.name, "删除站点", move |st| {
        let Some(i) = st.sites.iter().position(|s| s.id == id) else { return Err("站点不存在".into()); };
        let host = st.sites[i].host.clone(); st.sites.remove(i); Ok(host)
    }).await;
    match res { Ok(host) => { let _ = app.store.events.add(&Event::new(&user.name, "site.delete", &host, "", "ok")); ok_json(json!({"ok": true})) }, Err((c, e)) => err_resp(c, e) }
}

async fn site_toggle(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>, body: Bytes) -> Response {
    #[derive(serde::Deserialize)] struct In { #[serde(default)] enabled: bool }
    let inp: In = match serde_json::from_slice(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()) };
    let res = mutate(&app, &user.name, "切换站点状态", |st| {
        let Some(i) = st.sites.iter().position(|s| s.id == id) else { return Err("站点不存在".into()); };
        if inp.enabled { check_port_free(st, st.sites[i].port, &id)?; }
        st.sites[i].enabled = inp.enabled; st.sites[i].updated_at = Utc::now(); Ok(())
    }).await;
    match res { Ok(_) => ok_json(json!({"ok": true})), Err((c, e)) => err_resp(c, e) }
}

async fn site_probe(AxState(app): AxState<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let st = match app.store.load() { Ok((s, _)) => s, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let Some(site) = st.sites.iter().find(|s| s.id == id) else { return err_resp(StatusCode::NOT_FOUND, "站点不存在"); };
    let path = site.health.as_ref().map(|h| h.path.clone()).filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into());
    let mut results = Vec::new();
    for u in &site.upstreams {
        let start = Instant::now();
        let url = format!("{}{}", u.url.trim_end_matches('/'), path);
        let mut item = json!({"url": u.url, "ok": false, "ms": 0});
        if let Some(rest) = url.strip_prefix("http://") {
            let authority = rest.split('/').next().unwrap_or("");
            let port = authority.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).unwrap_or(80);
            let host = authority.split(':').next().unwrap_or(authority);
            let probe = async {
                let mut s = tokio::net::TcpStream::connect((host, port)).await.map_err(|e| e.to_string())?;
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", path, authority);
                s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
                let mut buf = [0u8; 128]; let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
                let first = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                let code = first.split_whitespace().nth(1).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
                Ok::<i64, String>(code)
            };
            match tokio::time::timeout(Duration::from_secs(5), probe).await {
                Ok(Ok(code)) => { item["ok"] = json!(code < 500); item["status"] = json!(code); }
                Ok(Err(e)) => item["error"] = json!(e),
                Err(_) => item["error"] = json!("请求超时"),
            }
        } else { item["error"] = json!("M1 探测仅支持 http:// 上游，https:// 于 M2 支持"); }
        item["ms"] = json!(start.elapsed().as_millis() as i64);
        results.push(item);
    }
    ok_json(json!({"results": results}))
}

async fn cred_list(AxState(app): AxState<Arc<AppState>>) -> Response {
    match app.store.load() {
        Ok((st, _)) => ok_json(json!({"credentials": st.credentials.iter().map(|c| cred_public(&app, c)).collect::<Vec<_>>() })),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn cert_list(AxState(app): AxState<Arc<AppState>>) -> Response {
    match app.store.load() {
        Ok((st, _)) => {
            let out: Vec<Value> = st.certificates.iter().map(|c| json!({
                "id": c.id, "name": c.name, "source": c.source, "status": c.status, "names": c.names,
                "san_actual": c.san_actual, "san_ok": c.san_ok, "not_before": c.not_before, "not_after": c.not_after,
                "credential_id": c.credential_id, "ca": c.ca, "publish_share": c.publish_share, "last_error": c.last_error, "job": Value::Null,
            })).collect();
            ok_json(json!({"certificates": out}))
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn cert_selfsigned(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, body: Bytes) -> Response {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct In { name: String, #[serde(default)] names: Vec<String>, #[serde(default)] publish_share: bool }
    let inp: In = match serde_json::from_slice(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("请求格式错误：{}", e)) };
    let names = model::normalize_names(&inp.names);
    if inp.name.trim().is_empty() || names.is_empty() { return err_resp(StatusCode::BAD_REQUEST, "名称与域名都必须填写"); }
    for n in &names { if let Err(e) = model::validate_hostname(n) { return err_resp(StatusCode::BAD_REQUEST, e); } }
    let id = util::next_id();
    let root = app.store.certs_dir();
    let mgr = CertManager { cert_root: &root, secrets: &app.secrets };
    let r = match mgr.self_signed(&id, &names) { Ok(r) => r, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    let now = Utc::now();
    let cert = Certificate { id: id.clone(), name: inp.name.clone(), source: model::SOURCE_SELF.into(), names: r.names, credential_id: String::new(), ca: String::new(), status: model::CERT_VALID.into(), not_before: r.not_before, not_after: r.not_after, san_actual: r.san_actual, san_ok: true, publish_share: inp.publish_share, last_error: String::new(), created_at: now, updated_at: now };
    match mutate(&app, &user.name, &format!("创建自签证书 {}", cert.name), |st| { st.certificates.push(cert); Ok(()) }).await {
        Ok(_) => { let _ = app.store.events.add(&Event::new(&user.name, "certificate.selfsigned", &inp.name, "", "ok")); ok_json(json!({"id": id, "not_after": r.not_after})) }
        Err((c, e)) => { let _ = std::fs::remove_dir_all(root.join(&id)); err_resp(c, e) }
    }
}

async fn cert_import(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, body: Bytes) -> Response {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct In { name: String, cert_pem: String, key_pem: String, #[serde(default)] names: Vec<String>, #[serde(default)] publish_share: bool }
    let inp: In = match serde_json::from_slice(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("请求格式错误：{}", e)) };
    if inp.name.trim().is_empty() || inp.cert_pem.trim().is_empty() || inp.key_pem.trim().is_empty() { return err_resp(StatusCode::BAD_REQUEST, "名称、证书、私钥都必须填写"); }
    let id = util::next_id();
    let root = app.store.certs_dir();
    let mgr = CertManager { cert_root: &root, secrets: &app.secrets };
    let r = match mgr.import(&id, &inp.cert_pem, &inp.key_pem, &inp.names) { Ok(r) => r, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    let now = Utc::now();
    let cert = Certificate { id: id.clone(), name: inp.name.clone(), source: model::SOURCE_UPLOAD.into(), names: r.names.clone(), credential_id: String::new(), ca: String::new(), status: model::CERT_VALID.into(), not_before: r.not_before, not_after: r.not_after, san_actual: r.san_actual, san_ok: true, publish_share: inp.publish_share, last_error: String::new(), created_at: now, updated_at: now };
    match mutate(&app, &user.name, &format!("导入证书 {}", cert.name), |st| { st.certificates.push(cert); Ok(()) }).await {
        Ok(_) => { let _ = app.store.events.add(&Event::new(&user.name, "certificate.import", &inp.name, "", "ok")); ok_json(json!({"id": id, "names": r.names, "not_after": r.not_after})) }
        Err((c, e)) => { let _ = std::fs::remove_dir_all(root.join(&id)); err_resp(c, e) }
    }
}

async fn cert_delete(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>) -> Response {
    let id_c = id.clone();
    let res = mutate(&app, &user.name, "删除证书", move |st| {
        let Some(i) = st.certificates.iter().position(|c| c.id == id_c) else { return Err("证书不存在".into()); };
        let hosts = st.hosts_using_cert(&id_c);
        if !hosts.is_empty() { return Err(format!("站点 {} 绑定了该证书，请先改绑定再删除", hosts.join("、"))); }
        let name = st.certificates[i].name.clone(); st.certificates.remove(i); Ok(name)
    }).await;
    match res {
        Ok(name) => { let _ = std::fs::remove_dir_all(app.store.certs_dir().join(&id)); let _ = app.store.events.add(&Event::new(&user.name, "certificate.delete", &name, "", "ok")); ok_json(json!({"ok": true})) }
        Err((c, e)) => err_resp(c, e),
    }
}

async fn cert_export(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    if !user.admin { return err_resp(StatusCode::FORBIDDEN, "非管理员不允许导出证书私钥"); }
    let st = match app.store.load() { Ok((s, _)) => s, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) };
    let Some(c) = st.certificates.iter().find(|c| c.id == id) else { return err_resp(StatusCode::NOT_FOUND, "证书不存在"); };
    if q.get("confirm").map(String::as_str) != Some(c.name.as_str()) { return err_resp(StatusCode::BAD_REQUEST, "请填写证书名称以确认导出（导出包含私钥，请谨慎）"); }
    let dir = app.store.certs_dir().join(&id);
    let (Ok(chain), Ok(key)) = (std::fs::read(dir.join("fullchain.pem")), std::fs::read(dir.join("privkey.pem"))) else { return err_resp(StatusCode::BAD_REQUEST, "证书文件还没就绪"); };
    let _ = app.store.events.add(&Event::new(&user.name, "certificate.export", &c.name, "", "ok"));
    match export_zip(&c.name, &c.names, c.not_after, &chain, &key) {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            let h = resp.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}.zip\"", safe_file_name(&c.name))) { h.insert(header::CONTENT_DISPOSITION, v); }
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn selfca_pem(AxState(app): AxState<Arc<AppState>>) -> Response {
    let mgr = CertManager { cert_root: &app.store.certs_dir(), secrets: &app.secrets };
    match mgr.root_ca_pem() {
        Ok(bytes) => {
            let mut resp = Response::new(Body::from(bytes));
            let h = resp.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-pem-file"));
            h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"fnsite-root-ca.pem\""));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn snapshot_list(AxState(app): AxState<Arc<AppState>>) -> Response {
    match app.store.snapshots() { Ok(s) => ok_json(json!({"snapshots": s})), Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e) }
}

async fn snapshot_restore(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, Path(id): Path<String>) -> Response {
    let _guard = app.mutate_mu.lock().await;
    if let Err(e) = app.store.restore(&id, &user.name) { return err_resp(StatusCode::BAD_REQUEST, e); }
    if let Err(e) = core_call(&app.core_endpoint, "reload").await.and_then(|r| if r.ok { Ok(()) } else { Err(r.error) }) {
        return err_resp(StatusCode::BAD_REQUEST, format!("已回滚状态，但重载失败：{}", e));
    }
    let _ = app.store.events.add(&Event::new(&user.name, "snapshot.restore", &id, "", "ok"));
    ok_json(json!({"ok": true}))
}

async fn logs_access(AxState(app): AxState<Arc<AppState>>, Query(q): Query<HashMap<String, String>>) -> Response {
    let limit = q.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(200);
    let host = q.get("host").map(String::as_str).unwrap_or("");
    let status = q.get("status").map(String::as_str).unwrap_or("");
    let entries = crate::proxy::read_access(&app.store.logs_dir(), limit, host, status);
    ok_json(json!({"entries": entries}))
}

async fn logs_events(AxState(app): AxState<Arc<AppState>>, Query(q): Query<HashMap<String, String>>) -> Response {
    let limit = q.get("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(200);
    match app.store.events.list(q.get("action").map(String::as_str).unwrap_or(""), limit) {
        Ok(evs) => ok_json(json!({"events": evs})), Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn logs_clear(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, body: Bytes) -> Response {
    #[derive(serde::Deserialize)] struct In { #[serde(default)] kind: String }
    let mut inp: In = match serde_json::from_slice(&body) { Ok(v) => v, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()) };
    if inp.kind.is_empty() { inp.kind = "access".into(); }
    if !matches!(inp.kind.as_str(), "access" | "events" | "all") { return err_resp(StatusCode::BAD_REQUEST, "kind 只能是 access / events / all"); }
    let (mut files, mut bytes) = (0usize, 0u64);
    if inp.kind == "access" || inp.kind == "all" {
        match clear_access_logs(&app.store.logs_dir()) { Ok((n, _)) => files += n, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("清空访问日志失败：{}", e)) }
    }
    if inp.kind == "events" || inp.kind == "all" {
        match app.store.events.clear_events() { Ok(n) => bytes += n, Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("清空事件日志失败：{}", e)) }
    }
    let detail = format!("清理 {} 个访问日志文件，事件日志 {} 字节", files, bytes);
    let _ = app.store.events.add(&Event::new(&user.name, "logs.clear", &inp.kind, &detail, "ok"));
    ok_json(json!({"ok": true, "kind": inp.kind, "files": files, "bytes": bytes}))
}

async fn settings_update(AxState(app): AxState<Arc<AppState>>, Extension(user): Extension<User>, body: Bytes) -> Response {
    let mut input: Settings = match strict_json(&body, SETTINGS_KEYS) { Ok(s) => s, Err(e) => return err_resp(StatusCode::BAD_REQUEST, e) };
    input.notify.on_fail = input.notify.on_fail || !input.notify.webhook.is_empty();
    let saved = input.clone();
    let mut token_once = String::new();
    if input.agent_api && app.secrets.get_blob("agent-token").is_err() {
        token_once = crate::m3::new_token();
        if app.secrets.put_blob("agent-token", token_once.as_bytes()).is_err() { token_once.clear(); }
    }
    match mutate(&app, &user.name, "修改设置", |st| { st.settings = input; Ok(()) }).await {
        Ok(_) => {
            let _ = app.store.events.add(&Event::new(&user.name, "settings.update", "", "", "ok"));
            crate::m3::reconcile_agent(app.clone()).await;
            let (st, _) = app.store.load().unwrap_or_default();
            let mut resp = json!({"settings": saved, "agent": crate::m3::agent_state_json(&app, &st).await});
            if !token_once.is_empty() { resp["agent_token"] = json!(token_once); resp["warning"] = json!("这串 token 只显示这一次，请立刻保存"); }
            ok_json(resp)
        }
        Err((c, e)) => err_resp(c, e),
    }
}

// ---- 监听器与 SO_PEERCRED ----

#[cfg(unix)]
struct RootOnlyListener(tokio::net::UnixListener);

#[cfg(unix)]
impl axum::serve::Listener for RootOnlyListener {
    type Io = tokio::net::UnixStream;
    type Addr = ();
    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        use std::os::unix::io::AsRawFd;
        loop {
            match self.0.accept().await {
                Ok((stream, _)) => {
                    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
                    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
                    let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
                    if rc == 0 && cred.uid == 0 { return (stream, ()); }
                    eprintln!("拒绝非网关 uid 连接 app.sock（SO_PEERCRED uid={}）", cred.uid);
                    drop(stream);
                }
                Err(e) => { tokio::time::sleep(Duration::from_millis(50)).await; let _ = e; }
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<Self::Addr> { Ok(()) }
}

pub async fn serve_admin(app: Arc<AppState>, addr: &str, mut stop_rx: watch::Receiver<bool>) -> Result<(), String> {
    let router = build_router(app.clone());
    { let app_bg = app.clone(); tokio::spawn(async move { crate::m3::reconcile_agent(app_bg.clone()).await; crate::maint::spawn_maintenance(app_bg); }); }
    if !addr.is_empty() {
        let ln = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("监听 {} 失败：{}", addr, e))?;
        axum::serve(ln, router).with_graceful_shutdown(async move { let _ = stop_rx.changed().await; }).await.map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(unix)]
    {
        let appdest = std::env::var("TRIM_APPDEST").map_err(|_| "缺少 TRIM_APPDEST".to_string())?;
        let path = FsPath::new(&appdest).join("app.sock");
        if let Some(p) = path.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }
        let _ = std::fs::remove_file(&path);
        let ln = tokio::net::UnixListener::bind(&path).map_err(|e| format!("监听 app.sock 失败：{}", e))?;
        util::set_mode(&path, 0o666)?;
        axum::serve(RootOnlyListener(ln), router).with_graceful_shutdown(async move { let _ = stop_rx.changed().await; }).await.map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(&path);
        Ok(())
    }
    #[cfg(not(unix))]
    { Err("当前平台不支持生产 Unix socket，请使用 --addr".into()) }
}
