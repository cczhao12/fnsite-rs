
//! DNS 服务商 API（Cloudflare / 阿里云 / 腾讯云 DNSPod）与 SOA 区域探测、权威 TXT 传播检查。
use base64::Engine;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use rand_core::RngCore;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

pub fn label_of(provider: &str) -> &'static str {
    match provider {
        "cloudflare" => "Cloudflare",
        "aliyun" => "阿里云",
        "tencentcloud" => "腾讯云 DNSPod",
        _ => "未知 DNS 服务商",
    }
}

pub fn required_fields(provider: &str) -> &'static [&'static str] {
    match provider {
        "cloudflare" => &["api_token"],
        "aliyun" => &["access_key_id", "access_key_secret"],
        "tencentcloud" => &["secret_id", "secret_key"],
        _ => &[],
    }
}

pub fn validate_credential(provider: &str, fields: &BTreeMap<String, String>) -> Result<(), String> {
    let req = required_fields(provider);
    if req.is_empty() { return Err(format!("不支持的 DNS 服务商：{:?}（支持 cloudflare / aliyun / tencentcloud）", provider)); }
    let missing: Vec<&str> = req.iter().filter(|k| fields.get(**k).map(|v| v.trim().is_empty()).unwrap_or(true)).copied().collect();
    if !missing.is_empty() {
        return Err(format!(
            "缺少 {} 的必填字段：{}。凭据字段必须放在 fields 对象里，例如 {{\"provider\":\"{}\",\"fields\":{{\"{}\":\"...\"}}}}",
            label_of(provider), missing.join("、"), provider, req[0]
        ));
    }
    Ok(())
}

pub fn clean_domain(domain: &str) -> String {
    let mut s = domain.trim().trim_end_matches('.').to_lowercase();
    loop {
        let next = s.strip_prefix("*.").or_else(|| s.strip_prefix("_acme-challenge.")).or_else(|| s.strip_prefix("_fnsite-selftest."));
        match next { Some(n) => s = n.to_string(), None => break }
    }
    s.trim_end_matches('.').to_string()
}

pub fn registrable_domain(fqdn: &str) -> String {
    let c = clean_domain(fqdn);
    let labels: Vec<&str> = c.split('.').collect();
    if labels.len() <= 2 { return c; }
    const SLD: &[&str] = &["com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "co.uk", "org.uk", "co.jp", "com.hk"];
    let last2 = format!("{}.{}", labels[labels.len()-2], labels[labels.len()-1]);
    if SLD.contains(&last2.as_str()) && labels.len() >= 3 { labels[labels.len()-3..].join(".") } else { last2 }
}

pub fn rr_name(fqdn: &str, zone: &str) -> String {
    let f = fqdn.trim().trim_end_matches('.').to_lowercase(); let z = zone.trim().trim_end_matches('.').to_lowercase();
    if f == z { return "@".into(); }
    f.strip_suffix(&format!(".{}", z)).unwrap_or(&f).to_string()
}

pub fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let ok = b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~');
        if ok { out.push(*b as char); } else { out.push_str(&format!("%{:02X}", b)); }
    }
    out
}

pub fn aliyun_signature(access_key_secret: &str, params: &BTreeMap<String, String>) -> String {
    let canon: Vec<String> = params.iter().map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v))).collect();
    let sts = format!("POST&%2F&{}", percent_encode(&canon.join("&")));
    let mut mac = <HmacSha1 as Mac>::new_from_slice(format!("{}&", access_key_secret).as_bytes()).expect("hmac key");
    mac.update(sts.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

pub fn tc3_authorization(secret_id: &str, secret_key: &str, host: &str, action: &str, timestamp: i64, payload: &str) -> String {
    let date = chrono::DateTime::from_timestamp(timestamp, 0).unwrap_or_default().format("%Y-%m-%d").to_string();
    let hashed_payload = hex::encode(Sha256::digest(payload.as_bytes()));
    let canonical_headers = format!("content-type:application/json; charset=utf-8\nhost:{}\nx-tc-action:{}\n", host, action.to_lowercase());
    let canonical_request = format!("POST\n/\n\n{}\ncontent-type;host;x-tc-action\n{}", canonical_headers, hashed_payload);
    let scope = format!("{}/dnspod/tc3_request", date);
    let string_to_sign = format!("TC3-HMAC-SHA256\n{}\n{}\n{}", timestamp, scope, hex::encode(Sha256::digest(canonical_request.as_bytes())));
    let hm = |k: &[u8], m: &[u8]| -> Vec<u8> { let mut mac = <HmacSha256 as Mac>::new_from_slice(k).unwrap(); mac.update(m); mac.finalize().into_bytes().to_vec() };
    let k_date = hm(format!("TC3{}", secret_key).as_bytes(), date.as_bytes());
    let k_service = hm(&k_date, b"dnspod");
    let k_signing = hm(&k_service, b"tc3_request");
    let sig = hex::encode(hm(&k_signing, string_to_sign.as_bytes()));
    format!("TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders=content-type;host;x-tc-action, Signature={}", secret_id, scope, sig)
}

#[derive(Clone)]
pub struct DnsClient {
    pub provider: String,
    pub fields: BTreeMap<String, String>,
    pub http: reqwest::Client,
}

impl DnsClient {
    pub fn new(provider: &str, fields: BTreeMap<String, String>) -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(15)).build().unwrap_or_default();
        Self { provider: provider.into(), fields, http }
    }
    fn cf_base(&self) -> String { std::env::var("FNSITE_DNS_API_BASE_CLOUDFLARE").unwrap_or_else(|_| "https://api.cloudflare.com/client/v4".into()) }
    fn ali_base(&self) -> String { std::env::var("FNSITE_DNS_API_BASE_ALIYUN").unwrap_or_else(|_| "https://alidns.aliyuncs.com/".into()) }
    fn tc_base(&self) -> String { std::env::var("FNSITE_DNS_API_BASE_TENCENT").unwrap_or_else(|_| "https://dnspod.tencentcloudapi.com/".into()) }

    async fn cf_req(&self, method: reqwest::Method, url: &str, body: Option<Value>) -> Result<Value, String> {
        let mut rb = self.http.request(method, url).header("Authorization", format!("Bearer {}", self.fields.get("api_token").cloned().unwrap_or_default()));
        if let Some(b) = body { rb = rb.json(&b); }
        let resp = rb.send().await.map_err(|e| format!("Cloudflare API 请求失败：{}", e))?;
        let st = resp.status();
        let v: Value = resp.json().await.map_err(|e| format!("Cloudflare 响应解析失败（HTTP {}）：{}", st, e))?;
        if v.get("success").and_then(Value::as_bool) == Some(false) {
            return Err(format!("Cloudflare API 返回错误：{}", v.get("errors").map(|e| e.to_string()).unwrap_or_default()));
        }
        Ok(v)
    }

    async fn cf_zone_id(&self, fqdn: &str) -> Result<String, String> {
        if let Some(zid) = self.fields.get("zone_id").filter(|s| !s.trim().is_empty()) { return Ok(zid.trim().to_string()); }
        let clean = clean_domain(fqdn);
        let labels: Vec<&str> = clean.split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            let cand = labels[i..].join(".");
            if !cand.contains('.') { continue; }
            let url = format!("{}/zones?name={}&status=active", self.cf_base(), cand);
            let v = self.cf_req(reqwest::Method::GET, &url, None).await?;
            if let Some(id) = v.get("result").and_then(Value::as_array).and_then(|a| a.first()).and_then(|z| z.get("id")).and_then(Value::as_str) {
                return Ok(id.to_string());
            }
        }
        Err(format!("Cloudflare 找不到域名 {} 对应的有效 Zone（请确认 api_token 有 Zone Read 权限或填入 zone_id）", clean))
    }

    async fn ali_call(&self, action: &str, extra: &[(&str, &str)]) -> Result<Value, String> {
        let mut p = BTreeMap::new();
        p.insert("Action".into(), action.into());
        p.insert("Format".into(), "JSON".into());
        p.insert("Version".into(), "2015-01-09".into());
        p.insert("AccessKeyId".into(), self.fields.get("access_key_id").cloned().unwrap_or_default());
        p.insert("SignatureMethod".into(), "HMAC-SHA1".into());
        p.insert("SignatureNonce".into(), format!("{:032x}", ((rand_core::OsRng.next_u64() as u128) << 64) | (rand_core::OsRng.next_u64() as u128)));
        p.insert("SignatureVersion".into(), "1.0".into());
        p.insert("Timestamp".into(), chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
        for (k, v) in extra { p.insert(k.to_string(), v.to_string()); }
        let sig = aliyun_signature(self.fields.get("access_key_secret").map(String::as_str).unwrap_or(""), &p);
        p.insert("Signature".into(), sig);
        let body: Vec<String> = p.iter().map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v))).collect();
        let resp = self.http.post(self.ali_base()).header("Content-Type", "application/x-www-form-urlencoded").body(body.join("&")).send().await.map_err(|e| format!("阿里云 DNS API 请求失败：{}", e))?;
        let st = resp.status();
        let v: Value = resp.json().await.map_err(|e| format!("阿里云响应解析失败（HTTP {}）：{}", st, e))?;
        if v.get("Code").and_then(Value::as_str).map(|c| !c.is_empty() && c != "Success").unwrap_or(false) {
            return Err(format!("阿里云 DNS 错误 {}：{}", v.get("Code").and_then(Value::as_str).unwrap_or(""), v.get("Message").and_then(Value::as_str).unwrap_or("")));
        }
        Ok(v)
    }

    async fn ali_zone(&self, fqdn: &str) -> Result<String, String> {
        let clean = clean_domain(fqdn);
        let v = self.ali_call("DescribeDomains", &[("PageSize", "500")]).await?;
        let mut names: Vec<String> = Vec::new();
        if let Some(arr) = v.pointer("/Domains/Domain").and_then(Value::as_array) {
            for d in arr { if let Some(n) = d.get("DomainName").and_then(Value::as_str) { names.push(n.to_lowercase()); } }
        }
        names.sort_by_key(|n| std::cmp::Reverse(n.len()));
        for n in names { if clean == n || clean.ends_with(&format!(".{}", n)) { return Ok(n); } }
        Ok(registrable_domain(&clean))
    }

    async fn ali_txt_records(&self, domain: &str, fqdn: &str) -> Result<Vec<(String, String)>, String> {
        let v = self.ali_call("DescribeDomainRecords", &[("DomainName", domain), ("Type", "TXT"), ("PageSize", "500")]).await?;
        let mut out = Vec::new();
        if let Some(arr) = v.pointer("/DomainRecords/Record").and_then(Value::as_array) {
            for r in arr {
                let rr = r.get("RR").and_then(Value::as_str).unwrap_or("");
                let rec_fqdn = if rr == "@" { domain.to_string() } else { format!("{}.{}", rr, domain) };
                if rec_fqdn.eq_ignore_ascii_case(fqdn) {
                    if let Some(id) = r.get("RecordId").and_then(Value::as_str) { out.push((id.to_string(), r.get("Value").and_then(Value::as_str).unwrap_or("").to_string())); }
                }
            }
        }
        Ok(out)
    }

    async fn tc_call(&self, action: &str, payload: Value) -> Result<Value, String> {
        let base = self.tc_base();
        let host = url::Url::parse(&base).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_else(|| "dnspod.tencentcloudapi.com".into());
        let ts = chrono::Utc::now().timestamp();
        let body = payload.to_string();
        let auth = tc3_authorization(self.fields.get("secret_id").map(String::as_str).unwrap_or(""), self.fields.get("secret_key").map(String::as_str).unwrap_or(""), &host, action, ts, &body);
        let resp = self.http.post(&base)
            .header("Authorization", auth).header("Content-Type", "application/json; charset=utf-8")
            .header("X-TC-Action", action).header("X-TC-Version", "2021-03-23").header("X-TC-Timestamp", ts.to_string())
            .body(body).send().await.map_err(|e| format!("腾讯云 DNS API 请求失败：{}", e))?;
        let v: Value = resp.json().await.map_err(|e| format!("腾讯云响应解析失败：{}", e))?;
        if let Some(err) = v.pointer("/Response/Error") {
            return Err(format!("腾讯云 DNS 错误：{}", err.get("Message").and_then(Value::as_str).unwrap_or("未知")));
        }
        Ok(v.get("Response").cloned().unwrap_or(v))
    }

    async fn tc_txt_records(&self, domain: &str, fqdn: &str) -> Result<Vec<(i64, String)>, String> {
        let v = self.tc_call("DescribeRecordList", json!({"Domain": domain})).await?;
        let mut out = Vec::new();
        if let Some(arr) = v.get("RecordList").and_then(Value::as_array) {
            for r in arr {
                let name = r.get("Name").and_then(Value::as_str).unwrap_or("");
                let rec_fqdn = if name == "@" { domain.to_string() } else { format!("{}.{}", name, domain) };
                if rec_fqdn.eq_ignore_ascii_case(fqdn) {
                    if let Some(id) = r.get("RecordId").and_then(Value::as_i64) { out.push((id, r.get("Value").and_then(Value::as_str).unwrap_or("").to_string())); }
                }
            }
        }
        Ok(out)
    }

    /// 幂等写入指定 (fqdn, value) 的 TXT 记录（已存在则不重复建）。
    pub async fn ensure_txt(&self, fqdn: &str, value: &str) -> Result<(), String> {
        let fqdn = fqdn.trim_end_matches('.').to_lowercase();
        match self.provider.as_str() {
            "cloudflare" => {
                let zid = self.cf_zone_id(&fqdn).await?;
                let list = self.cf_req(reqwest::Method::GET, &format!("{}/zones/{}/dns_records?type=TXT&name={}", self.cf_base(), zid, fqdn), None).await?;
                let exists = list.get("result").and_then(Value::as_array).map(|a| a.iter().any(|r| r.get("content").and_then(Value::as_str) == Some(value))).unwrap_or(false);
                if exists { return Ok(()); }
                self.cf_req(reqwest::Method::POST, &format!("{}/zones/{}/dns_records", self.cf_base(), zid), Some(json!({"type":"TXT","name":fqdn,"content":value,"ttl":60}))).await?;
                Ok(())
            }
            "aliyun" => {
                let zone = self.ali_zone(&fqdn).await?;
                let recs = self.ali_txt_records(&zone, &fqdn).await?;
                if recs.iter().any(|(_, v)| v == value) { return Ok(()); }
                let rr = rr_name(&fqdn, &zone);
                self.ali_call("AddDomainRecord", &[("DomainName", &zone), ("RR", &rr), ("Type", "TXT"), ("Value", value), ("TTL", "60")]).await?;
                Ok(())
            }
            "tencentcloud" => {
                let domain = registrable_domain(&fqdn);
                let recs = self.tc_txt_records(&domain, &fqdn).await?;
                if recs.iter().any(|(_, v)| v == value) { return Ok(()); }
                let sub = rr_name(&fqdn, &domain);
                self.tc_call("CreateRecord", json!({"Domain":domain,"SubDomain":sub,"RecordType":"TXT","Value":value,"TTL":60})).await?;
                Ok(())
            }
            _ => Err(format!("不支持的 DNS 服务商：{}", self.provider)),
        }
    }

    /// 只删除值精确等于 value 的 TXT 记录，绝不清空其它 challenge 共域名的记录。
    pub async fn clean_txt(&self, fqdn: &str, value: &str) -> Result<(), String> {
        let fqdn = fqdn.trim_end_matches('.').to_lowercase();
        match self.provider.as_str() {
            "cloudflare" => {
                let zid = self.cf_zone_id(&fqdn).await?;
                let list = self.cf_req(reqwest::Method::GET, &format!("{}/zones/{}/dns_records?type=TXT&name={}", self.cf_base(), zid, fqdn), None).await?;
                if let Some(arr) = list.get("result").and_then(Value::as_array) {
                    for r in arr {
                        if r.get("content").and_then(Value::as_str) == Some(value) {
                            if let Some(id) = r.get("id").and_then(Value::as_str) {
                                self.cf_req(reqwest::Method::DELETE, &format!("{}/zones/{}/dns_records/{}", self.cf_base(), zid, id), None).await?;
                            }
                        }
                    }
                }
                Ok(())
            }
            "aliyun" => {
                let zone = self.ali_zone(&fqdn).await?;
                for (id, v) in self.ali_txt_records(&zone, &fqdn).await? {
                    if v == value { self.ali_call("DeleteDomainRecord", &[("RecordId", &id)]).await?; }
                }
                Ok(())
            }
            "tencentcloud" => {
                let domain = registrable_domain(&fqdn);
                for (id, v) in self.tc_txt_records(&domain, &fqdn).await? {
                    if v == value { self.tc_call("DeleteRecord", json!({"Domain":domain,"RecordId":id})).await?; }
                }
                Ok(())
            }
            _ => Err(format!("不支持的 DNS 服务商：{}", self.provider)),
        }
    }

    /// 写 _fnsite-selftest.<domain> 临时 TXT 验证 API 权限，随后立即清理。
    pub async fn test_credential(&self, domain: &str) -> (bool, String, i64) {
        let start = Instant::now();
        let clean = clean_domain(domain);
        if clean.is_empty() || !clean.contains('.') { return (false, "请提供有效的测试域名 domain（至少两级，例如 example.com）".into(), 0); }
        let fqdn = format!("_fnsite-selftest.{}", clean);
        let value = "fnsite-selftest";
        match self.ensure_txt(&fqdn, value).await {
            Ok(_) => {
                let cleaned = self.clean_txt(&fqdn, value).await;
                match cleaned {
                    Ok(_) => (true, format!("TXT 写入与清理成功（{}）", clean), start.elapsed().as_millis() as i64),
                    Err(e) => (true, format!("TXT 写入成功，但自动清理失败请手动删除 {}：{}", fqdn, e), start.elapsed().as_millis() as i64),
                }
            }
            Err(e) => { let _ = self.clean_txt(&fqdn, value).await; (false, e, start.elapsed().as_millis() as i64) }
        }
    }
}

// ---- DNS 线协议查询（UDP + TCP 53 兜底）----

fn with_port(s: &str, default_port: u16) -> String {
    if s.parse::<std::net::SocketAddr>().is_ok() { s.to_string() } else { format!("{}:{}", s, default_port) }
}

/// 从 /etc/resolv.conf 提取 nameserver（忽略注释行），对齐 Go solver.go 的 systemResolvers。
pub fn resolvers_from_resolv_conf(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("nameserver") {
            if let Some(ns) = it.next().filter(|s| !s.is_empty() && !s.starts_with('#')) {
                let item = ns.to_string();
                if !out.contains(&item) { out.push(item); }
            }
        }
    }
    out
}

/// 顺序对齐 Go Resolvers()：显式配置 + /etc/resolv.conf + 内置公共 DNS，去重保序。
/// NAS 常把 53 劫持到本地 AdGuard 或封公共 DNS 出站，合并系统 DNS 可避免误报“找不到 DNS 区域”（履历坑 #4）。
pub fn merge_resolvers(configured: Option<&str>, resolv_conf: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |s: &str| { let t = s.trim().to_string(); if !t.is_empty() && !out.contains(&t) { out.push(t); } };
    if let Some(v) = configured { for part in v.split(',') { push(part); } }
    for ns in resolvers_from_resolv_conf(resolv_conf) { push(&ns); }
    for d in ["223.5.5.5", "223.6.6.6", "119.29.29.29", "1.1.1.1"] { push(d); }
    out
}

pub fn default_resolvers() -> Vec<String> {
    let configured = std::env::var("FNSITE_DNS_RESOLVERS").ok();
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    merge_resolvers(configured.as_deref(), &resolv_conf)
}

pub async fn dns_query_udp(server_addr: &str, name: &str, rtype: RecordType) -> Result<Message, String> {
    let mut q = Message::new();
    q.set_id((rand_core::OsRng.next_u32() & 0x7fffffff) as u16).set_message_type(MessageType::Query).set_op_code(OpCode::Query).set_recursion_desired(true);
    let n = Name::from_ascii(format!("{}.", name.trim_end_matches('.'))).map_err(|e| format!("DNS 名无效：{}", e))?;
    q.add_query(Query::query(n, rtype));
    let bytes = q.to_vec().map_err(|e| format!("DNS 编码失败：{}", e))?;
    let addr = with_port(server_addr, 53);
    let fut = async {
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
        sock.send_to(&bytes, &addr).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        let (n, _) = sock.recv_from(&mut buf).await.map_err(|e| e.to_string())?;
        Message::from_vec(&buf[..n]).map_err(|e| format!("DNS 响应解析失败：{}", e))
    };
    tokio::time::timeout(Duration::from_secs(4), fut).await.map_err(|_| format!("DNS UDP 查询 {} 超时", addr))?
}

pub async fn dns_query_tcp(server_addr: &str, name: &str, rtype: RecordType) -> Result<Message, String> {
    let mut q = Message::new();
    q.set_id((rand_core::OsRng.next_u32() & 0x7fffffff) as u16).set_message_type(MessageType::Query).set_op_code(OpCode::Query).set_recursion_desired(true);
    let n = Name::from_ascii(format!("{}.", name.trim_end_matches('.'))).map_err(|e| format!("DNS 名无效：{}", e))?;
    q.add_query(Query::query(n, rtype));
    let bytes = q.to_vec().map_err(|e| format!("DNS 编码失败：{}", e))?;
    let addr = with_port(server_addr, 53);
    let fut = async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(&addr).await.map_err(|e| e.to_string())?;
        s.write_all(&(bytes.len() as u16).to_be_bytes()).await.map_err(|e| e.to_string())?;
        s.write_all(&bytes).await.map_err(|e| e.to_string())?;
        let mut lenb = [0u8; 2]; s.read_exact(&mut lenb).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        Message::from_vec(&buf).map_err(|e| format!("DNS TCP 响应解析失败：{}", e))
    };
    tokio::time::timeout(Duration::from_secs(4), fut).await.map_err(|_| format!("DNS TCP 查询 {} 超时", addr))?
}

pub fn has_zone_soa(msg: &Message, cand: &str) -> bool {
    if msg.response_code() != ResponseCode::NoError { return false; }
    let target = cand.trim_end_matches('.').to_lowercase();
    // 只看 answers 区且 owner 必须等于被查询名；不能看 authority（NXDOMAIN 会携带父区域 SOA）
    msg.answers().iter().any(|r| r.record_type() == RecordType::SOA && r.name().to_ascii().trim_end_matches('.').eq_ignore_ascii_case(&target))
}

pub async fn find_zone_via(fqdn: &str, resolvers: &[String]) -> Result<String, String> {
    let clean = clean_domain(fqdn);
    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() < 2 || labels[0].is_empty() { return Err(format!("域名 {:?} 层级不足，无法定位 DNS 区域", fqdn)); }
    for i in 0..labels.len().saturating_sub(1) {
        let cand = labels[i..].join(".");
        if !cand.contains('.') { continue; }
        for r in resolvers {
            if let Ok(msg) = dns_query_udp(r, &cand, RecordType::SOA).await {
                if has_zone_soa(&msg, &cand) { return Ok(cand); }
            }
            if let Ok(msg) = dns_query_tcp(r, &cand, RecordType::SOA).await {
                if has_zone_soa(&msg, &cand) { return Ok(cand); }
            }
        }
    }
    Err(format!("通过 DNS SOA 查询未找到 {} 的权威区域（DNS 53 端口是否可达？）", clean))
}

fn txt_values(msg: &Message) -> Vec<String> {
    let mut out = Vec::new();
    for r in msg.answers() {
        if let Some(RData::TXT(t)) = r.data() {
            out.push(t.txt_data().iter().map(|b| String::from_utf8_lossy(b.as_ref()).into_owned()).collect::<Vec<_>>().join(""));
        }
    }
    out
}

/// 权威服务器投票规则（对齐 Go dnscheck.go present）：
/// 查询失败/不可达的服务器不算数（None 跳过）；有回应的服务器（Some）必须全部包含 expected；
/// 且至少有一台权威服务器回应。绝不允许“随便一台查到就返回”。
pub fn quorum_present(results: &[Option<Vec<String>>], expected: &str) -> bool {
    let mut answered = 0usize;
    for r in results {
        if let Some(vals) = r {
            answered += 1;
            if !vals.iter().any(|v| v == expected) { return false; }
        }
    }
    answered > 0
}

pub async fn wait_for_txt(fqdn: &str, expected: &str, timeout_secs: u64) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let resolvers = default_resolvers();
    let mut servers: Vec<String> = Vec::new();
    loop {
        if servers.is_empty() {
            if let Ok(zone) = find_zone_via(fqdn, &resolvers).await {
                if let Ok(ns_msg) = dns_query_udp(&resolvers[0], &zone, RecordType::NS).await {
                    for r in ns_msg.answers() {
                        if let Some(RData::NS(ns)) = r.data() {
                            let ns_name = ns.to_string();
                            if let Ok(a_msg) = dns_query_udp(&resolvers[0], ns_name.trim_end_matches('.'), RecordType::A).await {
                                for ar in a_msg.answers() { if let Some(RData::A(ip)) = ar.data() { servers.push(format!("{}:53", ip.0)); } }
                            }
                        }
                    }
                }
            }
            servers.sort(); servers.dedup();
            if servers.is_empty() { servers = resolvers.iter().map(|r| with_port(r, 53)).collect(); servers.dedup(); }
        }
        // 每一轮同时采集所有权威服务器的结果再统一判定，未达成一致则等下一轮
        let mut results: Vec<Option<Vec<String>>> = Vec::with_capacity(servers.len());
        for s in &servers {
            match dns_query_tcp(s, fqdn, RecordType::TXT).await {
                Ok(m) => results.push(Some(txt_values(&m))),
                Err(_) => match dns_query_udp(s, fqdn, RecordType::TXT).await {
                    Ok(m) => results.push(Some(txt_values(&m))),
                    Err(_) => results.push(None),
                },
            }
        }
        if quorum_present(&results, expected) { return Ok(()); }
        if Instant::now() >= deadline { return Err(format!("等待 TXT {} 在 DNS 生效超时（值 {}）", fqdn, expected)); }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::Record;

    #[test]
    fn percent_and_domain_helpers() {
        assert_eq!(percent_encode("a b*~c+d/e="), "a%20b%2A~c%2Bd%2Fe%3D");
        assert_eq!(clean_domain("*.Foo.Example.COM."), "foo.example.com");
        assert_eq!(clean_domain("*.Foo._acme-challenge.Example.COM."), "foo._acme-challenge.example.com");
        assert_eq!(clean_domain("_fnsite-selftest._acme-challenge.Example.COM."), "example.com");
        assert_eq!(registrable_domain("a.b.example.com.cn"), "example.com.cn");
        assert_eq!(rr_name("_acme-challenge.a.example.com", "example.com"), "_acme-challenge.a");
        assert_eq!(rr_name("example.com", "example.com"), "@");
    }

    #[test]
    fn credential_validation_hints_fields_and_key() {
        let err = validate_credential("cloudflare", &BTreeMap::new()).unwrap_err();
        assert!(err.contains("api_token") && err.contains("fields"), "{}", err);
        assert!(validate_credential("aliyun", &[("access_key_id".into(), "x".into())].into_iter().collect()).is_err());
        assert!(validate_credential("tencentcloud", &[("secret_id".into(), "a".into()), ("secret_key".into(), "b".into())].into_iter().collect()).is_ok());
    }

    #[test]
    fn aliyun_signature_matches_python_vector() {
        let p: BTreeMap<String, String> = [
            ("AccessKeyId".into(), "test-ak".into()), ("Format".into(), "JSON".into()),
            ("SignatureMethod".into(), "HMAC-SHA1".into()), ("SignatureNonce".into(), "nonce-123".into()),
            ("SignatureVersion".into(), "1.0".into()), ("Timestamp".into(), "2026-12-26T02:00:00Z".into()),
            ("Version".into(), "2015-01-09".into()),
        ].into_iter().collect();
        assert_eq!(aliyun_signature("test-sk", &p), "omeFTnOpS5SDxTWASXKBSsyCJXM=");
    }

    #[test]
    fn tc3_signature_matches_python_vector() {
        let ts = 1798252800i64;
        let payload = "{\"Domain\":\"example.com\",\"RecordType\":\"TXT\",\"SubDomain\":\"_acme-challenge\",\"TTL\":60,\"Value\":\"tok123\"}";
        assert_eq!(tc3_authorization("AKIDEXAMPLE", "SecretKeyExample123", "dnspod.tencentcloudapi.com", "CreateRecord", ts, payload), "TC3-HMAC-SHA256 Credential=AKIDEXAMPLE/2026-12-26/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=edf57062d764bbd6f73bc6c7ddb7e3abb450cfcc13246cd1c3ad624e51282d19");
    }

    fn make_soa_rec(owner: &str) -> Record {
        let soa = hickory_proto::rr::rdata::SOA::new(
            Name::from_ascii("ns1.example.com.").unwrap(), Name::from_ascii("hostmaster.example.com.").unwrap(),
            1, 7200, 3600, 1209600, 300);
        Record::from_rdata(Name::from_ascii(owner).unwrap(), 300, RData::SOA(soa))
    }

    #[test]
    fn soa_only_answers_with_matching_owner() {
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response).set_response_code(ResponseCode::NXDomain);
        msg.add_name_server(make_soa_rec("example.com."));
        assert!(!has_zone_soa(&msg, "nx.example.com"), "authority 区的 SOA 不能被误判为区域");
        msg.set_response_code(ResponseCode::NoError);
        msg.add_answer(make_soa_rec("example.com."));
        assert!(has_zone_soa(&msg, "example.com"));
        assert!(!has_zone_soa(&msg, "sub.example.com"), "owner 不等同于被查询名时不能误判");
    }

    #[tokio::test]
    async fn udp_query_against_local_mock_server() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap().to_string();
        let h = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf[..n]).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id()).set_message_type(MessageType::Response).set_response_code(ResponseCode::NoError);
            resp.add_query(req.queries()[0].clone());
            let txt = hickory_proto::rr::rdata::TXT::new(vec!["hello-acme".to_string()]);
            resp.add_answer(Record::from_rdata(Name::from_ascii("_acme-challenge.example.com.").unwrap(), 60, RData::TXT(txt)));
            sock.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        });
        let m = dns_query_udp(&addr, "_acme-challenge.example.com", RecordType::TXT).await.unwrap();
        assert_eq!(txt_values(&m), vec!["hello-acme".to_string()]);
        h.await.unwrap();
    }

    #[test]
    fn resolv_conf_and_merge_resolvers() {
        let conf = "# comment\nnameserver 127.0.0.1\nnameserver 192.168.6.1\nnameserver 127.0.0.1\n  # nameserver 9.9.9.9\nsearch lan\n";
        assert_eq!(resolvers_from_resolv_conf(conf), vec!["127.0.0.1".to_string(), "192.168.6.1".to_string()]);
        let merged = merge_resolvers(Some("1.1.1.1, 127.0.0.1"), conf);
        assert_eq!(merged[0], "1.1.1.1");
        assert!(merged.contains(&"127.0.0.1".to_string()) && merged.contains(&"192.168.6.1".to_string()) && merged.contains(&"223.5.5.5".to_string()));
        assert_eq!(merged.iter().filter(|x| x.as_str() == "127.0.0.1").count(), 1, "解析器去重");
    }

    #[test]
    fn authoritative_quorum_rules_match_go() {
        let hit = || Some(vec!["val1".to_string(), "other".to_string()]);
        let miss = || Some(vec!["old".to_string()]);
        assert!(quorum_present(&[hit(), hit()], "val1"));
        assert!(quorum_present(&[None, hit()], "val1"), "连不上的 NS 不算数，但有回应的必须命中");
        assert!(!quorum_present(&[None, None], "val1"), "全部不可达不能判成功");
        assert!(!quorum_present(&[hit(), miss()], "val1"), "只要有一台权威 NS 有回应但未同步到新 TXT 就继续等");
        assert!(!quorum_present(&[], "val1"));
    }
}
