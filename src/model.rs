//! 数据模型：字段名与默认值严格对齐 Go backend/internal/model/model.go（Apache-2.0，Changed: Rust 重写）。
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

pub const SCHEMA_VERSION: i32 = 1;
pub const SOURCE_ACME: &str = "acme";
pub const SOURCE_SELF: &str = "self";
pub const SOURCE_UPLOAD: &str = "upload";
pub const CERT_PENDING: &str = "pending";
pub const CERT_VALID: &str = "valid";
pub const CERT_ERROR: &str = "error";
pub const IP_XFF: &str = "x-forwarded-for";
pub const IP_REAL: &str = "x-real-ip";
pub const IP_NONE: &str = "none";
pub const WS_AUTO: &str = "auto";
pub const WS_OFF: &str = "off";
pub const LB_DEFAULT: &str = "round_robin";

fn zero_time() -> DateTime<Utc> { DateTime::parse_from_rfc3339("0001-01-01T00:00:00Z").unwrap().with_timezone(&Utc) }
fn now_utc() -> DateTime<Utc> { Utc::now() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    #[serde(default = "default_schema")] pub schema_version: i32,
    #[serde(default)] pub settings: Settings,
    #[serde(default)] pub credentials: Vec<Credential>,
    #[serde(default)] pub certificates: Vec<Certificate>,
    #[serde(default)] pub sites: Vec<Site>,
    #[serde(default = "now_utc")] pub updated_at: DateTime<Utc>,
}
fn default_schema() -> i32 { SCHEMA_VERSION }

impl Default for State {
    fn default() -> Self {
        Self { schema_version: SCHEMA_VERSION, settings: Settings::default(), credentials: vec![], certificates: vec![], sites: vec![], updated_at: now_utc() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Settings {
    #[serde(default)] pub acme_email: String,
    #[serde(default)] pub acme_staging: bool,
    #[serde(default)] pub renew_days: i32,
    #[serde(default)] pub log_keep_days: i32,
    #[serde(default)] pub publish_share: bool,
    #[serde(default)] pub agent_api: bool,
    #[serde(default)] pub agent_port: i32,
    #[serde(default)] pub agent_issue_per_hour: i32,
    #[serde(default)] pub notify: Notify,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notify {
    #[serde(default)] pub webhook: String,
    #[serde(default)] pub bark: String,
    #[serde(default)] pub telegram: String,
    #[serde(default = "default_true")] pub on_renew: bool,
    #[serde(default = "default_true")] pub on_fail: bool,
}
fn default_true() -> bool { true }
impl Default for Notify {
    fn default() -> Self { Self { webhook: String::new(), bark: String::new(), telegram: String::new(), on_renew: false, on_fail: true } }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub id: String,
    pub name: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub last_test: Option<TestResult>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestResult { pub ok: bool, pub message: String, pub latency_ms: i64, pub at: DateTime<Utc> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub id: String,
    pub name: String,
    pub source: String,
    pub names: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub credential_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub ca: String,
    pub status: String,
    #[serde(default = "zero_time")] pub not_before: DateTime<Utc>,
    #[serde(default = "zero_time")] pub not_after: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub san_actual: Vec<String>,
    #[serde(default)] pub san_ok: bool,
    #[serde(default)] pub publish_share: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub last_error: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Site {
    #[serde(default)] pub id: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub enabled: bool,
    #[serde(default)] pub host: String,
    #[serde(default)] pub port: i32,
    #[serde(default)] pub http_port: i32,
    #[serde(default)] pub upstreams: Vec<Upstream>,
    #[serde(default)] pub lb: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub health: Option<Health>,
    #[serde(default)] pub tls: TlsBinding,
    #[serde(default)] pub hsts: bool,
    #[serde(default)] pub hsts_max_age: i32,
    #[serde(default)] pub hsts_subdomains: bool,
    #[serde(default)] pub body_limit_mb: i32,
    #[serde(default)] pub client_ip_header: String,
    #[serde(default)] pub ws: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub routes: Vec<Route>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub acl: Option<Acl>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub rate_limit: Option<RateLimit>,
    #[serde(default = "zero_time")] pub created_at: DateTime<Utc>,
    #[serde(default = "zero_time")] pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upstream { pub url: String, #[serde(default = "default_one")] pub weight: i32 }
fn default_one() -> i32 { 1 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Health {
    pub path: String,
    #[serde(default)] pub interval: String,
    #[serde(default)] pub timeout: String,
    #[serde(default)] pub expect: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsBinding {
    #[serde(default)] pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub cert_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route { pub path: String, #[serde(default)] pub upstreams: Vec<Upstream> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Acl { pub mode: String, #[serde(default)] pub cidrs: Vec<String> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimit { #[serde(default)] pub rps: i32, #[serde(default)] pub burst: i32 }

pub fn normalize_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for n in names {
        let v = n.trim().to_lowercase().trim_end_matches('.').to_string();
        if !v.is_empty() && seen.insert(v.clone()) { out.push(v); }
    }
    out.sort_by_key(|a| a.starts_with("*.") as u8);
    out
}

impl State {
    pub fn normalize(&mut self) {
        if self.schema_version == 0 { self.schema_version = SCHEMA_VERSION; }
        let s = &mut self.settings;
        if !(7..=60).contains(&s.renew_days) { s.renew_days = 30; }
        if !(1..=365).contains(&s.log_keep_days) { s.log_keep_days = 14; }
        if !(1024..=65535).contains(&s.agent_port) { s.agent_port = 18790; }
        if s.agent_issue_per_hour == 0 { s.agent_issue_per_hour = 5; }
        s.acme_email = s.acme_email.trim().to_string();
        for c in &mut self.credentials { c.name = c.name.trim().to_string(); c.provider = c.provider.trim().to_lowercase(); }
        for c in &mut self.certificates { c.names = normalize_names(&c.names); c.source = c.source.trim().to_lowercase(); c.status = c.status.trim().to_lowercase(); }
        for st in &mut self.sites { st.normalize(); }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION { return Err(format!("state.json 的 schema_version={}，本版本只支持 {}", self.schema_version, SCHEMA_VERSION)); }
        if !self.settings.acme_email.trim().is_empty() && !self.settings.acme_email.contains('@') { return Err("ACME 邮箱格式不正确".into()); }
        if self.settings.agent_api && !(1024..=65535).contains(&self.settings.agent_port) { return Err(format!("agent 接口端口 {} 越界（1024–65535）", self.settings.agent_port)); }
        if self.settings.agent_issue_per_hour > 100 { return Err("agent 每小时签发上限不应超过 100".into()); }
        let mut cred_ids = HashSet::new();
        for c in &self.credentials {
            if c.id.is_empty() || !cred_ids.insert(c.id.as_str()) { return Err(format!("DNS 凭据 ID 为空或重复：{}", c.id)); }
            if c.name.is_empty() { return Err(format!("DNS 凭据 {} 缺少名称", c.id)); }
            if !matches!(c.provider.as_str(), "cloudflare" | "aliyun" | "tencentcloud") { return Err(format!("DNS 凭据 {} 的服务商不支持：{}", c.name, c.provider)); }
        }
        let mut cert_ids = HashSet::new();
        for c in &self.certificates {
            if c.id.is_empty() || !cert_ids.insert(c.id.as_str()) { return Err(format!("证书 ID 为空或重复：{:?}", c.id)); }
            if c.names.is_empty() { return Err(format!("证书 {} 至少需要一个域名", c.name)); }
            for n in &c.names {
                let r = if c.source == SOURCE_ACME { validate_name(n) } else { validate_hostname(n) };
                r.map_err(|e| format!("证书 {}：{}", c.name, e))?;
            }
            if c.source == SOURCE_ACME {
                if c.credential_id.is_empty() { return Err(format!("证书 {} 是 ACME 签发，必须指定 DNS 凭据", c.name)); }
                if !cred_ids.contains(c.credential_id.as_str()) { return Err(format!("证书 {} 引用了不存在的凭据 {}", c.name, c.credential_id)); }
            }
            if !matches!(c.source.as_str(), SOURCE_ACME | SOURCE_SELF | SOURCE_UPLOAD) { return Err(format!("证书 {} 的 source 不支持：{}", c.name, c.source)); }
        }
        let mut seen = HashSet::new();
        for st in &self.sites {
            st.validate().map_err(|e| format!("站点 {}：{}", if st.name.is_empty() { &st.host } else { &st.name }, e))?;
            let key = (st.host.to_lowercase(), st.port);
            if !seen.insert(key) { return Err(format!("站点 {} 与已有站点的 {}:{} 冲突", st.name, st.host, st.port)); }
            if st.tls.mode == "pinned" && !st.tls.cert_id.is_empty() && !cert_ids.contains(st.tls.cert_id.as_str()) { return Err(format!("站点 {} 绑定了不存在的证书 {}", st.name, st.tls.cert_id)); }
        }
        Ok(())
    }

    pub fn enabled_ports(&self) -> Vec<i32> {
        let mut set = HashSet::new();
        for s in &self.sites {
            if !s.enabled { continue; }
            if s.port > 0 { set.insert(s.port); }
            if s.http_port > 0 { set.insert(s.http_port); }
        }
        let mut v: Vec<i32> = set.into_iter().collect(); v.sort_unstable(); v
    }

    pub fn hosts_using_cert(&self, cert_id: &str) -> Vec<String> {
        self.sites.iter().filter(|s| s.tls.mode == "pinned" && s.tls.cert_id == cert_id).map(|s| s.host.clone()).collect()
    }
}

impl Site {
    pub fn normalize(&mut self) {
        self.host = self.host.trim().to_lowercase();
        self.name = self.name.trim().to_string();
        self.client_ip_header = self.client_ip_header.trim().to_lowercase();
        self.ws = self.ws.trim().to_lowercase();
        self.lb = self.lb.trim().to_lowercase();
        self.tls.mode = self.tls.mode.trim().to_lowercase();
        if self.body_limit_mb == 0 { self.body_limit_mb = 525; }
        if self.client_ip_header.is_empty() { self.client_ip_header = IP_XFF.into(); }
        if self.ws.is_empty() { self.ws = WS_AUTO.into(); }
        if self.lb.is_empty() { self.lb = LB_DEFAULT.into(); }
        if self.hsts_max_age == 0 { self.hsts_max_age = 31536000; }
        if self.tls.mode.is_empty() { self.tls.mode = "auto".into(); }
        for u in &mut self.upstreams { u.url = u.url.trim().to_string(); if u.weight <= 0 { u.weight = 1; } }
        for r in &mut self.routes {
            r.path = r.path.trim().to_string();
            for u in &mut r.upstreams { if u.weight <= 0 { u.weight = 1; } }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() { return Err("缺少名称".into()); }
        validate_hostname(&self.host)?;
        if self.host.starts_with("*.") { return Err("站点域名不能是通配符（通配符只用于证书）".into()); }
        if !(1..=65535).contains(&self.port) { return Err(format!("端口 {} 越界", self.port)); }
        if !(0..=65535).contains(&self.http_port) { return Err(format!("HTTP 跳转端口 {} 越界", self.http_port)); }
        if self.http_port != 0 && self.http_port == self.port { return Err("HTTP 跳转端口不能与 HTTPS 端口相同".into()); }
        if self.upstreams.is_empty() { return Err("至少需要一个上游地址".into()); }
        for u in &self.upstreams { validate_upstream(&u.url)?; }
        if !(0..=10240).contains(&self.body_limit_mb) { return Err(format!("请求体上限 {}MB 越界（0–10240）", self.body_limit_mb)); }
        if !matches!(self.client_ip_header.as_str(), "" | IP_XFF | IP_REAL | IP_NONE) { return Err(format!("客户端 IP 头取值非法：{:?}", self.client_ip_header)); }
        if !matches!(self.ws.as_str(), "" | WS_AUTO | WS_OFF) { return Err(format!("WebSocket 取值非法：{:?}", self.ws)); }
        if !matches!(self.lb.as_str(), "" | "round_robin" | "weighted_round_robin" | "least_conn" | "ip_hash" | "first") { return Err(format!("负载均衡策略非法：{:?}", self.lb)); }
        if !matches!(self.tls.mode.as_str(), "" | "auto" | "pinned") { return Err(format!("证书绑定模式非法：{:?}", self.tls.mode)); }
        if self.hsts && self.hsts_max_age < 0 { return Err("HSTS max-age 不能为负".into()); }
        if let Some(h) = &self.health {
            if !h.path.starts_with('/') { return Err("健康检查路径必须以 / 开头".into()); }
            parse_positive_duration(&h.interval, 30.0).map_err(|e| format!("健康检查间隔：{}", e))?;
            parse_positive_duration(&h.timeout, 5.0).map_err(|e| format!("健康检查超时：{}", e))?;
        }
        for r in &self.routes {
            if !r.path.starts_with('/') { return Err(format!("路径分流 {:?} 必须以 / 开头", r.path)); }
            if r.upstreams.is_empty() { return Err(format!("路径分流 {:?} 缺少上游", r.path)); }
            for u in &r.upstreams { validate_upstream(&u.url)?; }
        }
        if let Some(a) = &self.acl {
            if !a.cidrs.is_empty() {
                if a.mode != "allow" && a.mode != "deny" { return Err(format!("IP 白/黑名单模式非法：{:?}", a.mode)); }
                for c in &a.cidrs { if !valid_ip_or_cidr(c.trim()) { return Err(format!("非法的 CIDR 或 IP：{:?}", c)); } }
            }
        }
        Ok(())
    }
}

pub fn valid_ip_or_cidr(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() { return true; }
    if let Some((ip, len)) = s.split_once('/') {
        if let Ok(addr) = ip.parse::<IpAddr>() {
            if let Ok(n) = len.parse::<u32>() { return n <= if addr.is_ipv4() { 32 } else { 128 }; }
        }
    }
    false
}

pub fn validate_upstream(raw: &str) -> Result<(), String> {
    let rest = if let Some(r) = raw.strip_prefix("http://") { r }
        else if let Some(r) = raw.strip_prefix("https://") { r }
        else { return Err(format!("上游地址必须以 http:// 或 https:// 开头：{:?}", raw)); };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains(' ') { return Err(format!("上游地址缺少主机：{:?}", raw)); }
    let tail = &rest[authority.len()..];
    let path_only = tail.split('?').next().unwrap_or("");
    if !path_only.is_empty() && path_only != "/" { return Err(format!("上游地址不应带路径：{:?}", raw)); }
    Ok(())
}

pub fn parse_positive_duration(s: &str, default_secs: f64) -> Result<f64, String> {
    let s = s.trim();
    if s.is_empty() { return Ok(default_secs); }
    let mut total = 0.0f64;
    let mut num = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() || chars[i] == '.' { num.push(chars[i]); i += 1; continue; }
        let unit = if chars[i] == 'm' && i + 1 < chars.len() && chars[i + 1] == 's' { i += 2; "ms".to_string() }
            else if chars[i] == 'n' && i + 1 < chars.len() && chars[i + 1] == 's' { i += 2; "ns".to_string() }
            else if chars[i] == 'u' && i + 1 < chars.len() && chars[i + 1] == 's' { i += 2; "us".to_string() }
            else { i += 1; chars[i - 1].to_string() };
        let v: f64 = num.parse().map_err(|_| format!("时长格式不正确：{:?}", s))?;
        if v <= 0.0 { return Err(format!("时长必须为正：{:?}", s)); }
        let mult = match unit.as_str() { "ns" => 1e-9, "us" | "µs" => 1e-6, "ms" => 1e-3, "s" => 1.0, "m" => 60.0, "h" => 3600.0, _ => return Err(format!("时长格式不正确：{:?}", s)) };
        total += v * mult; num.clear();
    }
    if !num.is_empty() || total <= 0.0 { return Err(format!("时长必须为正或格式非法：{:?}", s)); }
    Ok(total)
}

pub fn validate_name(name: &str) -> Result<(), String> { validate_name_inner(name, true) }
pub fn validate_hostname(name: &str) -> Result<(), String> { validate_name_inner(name, false) }

fn validate_name_inner(name: &str, require_dot: bool) -> Result<(), String> {
    let n = name.trim().to_lowercase();
    if n.is_empty() { return Err("主机名不能为空".into()); }
    if n.contains('/') || n.contains(' ') || n.contains(':') { return Err(format!("非法主机名：{:?}", name)); }
    let trimmed = n.strip_prefix("*.").unwrap_or(&n).trim_end_matches('.');
    if require_dot && !trimmed.contains('.') { return Err(format!("{:?} 不是有效域名（需要至少两级；单级主机名如 localhost 请改用自签/导入证书）", name)); }
    if trimmed.contains('*') { return Err(format!("通配符只能出现在最前面：{:?}", name)); }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 { return Err(format!("非法主机名标签：{:?}", name)); }
        if label.starts_with('-') || label.ends_with('-') { return Err(format!("主机名标签不能以 - 开头或结尾：{:?}", name)); }
        if !label.bytes().all(|c| c == b'-' || c.is_ascii_lowercase() || c.is_ascii_digit()) { return Err(format!("主机名含非法字符：{:?}", name)); }
    }
    Ok(())
}

pub fn covers(name: &str, host: &str) -> i32 {
    let name = name.to_lowercase(); let host = host.to_lowercase();
    if name == host { return 0; }
    if host.parse::<IpAddr>().is_ok() { return -1; }
    if let Some(rest) = name.strip_prefix("*.") {
        if let Some((_, parent)) = host.split_once('.') { if parent == rest { return 1; } }
    }
    -1
}

pub fn cert_covers_host(c: &Certificate, host: &str) -> bool { c.names.iter().chain(c.san_actual.iter()).any(|n| covers(n, host) >= 0) }

#[cfg(test)]
mod tests {
    use super::*;
    fn site(host: &str, port: i32) -> Site {
        Site { id: "1".into(), name: "s".into(), enabled: true, host: host.into(), port, http_port: 0, upstreams: vec![Upstream { url: "http://127.0.0.1:8000".into(), weight: 1 }], lb: String::new(), health: None, tls: TlsBinding::default(), hsts: false, hsts_max_age: 0, hsts_subdomains: false, body_limit_mb: 0, client_ip_header: String::new(), ws: String::new(), routes: vec![], acl: None, rate_limit: None, created_at: now_utc(), updated_at: now_utc() }
    }
    #[test]
    fn normalize_defaults() {
        let mut st = State::default(); st.normalize();
        assert_eq!(st.settings.renew_days, 30);
        let mut s = site("LOCALHOST.", 8443); s.normalize();
        assert_eq!(s.host, "localhost."); assert_eq!(s.body_limit_mb, 525); assert_eq!(s.client_ip_header, "x-forwarded-for");
    }
    #[test]
    fn name_rules() {
        assert!(validate_hostname("localhost").is_ok());
        assert!(validate_name("localhost").is_err());
        assert!(validate_name("a.example.com").is_ok());
        assert!(validate_name("*.example.com").is_ok());
        assert!(validate_hostname("bad host").is_err());
    }
    #[test]
    fn covers_one_label() {
        assert_eq!(covers("*.example.com", "a.example.com"), 1);
        assert_eq!(covers("*.example.com", "a.b.example.com"), -1);
        assert_eq!(covers("*.example.com", "example.com"), -1);
        assert_eq!(covers("*.127.0.0.1", "127.0.0.1"), -1);
    }
    #[test]
    fn disabled_still_unique_hostport() {
        let mut st = State::default();
        let mut a = site("Example.com", 443); a.enabled = false; a.normalize();
        let mut b = site("example.com", 443); b.id = "2".into(); b.normalize();
        st.sites = vec![a, b]; st.normalize();
        assert!(st.validate().is_err());
        st.sites[1].port = 8443; st.normalize(); assert!(st.validate().is_ok());
        st.sites[1].http_port = 8443; assert!(st.sites[1].validate().is_err());
    }
    #[test]
    fn enabled_ports_include_http_and_sorted() {
        let mut st = State::default();
        let mut a = site("a.example", 8443); a.http_port = 8080;
        let mut b = site("b.example", 443); b.http_port = 8080;
        let mut c = site("c.example", 9443); c.enabled = false;
        st.sites = vec![a, b, c];
        assert_eq!(st.enabled_ports(), vec![443, 8080, 8443]);
    }
    #[test]
    fn unknown_fields_ignored_in_state() {
        let j = serde_json::json!({"schema_version":1,"future_field":{"a":1}});
        let s: State = serde_json::from_value(j).unwrap();
        assert_eq!(s.schema_version, 1);
    }
    #[test]
    fn duration_parse() {
        assert!((parse_positive_duration("30s", 1.0).unwrap() - 30.0).abs() < 1e-9);
        assert!(parse_positive_duration("0s", 1.0).is_err());
        assert!(parse_positive_duration("abc", 1.0).is_err());
    }
}
