//! 数据面控制核心（M1-R：内部配置规划与 core.sock 热加载协议；TLS/反代在 M2 接入）。
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use crate::model::{self, State};
use crate::store::Store;
use crate::util::write_atomic;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveCert {
    pub id: String,
    pub name: String,
    pub names: Vec<String>,
    pub fullchain: String,
    pub privkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveSite {
    pub id: String,
    pub host: String,
    pub port: i32,
    pub http_port: i32,
    pub upstreams: Vec<model::Upstream>,
    pub tls_mode: String,
    pub cert: Option<EffectiveCert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveConfig {
    pub format: String,
    pub generated_at: DateTime<Utc>,
    pub sites: Vec<EffectiveSite>,
    pub planned_ports: Vec<i32>,
}

impl EffectiveConfig {
    pub fn build(st: &State, cert_root: &Path) -> Result<Self, String> {
        let mut out_sites = Vec::new();
        for s in &st.sites {
            let mut chosen: Option<&model::Certificate> = None;
            if s.tls.mode == "pinned" && !s.tls.cert_id.is_empty() {
                chosen = st.certificates.iter().find(|c| c.id == s.tls.cert_id);
            }
            if chosen.is_none() {
                chosen = st.certificates.iter().find(|c| c.status == model::CERT_VALID && model::cert_covers_host(c, &s.host));
            }
            let cert = chosen.map(|c| EffectiveCert {
                id: c.id.clone(), name: c.name.clone(), names: c.names.clone(),
                fullchain: cert_root.join(&c.id).join("fullchain.pem").to_string_lossy().to_string(),
                privkey: cert_root.join(&c.id).join("privkey.pem").to_string_lossy().to_string(),
            });
            out_sites.push(EffectiveSite {
                id: s.id.clone(), host: s.host.clone(), port: s.port, http_port: s.http_port,
                upstreams: s.upstreams.clone(), tls_mode: s.tls.mode.clone(), cert,
            });
        }
        Ok(Self { format: "fnsite-rust-internal-m1".into(), generated_at: Utc::now(), sites: out_sites, planned_ports: st.enabled_ports() })
    }
}

pub struct CoreEngine {
    pub active: ArcSwap<EffectiveConfig>,
    pub store: Arc<Store>,
    pub proxy: std::sync::Arc<crate::proxy::ProxyEngine>,
}

impl CoreEngine {
    pub fn new(store: Arc<Store>) -> Result<Arc<Self>, String> {
        let (st, _, _) = store.load_with_raw()?;
        let cfg = EffectiveConfig::build(&st, &store.certs_dir())?;
        let proxy = crate::proxy::ProxyEngine::new(store.logs_dir(), store.certs_dir())?;
        Ok(Arc::new(Self { active: ArcSwap::from_pointee(cfg), store, proxy: std::sync::Arc::new(proxy) }))
    }

    pub async fn reload_from_disk(&self) -> Result<CoreResponse, String> {
        let (st, _, _) = self.store.load_with_raw().map_err(|e| format!("读取状态失败：{}", e))?;
        let cfg = EffectiveConfig::build(&st, &self.store.certs_dir())?;
        self.proxy.apply_state(&st).await?;
        write_atomic(&self.store.logs_dir().join("last-config.json"), &serde_json::to_vec_pretty(&cfg).unwrap(), 0o600)?;
        self.active.store(Arc::new(cfg));
        Ok(CoreResponse { ok: true, error: String::new(), sites: st.sites.len() as i32, listen: st.enabled_ports() })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub error: String,
    #[serde(default, skip_serializing_if = "is_zero")] pub sites: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub listen: Vec<i32>,
}
fn is_zero(v: &i32) -> bool { *v == 0 }

#[derive(Deserialize)]
struct CoreRequest { #[serde(default)] cmd: String }

pub fn core_socket_path(data_dir: &Path) -> PathBuf {
    if let Ok(v) = std::env::var("FNSITE_CORE_ADDR") { if !v.is_empty() { return PathBuf::from(v); } }
    data_dir.join("core.sock")
}

#[cfg(unix)]
pub async fn run_core_server(store: Arc<Store>, mut stop_rx: watch::Receiver<bool>) -> Result<(), String> {
    let engine = CoreEngine::new(store.clone())?;
    if let Err(e) = engine.reload_from_disk().await { eprintln!("[fnsite] core 初次加载监听告警：{}", e); }
    let tcp_addr = std::env::var("FNSITE_CORE_ADDR").ok().filter(|s| !s.is_empty());
    if let Some(a) = tcp_addr {
        let ln = tokio::net::TcpListener::bind(&a).await.map_err(|e| format!("监听 {} 失败：{}", a, e))?;
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = ln.accept() => {
                    let (stream, _) = res.map_err(|e| format!("accept: {}", e))?;
                    let eng = engine.clone();
                    tokio::spawn(async move { handle_tcp(stream, eng).await; });
                }
            }
        }
        return Ok(());
    }
    let sock_path = store.dir_path().join("core.sock");
    if let Some(p) = sock_path.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }
    let _ = std::fs::remove_file(&sock_path);
    let ln = tokio::net::UnixListener::bind(&sock_path).map_err(|e| format!("监听 {} 失败：{}", sock_path.display(), e))?;
    crate::util::set_mode(&sock_path, 0o600)?;
    loop {
        tokio::select! {
            _ = stop_rx.changed() => break,
            res = ln.accept() => {
                let (stream, _) = res.map_err(|e| format!("accept: {}", e))?;
                let eng = engine.clone();
                tokio::spawn(async move { handle_unix(stream, eng).await; });
            }
        }
    }
    drop(ln);
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

async fn handle_one_line<R, W>(read_half: R, write_half: &mut W, eng: Arc<CoreEngine>)
where R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin {
    let fut = async {
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }
        let resp = match serde_json::from_str::<CoreRequest>(&line) {
            Ok(req) => match req.cmd.as_str() {
                "reload" => match eng.reload_from_disk().await {
                    Ok(r) => r,
                    Err(e) => CoreResponse { ok: false, error: e, sites: 0, listen: vec![] },
                },
                "status" => match eng.store.load() {
                    Ok((st, _)) => CoreResponse { ok: true, error: String::new(), sites: st.sites.len() as i32, listen: st.enabled_ports() },
                    Err(_) => CoreResponse { ok: true, error: String::new(), sites: 0, listen: vec![] },
                },
                other => CoreResponse { ok: false, error: format!("未知命令：{}", other), sites: 0, listen: vec![] },
            },
            Err(_) => CoreResponse { ok: false, error: "请求格式错误".into(), sites: 0, listen: vec![] },
        };
        let mut b = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        b.push(b'\n');
        let _ = write_half.write_all(&b).await;
        let _ = write_half.shutdown().await;
    };
    let _ = tokio::time::timeout(Duration::from_secs(120), fut).await;
}

#[cfg(unix)]
async fn handle_unix(stream: tokio::net::UnixStream, eng: Arc<CoreEngine>) {
    let (r, mut w) = stream.into_split();
    handle_one_line(r, &mut w, eng).await;
}
async fn handle_tcp(stream: tokio::net::TcpStream, eng: Arc<CoreEngine>) {
    let (r, mut w) = stream.into_split();
    handle_one_line(r, &mut w, eng).await;
}

pub async fn core_call(endpoint: &Path, cmd: &str) -> Result<CoreResponse, String> {
    if endpoint.as_os_str().to_str().map(|s| !s.starts_with('/') && s.contains(':')).unwrap_or(false) {
        let addr = endpoint.to_string_lossy().to_string();
        let fut = async {
            let mut st = tokio::net::TcpStream::connect(&addr).await.map_err(|e| format!("连接 core 失败：{}", e))?;
            st.write_all(format!("{{\"cmd\":\"{}\"}}\n", cmd).as_bytes()).await.map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut st, &mut buf).await.map_err(|e| e.to_string())?;
            serde_json::from_slice::<CoreResponse>(&buf).map_err(|e| format!("core 响应解析失败：{}", e))
        };
        return tokio::time::timeout(Duration::from_secs(3), fut).await.map_err(|_| "core 调用超时".to_string())?;
    }
    #[cfg(unix)]
    {
        let path = endpoint.to_path_buf();
        let fut = async {
            let mut st = tokio::net::UnixStream::connect(&path).await.map_err(|e| format!("连接 core.sock 失败：{}", e))?;
            st.write_all(format!("{{\"cmd\":\"{}\"}}\n", cmd).as_bytes()).await.map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut st, &mut buf).await.map_err(|e| e.to_string())?;
            serde_json::from_slice::<CoreResponse>(&buf).map_err(|e| format!("core 响应解析失败：{}", e))
        };
        tokio::time::timeout(Duration::from_secs(3), fut).await.map_err(|_| "core 调用超时".to_string())?
    }
    #[cfg(not(unix))]
    { let _ = cmd; Err("当前平台不支持 unix core.sock".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn effective_config_picks_covering_cert() {
        let d = std::env::temp_dir().join(format!("fnsite-core-test-{}", crate::util::next_id()));
        std::fs::create_dir_all(&d).unwrap();
        let store = Arc::new(Store::new(&d).unwrap());
        let mut st = store.load().unwrap().0;
        st.certificates.push(model::Certificate {
            id: "c1".into(), name: "wild".into(), source: model::SOURCE_SELF.into(),
            names: vec!["*.example.com".into()], credential_id: String::new(), ca: String::new(),
            status: model::CERT_VALID.into(), not_before: Utc::now(), not_after: Utc::now() + chrono::Duration::days(800),
            san_actual: vec![], san_ok: true, publish_share: false, last_error: String::new(), created_at: Utc::now(), updated_at: Utc::now(),
        });
        st.sites.push(model::Site {
            id: "s1".into(), name: "app".into(), enabled: true, host: "a.example.com".into(), port: 8443, http_port: 8080,
            upstreams: vec![model::Upstream { url: "http://127.0.0.1:9000".into(), weight: 1 }], lb: "round_robin".into(), health: None,
            tls: model::TlsBinding { mode: "auto".into(), cert_id: String::new() }, hsts: false, hsts_max_age: 31536000, hsts_subdomains: false,
            body_limit_mb: 525, client_ip_header: model::IP_XFF.into(), ws: model::WS_AUTO.into(), routes: vec![], acl: None, rate_limit: None,
            created_at: Utc::now(), updated_at: Utc::now(),
        });
        st.normalize();
        let cfg = EffectiveConfig::build(&st, &store.certs_dir()).unwrap();
        assert_eq!(cfg.planned_ports, vec![8080, 8443]);
        assert_eq!(cfg.sites[0].cert.as_ref().unwrap().id, "c1");
        let _ = std::fs::remove_dir_all(&d);
    }
}
