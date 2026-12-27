//! M2 数据面：rustls SNI 终止 + hyper 反向代理。
//! 每次请求读取 ArcSwap<Runtime>，配置热替换无需重启 core，已有监听 socket 原样保留。

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::io::{BufReader, Cursor, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use http_body::{Body, Frame};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode, Uri};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as TokioMutex};
use tokio::task::JoinHandle;

use crate::model::{self, Site, Upstream};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type OutBody = UnsyncBoxBody<Bytes, BoxError>;
type UpClient = Client<HttpsConnector<HttpConnector>, OutBody>;

struct LimitBody {
    inner: Incoming,
    limit: u64,
    seen: u64,
}
impl Body for LimitBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    this.seen += d.len() as u64;
                    if this.seen > this.limit { return Poll::Ready(Some(Err("request body too large".into()))); }
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Box::new(e) as BoxError))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

trait StreamRW: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> StreamRW for T {}
type DynStream = Box<dyn StreamRW>;

pub struct Runtime {
    pub https_sites: HashMap<i32, Vec<Arc<Site>>>,
    pub http_sites: HashMap<i32, Vec<Arc<Site>>>,
    pub certified: HashMap<String, Arc<CertifiedKey>>,
    pub cert_names: Vec<(String, Vec<String>)>,
    pub cert_order: Vec<String>,
    pub fixed_cert: HashMap<String, String>,
    pub health_map: Arc<Mutex<HashMap<String, bool>>>,
}

struct LbState {
    rr: HashMap<String, usize>,
    sw: HashMap<String, i32>,
    active: HashMap<String, usize>,
}

struct ActiveGuard {
    lb: Arc<Mutex<LbState>>,
    key: String,
}
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        let mut l = self.lb.lock().unwrap();
        if let Some(v) = l.active.get_mut(&self.key) { *v = v.saturating_sub(1); }
    }
}

struct PortSniResolver {
    rt: Arc<ArcSwap<Runtime>>,
    port: i32,
}
impl fmt::Debug for PortSniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("PortSniResolver").finish() }
}
impl ResolvesServerCert for PortSniResolver {
    fn resolve(&self, ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let r = self.rt.load_full();
        let sni = ch.server_name().map(|s| s.to_lowercase()).unwrap_or_default();
        if !sni.is_empty() {
            if let Some(list) = r.https_sites.get(&self.port) {
                for s in list {
                    if s.host.eq_ignore_ascii_case(&sni) || model::covers(&s.host, &sni) >= 0 {
                        let key_id = format!("{}:{}", self.port, s.host.to_lowercase());
                        if let Some(cid) = r.fixed_cert.get(&key_id) {
                            if let Some(k) = r.certified.get(cid) { return Some(k.clone()); }
                        }
                    }
                }
            }
            // SNI 命中泛域名证书但 Host 未必有站点：先握手成功，HTTP 层再回 403（对齐 Caddy）
            for (cid, names) in &r.cert_names {
                if names.iter().any(|n| model::covers(n, &sni) >= 0) {
                    if let Some(k) = r.certified.get(cid) { return Some(k.clone()); }
                }
            }
        }
        if let Some(list) = r.https_sites.get(&self.port) {
            if let Some(first) = list.first() {
                let key_id = format!("{}:{}", self.port, first.host.to_lowercase());
                if let Some(cid) = r.fixed_cert.get(&key_id) {
                    if let Some(k) = r.certified.get(cid) { return Some(k.clone()); }
                }
            }
        }
        for cid in &r.cert_order { if let Some(k) = r.certified.get(cid) { return Some(k.clone()); } }
        None
    }
}

struct RunningListener {
    stop: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

pub struct ProxyEngine {
    cur: Arc<ArcSwap<Runtime>>,
    certs_dir: PathBuf,
    logs_dir: PathBuf,
    listeners: TokioMutex<BTreeMap<String, RunningListener>>,
    lb: Arc<Mutex<LbState>>,
    health_map: Arc<Mutex<HashMap<String, bool>>>,
    health_tasks: TokioMutex<HashMap<String, JoinHandle<()>>>,
    client: UpClient,
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> { Arc::new(rustls::crypto::ring::default_provider()) }

fn build_client() -> Result<UpClient, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .with_root_certificates(roots).with_no_client_auth();
    let conn = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls).https_or_http().enable_http1().enable_http2()
        .wrap_connector(HttpConnector::new());
    Ok(Client::builder(TokioExecutor::new()).build(conn))
}

fn parse_cert_key(fullchain: &[u8], privkey: &[u8]) -> Option<Arc<CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut Cursor::new(fullchain)).collect::<Result<_, _>>().ok()?;
    if certs.is_empty() { return None; }
    let mut reader = BufReader::new(Cursor::new(privkey));
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut reader).ok()??;
    let sk: Arc<dyn SigningKey> = any_supported_type(&key).ok()?;
    let ck = CertifiedKey::new(certs, sk);
    if ck.keys_match().is_err() { return None; }
    Some(Arc::new(ck))
}

fn choose_auto_cert_id(st: &model::State, s: &Site, loaded: &HashMap<String, Arc<CertifiedKey>>) -> Option<String> {
    let mut best: Option<(i32, DateTime<Utc>, String)> = None;
    for c in &st.certificates {
        if c.status != model::CERT_VALID || !loaded.contains_key(&c.id) { continue; }
        let mut lv_best = -1;
        for n in &c.names { let lv = model::covers(n, &s.host); if lv >= 0 && (lv_best < 0 || lv < lv_best) { lv_best = lv; } }
        if lv_best < 0 { continue; }
        let better = match &best {
            None => true,
            Some((blv, bna, _)) => lv_best < *blv || (lv_best == *blv && c.not_after > *bna),
        };
        if better { best = Some((lv_best, c.not_after, c.id.clone())); }
    }
    best.map(|(_, _, id)| id)
}

impl ProxyEngine {
    pub fn new(logs_dir: PathBuf, certs_dir: PathBuf) -> Result<Self, String> {
        Ok(Self {
            cur: Arc::new(ArcSwap::from_pointee(Runtime {
                https_sites: HashMap::new(), http_sites: HashMap::new(), certified: HashMap::new(),
                cert_names: Vec::new(), cert_order: Vec::new(), fixed_cert: HashMap::new(), health_map: Arc::new(Mutex::new(HashMap::new())),
            })),
            certs_dir, logs_dir,
            listeners: TokioMutex::new(BTreeMap::new()),
            lb: Arc::new(Mutex::new(LbState { rr: HashMap::new(), sw: HashMap::new(), active: HashMap::new() })),
            health_map: Arc::new(Mutex::new(HashMap::new())),
            health_tasks: TokioMutex::new(HashMap::new()),
            client: build_client()?,
        })
    }

    pub async fn apply_state(&self, st: &model::State) -> Result<(), String> {
        let mut runtime = Runtime {
            https_sites: HashMap::new(), http_sites: HashMap::new(), certified: HashMap::new(),
            cert_names: Vec::new(), cert_order: Vec::new(), fixed_cert: HashMap::new(), health_map: self.health_map.clone(),
        };
        for s in &st.sites {
            if !s.enabled { continue; }
            if s.port > 0 { runtime.https_sites.entry(s.port).or_default().push(Arc::new(s.clone())); }
            if s.http_port > 0 { runtime.http_sites.entry(s.http_port).or_default().push(Arc::new(s.clone())); }
        }
        for v in runtime.https_sites.values_mut() { v.sort_by_key(|s| std::cmp::Reverse(s.host.len())); }
        for v in runtime.http_sites.values_mut() { v.sort_by_key(|s| std::cmp::Reverse(s.host.len())); }

        for c in &st.certificates {
            let cdir = self.certs_dir.join(&c.id);
            if let (Ok(ch), Ok(k)) = (std::fs::read(cdir.join("fullchain.pem")), std::fs::read(cdir.join("privkey.pem"))) {
                if let Some(ck) = parse_cert_key(&ch, &k) {
                    runtime.certified.insert(c.id.clone(), ck);
                    runtime.cert_order.push(c.id.clone());
                    runtime.cert_names.push((c.id.clone(), c.names.clone()));
                }
            }
        }
        for list in runtime.https_sites.values() {
            for s in list {
                let chosen = if s.tls.mode == "pinned" && !s.tls.cert_id.is_empty() {
                    if runtime.certified.contains_key(&s.tls.cert_id) { Some(s.tls.cert_id.clone()) } else { choose_auto_cert_id(st, s, &runtime.certified) }
                } else { choose_auto_cert_id(st, s, &runtime.certified) };
                if let Some(cid) = chosen { runtime.fixed_cert.insert(format!("{}:{}", s.port, s.host.to_lowercase()), cid); }
            }
        }

        // 先 bind 新端口；全部成功后才原子换 Runtime，保证新配置不会因端口占用而半生效
        let mut desired: BTreeMap<String, (bool, i32)> = BTreeMap::new();
        for p in runtime.https_sites.keys() { desired.insert(format!("tls:{}", p), (true, *p)); }
        for p in runtime.http_sites.keys() { desired.insert(format!("plain:{}", p), (false, *p)); }

        let mut map = self.listeners.lock().await;
        let mut newly: Vec<String> = Vec::new();
        for (k, (is_tls, port)) in &desired {
            if map.contains_key(k) { continue; }
            let ln = match TcpListener::bind(("0.0.0.0", *port as u16)).await {
                Ok(l) => l,
                Err(e) => {
                    for nk in &newly {
                        if let Some(h) = map.remove(nk) { let _ = h.stop.send(true); h.handle.abort(); }
                    }
                    return Err(format!("监听端口 {} 失败：{}", port, e));
                }
            };
            let tls_cfg = if *is_tls { Some(build_tls_config_for_port(self.cur.clone(), *port)?) } else { None };
            let (stop_tx, stop_rx) = watch::channel(false);
            let handle = tokio::spawn(run_accept_loop(ln, *is_tls, tls_cfg, *port, self.cur.clone(), self.client.clone(), self.lb.clone(), self.logs_dir.clone(), stop_rx));
            map.insert(k.clone(), RunningListener { stop: stop_tx, handle });
            newly.push(k.clone());
        }
        let to_remove: Vec<String> = map.keys().filter(|k| !desired.contains_key(*k)).cloned().collect();
        for k in to_remove { if let Some(h) = map.remove(&k) { let _ = h.stop.send(true); h.handle.abort(); } }
        drop(map);

        self.sync_health_checks(st).await;
        self.cur.store(Arc::new(runtime));
        Ok(())
    }

    async fn sync_health_checks(&self, st: &model::State) {
        struct Job { url: String, interval: Duration, timeout: Duration, expect: i32 }
        let mut clean_want: HashMap<String, (Job, String)> = HashMap::new();
        for s in &st.sites {
            if !s.enabled { continue; }
            if let Some(h) = &s.health {
                let path = if h.path.is_empty() { "/".to_string() } else { h.path.clone() };
                let interval = parse_dur(&h.interval, 30);
                let timeout = parse_dur(&h.timeout, 5);
                let expect = if h.expect > 0 { h.expect } else { 200 };
                let mut ups = s.upstreams.clone();
                for r in &s.routes { ups.extend(r.upstreams.clone()); }
                for u in ups {
                    let base = u.url.trim_end_matches('/').to_string();
                    clean_want.entry(format!("{}|{}", s.id, base)).or_insert_with(|| (Job { url: format!("{}{}", base, path), interval, timeout, expect }, base));
                }
            }
        }
        let valid_bases: Vec<String> = clean_want.values().map(|(_, b)| b.clone()).collect();
        self.health_map.lock().unwrap().retain(|k, _| valid_bases.contains(k));

        let mut tasks = self.health_tasks.lock().await;
        let stale: Vec<String> = tasks.keys().filter(|k| !clean_want.contains_key(*k)).cloned().collect();
        for k in stale { if let Some(h) = tasks.remove(&k) { h.abort(); } }
        for (key, (job, base)) in clean_want {
            if tasks.contains_key(&key) { continue; }
            let client = self.client.clone();
            let hmap = self.health_map.clone();
            tasks.insert(key.clone(), tokio::spawn(async move {
                loop {
                    let req = Request::builder().method(Method::GET).uri(&job.url).body(full_empty()).unwrap();
                    let ok = match tokio::time::timeout(job.timeout, client.request(req)).await {
                        Ok(Ok(resp)) => resp.status().as_u16() as i32 == job.expect,
                        _ => false,
                    };
                    hmap.lock().unwrap().insert(base.clone(), ok);
                    tokio::time::sleep(job.interval).await;
                }
            }));
        }
    }

    pub async fn shutdown(&self) {
        let mut map = self.listeners.lock().await;
        for (_, h) in std::mem::take(&mut *map) { let _ = h.stop.send(true); h.handle.abort(); }
        let mut t = self.health_tasks.lock().await;
        for (_, h) in t.drain() { h.abort(); }
    }
}

fn parse_dur(s: &str, def_secs: u64) -> Duration {
    if let Some(ms) = s.trim().strip_suffix("ms") { if let Ok(n) = ms.parse::<u64>() { return Duration::from_millis(n.max(100)); } }
    if let Some(sec) = s.trim().strip_suffix('s') { if let Ok(n) = sec.parse::<u64>() { return Duration::from_secs(n.max(1)); } }
    if let Some(m) = s.trim().strip_suffix('m') { if let Ok(n) = m.parse::<u64>() { return Duration::from_secs((n * 60).max(1)); } }
    Duration::from_secs(def_secs)
}

fn build_tls_config_for_port(cur: Arc<ArcSwap<Runtime>>, port: i32) -> Result<Arc<ServerConfig>, String> {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .with_no_client_auth().with_cert_resolver(Arc::new(PortSniResolver { rt: cur, port }));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

async fn run_accept_loop(
    ln: TcpListener, is_tls: bool, tls_cfg: Option<Arc<ServerConfig>>, port: i32,
    cur: Arc<ArcSwap<Runtime>>, client: UpClient, lb: Arc<Mutex<LbState>>, logs_dir: PathBuf,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop_rx.changed() => { break; }
            acc = ln.accept() => {
                let Ok((stream, peer)) = acc else { tokio::time::sleep(Duration::from_millis(50)).await; continue; };
                let _ = stream.set_nodelay(true);
                let cur = cur.clone(); let client = client.clone(); let lb = lb.clone(); let logs_dir = logs_dir.clone();
                let tls_cfg = tls_cfg.clone();
                tokio::spawn(async move {
                    if is_tls {
                        let Some(tc) = tls_cfg else { return; };
                        let acceptor = tokio_rustls::TlsAcceptor::from(tc);
                        match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                            Ok(Ok(tls_stream)) => serve_conn(TokioIo::new(tls_stream), peer, port, true, cur, client, lb, logs_dir).await,
                            _ => {}
                        }
                    } else {
                        serve_conn(TokioIo::new(stream), peer, port, false, cur, client, lb, logs_dir).await
                    }
                });
            }
        }
    }
}

async fn serve_conn<I>(
    io: I, peer: SocketAddr, port: i32, is_tls: bool, cur: Arc<ArcSwap<Runtime>>, client: UpClient, lb: Arc<Mutex<LbState>>, logs_dir: PathBuf,
) where I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static {
    let svc = service_fn(move |req: Request<Incoming>| handle_request(req, peer, port, is_tls, cur.clone(), client.clone(), lb.clone(), logs_dir.clone()));
    let mut b = ConnBuilder::new(TokioExecutor::new());
    b.http1().keep_alive(true);
    let _ = b.serve_connection_with_upgrades(io, svc).await;
}

fn full_empty() -> OutBody { Full::new(Bytes::new()).map_err(|never| -> BoxError { match never {} }).boxed_unsync() }

fn text_resp(code: StatusCode, body: &str) -> axum::response::Response {
    axum::response::Response::builder().status(code).header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(axum::body::Body::from(body.to_string())).unwrap()
}

fn host_only(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') { if let Some(end) = rest.find(']') { return rest[..end].to_lowercase(); } }
    s.split(':').next().unwrap_or(s).to_lowercase()
}

fn find_site_in<'a>(list: &'a [Arc<Site>], req_host: &str) -> Option<&'a Site> {
    list.iter().find(|s| s.host.eq_ignore_ascii_case(req_host))
        .or_else(|| list.iter().find(|s| model::covers(&s.host, req_host) >= 0)).map(|v| v.as_ref())
}

fn add_hsts(resp: &mut axum::response::Response, site: &Site) {
    let mut v = format!("max-age={}", if site.hsts_max_age > 0 { site.hsts_max_age } else { 31536000 });
    if site.hsts_subdomains { v.push_str("; includeSubDomains"); }
    if let Ok(hv) = HeaderValue::from_str(&v) { resp.headers_mut().insert(HeaderName::from_static("strict-transport-security"), hv); }
}

fn acl_allows(site: &Site, ip: &str) -> bool {
    let Some(acl) = &site.acl else { return true; };
    if acl.cidrs.is_empty() { return true; }
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else { return acl.mode != "allow"; };
    let hit = acl.cidrs.iter().any(|c| {
        let s = if c.contains('/') { c.clone() } else { format!("{}/32", c) };
        s.parse::<IpNet>().map(|n| n.contains(&addr)).unwrap_or(false)
    });
    if acl.mode == "allow" { hit } else { !hit }
}

fn route_match(pattern: &str, req_path: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/*") {
        let p = prefix.trim_end_matches('/');
        req_path == p || req_path.starts_with(&format!("{}/", p))
    } else { req_path == pattern }
}

fn is_hop(h: &HeaderName) -> bool {
    matches!(h.as_str().to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailer" | "trailers" | "transfer-encoding" | "upgrade")
}

async fn handle_request(
    req: Request<Incoming>, peer: SocketAddr, port: i32, is_tls: bool, cur: Arc<ArcSwap<Runtime>>, client: UpClient, lb: Arc<Mutex<LbState>>, logs_dir: PathBuf,
) -> Result<axum::response::Response, Infallible> {
    let start = std::time::Instant::now();
    let r = cur.load_full();
    let raw_host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string)
        .unwrap_or_else(|| req.uri().authority().map(|a| a.to_string()).unwrap_or_default());
    let req_host = host_only(&raw_host);
    let method = req.method().as_str().to_string();
    let uri_s = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let remote_ip = peer.ip().to_string();

    let mut matched_site: Option<Site> = None;
    macro_rules! finish {
        ($resp:expr, $code:expr, $size:expr) => {{
            let mut r = $resp;
            if let Some(site) = &matched_site { if site.hsts { add_hsts(&mut r, site); } }
            write_access(&logs_dir, &raw_host, &method, &uri_s, $code, $size, start.elapsed().as_secs_f64(), &remote_ip, &ua);
            return Ok(r);
        }};
    }

    if !is_tls {
        if let Some(list) = r.http_sites.get(&port) {
            if let Some(site) = find_site_in(list, &req_host) {
                let host_part = if site.port == 443 { req_host.clone() } else { format!("{}:{}", req_host, site.port) };
                let loc = format!("https://{}{}", host_part, uri_s);
                let mut resp = axum::response::Response::builder().status(StatusCode::PERMANENT_REDIRECT).header(header::LOCATION, loc)
                    .body(axum::body::Body::empty()).unwrap();
                if site.hsts { add_hsts(&mut resp, site); }
                write_access(&logs_dir, &raw_host, &method, &uri_s, 308, 0, start.elapsed().as_secs_f64(), &remote_ip, &ua);
                return Ok(resp);
            }
        }
        finish!(text_resp(StatusCode::FORBIDDEN, "403 该域名未在 fnSite 中配置\n"), 403, 0);
    }

    let Some(list) = r.https_sites.get(&port) else { finish!(text_resp(StatusCode::FORBIDDEN, "403 该域名未在 fnSite 中配置\n"), 403, 0); };
    let Some(site_ref) = find_site_in(list, &req_host) else { finish!(text_resp(StatusCode::FORBIDDEN, "403 该域名未在 fnSite 中配置\n"), 403, 0); };
    let site: &Site = site_ref;
    matched_site = Some(site.clone());

    let limit_mb = if site.body_limit_mb > 0 { site.body_limit_mb } else { 525 } as u64;
    let limit_bytes = limit_mb * 1024 * 1024;
    if let Some(cl) = req.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()) {
        if cl > limit_bytes { finish!(text_resp(StatusCode::PAYLOAD_TOO_LARGE, "请求体过大（超出站点上限）\n"), 413, 0); }
    }
    let is_upgrade = req.headers().get(header::UPGRADE).is_some();
    if is_upgrade && site.ws == "off" { finish!(text_resp(StatusCode::BAD_REQUEST, "此站点已关闭 WebSocket 透传\n"), 400, 0); }
    if !acl_allows(site, &remote_ip) { finish!(text_resp(StatusCode::FORBIDDEN, "403 拒绝访问（fnSite IP 白/黑名单）\n"), 403, 0); }

    let mut ups = &site.upstreams;
    let mut routes: Vec<&model::Route> = site.routes.iter().collect();
    routes.sort_by_key(|rt| std::cmp::Reverse(rt.path.len()));
    let req_path = req.uri().path();
    for rt in routes { if route_match(&rt.path, req_path) && !rt.upstreams.is_empty() { ups = &rt.upstreams; break; } }
    if ups.is_empty() { finish!(text_resp(StatusCode::BAD_GATEWAY, "站点未配置上游\n"), 502, 0); }

    let Some((up_url, active_guard)) = pick_upstream(&lb, site, ups, &remote_ip, &r.health_map) else {
        finish!(text_resp(StatusCode::BAD_GATEWAY, "所有上游不可用\n"), 502, 0);
    };

    if is_upgrade {
        let method_m = req.method().clone();
        let mut req = req;
        match open_ws_tunnel(&up_url, &method_m, &uri_s, &req, &raw_host, &remote_ip, is_tls).await {
            Ok((mut up, status, headers)) => {
                // Connection / Upgrade 属于 hop-by-hop，普通响应要过滤；但 101 握手必须把它们回传给客户端，
                // 否则 Chrome 校验失败会立刻断开，表现为页面一直「连接中」、WebSocket 每 3 秒重连一次。
                let up_proto = headers.iter().find(|(k, _)| k == header::UPGRADE).map(|(_, v)| v.clone())
                    .or_else(|| req.headers().get(header::UPGRADE).cloned())
                    .unwrap_or_else(|| HeaderValue::from_static("websocket"));
                let mut builder = axum::response::Response::builder().status(status);
                for (k, v) in headers { if !is_hop(&k) { builder = builder.header(k, v); } }
                if status == StatusCode::SWITCHING_PROTOCOLS {
                    builder = builder.header(header::CONNECTION, "Upgrade");
                    builder = builder.header(header::UPGRADE, up_proto);
                }
                let resp = builder.body(axum::body::Body::empty()).unwrap();
                if status != StatusCode::SWITCHING_PROTOCOLS {
                    drop(up); drop(active_guard);
                    finish!(resp, status.as_u16(), 0);
                }
                let upgraded_fut = hyper::upgrade::on(&mut req);
                let logs_dir_o = logs_dir.clone();
                tokio::spawn(async move {
                    let _keep = active_guard;
                    if let Ok(upgraded) = upgraded_fut.await {
                        let mut cli = TokioIo::new(upgraded);
                        let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
                        write_access(&logs_dir_o, &raw_host, method_m.as_str(), &uri_s, 101, 0, start.elapsed().as_secs_f64(), &remote_ip, &ua);
                    }
                });
                let mut resp_ok = resp;
                if site.hsts { add_hsts(&mut resp_ok, site); }
                return Ok(resp_ok);
            }
            Err(e) => finish!(text_resp(StatusCode::BAD_GATEWAY, &format!("上游 WebSocket 连接失败：{}\n", e)), 502, 0),
        }
    }

    let target = format!("{}{}", up_url.trim_end_matches('/'), uri_s);
    let Ok(uri) = target.parse::<Uri>() else { finish!(text_resp(StatusCode::BAD_GATEWAY, "上游地址无效\n"), 502, 0); };
    let (mut parts, body_in) = req.into_parts();
    let req_headers = parts.headers.clone();
    let mut out = Request::builder().method(parts.method.clone()).uri(uri);
    {
        let oh = out.headers_mut().unwrap();
        for (k, v) in req_headers.iter() {
            if is_hop(k) || k == header::CONTENT_LENGTH { continue; }
            oh.append(k.clone(), v.clone());
        }
        apply_forward_headers(oh, &req_headers, &raw_host, &remote_ip, is_tls, &site.client_ip_header);
    }
    parts.headers.clear();
    let boxed: OutBody = LimitBody { inner: body_in, limit: limit_bytes, seen: 0 }.boxed_unsync();
    let out_req = out.body(boxed).unwrap();

    match tokio::time::timeout(Duration::from_secs(60), client.request(out_req)).await {
        Ok(Ok(resp)) => {
            let status = resp.status();
            let size = resp.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            let mut rb = axum::response::Response::builder().status(status);
            for (k, v) in resp.headers().iter() { if !is_hop(k) { rb = rb.header(k, v); } }
            let r = match rb.body(axum::body::Body::new(resp.into_body())) {
                Ok(r) => r,
                Err(_) => axum::response::Response::new(axum::body::Body::empty()),
            };
            let _keep = active_guard; // 响应头返回即归还计数（流式长连接 active 仅用于建连选择，影响极小）
            finish!(r, status.as_u16(), size);
        }
        Ok(Err(e)) => finish!(text_resp(StatusCode::BAD_GATEWAY, &format!("上游请求失败：{}\n", e)), 502, 0),
        Err(_) => finish!(text_resp(StatusCode::BAD_GATEWAY, "上游响应超时\n"), 502, 0),
    }
}

fn apply_forward_headers(dst: &mut hyper::HeaderMap, req_h: &hyper::HeaderMap, raw_host: &str, remote_ip: &str, is_tls: bool, mode: &str) {
    if mode == "none" { return; }
    let proto = if is_tls { "https" } else { "http" };
    dst.insert(HeaderName::from_static("x-forwarded-proto"), HeaderValue::from_str(proto).unwrap());
    if let Ok(hv) = HeaderValue::from_str(raw_host) { dst.insert(HeaderName::from_static("x-forwarded-host"), hv); }
    let prev = req_h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("");
    let xff = if prev.is_empty() { remote_ip.to_string() } else { format!("{}, {}", prev, remote_ip) };
    if let Ok(hv) = HeaderValue::from_str(&xff) { dst.insert(HeaderName::from_static("x-forwarded-for"), hv); }
    if mode == "x-real-ip" { if let Ok(hv) = HeaderValue::from_str(remote_ip) { dst.insert(HeaderName::from_static("x-real-ip"), hv); } }
}

async fn open_ws_tunnel(up_url: &str, method: &Method, uri_s: &str, req: &Request<Incoming>, raw_host: &str, remote_ip: &str, is_tls: bool)
    -> Result<(DynStream, StatusCode, Vec<(HeaderName, HeaderValue)>), String> {
    let parsed = url::Url::parse(up_url).map_err(|e| e.to_string())?;
    let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
    let port = parsed.port_or_known_default().unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port))).await.map_err(|_| "连接上游超时".to_string())?.map_err(|e| e.to_string())?;
    let _ = tcp.set_nodelay(true);
    let mut stream: DynStream = if parsed.scheme() == "https" {
        let mut roots = RootCertStore::empty(); roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?
            .with_root_certificates(roots).with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        let tls = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp)).await.map_err(|_| "TLS 握手超时".to_string())?.map_err(|e| e.to_string())?;
        Box::new(tls)
    } else { Box::new(tcp) };

    let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method.as_str(), uri_s, raw_host);
    for (k, v) in req.headers().iter() {
        if k == header::HOST { continue; }
        if let Ok(vs) = v.to_str() { head.push_str(&format!("{}: {}\r\n", k.as_str(), vs)); }
    }
    head.push_str(&format!("X-Forwarded-Proto: {}\r\nX-Forwarded-For: {}\r\n\r\n", if is_tls { "https" } else { "http" }, remote_ip));
    stream.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let mut one = [0u8; 1];
    while raw.len() < 65536 {
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut one)).await.map_err(|_| "读取上游握手响应超时".to_string())?.map_err(|e| e.to_string())?;
        if n == 0 { return Err("上游握手提前关闭连接".into()); }
        raw.push(one[0]);
        if raw.ends_with(b"\r\n\r\n") { break; }
    }
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code = status_line.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).unwrap_or(502);
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() { break; }
        if let Some((k, v)) = l.split_once(':') {
            if let (Ok(hn), Ok(hv)) = (HeaderName::try_from(k.trim()), HeaderValue::from_str(v.trim())) { headers.push((hn, hv)); }
        }
    }
    Ok((stream, status, headers))
}

fn pick_upstream(lb: &Arc<Mutex<LbState>>, site: &Site, ups: &[Upstream], client_ip: &str, health: &Arc<Mutex<HashMap<String, bool>>>) -> Option<(String, ActiveGuard)> {
    let h = health.lock().unwrap();
    let healthy: Vec<&Upstream> = ups.iter().filter(|u| h.get(u.url.trim_end_matches('/')).copied().unwrap_or(true)).collect();
    drop(h);
    let pool: Vec<&Upstream> = if healthy.is_empty() { ups.iter().collect() } else { healthy };
    if pool.is_empty() { return None; }
    let mut l = lb.lock().unwrap();
    let chosen_url: String = match site.lb.as_str() {
        "first" => pool[0].url.clone(),
        "ip_hash" => {
            let mut acc = 0u64; for b in client_ip.as_bytes() { acc = acc.wrapping_mul(131).wrapping_add(*b as u64); }
            pool[(acc as usize) % pool.len()].url.clone()
        }
        "least_conn" => pool.iter().min_by_key(|u| l.active.get(&u.url).copied().unwrap_or(0)).map(|u| u.url.clone()).unwrap(),
        "weighted_round_robin" => {
            let total: i32 = pool.iter().map(|u| u.weight.max(1)).sum();
            for u in &pool { *l.sw.entry(u.url.clone()).or_insert(0) += u.weight.max(1); }
            let mut best = pool[0]; let mut maxw = i32::MIN;
            for u in &pool { let v = l.sw.get(&u.url).copied().unwrap_or(0); if v > maxw { maxw = v; best = u; } }
            *l.sw.entry(best.url.clone()).or_insert(0) -= total;
            best.url.clone()
        }
        _ => {
            let key = format!("{}:{}", site.id, pool.len());
            let cur = l.rr.entry(key).or_insert(0);
            let idx = *cur % pool.len(); *cur += 1;
            pool[idx].url.clone()
        }
    };
    *l.active.entry(chosen_url.clone()).or_insert(0) += 1;
    drop(l);
    Some((chosen_url.clone(), ActiveGuard { lb: lb.clone(), key: chosen_url }))
}

fn write_access(dir: &Path, host: &str, method: &str, uri: &str, status: u16, size: i64, dur_s: f64, remote_ip: &str, ua: &str) {
    static MU: Mutex<()> = Mutex::new(());
    let _g = MU.lock().unwrap();
    let path = dir.join("access.jsonl");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 20 * 1024 * 1024 {
            let stamp = Utc::now().format("%Y%m%d%H%M%S");
            let _ = std::fs::rename(&path, dir.join(format!("access-{}.jsonl", stamp)));
            if let Ok(rd) = std::fs::read_dir(dir) {
                let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.file_name().map(|n| n.to_string_lossy().starts_with("access-")).unwrap_or(false)).collect();
                files.sort();
                while files.len() > 8 { let old = files.remove(0); let _ = std::fs::remove_file(old); }
            }
        }
    }
    let now = Utc::now();
    let ts = now.timestamp() as f64 + (now.timestamp_subsec_nanos() as f64 / 1e9);
    let line = json!({
        "ts": ts, "logger": "http.log.access",
        "request": {"remote_ip": remote_ip, "host": host, "method": method, "uri": uri, "headers": {"User-Agent": [ua]}},
        "status": status, "size": size, "duration": dur_s,
    });
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true).mode(0o600);
    if let Ok(mut f) = opts.open(&path) { let _ = f.write_all(format!("{}\n", line).as_bytes()); let _ = f.flush(); }
}

pub fn parse_access_line(line: &str) -> Option<Value> {
    if !line.contains("http.log.access") { return None; }
    let v: Value = serde_json::from_str(line).ok()?;
    let ts_f = v["ts"].as_f64()?;
    let sec = ts_f as i64;
    let nanos = ((ts_f - sec as f64) * 1e9).round() as i64;
    let dt: DateTime<Utc> = Utc.timestamp_opt(sec, nanos.clamp(0, 999_999_999) as u32).single()?;
    let req = &v["request"];
    let ua = req["headers"]["User-Agent"][0].as_str().unwrap_or("").to_string();
    let mut obj = json!({
        "ts": dt, "host": req["host"].as_str().unwrap_or(""), "method": req["method"].as_str().unwrap_or(""),
        "uri": req["uri"].as_str().unwrap_or(""), "status": v["status"].as_i64().unwrap_or(0),
        "duration_ms": v["duration"].as_f64().unwrap_or(0.0) * 1000.0, "size": v["size"].as_i64().unwrap_or(0),
        "remote_ip": req["remote_ip"].as_str().unwrap_or(""),
    });
    if !ua.is_empty() { obj["ua"] = Value::String(ua); }
    Some(obj)
}

pub fn read_access(dir: &Path, limit: usize, host_filter: &str, status_filter: &str) -> Vec<Value> {
    let limit = if limit == 0 || limit > 2000 { 200 } else { limit };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).ok().into_iter().flatten().flatten()
        .map(|e| e.path()).filter(|p| p.file_name().map(|n| { let s = n.to_string_lossy(); s.starts_with("access") && s.ends_with(".jsonl") }).unwrap_or(false)).collect();
    files.sort_by_key(|p| std::cmp::Reverse(std::fs::metadata(p).and_then(|m| m.modified()).ok()));
    let mut out = Vec::new();
    for f in files {
        let Ok(content) = std::fs::read_to_string(&f) else { continue; };
        for line in content.lines().rev().take(4096) {
            if let Some(v) = parse_access_line(line) {
                let st = v["status"].as_i64().unwrap_or(0);
                if !host_filter.is_empty() && !v["host"].as_str().unwrap_or("").eq_ignore_ascii_case(host_filter) { continue; }
                let ok_st = match status_filter {
                    "" => true, "2xx" => (200..300).contains(&st), "3xx" => (300..400).contains(&st),
                    "4xx" => (400..500).contains(&st), "5xx" => st >= 500,
                    other if other.chars().all(|c| c.is_ascii_digit()) => other.parse::<i64>().map(|w| w == st).unwrap_or(true),
                    _ => true,
                };
                if ok_st { out.push(v); if out.len() >= limit { return out; } }
            }
        }
    }
    out
}

#[cfg(test)]
mod route_tests {
    #[test]
    fn wildcard_path_rule_matches_prefix_boundary() {
        assert!(super::route_match("/api/*", "/api"));
        assert!(super::route_match("/api/*", "/api/hello"));
        assert!(!super::route_match("/api/*", "/apix"));
        assert!(super::route_match("/api", "/api"));
        assert!(!super::route_match("/api", "/api/hello"));
        assert!(super::route_match("/*", "/anything"));
    }
}
