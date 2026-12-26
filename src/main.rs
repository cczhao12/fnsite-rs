fn fnsite_usage() -> &'static str {
    "fnSite - fnOS 原生 HTTPS 网关（Rust 重写 M1-R）\n\n用法：\n  fnsite run [--data 目录] [--addr 127.0.0.1:8787]\n  fnsite admin [--data 目录] [--addr 127.0.0.1:8787]\n  fnsite core  [--data 目录]\n  fnsite version\n  fnsite doctor\n"
}

use std::path::PathBuf;
use std::sync::Arc;
use fnsite::{admin, core, process, store::Store};

struct Opts { data: String, addr: String }

fn parse_opts(args: &[String]) -> Opts {
    let mut data = String::new(); let mut addr = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data" if i + 1 < args.len() => { data = args[i + 1].clone(); i += 2; }
            "--addr" if i + 1 < args.len() => { addr = args[i + 1].clone(); i += 2; }
            _ => { i += 1; }
        }
    }
    Opts { data, addr }
}

fn resolve_data_dir(flag_val: &str) -> Result<PathBuf, String> {
    if !flag_val.is_empty() {
        let p = PathBuf::from(flag_val);
        return Ok(if p.is_absolute() { p } else { std::env::current_dir().map_err(|e| e.to_string())?.join(p) });
    }
    if let Ok(v) = std::env::var("TRIM_PKGVAR") { if !v.is_empty() { return Ok(PathBuf::from(v)); } }
    Ok(std::env::current_dir().map_err(|e| e.to_string())?.join("data"))
}

fn make_stop_rx() -> (tokio::sync::watch::Sender<bool>, tokio::sync::watch::Receiver<bool>) {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let tx_sig = tx.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("sigterm");
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        }
        #[cfg(not(unix))]
        { let _ = tokio::signal::ctrl_c().await; }
        let _ = tx_sig.send(true);
    });
    (tx, rx)
}

async fn run_serve_admin(data_dir: &PathBuf, addr: &str, stop_rx: tokio::sync::watch::Receiver<bool>) -> Result<(), String> {
    let store = Arc::new(Store::new(data_dir)?);
    let secrets = Arc::new(fnsite::secret::Secrets::new(data_dir)?);
    let prod_socket = addr.is_empty() && std::env::var("TRIM_APPDEST").is_ok();
    let effective_addr = if prod_socket { addr.to_string() }
        else if !addr.is_empty() { addr.to_string() }
        else if std::env::var("FNSITE_DEV").ok().as_deref() == Some("1") { "127.0.0.1:8787".to_string() }
        else { return Err("缺少 fnOS 环境变量（TRIM_APPDEST），且未显式启用开发模式。本地调试请加 --addr 127.0.0.1:8787 或设置 FNSITE_DEV=1".into()); };
    let app_name = std::env::var("TRIM_APPNAME").unwrap_or_else(|_| "fnsite".into());
    let base_path = if prod_socket { format!("/app/{}", app_name) } else { String::new() };
    let core_endpoint = if let Ok(v) = std::env::var("FNSITE_CORE_ADDR") { if !v.is_empty() { PathBuf::from(v) } else { data_dir.join("core.sock") } } else { data_dir.join("core.sock") };
    let app = Arc::new(admin::AppState { store, secrets, mutate_mu: tokio::sync::Mutex::new(()), core_endpoint, prod_socket, base_path, jobs: tokio::sync::Mutex::new(std::collections::HashSet::new()), agent_ctl: tokio::sync::Mutex::new(fnsite::m3::AgentCtl::default()), issue_times: tokio::sync::Mutex::new(Vec::new()) });
    admin::serve_admin(app, &effective_addr, stop_rx).await
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 { eprint!("{}", fnsite_usage()); std::process::exit(2); }
    let cmd = args[1].as_str();
    if cmd == "version" || cmd == "--version" || cmd == "-v" {
        println!("fnSite {}\n  channel rust-rewrite (m1)", fnsite::VERSION);
        return;
    }
    if cmd == "doctor" {
        println!("fnSite {} (rust rewrite m1)\n", fnsite::VERSION);
        for k in ["TRIM_APPNAME","TRIM_APPDEST","TRIM_PKGVAR","TRIM_PKGMETA","TRIM_USERNAME","TRIM_GROUPNAME","TRIM_DATA_SHARE_PATHS","TRIM_TEMP_LOGFILE"] {
            let v = std::env::var(k).unwrap_or_else(|_| "(未设置)".into());
            println!("{:<22} {}", format!("{}:", k), v);
        }
        #[cfg(unix)]
        println!("{:<22} {}", "uid:", unsafe { libc::getuid() });
        return;
    }
    let res: Result<(), String> = match cmd {
        "run" => {
            let opts = parse_opts(&args[2..]);
            let dir = match resolve_data_dir(&opts.data) { Ok(d) => d, Err(e) => { eprintln!("错误：{}", e); std::process::exit(1); } };
            let _ = std::fs::create_dir_all(&dir);
            #[cfg(unix)]
            {
                let lock = process::acquire_run_lock(&dir.join("run.lock"));
                match lock {
                    Ok(Some(guard)) => {
                        let (stop_tx, stop_rx) = make_stop_rx();
                        let sup_rx = stop_rx.clone();
                        let sup_dir = dir.clone();
                        let sup = tokio::spawn(async move { process::supervise_core(sup_dir, sup_rx).await; });
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(800)) => {}
                            _ = async { let mut r = stop_rx.clone(); let _ = r.changed().await; } => {}
                        }
                        let addr = opts.addr.clone();
                        let prod_hint = std::env::var("TRIM_APPDEST").is_ok();
                        let r = run_serve_admin(&dir, &addr, stop_rx.clone()).await;
                        let _ = stop_tx.send(true);
                        let _ = tokio::time::timeout(std::time::Duration::from_secs(7), sup).await;
                        drop(guard);
                        r
                    }
                    Ok(None) => { eprintln!("[fnsite] 已有实例在运行（run.lock 被占用），本次启动忽略"); Ok(()) }
                    Err(e) => Err(e),
                }
            }
            #[cfg(not(unix))]
            { Err("M1 仅支持 Linux 运行".into()) }
        }
        "core" => {
            let opts = parse_opts(&args[2..]);
            let dir = match resolve_data_dir(&opts.data) { Ok(d) => d, Err(e) => { eprintln!("错误：{}", e); std::process::exit(1); } };
            #[cfg(unix)]
            {
                process::parent_watch_enabled();
                match Store::new(&dir) {
                    Ok(st) => {
                        let (_tx, rx) = make_stop_rx();
                        core::run_core_server(Arc::new(st), rx).await
                    }
                    Err(e) => Err(e),
                }
            }
            #[cfg(not(unix))]
            { Err("M1 仅支持 Linux 运行".into()) }
        }
        "admin" => {
            let opts = parse_opts(&args[2..]);
            let dir = match resolve_data_dir(&opts.data) { Ok(d) => d, Err(e) => { eprintln!("错误：{}", e); std::process::exit(1); } };
            #[cfg(unix)] { process::parent_watch_enabled(); }
            { let (_tx_sig, rx_sig) = make_stop_rx(); run_serve_admin(&dir, &opts.addr, rx_sig).await }
        }
        _ => { eprint!("{}", fnsite_usage()); std::process::exit(2); }
    };
    if let Err(e) = res { eprintln!("错误：{}", e); std::process::exit(1); }
}
