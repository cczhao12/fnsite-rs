//! 单实例锁、core 监督器（退避/先礼后兵）、父进程消失 2s 自退看护（对齐 Go procguard / runlock / main.go）。
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

pub fn next_backoff(d: Duration) -> Duration { (d * 2).min(Duration::from_secs(60)) }
pub fn parent_disappeared(initial_ppid: i32, current_ppid: i32) -> bool { initial_ppid > 1 && current_ppid != initial_ppid }

#[cfg(unix)]
pub fn acquire_run_lock(path: &Path) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let f = OpenOptions::new().create(true).read(true).write(true).mode(0o600).open(path).map_err(|e| format!("打开 run.lock 失败：{}", e))?;
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 { return Ok(None); }
    Ok(Some(f))
}

#[cfg(unix)]
pub fn parent_watch_enabled() {
    if std::env::var("FNSITE_CHILD").ok().as_deref() != Some("1") { return; }
    let initial = unsafe { libc::getppid() };
    if initial <= 1 { std::process::exit(0); }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let cur = unsafe { libc::getppid() };
            if parent_disappeared(initial, cur) {
                eprintln!("[fnsite] 父进程已退出（ppid {} -> {}），core 自退避免孤儿", initial, cur);
                std::process::exit(0);
            }
        }
    });
}

#[cfg(not(unix))]
pub fn parent_watch_enabled() {}

pub fn shutdown_watch() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("sigterm");
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        }
        #[cfg(not(unix))]
        { let _ = tokio::signal::ctrl_c().await; }
        let _ = tx.send(true);
    });
    rx
}

pub fn spawn_core_process(exe: &Path, data_dir: &Path) -> std::io::Result<tokio::process::Child> {
    let mut cmd = tokio::process::Command::new(exe);
    cmd.arg("core").arg("--data").arg(data_dir)
        .env("FNSITE_CHILD", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());
    cmd.spawn()
}

pub async fn supervise_core(data_dir: PathBuf, mut stop_rx: watch::Receiver<bool>) {
    let exe = std::env::current_exe().expect("定位自身可执行文件失败");
    let mut backoff = Duration::from_secs(1);
    let mut fails = 0u32;
    loop {
        if *stop_rx.borrow() { return; }
        let mut child = match spawn_core_process(&exe, &data_dir) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[fnsite] 启动 core 失败：{}", e);
                tokio::select! { _ = tokio::time::sleep(backoff) => {}, _ = stop_rx.changed() => return }
                backoff = next_backoff(backoff); continue;
            }
        };
        let pid = child.id().unwrap_or(0);
        eprintln!("[fnsite] 已启动 core（pid {}）", pid);
        let started = std::time::Instant::now();
        let mut status = None;
        tokio::select! {
            r = child.wait() => { status = r.ok(); }
            _ = stop_rx.changed() => {}
        }
        if *stop_rx.borrow() {
            eprintln!("[fnsite] 收到停止信号，正在停止 core（pid {}）", pid);
            #[cfg(unix)]
            if pid > 0 { unsafe { libc::kill(pid as i32, libc::SIGTERM); } }
            let done = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
            if done.is_err() { let _ = child.kill().await; }
            return;
        }
        if let Some(st) = &status { if st.success() && started.elapsed() < Duration::from_secs(2) { /* 仍按退避重启 */ } }
        if started.elapsed() > Duration::from_secs(60) { backoff = Duration::from_secs(1); fails = 0; } else { fails += 1; }
        eprintln!("[fnsite] core 已退出（运行 {:?}，{:?}），{:?} 后重启", started.elapsed().as_secs(), status, backoff);
        if fails == 3 { eprintln!("[fnsite] core 连续快速退出，请检查端口占用、数据目录权限与上方错误日志"); }
        tokio::select! { _ = tokio::time::sleep(backoff) => {}, _ = stop_rx.changed() => return }
        backoff = next_backoff(backoff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backoff_and_parent_rules() {
        let mut d = Duration::from_secs(1);
        let seq: Vec<u64> = (0..7).map(|_| { let v = d.as_secs(); d = next_backoff(d); v }).collect();
        assert_eq!(seq, vec![1, 2, 4, 8, 16, 32, 60]);
        assert!(parent_disappeared(1234, 1));
        assert!(!parent_disappeared(1234, 1234));
        assert!(!parent_disappeared(1, 1));
    }
}
