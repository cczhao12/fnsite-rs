//! append-only 操作/证书事件日志：logs/events.jsonl（0600），清空只截断不删文件。
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use crate::util::{set_mode, write_atomic};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")] pub result: String,
}

impl Event {
    pub fn new(actor: &str, action: &str, target: &str, detail: &str, result: &str) -> Self {
        Self { ts: Utc::now(), actor: actor.into(), action: action.into(), target: target.into(), detail: detail.into(), result: result.into() }
    }
}

pub struct EventLog { pub path: PathBuf, mu: Mutex<()> }

impl EventLog {
    pub fn new(logs_dir: &Path) -> Self { Self { path: logs_dir.join("events.jsonl"), mu: Mutex::new(()) } }

    pub fn add(&self, ev: &Event) -> Result<(), String> {
        let _g = self.mu.lock().map_err(|_| "事件锁中毒")?;
        if let Some(dir) = self.path.parent() { fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
        let mut opts = OpenOptions::new(); opts.create(true).append(true);
        #[cfg(unix)]
        { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
        let mut f = opts.open(&self.path).map_err(|e| format!("打开事件日志失败：{}", e))?;
        set_mode(&self.path, 0o600)?;
        let mut line = serde_json::to_vec(ev).map_err(|e| e.to_string())?; line.push(b'\n');
        f.write_all(&line).map_err(|e| format!("写事件日志失败：{}", e))
    }

    pub fn list(&self, action_prefix: &str, limit: usize) -> Result<Vec<Event>, String> {
        let lim = if limit == 0 || limit > 2000 { 200 } else { limit };
        if !self.path.exists() { return Ok(Vec::new()); }
        let mut f = OpenOptions::new().read(true).open(&self.path).map_err(|e| e.to_string())?;
        let len = f.metadata().map_err(|e| e.to_string())?.len();
        f.seek(SeekFrom::Start(len.saturating_sub(512 * 1024))).map_err(|e| e.to_string())?;
        let mut buf = Vec::new(); f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf);
        let mut out = Vec::new();
        for line in text.lines().rev() {
            if out.len() >= lim { break; }
            if let Ok(ev) = serde_json::from_str::<Event>(line) {
                if action_prefix.is_empty() || ev.action.starts_with(action_prefix) { out.push(ev); }
            }
        }
        Ok(out)
    }

    pub fn clear_events(&self) -> Result<u64, String> {
        let _g = self.mu.lock().map_err(|_| "事件锁中毒")?;
        if !self.path.exists() { write_atomic(&self.path, b"", 0o600)?; return Ok(0); }
        let f = OpenOptions::new().write(true).open(&self.path).map_err(|e| e.to_string())?;
        let n = f.metadata().map_err(|e| e.to_string())?.len();
        f.set_len(0).map_err(|e| e.to_string())?; set_mode(&self.path, 0o600)?; Ok(n)
    }
}

pub fn clear_access_logs(logs_dir: &Path) -> Result<(usize, u64), String> {
    let mut files = 0usize; let mut bytes = 0u64;
    if !logs_dir.exists() { return Ok((0, 0)); }
    for e in fs::read_dir(logs_dir).map_err(|e| e.to_string())? {
        let p = e.map_err(|e| e.to_string())?.path();
        let is_acc = p.file_name().and_then(|n| n.to_str()).map(|n| n.starts_with("access")).unwrap_or(false);
        if is_acc && p.is_file() {
            let f = OpenOptions::new().write(true).open(&p).map_err(|e| e.to_string())?;
            let n = f.metadata().map_err(|e| e.to_string())?.len();
            f.set_len(0).map_err(|e| e.to_string())?; bytes += n; files += 1;
        }
    }
    Ok((files, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn append_filter_and_truncate() {
        let d = std::env::temp_dir().join(format!("fnsite-ev-{}-{}", std::process::id(), crate::util::next_id()));
        fs::create_dir_all(&d).unwrap();
        let log = EventLog::new(&d);
        log.add(&Event::new("u", "site.create", "a.local", "", "ok")).unwrap();
        log.add(&Event::new("u", "certificate.self", "c.local", "", "ok")).unwrap();
        assert_eq!(log.list("site.", 10).unwrap().len(), 1);
        assert!(log.clear_events().unwrap() > 0);
        assert_eq!(log.list("", 10).unwrap().len(), 0);
        log.add(&Event::new("u", "logs.clear", "", "", "ok")).unwrap();
        assert_eq!(log.list("", 10).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&d);
    }
}
