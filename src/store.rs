//! state.json 原子存储、10 份变更前快照、语义比较与三方丢弃检测（对齐 Go internal/store/store.go）。
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use crate::eventlog::{Event, EventLog};
use crate::model::{State, SCHEMA_VERSION};
use crate::secret::Secrets;
use crate::util::{mkdir_mode, sha256_hex, write_atomic};

const MAX_SNAPSHOTS: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub at: DateTime<Utc>,
    pub note: String,
    pub actor: String,
    pub bytes: usize,
    pub sites: usize,
    pub certs: usize,
}

struct Inner { raw_shadow: Vec<u8> }

pub struct Store {
    dir: PathBuf,
    inner: Mutex<Inner>,
    pub events: EventLog,
}

impl Store {
    pub fn new(dir: &Path) -> Result<Self, String> {
        for sub in ["", "certs", "logs", "snapshots"] {
            mkdir_mode(&dir.join(sub), 0o700)?;
        }
        // 预热密钥目录与 master.key（0700/0600）
        let _ = Secrets::new(dir)?;
        Ok(Self { dir: dir.to_path_buf(), inner: Mutex::new(Inner { raw_shadow: Vec::new() }), events: EventLog::new(&dir.join("logs")) })
    }

    pub fn dir_path(&self) -> &Path { &self.dir }
    pub fn certs_dir(&self) -> PathBuf { self.dir.join("certs") }
    pub fn logs_dir(&self) -> PathBuf { self.dir.join("logs") }
    pub fn state_path(&self) -> PathBuf { self.dir.join("state.json") }
    pub fn snapshots_dir(&self) -> PathBuf { self.dir.join("snapshots") }

    fn decode_state(b: &[u8]) -> Result<State, String> {
        let mut st: State = serde_json::from_slice(b).map_err(|e| format!("state.json 解析失败：{}", e))?;
        if st.schema_version > SCHEMA_VERSION { return Err(format!("state.json 的版本 {} 高于本程序支持的 {}", st.schema_version, SCHEMA_VERSION)); }
        st.normalize();
        Ok(st)
    }

    pub fn load(&self) -> Result<(State, bool), String> { self.load_lock().map(|(s, b, _)| (s, b)) }

    pub fn load_with_raw(&self) -> Result<(State, bool, Vec<u8>), String> {
        let _g = self.inner.lock().map_err(|_| "store 锁中毒")?;
        self.load_locked()
    }

    fn load_lock(&self) -> Result<(State, bool, Vec<u8>), String> {
        let _g = self.inner.lock().map_err(|_| "store 锁中毒")?;
        self.load_locked()
    }

    fn load_locked(&self) -> Result<(State, bool, Vec<u8>), String> {
        match fs::read(self.state_path()) {
            Ok(raw) => {
                if let Ok(st) = Self::decode_state(&raw) { return Ok((st, false, raw)); }
                if let Ok(snaps) = self.list_snapshots_locked() {
                    for s in snaps {
                        if let Ok(raw_snap) = fs::read(self.snapshot_path(&s.id)) {
                            if let Ok(st) = Self::decode_state(&raw_snap) {
                                eprintln!("警告：state.json 损坏，已用最近快照 {} 启动", s.id);
                                return Ok((st, true, raw));
                            }
                        }
                    }
                }
                Err("state.json 读取失败且没有可用快照".into())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((State::default(), false, Vec::new())),
            Err(e) => Err(format!("读取 state.json 失败：{}", e)),
        }
    }

    pub fn same_semantic(a: &[u8], b: &[u8]) -> bool {
        let sa: Result<State, _> = serde_json::from_slice(a);
        let sb: Result<State, _> = serde_json::from_slice(b);
        let (Ok(mut sa), Ok(mut sb)) = (sa, sb) else { return false; };
        sa.updated_at = chrono::DateTime::<Utc>::MIN_UTC; sb.updated_at = sa.updated_at;
        for c in &mut sa.credentials { c.last_test = None; }
        for c in &mut sb.credentials { c.last_test = None; }
        match (serde_json::to_vec(&sa), serde_json::to_vec(&sb)) { (Ok(x), Ok(y)) => x == y, _ => false }
    }

    pub fn save(&self, st: &mut State, note: &str, actor: &str, quiet: bool) -> Result<bool, String> {
        st.normalize();
        st.validate()?;
        st.updated_at = Utc::now();
        let b = serde_json::to_vec_pretty(st).map_err(|e| format!("序列化状态失败：{}", e))?;
        let mut guard = self.inner.lock().map_err(|_| "store 锁中毒")?;
        if quiet {
            write_atomic(&self.state_path(), &b, 0o600)?;
            return Ok(false);
        }
        let mut removed = Vec::new();
        let mut snap_created = false;
        match fs::read(self.state_path()) {
            Ok(old) => {
                if !Self::same_semantic(&old, &b) {
                    self.write_snapshot_locked(&old, note, actor)?;
                    snap_created = true;
                }
                removed = self.discarded_entries(&old, &guard.raw_shadow, st);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("读取旧状态失败：{}", e)),
        }
        if !removed.is_empty() {
            let detail = removed.join("、");
            eprintln!("警告：本次保存将抹掉非本次修改认识的条目：{}", detail);
            let _ = self.events.add(&Event::new(actor, "state.discard", "", &detail, "warn"));
        }
        write_atomic(&self.state_path(), &b, 0o600)?;
        guard.raw_shadow = b;
        Ok(snap_created)
    }

    fn discarded_entries(&self, disk: &[u8], shadow: &[u8], st: &State) -> Vec<String> {
        if disk.is_empty() { return Vec::new(); }
        // 仅解析少数字段，避免外部注入的非法 port 类型导致整个 host 解析失败。
        #[derive(Deserialize, Default)] struct Slim { #[serde(default)] host: String }
        #[derive(Deserialize, Default)] struct SlimCert { #[serde(default)] name: String, #[serde(default)] names: Vec<String> }
        #[derive(Deserialize, Default)] struct Wrap { #[serde(default)] sites: Vec<Slim>, #[serde(default)] certificates: Vec<SlimCert> }
        let Ok(old) = serde_json::from_slice::<Wrap>(disk) else { return Vec::new(); };
        let known: Wrap = if shadow.is_empty() { Wrap::default() } else { serde_json::from_slice(shadow).unwrap_or_default() };
        let known_hosts: HashSet<String> = known.sites.into_iter().map(|s| s.host.to_lowercase()).collect();
        let known_certs: HashSet<String> = known.certificates.into_iter().flat_map(|c| c.names.into_iter().map(|n| n.to_lowercase())).collect();
        let kept_hosts: HashSet<String> = st.sites.iter().map(|s| s.host.to_lowercase()).collect();
        let kept_certs: HashSet<String> = st.certificates.iter().flat_map(|c| c.names.iter().map(|n| n.to_lowercase())).collect();
        let mut out = Vec::new();
        for s in old.sites {
            let h = s.host.to_lowercase();
            if h.is_empty() || kept_hosts.contains(&h) || known_hosts.contains(&h) { continue; }
            out.push(format!("站点 {}", s.host));
        }
        for c in old.certificates {
            for n in c.names {
                let lc = n.to_lowercase();
                if kept_certs.contains(&lc) || known_certs.contains(&lc) { continue; }
                out.push(format!("证书 {} 的名称 {}", c.name, n));
            }
        }
        out
    }

    pub fn snapshots(&self) -> Result<Vec<Snapshot>, String> {
        let _g = self.inner.lock().map_err(|_| "store 锁中毒")?;
        self.list_snapshots_locked()
    }

    fn list_snapshots_locked(&self) -> Result<Vec<Snapshot>, String> {
        let mut out = Vec::new();
        let rd = match fs::read_dir(self.snapshots_dir()) { Ok(r) => r, Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out), Err(e) => return Err(e.to_string()) };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("meta") { continue; }
            if let Ok(b) = fs::read(&p) {
                if let Ok(s) = serde_json::from_slice::<Snapshot>(&b) { out.push(s); }
            }
        }
        out.sort_by(|a, b| b.at.cmp(&a.at));
        Ok(out)
    }

    fn snapshot_path(&self, id: &str) -> PathBuf { self.snapshots_dir().join(format!("{}.json", id)) }
    fn meta_path(&self, id: &str) -> PathBuf { self.snapshots_dir().join(format!("{}.meta", id)) }

    fn write_snapshot_locked(&self, content: &[u8], note: &str, actor: &str) -> Result<(), String> {
        let mut note_final = note.to_string();
        let mut sites = 0; let mut certs = 0;
        match Self::decode_state(content) {
            Ok(st) => { sites = st.sites.len(); certs = st.certificates.len(); }
            Err(_) => { note_final = format!("{}（旧文件解析失败）", note.trim()); note_final = note_final.trim().to_string(); }
        }
        let now = Utc::now();
        let id = format!("{}-{}", now.format("%Y%m%dT%H%M%S%.3fZ"), &sha256_hex(content)[..8]);
        let snap = Snapshot { id: id.clone(), at: now, note: note_final, actor: actor.to_string(), bytes: content.len(), sites, certs };
        write_atomic(&self.snapshot_path(&id), content, 0o600)?;
        let mb = serde_json::to_vec(&snap).map_err(|e| e.to_string())?;
        write_atomic(&self.meta_path(&id), &mb, 0o600)?;
        self.prune_locked()
    }

    fn prune_locked(&self) -> Result<(), String> {
        let snaps = self.list_snapshots_locked()?;
        if snaps.len() > MAX_SNAPSHOTS {
            for s in &snaps[MAX_SNAPSHOTS..] { let _ = fs::remove_file(self.snapshot_path(&s.id)); let _ = fs::remove_file(self.meta_path(&s.id)); }
        }
        Ok(())
    }

    pub fn restore(&self, id: &str, actor: &str) -> Result<State, String> {
        if !valid_snap_id(id) { return Err("非法快照 ID".into()); }
        let _g = self.inner.lock().map_err(|_| "store 锁中毒")?;
        let raw = fs::read(self.snapshot_path(id)).map_err(|e| format!("快照 {} 不存在或不可读：{}", id, e))?;
        let mut st = Self::decode_state(&raw).map_err(|e| format!("快照 {} 内容损坏：{}", id, e))?;
        if let Ok(cur) = fs::read(self.state_path()) { self.write_snapshot_locked(&cur, "回滚前自动快照", actor)?; }
        write_atomic(&self.state_path(), &raw, 0o600)?;
        st.normalize();
        Ok(st)
    }

    pub fn write_raw_state(&self, st: &mut State) -> Result<(), String> {
        st.normalize(); st.validate()?; st.updated_at = Utc::now();
        let b = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
        write_atomic(&self.state_path(), &b, 0o600)?;
        let mut g = self.inner.lock().map_err(|_| "store 锁中毒")?;
        g.raw_shadow = b;
        Ok(())
    }

    pub fn sha_file_hex(&self) -> String {
        fs::read(self.state_path()).map(|b| sha256_hex(&b)).unwrap_or_default()
    }
}

fn valid_snap_id(id: &str) -> bool { !id.is_empty() && !id.contains('/') && !id.contains('\\') && !id.contains("..") }

#[cfg(test)]
mod tests {
    use super::*;
    fn tmpdir() -> PathBuf {
        let p = std::env::temp_dir().join(format!("fnsite-store-test-{}-{}", std::process::id(), crate::util::next_id()));
        fs::create_dir_all(&p).unwrap(); p
    }

    #[test]
    fn snapshot_dedup_prune_and_restore() {
        let d = tmpdir(); let s = Store::new(&d).unwrap();
        let mut st = s.load().unwrap().0;
        st.settings.renew_days = 30;
        s.save(&mut st, "first", "t", false).unwrap();
        let count0 = s.snapshots().unwrap().len();
        s.save(&mut st, "same", "t", false).unwrap();
        assert_eq!(s.snapshots().unwrap().len(), count0);
        for i in 0..25 {
            st.settings.log_keep_days = 20 + (i % 10); st.settings.acme_email = format!("u{}@example.com", i);
            s.save(&mut st, &format!("change {}", i), "t", false).unwrap();
        }
        let snaps = s.snapshots().unwrap();
        assert_eq!(snaps.len(), 10);
        assert!(snaps.windows(2).all(|w| w[0].at >= w[1].at));
        // 语义差异快照保存的是变更前内容；手动回滚产生回滚前快照
        let target = snaps[snaps.len() - 1].id.clone();
        let before = fs::read(s.state_path()).unwrap();
        let restored = s.restore(&target, "t").unwrap();
        assert!(s.snapshots().unwrap().iter().any(|x| x.note == "回滚前自动快照"));
        assert_ne!(serde_json::to_vec(&restored).unwrap(), before);
        assert_eq!(fs::read(s.state_path()).unwrap(), serde_json::to_vec_pretty(&restored).unwrap());
        // 权限 0600
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(s.state_path()).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn discard_detects_external_injection() {
        let d = tmpdir(); let s = Store::new(&d).unwrap();
        let mut st = s.load().unwrap().0;
        s.save(&mut st, "init", "t", false).unwrap();
        st.settings.acme_email = "seed@example.com".into();
        s.save(&mut st, "seed snapshot", "t", false).unwrap();
        let mut val: serde_json::Value = serde_json::from_slice(&fs::read(s.state_path()).unwrap()).unwrap();
        val["sites"] = serde_json::json!([{"host":"injected.example.com","port":"oops"}]);
        fs::write(s.state_path(), serde_json::to_vec(&val).unwrap()).unwrap();
        // Load 回退快照（无快照时 default 或含初始），模拟 mutate 先 Load 再 Save
        let mut next = s.load().unwrap().0;
        next.settings.log_keep_days = 10;
        s.save(&mut next, "settings", "t", false).unwrap();
        let evs = s.events.list("state.discard", 10).unwrap();
        assert_eq!(evs.len(), 1);
        assert!(evs[0].detail.contains("injected.example.com"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn save_quiet_no_snapshot_no_shadow() {
        let d = tmpdir(); let s = Store::new(&d).unwrap();
        let mut st = s.load().unwrap().0;
        s.save(&mut st, "init", "t", false).unwrap();
        let before = s.snapshots().unwrap().len();
        st.settings.acme_email = "quiet@example.com".into();
        s.save(&mut st, "quiet", "t", true).unwrap();
        assert_eq!(s.snapshots().unwrap().len(), before);
        let _ = fs::remove_dir_all(&d);
    }
}
