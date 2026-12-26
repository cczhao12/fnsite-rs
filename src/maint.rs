
//! 后台维护：证书发布到共享目录、续期与 pending 恢复、访问日志保留期清理、Webhook/Bark/Telegram 通知。
use chrono::Utc;
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::admin::AppState;
use crate::cert::safe_file_name;
use crate::eventlog::Event;
use crate::model::{Certificate, CERT_VALID, SOURCE_ACME};

pub fn share_root_from_env() -> Option<PathBuf> {
    if let Ok(v) = std::env::var("FNSITE_SHARE_DIR") { if !v.trim().is_empty() { return Some(PathBuf::from(v)); } }
    if let Ok(v) = std::env::var("TRIM_DATA_SHARE_PATHS") {
        // 对齐 Go fnos.go：strings.Split(TRIM_DATA_SHARE_PATHS, ":")[0]，不额外拼子目录
        if let Some(first) = v.split(':').next().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(first));
        }
    }
    None
}

/// 将 publish_share=true 且状态为 valid 的证书同步到共享目录子目录，并只清理带 .fnsite 标记的陈旧目录。
pub fn sync_share_to(certs_root: &Path, certs: &[Certificate], share_root: Option<&Path>) -> Result<(), String> {
    let Some(root) = share_root else { return Ok(()); };
    std::fs::create_dir_all(root).map_err(|e| format!("创建共享目录失败：{}", e))?;
    let mut want = HashSet::new();
    for c in certs.iter().filter(|c| c.publish_share && c.status == CERT_VALID && !c.names.is_empty()) {
        let first = c.names[0].clone();
        let dir_name = safe_file_name(&first);
        want.insert(dir_name.clone());
        let dir = root.join(&dir_name);
        std::fs::create_dir_all(&dir).map_err(|e| format!("创建证书共享子目录失败：{}", e))?;
        let src = certs_root.join(&c.id);
        std::fs::copy(src.join("fullchain.pem"), dir.join("fullchain.pem")).map_err(|e| format!("复制 fullchain.pem 失败：{}", e))?;
        std::fs::copy(src.join("privkey.pem"), dir.join("privkey.pem")).map_err(|e| format!("复制 privkey.pem 失败：{}", e))?;
        let _ = crate::util::set_mode(&dir.join("fullchain.pem"), 0o600);
        let _ = crate::util::set_mode(&dir.join("privkey.pem"), 0o600);
        std::fs::write(dir.join(".fnsite"), format!("{}\n", c.id)).map_err(|e| e.to_string())?;
        let _ = crate::util::set_mode(&dir.join(".fnsite"), 0o600);
    }
    if let Ok(rd) = std::fs::read_dir(root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join(".fnsite").exists() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !want.contains(&name) { let _ = std::fs::remove_dir_all(&p); }
            }
        }
    }
    Ok(())
}

pub fn sync_share(app: &AppState) {
    let Ok((st, _)) = app.store.load() else { return; };
    // 全局开关关闭时也执行 sync（want 为空），以清理带 .fnsite 标记的托管目录
    let empty = Vec::new();
    let certs: &[Certificate] = if st.settings.publish_share { st.certificates.as_slice() } else { empty.as_slice() };
    let _ = sync_share_to(&app.store.certs_dir(), certs, share_root_from_env().as_deref());
}

pub fn prune_logs(logs_dir: &Path, keep_days: i32) -> usize {
    let keep_secs = (keep_days.max(1) as u64) * 86400;
    let mut removed = 0;
    if let Ok(rd) = std::fs::read_dir(logs_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("access-") || !name.ends_with(".jsonl") { continue; }
            if let Ok(m) = entry.metadata().and_then(|m| m.modified()) {
                if SystemTime::now().duration_since(m).map(|d| d.as_secs() > keep_secs).unwrap_or(false) {
                    if std::fs::remove_file(&p_path(&entry)).is_ok() { removed += 1; }
                }
            }
        }
    }
    removed
}
fn p_path(e: &std::fs::DirEntry) -> PathBuf { e.path() }

pub async fn notify(app: &AppState, topic: &str, text: &str) {
    let (st, _) = match app.store.load() { Ok(v) => v, Err(_) => return, };
    let n = st.settings.notify;
    let http = reqwest::Client::builder().timeout(Duration::from_secs(8)).build().unwrap_or_default();
    if !n.webhook.trim().is_empty() {
        let body = json!({"topic": topic, "text": text});
        let _ = http.post(n.webhook.trim()).json(&body).send().await;
    }
    if !n.bark.trim().is_empty() {
        let base = n.bark.trim().trim_end_matches('/');
        let url = format!("{}/{}/{}", base, bark_seg(topic), bark_seg(text));
        let _ = http.get(url).send().await;
    }
    if !n.telegram.trim().is_empty() {
        if let Some((tok, chat)) = n.telegram.trim().rsplit_once(':') {
            if !tok.is_empty() && !chat.is_empty() {
                let _ = http.post(format!("https://api.telegram.org/bot{}/sendMessage", tok)).json(&json!({"chat_id": chat.trim_start_matches("chat:"), "text": format!("{}\n{}", topic, text)})).send().await;
            }
        }
    }
}

fn bark_seg(s: &str) -> String {
    crate::dns::percent_encode(s)
}

pub fn spawn_maintenance(app: Arc<AppState>) {
    tokio::spawn(async move {
        // 启动即恢复中断残留 pending + 共享目录同步 + 过期日志清理
        sync_share(&app);
        let mut need_resume = Vec::new();
        if let Ok((st, _)) = app.store.load() {
            for c in &st.certificates {
                if c.source == SOURCE_ACME && c.status == crate::model::CERT_PENDING && (Utc::now() - c.updated_at).num_seconds() > 120 {
                    need_resume.push((c.id.clone(), c.name.clone()));
                }
            }
            let removed = prune_logs(&app.store.logs_dir(), st.settings.log_keep_days);
            if removed > 0 { let _ = app.store.events.add(&Event::new("system", "logs.prune", "", &format!("清理 {} 个历史访问日志", removed), "ok")); }
        }
        for (id, name) in need_resume {
            let _ = app.store.events.add(&Event::new("system", "certificate.resume", &name, "恢复上次未完成的签发任务", "ok"));
            crate::m3::enqueue_issue(&app, &id).await;
        }

        // 首次延迟 2 分钟再跑续期；之后每 30 分钟一轮
        tokio::time::sleep(Duration::from_secs(120)).await;
        let mut tick = 0u32;
        loop {
            renew_due(&app).await;
            tick += 1;
            if tick % 12 == 1 {
                if let Ok((st, _)) = app.store.load() { let _ = prune_logs(&app.store.logs_dir(), st.settings.log_keep_days); }
            }
            tokio::time::sleep(Duration::from_secs(30 * 60)).await;
        }
    });
}

/// 自动续期判定纯函数：
/// - 失败冷却：只要带着非空 last_error 且最近 1 小时内有更新，一律不自动重试，防止刷爆 CA 失败验证限额；
/// - valid：未过期且距到期不足 renew_days 天；
/// - error：只重试 not_after 仍在未来且在 renew_days/2 窗口内的证书（新建即失败的证书 not_after<=now，不会每 30 分钟空转重试）。
pub fn should_renew_cert(c: &Certificate, now: chrono::DateTime<Utc>, renew_days: i64) -> bool {
    let days = renew_days.clamp(7, 60);
    if !c.last_error.is_empty() && (now - c.updated_at) < chrono::Duration::hours(1) { return false; }
    if c.status == CERT_VALID {
        return c.not_after > now && c.not_after < now + chrono::Duration::days(days);
    }
    if c.status == crate::model::CERT_ERROR {
        return c.not_after > now && c.not_after < now + chrono::Duration::days(days / 2);
    }
    false
}

async fn renew_due(app: &Arc<AppState>) {
    let Ok((st, _)) = app.store.load() else { return; };
    let now = Utc::now();
    let renew_days = st.settings.renew_days.clamp(7, 60) as i64;
    for c in st.certificates.iter().filter(|c| c.source == SOURCE_ACME) {
        if should_renew_cert(c, now, renew_days) {
            let days_left = ((c.not_after - now).num_seconds() as f64 / 86400.0 * 10.0).round() / 10.0;
            let _ = app.store.events.add(&Event::new("system", "certificate.renew_due", &c.name, &format!("剩余 {:.1} 天，触发续期", days_left), "ok"));
            crate::m3::enqueue_issue(app, &c.id).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;

    #[test]
    fn share_sync_and_marker_prune_safety() {
        let root = std::env::temp_dir().join(format!("fnsite-share-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let certs_root = root.join("certs"); let share = root.join("share");
        std::fs::create_dir_all(certs_root.join("c1")).unwrap();
        std::fs::write(certs_root.join("c1/fullchain.pem"), b"CHAIN").unwrap();
        std::fs::write(certs_root.join("c1/privkey.pem"), b"KEY").unwrap();
        // 预置陈旧 .fnsite 目录与无标记用户目录
        std::fs::create_dir_all(share.join("old.example.com")).unwrap();
        std::fs::write(share.join("old.example.com/.fnsite"), "old\n").unwrap();
        std::fs::create_dir_all(share.join("user-docs")).unwrap();
        std::fs::write(share.join("user-docs/a.txt"), b"keep me").unwrap();

        let now = Utc::now();
        let certs = vec![Certificate { id: "c1".into(), name: "ex".into(), source: "self".into(), names: vec!["example.com".into(), "*.example.com".into()], credential_id: String::new(), ca: String::new(), status: "valid".into(), not_before: DateTime::from(now), not_after: now + chrono::Duration::days(30), san_actual: vec![], san_ok: true, publish_share: true, last_error: String::new(), created_at: now, updated_at: now }];
        sync_share_to(&certs_root, &certs, Some(&share)).unwrap();
        assert_eq!(std::fs::read(share.join("example.com/fullchain.pem")).unwrap(), b"CHAIN");
        assert!(share.join("example.com/.fnsite").exists());
        assert!(!share.join("old.example.com").exists(), "陈旧 .fnsite 目录应被清理");
        assert!(share.join("user-docs/a.txt").exists(), "无标记用户目录绝不可删");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn renew_policy_never_spins_on_fresh_failure_and_respects_cooldown() {
        let now = Utc::now();
        let mk = |status: &str, not_after: chrono::DateTime<Utc>, last_error: &str, updated_min_ago: i64| Certificate {
            id: "c".into(), name: "t".into(), source: SOURCE_ACME.into(), names: vec!["example.com".into()], credential_id: String::new(), ca: String::new(),
            status: status.into(), not_before: now - chrono::Duration::days(60), not_after, san_actual: vec![], san_ok: false, publish_share: false,
            last_error: last_error.into(), created_at: now - chrono::Duration::days(60), updated_at: now - chrono::Duration::minutes(updated_min_ago),
        };
        // 主证书剩 74 天：不续期
        assert!(!should_renew_cert(&mk("valid", now + chrono::Duration::days(74), "", 6000), now, 30));
        // valid 剩 20 天：到窗口内续期
        assert!(should_renew_cert(&mk("valid", now + chrono::Duration::days(20), "", 6000), now, 30));
        // 新建失败证书（not_after 约等于创建时间/过去，剩 0 天）：绝不自动空重试
        assert!(!should_renew_cert(&mk("error", now - chrono::Duration::minutes(10), "ACME 订单未进入 ready 状态", 10), now, 30));
        assert!(!should_renew_cert(&mk("error", now - chrono::Duration::minutes(10), "ACME 订单未进入 ready 状态", 300), now, 30));
        // error 但名下还有 10 天后才过期的真证书：冷却未满 1h 不重试，满 1h 后允许重试
        assert!(!should_renew_cert(&mk("error", now + chrono::Duration::days(10), "boom", 20), now, 30));
        assert!(should_renew_cert(&mk("error", now + chrono::Duration::days(10), "boom", 70), now, 30));
        // valid 证书续期失败保留了 last_error 与旧证书有效期：1 小时冷却期内不连续轰炸
        assert!(!should_renew_cert(&mk("valid", now + chrono::Duration::days(10), "boom", 5), now, 30));
    }
}
