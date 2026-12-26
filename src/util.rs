use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

pub fn random_hex(nbytes: usize) -> String {
    let mut b = vec![0u8; nbytes];
    OsRng.fill_bytes(&mut b);
    hex_encode(&b)
}

pub fn next_id() -> String { random_hex(6) }

pub fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &v in b {
        s.push(H[(v >> 4) as usize] as char);
        s.push(H[(v & 0xf) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 { return Err("hex 长度必须为偶数".into()); }
    fn nib(c: u8) -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("非法 hex 字符".into()),
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) { out.push((nib(bytes[i])? << 4) | nib(bytes[i + 1])?); }
    Ok(out)
}

pub fn sha256_hex(b: &[u8]) -> String { hex_encode(&Sha256::digest(b)) }

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| format!("设置权限 {} 失败：{}", path.display(), e))
}
#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> { Ok(()) }

pub fn mkdir_mode(path: &Path, mode: u32) -> Result<(), String> {
    // 对齐 Go os.MkdirAll：已存在的目录不强制 chmod（fnOS 的 TRIM_PKGVAR 顶层目录可能属 root，
    // 非 root 的 core/admin 对已存在目录 chmod 会报 EPERM，且没有必要改它的权限）
    if path.is_dir() { return Ok(()); }
    fs::create_dir_all(path).map_err(|e| format!("创建目录 {} 失败：{}", path.display(), e))?;
    let _ = set_mode(path, mode);
    Ok(())
}

pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let dir = path.parent().ok_or_else(|| "路径无父目录".to_string())?;
    fs::create_dir_all(dir).map_err(|e| format!("创建目录 {} 失败：{}", dir.display(), e))?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{}.tmp-{}-{}", base, std::process::id(), seq));
    let res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("创建临时文件失败：{}", e))?;
        f.write_all(data).map_err(|e| format!("写入临时文件失败：{}", e))?;
        f.sync_all().map_err(|e| format!("fsync 失败：{}", e))?;
        set_mode(&tmp, mode)?;
        fs::rename(&tmp, path).map_err(|e| format!("替换 {} 失败：{}", path.display(), e))?;
        Ok(())
    })();
    if res.is_err() { let _ = fs::remove_file(&tmp); } else if let Ok(f) = fs::File::open(dir) { let _ = f.sync_all(); }
    res
}

pub fn valid_secret_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

pub fn chrono_now() -> chrono::DateTime<chrono::Utc> { chrono::Utc::now() }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn id_and_hex() {
        assert!(valid_secret_id("cred_01-a"));
        assert!(!valid_secret_id("../evil"));
        assert!(!valid_secret_id(""));
        let b = vec![1u8, 254, 16];
        assert_eq!(hex_decode(&hex_encode(&b)).unwrap(), b);
    }

    #[test]
    fn mkdir_mode_preserves_existing_dir_permissions() {
        let base = std::env::temp_dir().join(format!("fnsite-mkdir-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let d = base.join("existing");
        fs::create_dir_all(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
            mkdir_mode(&d, 0o700).unwrap();
            assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o755);
            let sub = d.join("newsub");
            mkdir_mode(&sub, 0o700).unwrap();
            assert_eq!(fs::metadata(&sub).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let _ = fs::remove_dir_all(&base);
    }
}
