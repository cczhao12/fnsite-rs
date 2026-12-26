//! AES-256-GCM 密钥库：与 Go internal/secret/secret.go 字节级兼容（FNS1 + nonce12 + ct，AAD 域隔离）。
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{OsRng, RngCore};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use crate::util::{set_mode, valid_secret_id, write_atomic};

const MAGIC: &[u8; 4] = b"FNS1";

pub struct Secrets { dir: PathBuf, cred_dir: PathBuf }

impl Secrets {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        let dir = data_dir.join("secrets");
        let cred_dir = dir.join("cred");
        crate::util::mkdir_mode(&dir, 0o700)?;
        crate::util::mkdir_mode(&cred_dir, 0o700)?;
        let s = Self { dir, cred_dir };
        s.ensure_master_key()?;
        Ok(s)
    }

    pub fn master_key_path(&self) -> PathBuf { self.dir.join("master.key") }

    pub fn ensure_master_key(&self) -> Result<[u8; 32], String> {
        let p = self.master_key_path();
        match fs::read(&p) {
            Ok(b) => {
                if b.len() != 32 { return Err(format!("master.key 长度异常（{}，应为 32）", b.len())); }
                set_mode(&p, 0o600)?;
                let mut k = [0u8; 32]; k.copy_from_slice(&b); Ok(k)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut k = [0u8; 32]; OsRng.fill_bytes(&mut k);
                write_atomic(&p, &k, 0o600)?; Ok(k)
            }
            Err(e) => Err(format!("读取 master.key 失败：{}", e)),
        }
    }

    pub fn encrypt_with_key(key: &[u8; 32], nonce: &[u8; 12], plain: &[u8], aad: &str) -> Result<Vec<u8>, String> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥无效：{}", e))?;
        let ct = cipher.encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad: aad.as_bytes() }).map_err(|e| format!("AES-GCM 加密失败：{}", e))?;
        let mut out = Vec::with_capacity(4 + 12 + ct.len());
        out.extend_from_slice(MAGIC); out.extend_from_slice(nonce); out.extend_from_slice(&ct); Ok(out)
    }

    pub fn decrypt_with_key(key: &[u8; 32], blob: &[u8], aad: &str) -> Result<Vec<u8>, String> {
        if blob.len() < 32 || &blob[..4] != MAGIC { return Err("密文格式不正确（缺少 FNS1 头或长度不足）".into()); }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("密钥无效：{}", e))?;
        cipher.decrypt(Nonce::from_slice(&blob[4..16]), Payload { msg: &blob[16..], aad: aad.as_bytes() })
            .map_err(|_| "解密失败：密钥不匹配、密文被篡改或 AAD 不正确".into())
    }

    fn encrypt_new(&self, plain: &[u8], aad: &str) -> Result<Vec<u8>, String> {
        let key = self.ensure_master_key()?;
        let mut nonce = [0u8; 12]; OsRng.fill_bytes(&mut nonce);
        Self::encrypt_with_key(&key, &nonce, plain, aad)
    }

    fn decrypt_blob(&self, blob: &[u8], aad: &str) -> Result<Vec<u8>, String> {
        let key = self.ensure_master_key()?;
        Self::decrypt_with_key(&key, blob, aad)
    }

    fn path_for(&self, id: &str) -> Result<PathBuf, String> {
        if !valid_secret_id(id) { return Err(format!("非法凭据/秘密 ID：{:?}", id)); }
        Ok(self.cred_dir.join(format!("{}.bin", id)))
    }

    pub fn put_credential(&self, id: &str, fields: &BTreeMap<String, String>) -> Result<(), String> {
        let p = self.path_for(id)?;
        let plain = serde_json::to_vec(fields).map_err(|e| e.to_string())?;
        write_atomic(&p, &self.encrypt_new(&plain, &format!("cred:{}", id))?, 0o600)
    }

    pub fn get_credential(&self, id: &str) -> Result<BTreeMap<String, String>, String> {
        let p = self.path_for(id)?;
        let blob = fs::read(&p).map_err(|e| format!("读取凭据 {} 失败：{}", id, e))?;
        let plain = self.decrypt_blob(&blob, &format!("cred:{}", id))?;
        serde_json::from_slice(&plain).map_err(|e| format!("凭据 JSON 解析失败：{}", e))
    }

    pub fn put_blob(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let p = self.path_for(name)?;
        write_atomic(&p, &self.encrypt_new(data, &format!("blob:{}", name))?, 0o600)
    }

    pub fn get_blob(&self, name: &str) -> Result<Vec<u8>, String> {
        let p = self.path_for(name)?;
        let blob = fs::read(&p).map_err(|e| format!("读取秘密 {} 失败：{}", name, e))?;
        self.decrypt_blob(&blob, &format!("blob:{}", name))
    }

    pub fn masked_fields(&self, id: &str) -> BTreeMap<String, String> {
        match self.get_credential(id) {
            Ok(map) => map.into_iter().map(|(k, v)| (k, mask(&v))).collect(),
            Err(_) => BTreeMap::new(),
        }
    }
}

pub fn mask(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 10 { return std::iter::repeat('•').take(chars.len()).collect(); }
    format!("{}••••••{}", chars[..6].iter().collect::<String>(), chars[chars.len() - 4..].iter().collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{hex_decode};
    fn tmpdir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fnsite-sec-test-{}-{}-{}", tag, std::process::id(), crate::util::next_id()));
        fs::create_dir_all(&p).unwrap(); p
    }

    #[test]
    fn roundtrip_and_aad_isolation() {
        let d = tmpdir("round"); let s = Secrets::new(&d).unwrap();
        let mut m = BTreeMap::new(); m.insert("api_token".to_string(), "sk_live_1234567890abcdef".to_string());
        s.put_credential("cred1", &m).unwrap();
        assert_eq!(s.get_credential("cred1").unwrap(), m);
        s.put_blob("blob1", b"secret-value").unwrap();
        assert_eq!(s.get_blob("blob1").unwrap(), b"secret-value");
        let p = d.join("secrets/cred/cred1.bin");
        let mut raw = fs::read(&p).unwrap(); raw[20] ^= 1;
        let key = s.ensure_master_key().unwrap();
        assert!(Secrets::decrypt_with_key(&key, &raw, "cred:cred1").is_err());
        assert!(s.put_blob("../evil", b"x").is_err());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(d.join("secrets/master.key")).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn go_interop_vectors() {
        let v1 = hex_decode("464e5331202122232425262728292a2ba918c70005c76e6171192cecfb3a87928f3d89eff3df52dc5fc259247eb2673957a2c777eb4647bf60df54b0396b7cea9fd95c4c26b0a7d84070eeb2185e89efda").unwrap();
        let mut k1 = [0u8; 32]; for i in 0..32 { k1[i] = i as u8; }
        let p1 = Secrets::decrypt_with_key(&k1, &v1, "cred:fixed-1").unwrap();
        assert_eq!(String::from_utf8(p1).unwrap(), r#"{"api_token":"sk_test_1234567890","secret":"abc"}"#);
        let v2 = hex_decode("464e5331aaabacadaeafb0b1b2b3b4b50f00106aa317893af6dcbbaebfcbe6ff769ae94e7af3c0cd149288b05695b576eae8da4d3f23af120cf0d9").unwrap();
        let mut k2 = [0u8; 32]; for i in 0..32 { k2[i] = 255 - i as u8; }
        let p2 = Secrets::decrypt_with_key(&k2, &v2, "blob:selfca-key").unwrap();
        assert_eq!(String::from_utf8(p2).unwrap(), "blob-secret-test-0123456789");
        let mut nonce = [0u8; 12]; for i in 0..12 { nonce[i] = (i + 0x20) as u8; }
        let re = Secrets::encrypt_with_key(&k1, &nonce, br#"{"api_token":"sk_test_1234567890","secret":"abc"}"#, "cred:fixed-1").unwrap();
        assert_eq!(re, v1);
    }

    #[test]
    fn mask_rules() {
        assert_eq!(mask("1234567890"), "••••••••••");
        assert_eq!(mask("12345678901"), "123456••••••8901");
        assert_eq!(mask(""), "");
    }
}
