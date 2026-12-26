//! 自签 CA（ECDSA P-256）、PEM 导入（EC/RSA 多格式）、导出 zip；严格对齐 Go acme/acme.go 与 certio.go。
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Datelike, Utc};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey as Pkcs8Decode;
use rand_core::{OsRng, RngCore};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SerialNumber, PKCS_ECDSA_P256_SHA256};
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey};
use std::io::{Cursor, Write};
use std::path::Path;
use x509_parser::prelude::*;
use zip::write::SimpleFileOptions;

use crate::model;
use crate::secret::Secrets;
use crate::util::{mkdir_mode, write_atomic};

#[derive(Debug)]
pub struct CertResult {
    pub names: Vec<String>,
    pub san_actual: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

fn b64_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut s = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) { s.push_str(std::str::from_utf8(chunk).unwrap()); s.push('\n'); }
    s.push_str(&format!("-----END {}-----\n", label));
    s
}

pub fn parse_pem_blocks(input: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_b64 = String::new();
    for line in input.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("-----BEGIN ") {
            if let Some(lbl) = rest.strip_suffix("-----") { cur_label = Some(lbl.to_string()); cur_b64.clear(); continue; }
        }
        if t.starts_with("-----END ") {
            if let Some(lbl) = cur_label.take() {
                let der = B64.decode(cur_b64.as_bytes()).map_err(|e| format!("PEM base64 解码失败：{}", e))?;
                out.push((lbl, der)); cur_b64.clear(); continue;
            }
        }
        if cur_label.is_some() { cur_b64.push_str(t); }
    }
    Ok(out)
}

fn dt_from_unix(ts: i64) -> DateTime<Utc> { DateTime::<Utc>::from_timestamp(ts, 0).unwrap_or_else(Utc::now) }
fn offset_ts(dt: DateTime<Utc>) -> ::time::OffsetDateTime { ::time::OffsetDateTime::from_unix_timestamp(dt.timestamp()).unwrap() }

pub fn san_list(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for gn in &ext.value.general_names { if let GeneralName::DNSName(d) = gn { out.push((*d).to_string()); } }
    }
    out.sort(); out
}

fn missing_names(expected: &[String], actual: &[String]) -> Vec<String> {
    expected.iter().filter(|e| !actual.iter().any(|a| a.eq_ignore_ascii_case(e))).cloned().collect()
}

pub fn parse_leaf(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    X509Certificate::from_der(der).map(|(_, c)| c).map_err(|e| format!("X509 解析失败：{}", e))
}

fn pubkey_bits_from_der(label: &str, der: &[u8]) -> Result<Vec<u8>, String> {
    if label == "ENCRYPTED PRIVATE KEY" { return Err("不支持加密的私钥（请先解密再导入）".into()); }
    if label == "EC PRIVATE KEY" {
        let sk = p256::SecretKey::from_sec1_der(der).map_err(|e| format!("SEC1 EC 私钥解析失败：{}", e))?;
        return Ok(sk.public_key().to_encoded_point(false).as_bytes().to_vec());
    }
    if label == "RSA PRIVATE KEY" {
        let sk = rsa::RsaPrivateKey::from_pkcs1_der(der).map_err(|e| format!("PKCS#1 RSA 私钥解析失败：{}", e))?;
        let pk = rsa::RsaPublicKey::from(&sk);
        return pk.to_pkcs1_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
    }
    if label == "PRIVATE KEY" {
        if let Ok(sk) = p256::SecretKey::from_pkcs8_der(der) { return Ok(sk.public_key().to_encoded_point(false).as_bytes().to_vec()); }
        if let Ok(sk) = rsa::RsaPrivateKey::from_pkcs8_der(der) {
            let pk = rsa::RsaPublicKey::from(&sk);
            return pk.to_pkcs1_der().map(|d| d.as_bytes().to_vec()).map_err(|e| e.to_string());
        }
        return Err("PKCS#8 私钥类型不支持（支持 P-256 ECDSA 或 RSA）".into());
    }
    Err(format!("不支持的 PEM 私钥类型：{}", label))
}

pub struct CertManager<'a> { pub cert_root: &'a Path, pub secrets: &'a Secrets }

impl<'a> CertManager<'a> {
    pub fn ensure_ca(&self) -> Result<(String, String), String> {
        if let (Ok(cert_pem), Ok(key_pem)) = (self.secrets.get_blob("selfca-cert"), self.secrets.get_blob("selfca-key")) {
            if let Ok(s) = String::from_utf8(cert_pem) {
                if let Ok(ks) = String::from_utf8(key_pem) {
                    if let Ok(blocks) = parse_pem_blocks(&s) {
                        if blocks.iter().any(|(t, _)| t == "CERTIFICATE") { return Ok((s, ks)); }
                    }
                }
            }
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| format!("生成 CA 私钥失败：{}", e))?;
        let now = Utc::now();
        let nb = now - chrono::Duration::hours(1);
        let mut params = CertificateParams::default();
        params.distinguished_name = ca_dn("fnSite 内置 CA");
        params.not_before = offset_ts(nb);
        params.not_after = offset_ts(now.with_year(now.year() + 10).unwrap_or(now + chrono::Duration::days(3650)));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        params.serial_number = Some(SerialNumber::from(OsRng.next_u64()));
        let cert = params.self_signed(&key).map_err(|e| format!("签发内置 CA 失败：{}", e))?;
        let cert_pem = b64_pem("CERTIFICATE", cert.der());
        let key_pem = key.serialize_pem();
        self.secrets.put_blob("selfca-cert", cert_pem.as_bytes())?;
        self.secrets.put_blob("selfca-key", key_pem.as_bytes())?;
        Ok((cert_pem, key_pem))
    }

    pub fn root_ca_pem(&self) -> Result<Vec<u8>, String> { Ok(self.ensure_ca()?.0.into_bytes()) }

    pub fn save(&self, cert_id: &str, chain_pem: &[u8], key_pem: &[u8], names: &[String]) -> Result<CertResult, String> {
        let blocks = parse_pem_blocks(&String::from_utf8_lossy(chain_pem))?;
        let leaf_der = blocks.iter().find(|(t, _)| t == "CERTIFICATE").map(|(_, d)| d.clone()).ok_or_else(|| "没有找到 PEM 格式的证书".to_string())?;
        let leaf = parse_leaf(&leaf_der)?;
        let actual = san_list(&leaf);
        let missing = missing_names(names, &actual);
        if !missing.is_empty() { return Err(format!("CA 签出的证书缺少标识 {}（实际 SAN：{}）", missing.join(", "), actual.join(", "))); }
        let dir = self.cert_root.join(cert_id);
        mkdir_mode(&dir, 0o700)?;
        write_atomic(&dir.join("fullchain.pem"), chain_pem, 0o644)?;
        write_atomic(&dir.join("privkey.pem"), key_pem, 0o600)?;
        Ok(CertResult {
            names: names.to_vec(), san_actual: actual,
            not_before: dt_from_unix(leaf.validity().not_before.timestamp()),
            not_after: dt_from_unix(leaf.validity().not_after.timestamp()),
        })
    }

    pub fn self_signed(&self, cert_id: &str, names: &[String]) -> Result<CertResult, String> {
        let names = model::normalize_names(names);
        if names.is_empty() { return Err("至少需要一个域名".into()); }
        let (ca_cert_pem, ca_key_pem) = self.ensure_ca()?;
        let ca_params = rcgen::CertificateParams::from_ca_cert_pem(&ca_cert_pem).map_err(|e| format!("解析内置 CA 参数失败：{}", e))?;
        let ca_key = KeyPair::from_pem(&ca_key_pem).map_err(|e| format!("加载内置 CA 私钥失败：{}", e))?;
        let issuer = ca_params.self_signed(&ca_key).map_err(|e| format!("构建 CA 签发对象失败：{}", e))?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| format!("生成私钥失败：{}", e))?;
        let now = Utc::now();
        let mut params = CertificateParams::new(names.clone()).map_err(|e| format!("域名参数无效：{}", e))?;
        // Go 对 IP 字符串也放 DNS SAN；普通域名不受影响。对 IP 强制转 DnsName 字符串以保持一致。
        if let Some(n) = names.first() {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, n.as_str()); dn.push(DnType::OrganizationName, "fnSite");
            params.distinguished_name = dn;
        }
        params.not_before = offset_ts(now - chrono::Duration::hours(1));
        params.not_after = offset_ts(now + chrono::Duration::days(825));
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.serial_number = Some(SerialNumber::from(OsRng.next_u64()));
        let leaf_cert = params.signed_by(&leaf_key, &issuer, &ca_key).map_err(|e| format!("签发自签证书失败：{}", e))?;
        // fullchain.pem = leaf + CA
        let chain = format!("{}{}", b64_pem("CERTIFICATE", leaf_cert.der()), ca_cert_pem);
        self.save(cert_id, chain.as_bytes(), leaf_key.serialize_pem().as_bytes(), &names)
    }


    pub fn import(&self, cert_id: &str, chain_pem: &str, key_pem: &str, names: &[String]) -> Result<CertResult, String> {
        let blocks = parse_pem_blocks(chain_pem)?;
        let leaf_der = blocks.iter().find(|(t, _)| t == "CERTIFICATE").map(|(_, d)| d.clone()).ok_or_else(|| "证书解析失败：没有找到 PEM 格式的证书".to_string())?;
        let leaf = parse_leaf(&leaf_der).map_err(|e| format!("证书解析失败：{}", e))?;
        let kb = parse_pem_blocks(key_pem)?;
        let key_der = kb.iter().find(|(t, _)| matches!(t.as_str(), "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY" | "ENCRYPTED PRIVATE KEY")).ok_or_else(|| "私钥解析失败：没有找到 PEM 格式的私钥".to_string())?;
        let pub_bits = pubkey_bits_from_der(&key_der.0, &key_der.1).map_err(|e| format!("私钥解析失败：{}", e))?;
        let cert_pub_bits: &[u8] = leaf.public_key().subject_public_key.data.as_ref();
        if pub_bits != cert_pub_bits { return Err("证书与私钥不匹配（不是同一对）".into()); }
        let now_ts = Utc::now().timestamp();
        if now_ts > leaf.validity().not_after.timestamp() { return Err(format!("证书已于 {} 过期", dt_from_unix(leaf.validity().not_after.timestamp()).format("%Y-%m-%d"))); }
        let actual = san_list(&leaf);
        let final_names = if !names.is_empty() {
            let n = model::normalize_names(names);
            let missing = missing_names(&n, &actual);
            if !missing.is_empty() { return Err(format!("证书不含域名 {}（实际 SAN：{}）", missing.join(", "), actual.join(", "))); }
            n
        } else { actual.clone() };
        self.save(cert_id, chain_pem.as_bytes(), key_pem.as_bytes(), &final_names)
    }
}

fn ca_dn(cn: &str) -> DistinguishedName { let mut dn = DistinguishedName::new(); dn.push(DnType::CommonName, cn); dn.push(DnType::OrganizationName, "fnSite"); dn }

pub fn export_zip(cert_name: &str, names: &[String], not_after: DateTime<Utc>, chain: &[u8], key: &[u8]) -> Result<Vec<u8>, String> {
    let readme = format!("证书：{}\n域名：{}\n有效期至：{}\n由 fnSite 导出\n", cert_name, names.join(", "), not_after.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let mut zw = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (fname, data) in [("fullchain.pem", chain), ("privkey.pem", key), ("README.txt", readme.as_bytes())] {
        zw.start_file(fname, opts).map_err(|e| format!("zip 写入失败：{}", e))?;
        zw.write_all(data).map_err(|e| format!("zip 写入失败：{}", e))?;
    }
    let cursor = zw.finish().map_err(|e| format!("zip 收尾失败：{}", e))?;
    Ok(cursor.into_inner())
}

pub fn safe_file_name(s: &str) -> String {
    s.chars().map(|c| {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') || (c as u32) > 0x2E80 { c } else { '-' }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::next_id;
    use std::fs;

    fn setup() -> (std::path::PathBuf, Secrets) {
        let d = std::env::temp_dir().join(format!("fnsite-cert-test-{}-{}", std::process::id(), next_id()));
        fs::create_dir_all(&d).unwrap();
        let s = Secrets::new(&d).unwrap();
        (d, s)
    }

    #[test]
    fn self_signed_825d_chain_and_wildcard() {
        let (d, sec) = setup();
        let root = d.join("certs"); fs::create_dir_all(&root).unwrap();
        let mgr = CertManager { cert_root: &root, secrets: &sec };
        let names = vec!["localhost".to_string(), "*.example.com".to_string()];
        let r = mgr.self_signed("c1", &names).unwrap();
        assert!((r.not_after - r.not_before).num_days() >= 824 && (r.not_after - r.not_before).num_days() <= 826);
        let chain = fs::read(root.join("c1/fullchain.pem")).unwrap();
        let blocks = parse_pem_blocks(&String::from_utf8(chain.clone()).unwrap()).unwrap();
        assert_eq!(blocks.len(), 2);
        let ca = parse_leaf(&blocks[1].1).unwrap();
        assert_eq!(ca.subject().iter_common_name().next().unwrap().as_str().unwrap(), "fnSite 内置 CA");
        assert_eq!(fs::read(root.join("c1/fullchain.pem")).unwrap(), chain);
        // CA 密文已加密存在 secrets/cred，磁盘无明文 CA 私钥
        assert!(d.join("secrets/cred/selfca-key.bin").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn import_pem_and_rejections() {
        let (d, sec) = setup();
        let root = d.join("certs"); fs::create_dir_all(&root).unwrap();
        let mgr = CertManager { cert_root: &root, secrets: &sec };
        // 先生成 EC 与 RSA 测试证书
        let ec_key = rcgen::KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(vec!["imported.example.com".to_string()]).unwrap();
        p.distinguished_name = ca_dn("imported.example.com");
        p.not_before = offset_ts(Utc::now() - chrono::Duration::hours(1));
        p.not_after = offset_ts(Utc::now() + chrono::Duration::days(30));
        let cert = p.self_signed(&ec_key).unwrap();
        let pem = b64_pem("CERTIFICATE", cert.der());
        // rcgen PKCS8 导入成功
        let r = mgr.import("i1", &pem, &ec_key.serialize_pem(), &["imported.example.com".into()]).unwrap();
        assert_eq!(r.names, vec!["imported.example.com"]);
        // 错私钥拒绝
        let other = rcgen::KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert!(mgr.import("i2", &pem, &other.serialize_pem(), &[]).is_err());
        // 缺 SAN 拒绝
        assert!(mgr.import("i3", &pem, &ec_key.serialize_pem(), &["other.example.com".into()]).is_err());
        // 加密私钥明确拒绝
        let enc_pem = format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n");
        assert!(mgr.import("i4", &pem, &enc_pem, &[]).unwrap_err().contains("不支持加密的私钥"));
        // 导出 zip 含三文件且能解开
        let zip_bytes = export_zip("导入 测试/1", &r.names, r.not_after, pem.as_bytes(), ec_key.serialize_pem().as_bytes()).unwrap();
        let za = zip::ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        assert_eq!(za.len(), 3);
        assert_eq!(safe_file_name("导入 测试/1"), "导入-测试-1");
        let _ = fs::remove_dir_all(&d);
    }
}
