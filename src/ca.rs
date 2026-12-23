//! The local certificate authority. It is made on this PC, its key never leaves it, and the key
//! file is sealed with Windows DPAPI so another Windows account cannot use a copy of it.
//! It can vouch for websites only (not for programs or mail), and not for banks and governments:
//! Windows itself then turns such a certificate down, whoever made it.

use crate::{sensitive::{ENDINGS, MONEY}, settings::write_safely};
use anyhow::{anyhow, bail, Context, Result};
use lru::LruCache;
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyIdMethod, KeyUsagePurpose, NameConstraints, PublicKeyData, SanType, SerialNumber};
use std::{fs, num::NonZeroUsize, path::Path, sync::{atomic::{AtomicU16, Ordering::Relaxed}, Arc}};
use tokio_rustls::rustls::{self, pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer}, ServerConfig};
use windows::{core::w, Win32::{Foundation::{LocalFree, HLOCAL}, Security::Cryptography::*}};

pub const CA_NAME: &str = "Dhaal Local Shield CA";
const DAY: i64 = 86_400;

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pub der: Vec<u8>,
    /// It carries the limits described above. Certificates made before 26.12.24.4 do not.
    pub limited: bool,
    leaf_key: KeyPair,
    cache: Mutex<LruCache<String, Arc<ServerConfig>>>,
    /// Where the revocation list is served; see `crl`.
    pub port: AtomicU16,
}

fn dpapi(data: &[u8], seal: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if seal { CryptProtectData(&input, w!("Dhaal CA key"), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)? }
        else { CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)? }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData as _)));
        Ok(v)
    }
}

/// The thumbprint Windows knows a certificate by.
fn thumbprint(der: &[u8]) -> Result<String> {
    let (mut out, mut len) = ([0u8; 20], 20u32);
    unsafe { CryptHashCertificate(None, CALG_SHA1, 0, der, Some(out.as_mut_ptr()), &mut len)?; }
    Ok(out.iter().map(|b| format!("{b:02x}")).collect())
}

/// The certificate that was in use before this one. Its key is gone, so nothing can be signed with it any more;
/// the file is kept only to be able to take it out of Windows.
const OLD: &str = "ca-old.cer";

impl Ca {
    fn load(dir: &Path) -> Result<Self> {
        let (der, sealed) = (fs::read(dir.join("ca.cer"))?, fs::read(dir.join("ca.key"))?);
        let key = KeyPair::try_from(dpapi(&sealed, false).context("CA key cannot be opened by this Windows account")?)?;
        let (_, c) = x509_parser::parse_x509_certificate(&der)?;
        if c.public_key().subject_public_key.data.as_ref() != key.der_bytes() { bail!("certificate and key do not belong together"); }
        if c.validity().not_after.timestamp() < crate::stats::now() as i64 + 30 * DAY { bail!("certificate has run out"); }
        let limited = c.name_constraints().ok().flatten().is_some() && c.extended_key_usage().ok().flatten().is_some();
        Self::with(der, key, limited)
    }

    fn with(der: Vec<u8>, key: KeyPair, limited: bool) -> Result<Self> {
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(der.clone()), key)?;
        Ok(Self { issuer, der, limited, leaf_key: KeyPair::generate()?, cache: Mutex::new(LruCache::new(NonZeroUsize::new(2000).unwrap())), port: AtomicU16::new(0) })
    }

    fn create(dir: &Path) -> Result<Self> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::default();
        // Two of our own with the same name would confuse Windows when one takes the place of the other.
        p.distinguished_name.push(DnType::CommonName, format!("{CA_NAME} {:04x}", rand::random::<u16>()));
        p.distinguished_name.push(DnType::OrganizationName, "Dhaal (this PC only)");
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.name_constraints = Some(NameConstraints { permitted_subtrees: vec![], excluded_subtrees: MONEY.iter().chain(ENDINGS).map(|n| GeneralSubtree::DnsName(n.to_string())).collect() });
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::days(2);
        p.not_after = now + time::Duration::days(365 * 5);
        let cert = p.self_signed(&key)?;
        fs::create_dir_all(dir)?;
        write_safely(&dir.join("ca.key"), &dpapi(&key.serialize_der(), true)?)?;
        write_safely(&dir.join("ca.cer"), cert.der())?;
        Self::with(cert.der().to_vec(), key, true)
    }

    /// A pair that cannot be used any more (damaged, run out, or sealed for another password) is replaced;
    /// Windows then asks for permission again.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        Self::load(dir).or_else(|_| { Self::retire(dir)?; Self::create(dir) })
    }

    /// Puts the present certificate aside and destroys its key.
    fn retire(dir: &Path) -> Result<()> {
        let _ = fs::remove_file(dir.join("ca.key"));
        if dir.join("ca.cer").exists() { fs::rename(dir.join("ca.cer"), dir.join(OLD))?; }
        Ok(())
    }

    /// For the installer: makes sure that the certificate on disk is one with the limits.
    pub fn load_limited(dir: &Path) -> Result<Self> {
        let c = Self::load_or_create(dir)?;
        if c.limited { return Ok(c); }
        Self::retire(dir)?;
        Self::create(dir)
    }

    /// A new certificate in place of `self`. Nothing changes unless Windows' question is answered with yes.
    pub fn renewed(dir: &Path) -> Result<Self> {
        let next = dir.join("next");
        let _ = fs::remove_dir_all(&next);
        let made = Self::create(&next).and_then(|c| c.install().map(|_| c));
        let done = made.and_then(|c| {
            if !c.is_trusted() { bail!("declined"); }
            Self::retire(dir)?;
            for f in ["ca.key", "ca.cer"] { fs::rename(next.join(f), dir.join(f))?; }
            Ok(c)
        });
        let _ = fs::remove_dir_all(&next);
        done
    }

    /// Takes the certificate from before out of Windows as well.
    pub fn remove_old(dir: &Path) -> Result<()> {
        let f = dir.join(OLD);
        let Ok(der) = fs::read(&f) else { return Ok(()) };
        take_out(&der)?;
        if !is_in_roots(&der) { fs::remove_file(f)?; }
        Ok(())
    }

    /// An empty revocation list. Windows' own TLS (curl, git, many apps) turns a certificate down when it
    /// cannot find out whether it was revoked, so every certificate says where on this PC to ask.
    pub fn crl(&self) -> Result<Vec<u8>> {
        let now = time::OffsetDateTime::now_utc();
        let p = CertificateRevocationListParams {
            this_update: now - time::Duration::days(1), next_update: now + time::Duration::days(7), crl_number: SerialNumber::from(now.unix_timestamp() as u64),
            issuing_distribution_point: None, revoked_certs: vec![], key_identifier_method: KeyIdMethod::Sha256,
        };
        Ok(p.signed_by(&self.issuer)?.der().to_vec())
    }

    fn leaf(&self, host: &str) -> Result<CertificateDer<'static>> {
        let mut p = CertificateParams::default();
        p.distinguished_name.push(DnType::CommonName, host.get(..64.min(host.len())).unwrap_or("site"));
        p.subject_alt_names = vec![match host.trim_matches(['[', ']']).parse() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(host.try_into()?),
        }];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.use_authority_key_identifier_extension = true;
        // Firefox refuses two certificates of one issuer with the same number.
        p.serial_number = Some(SerialNumber::from(rand::random::<u64>() >> 1));
        p.crl_distribution_points = vec![CrlDistributionPoint { uris: vec![format!("http://127.0.0.1:{}/dhaal.crl", self.port.load(Relaxed))] }];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::days(1);
        p.not_after = now + time::Duration::days(300);
        Ok(p.signed_by(&self.leaf_key, &self.issuer)?.der().clone())
    }

    /// TLS settings that present a certificate for `host`, signed by the local CA.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        if let Some(c) = self.cache.lock().get(host) { return Ok(c.clone()); }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![self.leaf(host)?], key)?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        self.cache.lock().put(host.into(), cfg.clone());
        Ok(cfg)
    }

    /// Is the certificate in the roots this user trusts?
    pub fn is_trusted(&self) -> bool { is_in_roots(&self.der) }

    /// Windows itself asks the user to confirm; nothing here can skip that question.
    pub fn install(&self) -> Result<()> {
        if self.is_trusted() { return Ok(()); }
        unsafe {
            let store = CertOpenSystemStoreW(None, w!("ROOT"))?;
            let r = CertAddEncodedCertificateToStore(Some(store), X509_ASN_ENCODING, &self.der, CERT_STORE_ADD_USE_EXISTING, None);
            let _ = CertCloseStore(Some(store), 0);
            r.map_err(|e| anyhow!("certificate was not added: {e}"))
        }
    }

    pub fn uninstall(&self) -> Result<()> { take_out(&self.der) }
}

/// Windows includes the whole PC's roots here.
fn is_in_roots(der: &[u8]) -> bool { find_in_store(der, |_| Ok(())).unwrap_or(false) }

/// The installer puts it there; the app itself only adds it for the current user.
fn is_trusted_for_pc(der: &[u8]) -> bool {
    unsafe {
        let flags = CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE) | CERT_STORE_READONLY_FLAG;
        CertOpenStore(CERT_STORE_PROV_SYSTEM_W, CERT_QUERY_ENCODING_TYPE(0), None, flags, Some(w!("ROOT").0 as _))
            .map_err(Into::into).and_then(|s| find_in(der, s, |_| Ok(()))).unwrap_or(false)
    }
}

fn find_in_store(der: &[u8], then: impl FnOnce(*const CERT_CONTEXT) -> Result<()>) -> Result<bool> {
    find_in(der, unsafe { CertOpenSystemStoreW(None, w!("ROOT"))? }, then)
}

fn find_in(der: &[u8], store: HCERTSTORE, then: impl FnOnce(*const CERT_CONTEXT) -> Result<()>) -> Result<bool> {
    unsafe {
        let ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der);
        if ctx.is_null() { let _ = CertCloseStore(Some(store), 0); return Ok(false); }
        let found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, Some(ctx as _), None);
        let hit = !found.is_null();
        let r = if hit { then(found) } else { Ok(()) };
        let _ = CertFreeCertificateContext(Some(ctx));
        let _ = CertCloseStore(Some(store), 0);
        r.map(|_| hit)
    }
}

/// Removes a certificate everywhere. A copy trusted for the whole PC needs an administrator, so Windows asks.
fn take_out(der: &[u8]) -> Result<()> {
    if is_trusted_for_pc(der) { crate::system::run_as_admin("certutil.exe", &format!("-delstore Root {}", thumbprint(der)?))?; }
    if !is_in_roots(der) { return Ok(()); }
    // Deleting frees the context, so it must not be freed again.
    find_in_store(der, |c| unsafe { CertDeleteCertificateFromStore(c).map_err(|e| anyhow!("certificate was not removed: {e}")) }).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf { std::env::temp_dir().join(format!("dhaal-ca-{name}-{}", std::process::id())) }

    #[test]
    fn survives_a_restart_and_signs_sites() {
        let dir = dir("restart");
        let a = Ca::load_or_create(&dir).unwrap();
        let b = Ca::load_or_create(&dir).unwrap();
        assert!(a.der == b.der && b.limited);
        // The key on disk is sealed, not a plain PKCS#8 file.
        assert!(KeyPair::try_from(fs::read(dir.join("ca.key")).unwrap()).is_err());
        let c = b.server_config("www.example.com").unwrap();
        assert!(Arc::ptr_eq(&c, &b.server_config("www.example.com").unwrap()));
        assert!(b.server_config("127.0.0.1").is_ok());
        assert!(!b.crl().unwrap().is_empty());
        assert!(!b.is_trusted() && !is_trusted_for_pc(&b.der));
        assert_eq!(thumbprint(b"abc").unwrap(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_damaged_pair_is_replaced() {
        let dir = dir("damaged");
        let a = Ca::load_or_create(&dir).unwrap();
        fs::write(dir.join("ca.key"), b"not a key").unwrap();
        let b = Ca::load_or_create(&dir).unwrap();
        assert_ne!(a.der, b.der);
        assert_eq!(fs::read(dir.join(OLD)).unwrap(), a.der);
        // A certificate that was put there by somebody else does not fit the key.
        fs::write(dir.join("ca.cer"), &a.der).unwrap();
        assert_ne!(Ca::load_or_create(&dir).unwrap().der, a.der);
        // Not in Windows, so there is nothing to ask for.
        Ca::remove_old(&dir).unwrap();
        assert!(!dir.join(OLD).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Windows' own check of certificates, with ours as the only root it knows.
    #[test]
    fn windows_turns_it_down_for_a_bank() {
        use rustls::{client::danger::ServerCertVerifier, pki_types::{ServerName, UnixTime}};
        let dir = dir("bank");
        let ca = Ca::load_or_create(&dir).unwrap();
        let v = rustls_platform_verifier::Verifier::new_with_extra_roots([CertificateDer::from(ca.der.clone())], Arc::new(rustls::crypto::aws_lc_rs::default_provider())).unwrap();
        let ok = |h: &str| v.verify_server_cert(&ca.leaf(h).unwrap(), &[], &ServerName::try_from(h.to_string()).unwrap(), &[], UnixTime::now());
        for h in ["www.example.com", "prothomalo.com", "www.youtube.com", "notbkash.com"] { ok(h).unwrap_or_else(|e| panic!("{h}: {e}")); }
        for h in ["bkash.com", "www.bkash.com", "secure.chase.com", "a.b.gov.bd", "x.bank"] { assert!(ok(h).is_err(), "{h}"); }
        fs::remove_dir_all(dir).unwrap();
    }
}
