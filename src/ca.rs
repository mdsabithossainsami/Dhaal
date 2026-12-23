//! The local certificate authority. It is made on this PC, its key never leaves it, and the key
//! file is sealed with Windows DPAPI so another Windows account cannot use a copy of it.

use anyhow::{anyhow, Context, Result};
use lru::LruCache;
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyIdMethod, KeyUsagePurpose, SanType, SerialNumber};
use std::{fs, num::NonZeroUsize, path::Path, sync::{atomic::{AtomicU16, Ordering::Relaxed}, Arc}};
use tokio_rustls::rustls::{self, pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer}, ServerConfig};
use windows::{core::w, Win32::{Foundation::{LocalFree, HLOCAL}, Security::Cryptography::*}};

pub const CA_NAME: &str = "Dhaal Local Shield CA";

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pub der: Vec<u8>,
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

impl Ca {
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (cert_file, key_file) = (dir.join("ca.cer"), dir.join("ca.key"));
        let (der, key) = match (fs::read(&cert_file), fs::read(&key_file)) {
            (Ok(der), Ok(sealed)) => (der, KeyPair::try_from(dpapi(&sealed, false).context("CA key cannot be opened by this Windows account")?)?),
            _ => {
                let key = KeyPair::generate()?;
                let mut p = CertificateParams::default();
                p.distinguished_name.push(DnType::CommonName, CA_NAME);
                p.distinguished_name.push(DnType::OrganizationName, "Dhaal (this PC only)");
                p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
                let now = time::OffsetDateTime::now_utc();
                p.not_before = now - time::Duration::days(2);
                p.not_after = now + time::Duration::days(365 * 5);
                let cert = p.self_signed(&key)?;
                fs::create_dir_all(dir)?;
                fs::write(&key_file, dpapi(&key.serialize_der(), true)?)?;
                fs::write(&cert_file, cert.der())?;
                (cert.der().to_vec(), key)
            }
        };
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(der.clone()), key)?;
        Ok(Self { issuer, der, leaf_key: KeyPair::generate()?, cache: Mutex::new(LruCache::new(NonZeroUsize::new(2000).unwrap())), port: AtomicU16::new(0) })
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

    /// TLS settings that present a certificate for `host`, signed by the local CA.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        if let Some(c) = self.cache.lock().get(host) { return Ok(c.clone()); }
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
        let cert = p.signed_by(&self.leaf_key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        self.cache.lock().put(host.into(), cfg.clone());
        Ok(cfg)
    }

    /// Is the certificate in the roots this user trusts? Windows includes the whole PC's roots here.
    pub fn is_trusted(&self) -> bool { self.find_in_store(|_| Ok(())).unwrap_or(false) }

    /// The installer puts it there; the app itself only adds it for the current user.
    fn is_trusted_for_pc(&self) -> bool {
        unsafe {
            let flags = CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_LOCAL_MACHINE) | CERT_STORE_READONLY_FLAG;
            CertOpenStore(CERT_STORE_PROV_SYSTEM_W, CERT_QUERY_ENCODING_TYPE(0), None, flags, Some(w!("ROOT").0 as _))
                .map_err(Into::into).and_then(|s| self.find_in(s, |_| Ok(()))).unwrap_or(false)
        }
    }

    fn find_in_store(&self, then: impl FnOnce(*const CERT_CONTEXT) -> Result<()>) -> Result<bool> {
        self.find_in(unsafe { CertOpenSystemStoreW(None, w!("ROOT"))? }, then)
    }

    fn find_in(&self, store: HCERTSTORE, then: impl FnOnce(*const CERT_CONTEXT) -> Result<()>) -> Result<bool> {
        unsafe {
            let ctx = CertCreateCertificateContext(X509_ASN_ENCODING, &self.der);
            let found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, Some(ctx as _), None);
            let hit = !found.is_null();
            let r = if hit { then(found) } else { Ok(()) };
            let _ = CertFreeCertificateContext(Some(ctx));
            let _ = CertCloseStore(Some(store), 0);
            r.map(|_| hit)
        }
    }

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

    /// Removes it everywhere. A copy trusted for the whole PC needs an administrator, so Windows asks.
    pub fn uninstall(&self) -> Result<()> {
        if self.is_trusted_for_pc() {
            let sha1 = thumbprint(&self.der)?;
            crate::system::run_as_admin("certutil.exe", &format!("-delstore Root {sha1}"))?;
        }
        if !self.is_trusted() { return Ok(()); }
        // Deleting frees the context, so it must not be freed again.
        self.find_in_store(|c| unsafe { CertDeleteCertificateFromStore(c).map_err(|e| anyhow!("certificate was not removed: {e}")) }).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn survives_a_restart_and_signs_sites() {
        let dir = std::env::temp_dir().join(format!("dhaal-ca-{}", std::process::id()));
        let a = Ca::load_or_create(&dir).unwrap();
        let b = Ca::load_or_create(&dir).unwrap();
        assert_eq!(a.der, b.der);
        // The key on disk is sealed, not a plain PKCS#8 file.
        assert!(KeyPair::try_from(fs::read(dir.join("ca.key")).unwrap()).is_err());
        let c = b.server_config("www.example.com").unwrap();
        assert!(Arc::ptr_eq(&c, &b.server_config("www.example.com").unwrap()));
        assert!(b.server_config("127.0.0.1").is_ok());
        assert!(!b.crl().unwrap().is_empty());
        assert!(!b.is_trusted() && !b.is_trusted_for_pc());
        assert_eq!(thumbprint(b"abc").unwrap(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        fs::remove_dir_all(dir).unwrap();
    }
}
