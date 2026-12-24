//! Windows' store of trusted certificates, and its way of sealing a secret to one account.

use anyhow::{anyhow, Result};
use windows::{core::w, Win32::{Foundation::{LocalFree, HLOCAL}, Security::Cryptography::*}};

/// Seals `data` for this Windows account, or opens it again.
pub fn seal(data: &[u8], seal: bool) -> Result<Vec<u8>> {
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

/// Windows itself asks the user to confirm.
pub fn add(der: &[u8]) -> Result<()> {
    unsafe {
        let store = CertOpenSystemStoreW(None, w!("ROOT"))?;
        let r = CertAddEncodedCertificateToStore(Some(store), X509_ASN_ENCODING, der, CERT_STORE_ADD_USE_EXISTING, None);
        let _ = CertCloseStore(Some(store), 0);
        r.map_err(|e| anyhow!("certificate was not added: {e}"))
    }
}

/// Windows includes the whole PC's roots here.
pub fn contain(der: &[u8]) -> bool { find_in_store(der, |_| Ok(())).unwrap_or(false) }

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
pub fn take_out(der: &[u8]) -> Result<()> {
    if is_trusted_for_pc(der) { crate::system::run_as_admin("certutil.exe", &format!("-delstore Root {}", thumbprint(der)?))?; }
    if !contain(der) { return Ok(()); }
    // Deleting frees the context, so it must not be freed again.
    find_in_store(der, |c| unsafe { CertDeleteCertificateFromStore(c).map_err(|e| anyhow!("certificate was not removed: {e}")) }).map(|_| ())
}

#[test]
fn knows_a_certificate_by_its_thumbprint() {
    assert_eq!(thumbprint(b"abc").unwrap(), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert!(!is_trusted_for_pc(b"abc"));
}
