//! New versions of Dhaal, from its page on GitHub. A download is only run when it carries the
//! signature of Dhaal's own key, so a stolen GitHub account or a tampered file is not enough to
//! get a program onto anybody's PC.

use crate::net::Net;
use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::{digest, signature::{UnparsedPublicKey, ED25519}};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{fs, path::{Path, PathBuf}, time::Duration};

pub const PAGE: &str = "https://github.com/mdsabithossainsami/Dhaal";
const LATEST: &str = "https://api.github.com/repos/mdsabithossainsami/Dhaal/releases/latest";
const SETUP: &str = "Dhaal-Setup.exe";
/// The public half of the release key; `sign` makes the other half.
const KEY: &str = include_str!("../update-key.pub");

#[derive(Default, Clone, Serialize)]
pub struct State { pub checking: bool, pub checked: u64, pub version: Option<String>, pub notes: String, pub ready: bool, pub error: Option<String> }

#[derive(Default)]
pub struct Updater { pub state: Mutex<State>, busy: tokio::sync::Mutex<()> }

#[derive(Deserialize)]
struct Release { tag_name: String, #[serde(default)] body: Option<String>, assets: Vec<Asset> }
#[derive(Deserialize)]
struct Asset { name: String, browser_download_url: String }

fn numbers(v: &str) -> Option<[u32; 3]> {
    let mut p = v.trim_start_matches('v').split('.').map(|n| n.parse().ok());
    let out = [p.next()??, p.next()??, p.next()??];
    p.next().is_none().then_some(out)
}
pub fn newer(there: &str, here: &str) -> bool { matches!((numbers(there), numbers(here)), (Some(a), Some(b)) if a > b) }

/// What is signed: the version belongs to it, so an old release cannot be passed off as a new one.
pub fn statement(version: &str, file: &[u8]) -> String {
    let hash: String = digest::digest(&digest::SHA256, file).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("dhaal {} {hash}", version.trim_start_matches('v'))
}

fn verify(key: &str, version: &str, file: &[u8], sig: &str) -> Result<()> {
    let (key, sig) = (BASE64_STANDARD.decode(key.trim())?, BASE64_STANDARD.decode(sig.trim())?);
    UnparsedPublicKey::new(&ED25519, key).verify(statement(version, file).as_bytes(), &sig).map_err(|_| anyhow!("the download is not signed by Dhaal"))
}

impl Updater {
    fn file(dir: &Path) -> PathBuf { dir.join("update").join(SETUP) }

    /// Looks for a newer version than `here` and, when `fetch` is set, downloads and checks it.
    pub async fn check(&self, net: &Net, dir: &Path, here: &str, fetch: bool) -> Result<()> {
        let _one = self.busy.lock().await;
        self.state.lock().checking = true;
        let r = self.look(net, dir, here, fetch).await;
        let mut s = self.state.lock();
        s.checking = false;
        s.checked = crate::stats::now();
        s.error = r.as_ref().err().map(|e| format!("{e:#}"));
        r
    }

    async fn look(&self, net: &Net, dir: &Path, here: &str, fetch: bool) -> Result<()> {
        let answer = match net.get(LATEST).await {
            // No release has been published yet.
            Err(e) if format!("{e:#}").contains("404") => return Ok(()),
            r => r?,
        };
        let r: Release = serde_json::from_slice(&answer).context("GitHub's answer could not be read")?;
        if !newer(&r.tag_name, here) {
            let _ = fs::remove_dir_all(dir.join("update"));
            *self.state.lock() = State { checking: true, ..Default::default() };
            return Ok(());
        }
        let version = r.tag_name.trim_start_matches('v').to_string();
        {
            let mut s = self.state.lock();
            if s.ready && s.version.as_ref() == Some(&version) { return Ok(()); }
            (s.version, s.notes, s.ready) = (Some(version.clone()), r.body.unwrap_or_default().chars().take(4000).collect(), false);
        }
        if !fetch { return Ok(()); }
        let url = |n: &str| r.assets.iter().find(|a| a.name == n).map(|a| a.browser_download_url.clone()).with_context(|| format!("the release has no {n}"));
        let sig = String::from_utf8(net.get(&url(&format!("{SETUP}.sig"))?).await?.to_vec())?;
        let setup = net.get_within(&url(SETUP)?, Duration::from_secs(1200)).await?;
        verify(KEY, &version, &setup, &sig)?;
        let file = Self::file(dir);
        fs::create_dir_all(file.parent().unwrap())?;
        fs::write(&file, &setup)?;
        fs::write(file.with_extension("sig"), sig)?;
        self.state.lock().ready = true;
        Ok(())
    }

    /// Starts the installer without questions. It stops this copy, replaces it and starts the new one,
    /// with its window when `show` is set.
    pub fn install(&self, dir: &Path, show: bool) -> Result<()> {
        let version = { let s = self.state.lock(); if !s.ready { bail!("no update is ready"); } s.version.clone().unwrap_or_default() };
        let file = Self::file(dir);
        // The file waited on the disk; look again that it is still the one that was signed.
        verify(KEY, &version, &fs::read(&file)?, &fs::read_to_string(file.with_extension("sig"))?)?;
        std::process::Command::new(&file).args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", if show { "/SHOW=1" } else { "/SHOW=0" }]).spawn()?;
        self.state.lock().ready = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};

    #[test]
    fn versions() {
        assert!(newer("v0.10.0", "0.9.9") && newer("1.0.0", "0.99.99"));
        for v in ["0.2.0", "v0.1.9", "nightly", "1.2", "1.2.3.4", ""] { assert!(!newer(v, "0.2.0"), "{v}"); }
    }

    #[test]
    fn only_a_signed_file_of_that_version_passes() {
        let k = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref()).unwrap();
        let key = BASE64_STANDARD.encode(k.public_key().as_ref());
        let sig = BASE64_STANDARD.encode(k.sign(statement("0.3.0", b"setup").as_bytes()).as_ref());
        verify(&key, "0.3.0", b"setup", &sig).unwrap();
        assert!(verify(&key, "0.3.0", b"setuq", &sig).is_err());
        assert!(verify(&key, "0.4.0", b"setup", &sig).is_err());
        assert!(verify(KEY, "0.3.0", b"setup", &sig).is_err());
    }

    /// Needs the internet: `cargo test --lib fetches_the_release -- --ignored`
    #[test]
    #[ignore]
    fn fetches_the_release() {
        let dir = std::env::temp_dir().join(format!("dhaal-update-{}", std::process::id()));
        let u = Updater::default();
        tokio::runtime::Runtime::new().unwrap().block_on(async { u.check(&Net::new().unwrap(), &dir, "0.0.1", true).await }).unwrap();
        assert!(u.state.lock().ready && Updater::file(&dir).exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
