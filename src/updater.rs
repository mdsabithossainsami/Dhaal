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
#[cfg(windows)]
fn setup_name() -> Option<String> { Some("Dhaal-Setup.exe".into()) }
/// The file on GitHub that this copy came from. A package says so itself; one built from source has none.
#[cfg(target_os = "linux")]
fn setup_name() -> Option<String> {
    if std::env::var_os("APPIMAGE").is_some() { return Some(format!("Dhaal-linux-{}.AppImage", std::env::consts::ARCH)); }
    let n = fs::read_to_string("/usr/lib/dhaal/package").ok()?.trim().to_string();
    (n.starts_with("Dhaal-") && !n.contains('/')).then_some(n)
}
/// Can a new version be put in place without asking anybody?
pub fn silent() -> bool { cfg!(windows) || std::env::var_os("APPIMAGE").is_some() }

/// This copy's place in the row of releases: the tag it was published under.
pub const NUMBER: &str = env!("DHAAL_NUMBER");

/// The public half of the release key; `sign` makes the other half.
const KEY: &str = include_str!("../update-key.pub");

#[derive(Default, Clone, Serialize)]
pub struct State { pub checking: bool, pub checked: u64, /** As people know it. */ pub version: Option<String>, /** As it is signed. */ #[serde(skip)] pub number: Option<String>, pub notes: String, pub ready: bool, pub error: Option<String> }

#[derive(Default)]
pub struct Updater { pub state: Mutex<State>, busy: tokio::sync::Mutex<()> }

#[derive(Deserialize)]
struct Release { tag_name: String, #[serde(default)] name: Option<String>, #[serde(default)] body: Option<String>, assets: Vec<Asset> }
#[derive(Deserialize)]
struct Asset { name: String, browser_download_url: String }

/// Three numbers, or four as 26.12.24.4 had. Dhaal 0.2.0 understands only three, so a tag on GitHub has no more.
fn numbers(v: &str) -> Option<[u32; 4]> {
    let mut p = v.trim_start_matches('v').split('.').map(|n| n.parse().ok());
    let out = [p.next()??, p.next()??, p.next()??, p.next().unwrap_or(Some(0))?];
    p.next().is_none().then_some(out)
}
pub fn newer(there: &str, here: &str) -> bool { matches!((numbers(there), numbers(here)), (Some(a), Some(b)) if a > b) }

/// The version in a release's title, "Dhaal 26.12.5". Without one, its number has to do.
fn shown(title: Option<&str>, number: &str) -> String { title.and_then(|t| t.trim().strip_prefix("Dhaal ")).filter(|v| numbers(v).is_some()).unwrap_or(number).to_string() }

/// What changed, out of the text of a release. Under the line on the release page stands which file is for whom, and who has Dhaal needs none of that.
fn changes(body: &str) -> String {
    // The table of files comes first, and then this heading. In 26.12.6 the table came last, after a line.
    let body = body.split_once("## What is new").map_or(body, |b| b.1);
    let what: Vec<&str> = body.lines().take_while(|l| l.trim_end() != "---").collect();
    what.join("\n").trim().chars().take(4000).collect()
}

/// What is signed: the number belongs to it, so an old release cannot be passed off as a new one.
pub fn statement(version: &str, file: &[u8]) -> String {
    let hash: String = digest::digest(&digest::SHA256, file).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("dhaal {} {hash}", version.trim_start_matches('v'))
}

fn verify(key: &str, version: &str, file: &[u8], sig: &str) -> Result<()> {
    let (key, sig) = (BASE64_STANDARD.decode(key.trim())?, BASE64_STANDARD.decode(sig.trim())?);
    UnparsedPublicKey::new(&ED25519, key).verify(statement(version, file).as_bytes(), &sig).map_err(|_| anyhow!("the download is not signed by Dhaal"))
}

impl Updater {
    fn file(dir: &Path) -> PathBuf { dir.join("update").join(setup_name().unwrap_or("setup".into())) }
    fn signature(file: &Path) -> PathBuf { file.with_extension("sig") }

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
        let name = setup_name();
        // A release may be for other systems only.
        let for_us = name.as_ref().is_none_or(|n| r.assets.iter().any(|a| a.name == *n));
        if !newer(&r.tag_name, here) || cfg!(target_os = "linux") && !for_us {
            let _ = fs::remove_dir_all(dir.join("update"));
            *self.state.lock() = State { checking: true, ..Default::default() };
            return Ok(());
        }
        let number = r.tag_name.trim_start_matches('v').to_string();
        {
            let mut s = self.state.lock();
            if s.ready && s.number.as_ref() == Some(&number) { return Ok(()); }
            (s.version, s.number, s.notes, s.ready) = (Some(shown(r.name.as_deref(), &number)), Some(number.clone()), changes(&r.body.unwrap_or_default()), false);
        }
        let Some(name) = name.filter(|_| fetch) else { return Ok(()) };
        let url = |n: &str| r.assets.iter().find(|a| a.name == n).map(|a| a.browser_download_url.clone()).with_context(|| format!("the release has no {n}"));
        let sig = String::from_utf8(net.get(&url(&format!("{name}.sig"))?).await?.to_vec())?;
        let setup = net.get_within(&url(&name)?, Duration::from_secs(1200)).await?;
        verify(KEY, &number, &setup, &sig)?;
        let file = Self::file(dir);
        // Nothing else may lie next to a program that is about to run.
        let _ = fs::remove_dir_all(file.parent().unwrap());
        fs::create_dir_all(file.parent().unwrap())?;
        crate::settings::write_safely(&file, &setup)?;
        crate::settings::write_safely(&Self::signature(&file), sig.as_bytes())?;
        self.state.lock().ready = true;
        Ok(())
    }

    /// Puts the new version in place and starts it; this copy has to end then.
    #[cfg(target_os = "linux")]
    pub fn install(&self, dir: &Path, show: bool) -> Result<()> {
        self.place(dir)?;
        let mut c = std::process::Command::new(crate::system::program());
        c.args(["--after", &std::process::id().to_string()]);
        if !show { c.arg("--hidden"); }
        c.stdin(std::process::Stdio::null()).spawn()?;
        Ok(())
    }

    /// Puts the new version in place. An AppImage is one file, and simply replaced.
    /// Packages belong to the system, so its own tools install them, and an administrator has to agree.
    #[cfg(target_os = "linux")]
    pub fn place(&self, dir: &Path) -> Result<()> {
        let version = { let mut s = self.state.lock(); if !std::mem::take(&mut s.ready) { bail!("no update is ready"); } s.number.clone().unwrap_or_default() };
        let file = Self::file(dir);
        let sig = fs::read_to_string(Self::signature(&file))?;
        if let Some(me) = std::env::var_os("APPIMAGE") {
            let data = fs::read(&file)?;
            verify(KEY, &version, &data, &sig)?;
            let new = PathBuf::from(&me).with_extension("new");
            fs::write(&new, &data)?;
            fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
            fs::rename(new, &me)?;
        } else {
            let r = crate::system::run_as_admin(&["install-update", &file.to_string_lossy(), &version, sig.trim()]);
            // A "no" is no reason to fetch it anew.
            if r.is_err() { self.state.lock().ready = true; }
            r?;
        }
        Ok(())
    }

    /// Starts the installer without questions. It stops this copy, replaces it and starts the new one,
    /// with its window when `show` is set.
    #[cfg(windows)]
    pub fn install(&self, dir: &Path, show: bool) -> Result<()> {
        // Whatever comes of it: a file that does not work is fetched anew instead of being tried again and again.
        let version = { let mut s = self.state.lock(); if !std::mem::take(&mut s.ready) { bail!("no update is ready"); } s.number.clone().unwrap_or_default() };
        let file = Self::file(dir);
        // The file waited on the disk; look again that it is still the one that was signed. While this handle is open
        // nobody can put another one in its place.
        use std::{io::Read, os::windows::fs::OpenOptionsExt};
        let mut held = fs::OpenOptions::new().read(true).share_mode(1 /* others may read */).open(&file)?;
        let mut setup = vec![];
        held.read_to_end(&mut setup)?;
        verify(KEY, &version, &setup, &fs::read_to_string(Self::signature(&file))?)?;
        std::process::Command::new(&file).args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", if show { "/SHOW=1" } else { "/SHOW=0" }]).spawn()?;
        Ok(())
    }
}

/// The administrator's half: looks at the file for itself, because the user's folder is no safe place, and has the system install it.
#[cfg(target_os = "linux")]
pub fn install_package(file: &Path, version: &str, sig: &str, here: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let data = fs::read(file)?;
    verify(KEY, version, &data, sig)?;
    if !newer(version, here) { bail!("{version} is not newer than {here}"); }
    let dir = PathBuf::from(format!("/run/dhaal-update-{:x}", rand::random::<u64>()));
    fs::create_dir(&dir)?;
    fs::set_permissions(&dir, PermissionsExt::from_mode(0o755))?;
    let copy = dir.join(file.file_name().context("no file")?);
    fs::write(&copy, &data)?;
    fs::set_permissions(&copy, PermissionsExt::from_mode(0o644))?;
    let end = copy.extension().and_then(|e| e.to_str()).unwrap_or("").to_string();
    let ways: &[(&str, &[&str])] = match end.as_str() {
        "deb" => &[("apt-get", &["install", "-y"]), ("dpkg", &["-i"])],
        "rpm" => &[("dnf", &["install", "-y"]), ("zypper", &["--non-interactive", "install", "--allow-unsigned-rpm"]), ("rpm", &["-U"])],
        "zst" => &[("pacman", &["-U", "--noconfirm"])],
        _ => bail!("not a package"),
    };
    let (tool, args) = ways.iter().find(|w| crate::system::has(w.0)).context("no tool to install it with")?;
    let r = std::process::Command::new(tool).args(*args).arg(&copy).env("DEBIAN_FRONTEND", "noninteractive").status();
    let _ = fs::remove_dir_all(dir);
    if r?.success() { Ok(()) } else { bail!("{tool} could not install it") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};

    #[test]
    fn versions() {
        assert!(newer("v0.10.0", "0.9.9") && newer("1.0.0", "0.99.99"));
        // Every copy out there has to see this release as a newer one.
        for here in ["0.2.0", "0.4.0", "26.12.24.4"] { assert!(newer(NUMBER, here)); }
        // Its own release is not an update, or it would install itself for ever.
        assert!(!newer(&format!("v{NUMBER}"), NUMBER) && !newer("v26.12.24", NUMBER) && NUMBER.split('.').count() == 3);
        assert_eq!((shown(Some("Dhaal 26.12.5"), "26.12.25"), shown(Some("Something else"), "26.12.25"), shown(None, "1.2.3")), ("26.12.5".into(), "26.12.25".into(), "1.2.3".into()));
        assert!(newer("v26.12.24.5", "26.12.24.4") && newer("v26.12.25", "26.12.24.9") && newer("v27.1.1", "26.12.24.4"));
        for v in ["0.2.0", "v0.1.9", "nightly", "1.2", "1.2.3.4.5", "1.2.3.x", ""] { assert!(!newer(v, "0.2.0"), "{v}"); }
    }

    #[test]
    fn only_the_changes_are_shown() {
        assert_eq!(changes("- One\r\n- Two --- and more\r\n\r\n---\r\n\r\n## Which file is for me?\r\n| a | b |"), "- One\n- Two --- and more");
        assert_eq!(changes("## Which file is for me?\n\n| a | b |\n\n## What is new\n\n- One\n\n**Fixed**\n\n- Two"), "- One\n\n**Fixed**\n\n- Two");
        assert_eq!((changes("- One\n- Two"), changes("")), ("- One\n- Two".into(), String::new()));
        assert_eq!(changes(&"ঢ".repeat(5000)).chars().count(), 4000);
    }

    #[test]
    fn a_changed_setup_is_not_started_and_not_tried_again() {
        let dir = std::env::temp_dir().join(format!("dhaal-changed-{}", std::process::id()));
        let (u, f) = (Updater::default(), Updater::file(&dir));
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, "not a setup").unwrap();
        fs::write(Updater::signature(&f), BASE64_STANDARD.encode([0; 64])).unwrap();
        *u.state.lock() = State { ready: true, number: Some("9.9.9".into()), ..Default::default() };
        #[cfg(windows)]
        {
            assert!(u.install(&dir, false).unwrap_err().to_string().contains("not signed"));
            assert!(u.install(&dir, false).unwrap_err().to_string().contains("no update"));
        }
        #[cfg(target_os = "linux")]
        assert!(install_package(&f, "9.9.9", &fs::read_to_string(Updater::signature(&f)).unwrap(), "1.0.0").unwrap_err().to_string().contains("not signed"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_signed_file_of_that_version_passes() {
        let k = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref()).unwrap();
        let key = BASE64_STANDARD.encode(k.public_key().as_ref());
        let sig = BASE64_STANDARD.encode(k.sign(statement("0.3.0", b"setup").as_bytes()).as_ref());
        verify(&key, "0.3.0", b"setup", &sig).unwrap();
        assert!(verify(&key, "0.3.0", b"setuq", &sig).is_err());
        assert!(verify(&key, "0.3.1", b"setup", &sig).is_err());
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
