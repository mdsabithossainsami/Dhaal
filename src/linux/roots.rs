//! Where Linux keeps trusted certificates. Browsers here do not look at the system's own list: every one has a small
//! database in the user's folder, which `certutil` (from Mozilla's NSS) can change without an administrator.
//! The system's list, which other programs use, is separate and needs one.

use super::system::{self, data_dir};
use anyhow::{anyhow, bail, Context, Result};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use parking_lot::Mutex;
use std::{fs, path::{Path, PathBuf}, process::{Command, Stdio}, time::SystemTime};

/// Linux has no safe on every PC to lock a key into. The file is readable for its owner only, like an SSH key.
pub fn seal(data: &[u8], _: bool) -> Result<Vec<u8>> { Ok(data.to_vec()) }

/// The certificate's own name, which is also what the databases know it by.
fn name(der: &[u8]) -> Result<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der)?;
    let n = c.subject().iter_common_name().next().and_then(|n| n.as_str().ok()).context("a certificate without a name")?;
    if !n.starts_with(crate::ca::CA_NAME) { bail!("not a certificate of Dhaal"); }
    Ok(n.to_string())
}

fn pem(der: &[u8]) -> String {
    let b = BASE64_STANDARD.encode(der);
    let lines: Vec<&str> = b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

// ---- the browsers' databases

fn below(dir: PathBuf) -> impl Iterator<Item = PathBuf> { fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()) }

/// Every certificate database of a browser in this home folder.
fn stores(home: &Path) -> Vec<PathBuf> {
    let mut all = vec![home.join(".pki/nssdb"), home.join(".local/share/pki/nssdb")];
    let mut firefoxes = vec![home.join(".mozilla/firefox"), home.join(".config/mozilla/firefox"), home.join(".librewolf"), home.join(".config/librewolf/librewolf"), home.join(".waterfox"), home.join(".floorp"), home.join(".zen"), home.join(".config/zen"), home.join(".mozilla/icecat")];
    for a in below(home.join(".var/app")) {
        all.extend([a.join(".pki/nssdb"), a.join("data/pki/nssdb")]);
        firefoxes.extend([a.join(".mozilla/firefox"), a.join("config/mozilla/firefox"), a.join(".librewolf"), a.join("config/librewolf/librewolf"), a.join(".waterfox"), a.join(".floorp"), a.join(".zen"), a.join("config/zen")]);
    }
    for a in below(home.join("snap")) {
        all.extend([a.join("current/.pki/nssdb"), a.join("common/.pki/nssdb")]);
        firefoxes.extend([a.join("common/.mozilla/firefox"), a.join("common/.config/mozilla/firefox")]);
    }
    all.extend(firefoxes.into_iter().flat_map(below));
    all.retain(|d| d.join("cert9.db").exists());
    all
}

fn certutil(db: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let mut place = std::ffi::OsString::from("sql:");
    place.push(db);
    // Without an input it would wait for a password that these databases do not have.
    let out = system::tool("certutil").args(args).arg("-d").arg(place).stdin(Stdio::null()).output().map_err(|_| anyhow!("missing-certutil"))?;
    if !out.status.success() { bail!("certutil: {}", String::from_utf8_lossy(&out.stderr).trim()); }
    Ok(out.stdout)
}

fn holds(db: &Path, name: &str, der: &[u8]) -> bool { certutil(db, &["-L", "-n", name, "-r"]).is_ok_and(|d| d == der) }

fn put_in(db: &Path, name: &str, der: &[u8]) -> Result<()> {
    let file = std::env::temp_dir().join(format!("dhaal-{}-{:x}.cer", std::process::id(), rand::random::<u64>()));
    crate::settings::write_safely(&file, der)?;
    // "C": may vouch for websites. Neither for mail nor for programs.
    let r = certutil(db, &["-A", "-n", name, "-t", "C,,", "-i", &file.to_string_lossy()]);
    let _ = fs::remove_file(file);
    r.map(|_| ())
}

fn home() -> Result<PathBuf> { std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute()).context("no home folder") }

type Seen = (Vec<u8>, Vec<(PathBuf, Option<SystemTime>)>, bool);

/// Does a browser of this user trust it? Asking the databases starts a program each time, so the answer is kept until one changes.
pub fn contain(der: &[u8]) -> bool {
    static SEEN: Mutex<Option<Seen>> = Mutex::new(None);
    let (Ok(home), Ok(name)) = (home(), name(der)) else { return false };
    let now: Vec<_> = stores(&home).into_iter().map(|d| { let t = fs::metadata(d.join("cert9.db")).and_then(|m| m.modified()).ok(); (d, t) }).collect();
    let mut seen = SEEN.lock();
    if let Some((d, s, yes)) = &*seen { if d == der && *s == now { return *yes; } }
    let yes = now.iter().any(|(d, _)| holds(d, &name, der));
    *seen = Some((der.to_vec(), now, yes));
    yes
}

/// The databases that were given a certificate, so that one the user takes out of a browser by hand stays out.
fn given() -> PathBuf { data_dir().join("certificate-places") }

/// Adds it to every browser of this user.
pub fn add(der: &[u8]) -> Result<()> {
    let (home, name) = (home()?, name(der)?);
    // Chrome and its relatives share this one, and make it only when they need it.
    let shared = home.join(".pki/nssdb");
    if !shared.join("cert9.db").exists() && !home.join(".local/share/pki/nssdb/cert9.db").exists() {
        fs::create_dir_all(&shared)?;
        certutil(&shared, &["-N", "--empty-password"])?;
    }
    let (mut done, mut last) = (vec![], None);
    for db in stores(&home) { match put_in(&db, &name, der) { Ok(()) => done.push(db), Err(e) => last = Some(e) } }
    if done.is_empty() { return Err(last.unwrap_or_else(|| anyhow!("no browser was found"))); }
    remember(&done);
    Ok(())
}

fn remember(places: &[PathBuf]) {
    let text: String = places.iter().map(|d| format!("{}\n", d.display())).collect();
    let _ = fs::create_dir_all(data_dir()).and_then(|_| fs::write(given(), text));
}

/// A browser that was installed, or a profile that was made, after the certificate was accepted gets it too.
pub fn spread(der: &[u8]) {
    let (Ok(home), Ok(name), Ok(known)) = (home(), name(der), fs::read_to_string(given())) else { return };
    let mut places: Vec<PathBuf> = known.lines().map(PathBuf::from).collect();
    let new: Vec<_> = stores(&home).into_iter().filter(|d| !places.contains(d)).collect();
    if new.is_empty() { return; }
    for db in new { if put_in(&db, &name, der).is_ok() { places.push(db); } }
    remember(&places);
}

/// Takes it out of every browser, and out of the system's list if it is there.
pub fn take_out(der: &[u8]) -> Result<()> {
    let r = take_out_of_browsers(der);
    if pc_contains(der) { system::run_as_admin(&["system-cert", "remove"])?; }
    r
}

pub fn take_out_of_browsers(der: &[u8]) -> Result<()> {
    let (home, name) = (home()?, name(der)?);
    let mut last = Ok(());
    for db in stores(&home) {
        if !holds(&db, &name, der) { continue; }
        if let Err(e) = certutil(&db, &["-D", "-n", &name]) { last = Err(e); }
    }
    if last.is_ok() { let _ = fs::remove_file(given()); }
    last
}

/// What to type to get `certutil`.
pub fn certutil_help() -> &'static str {
    let p = [("apt-get", "sudo apt install libnss3-tools"), ("dnf", "sudo dnf install nss-tools"), ("zypper", "sudo zypper install mozilla-nss-tools"), ("pacman", "sudo pacman -S nss")];
    p.iter().find(|p| system::has(p.0)).map_or("Install the program `certutil` from Mozilla's NSS.", |p| p.1)
}

/// The errors that people can do something about, in words for them.
pub fn explain(e: anyhow::Error) -> anyhow::Error {
    match e.to_string().as_str() {
        "missing-certutil" => anyhow!("a small program is needed first: {}", certutil_help()),
        "declined" => anyhow!("the administrator's password was not given, so nothing was changed"),
        "missing-pkexec" => anyhow!("this needs an administrator; please run it with sudo"),
        _ => e,
    }
}

// ---- the system's list

/// Where a certificate goes on this kind of Linux, and what has to be run afterwards.
const PLACES: &[(&str, &[&str])] = &[
    ("/usr/local/share/ca-certificates", &["update-ca-certificates"]),
    ("/etc/pki/ca-trust/source/anchors", &["update-ca-trust", "extract"]),
    ("/etc/ca-certificates/trust-source/anchors", &["update-ca-trust"]),
    ("/etc/pki/trust/anchors", &["update-ca-certificates"]),
];

fn pc_place() -> Option<(&'static Path, &'static [&'static str])> {
    PLACES.iter().find(|(d, c)| Path::new(d).is_dir() && system::has(c[0])).or_else(|| PLACES.iter().take(1).find(|(_, c)| system::has(c[0]) && Path::new("/etc/ca-certificates.conf").exists())).map(|(d, c)| (Path::new(*d), *c))
}

/// One per user of this PC.
fn pc_file(uid: u32) -> Option<PathBuf> { Some(pc_place()?.0.join(format!("dhaal-{uid}.crt"))) }

/// Do the other programs on this PC trust it?
pub fn pc_contains(der: &[u8]) -> bool { pc_file(system::uid()).and_then(|f| fs::read_to_string(f).ok()).is_some_and(|t| t == pem(der)) }

/// As administrator: for every user of this PC, when Dhaal is removed.
pub fn clear_pc() {
    let Some((dir, _)) = pc_place() else { return };
    let uids = fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|f| f.file_name().to_str()?.strip_prefix("dhaal-")?.strip_suffix(".crt")?.parse().ok());
    for uid in uids.collect::<Vec<u32>>() { let _ = as_admin(uid, None); }
}

/// Asks for an administrator.
pub fn add_for_pc(der: &[u8]) -> Result<()> {
    if pc_contains(der) { return Ok(()); }
    let file = data_dir().join("ca.cer");
    if fs::read(&file)? != der { bail!("the certificate on disk is another one"); }
    system::run_as_admin(&["system-cert", "add", &file.to_string_lossy()])
}

/// The part that runs as administrator. It takes only what Dhaal could have made: valid for websites, and not for banks.
pub fn as_admin(uid: u32, add: Option<&Path>) -> Result<()> {
    let (_, cmd) = pc_place().context("this Linux keeps its certificates in an unknown place")?;
    let file = pc_file(uid).context("no place for it")?;
    if add.is_none() && !file.exists() { return Ok(()); }
    if let Some(from) = add {
        if fs::metadata(from)?.len() > 100_000 { bail!("not a certificate"); }
        let der = fs::read(from)?;
        name(&der)?;
        let (_, c) = x509_parser::parse_x509_certificate(&der)?;
        let web_only = c.extended_key_usage()?.is_some_and(|e| e.value.server_auth && !e.value.code_signing && !e.value.email_protection && !e.value.any);
        if !web_only || c.name_constraints()?.is_none_or(|n| n.value.excluded_subtrees.as_ref().is_none_or(|e| e.len() < 100)) { bail!("this certificate can do more than Dhaal's may"); }
        fs::create_dir_all(file.parent().unwrap_or(Path::new("/")))?;
        fs::write(&file, pem(&der))?;
        // Every program has to be able to read it, whatever this user's habits are.
        fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    } else if file.exists() { fs::remove_file(&file)?; }
    let ok = Command::new(cmd[0]).args(&cmd[1..]).stdout(Stdio::null()).status()?.success();
    if ok { Ok(()) } else { bail!("{} did not work", cmd[0]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_browsers_databases() {
        let h = std::env::temp_dir().join(format!("dhaal-stores-{}", std::process::id()));
        let all = [".pki/nssdb", ".mozilla/firefox/ab.default", "snap/firefox/common/.mozilla/firefox/cd.default", ".var/app/com.brave.Browser/.pki/nssdb", ".var/app/org.mozilla.firefox/.mozilla/firefox/ef.x"];
        for d in all { fs::create_dir_all(h.join(d)).unwrap(); fs::write(h.join(d).join("cert9.db"), "").unwrap(); }
        fs::create_dir_all(h.join(".mozilla/firefox/Crash Reports")).unwrap();
        let mut found = stores(&h);
        found.sort();
        let mut want: Vec<_> = all.iter().map(|d| h.join(d)).collect();
        want.sort();
        assert_eq!(found, want);
        fs::remove_dir_all(h).unwrap();
    }

    /// With the real `certutil`, on a database of its own.
    #[test]
    fn a_browser_takes_it_and_gives_it_back() {
        if !system::has("certutil") { return; }
        let d = std::env::temp_dir().join(format!("dhaal-nss-{}", std::process::id()));
        fs::create_dir_all(d.join("db")).unwrap();
        let der = crate::ca::Ca::load_or_create(&d).unwrap().der;
        let (db, n) = (d.join("db"), name(&der).unwrap());
        certutil(&db, &["-N", "--empty-password"]).unwrap();
        assert!(!holds(&db, &n, &der));
        put_in(&db, &n, &der).unwrap();
        put_in(&db, &n, &der).unwrap();
        assert!(holds(&db, &n, &der));
        certutil(&db, &["-D", "-n", &n]).unwrap();
        assert!(!holds(&db, &n, &der));
        assert!(name(b"something else").is_err());
        fs::remove_dir_all(d).unwrap();
    }
}
