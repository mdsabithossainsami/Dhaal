//! The desktop's proxy setting, the start-up entry, and putting everything back.

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::process::CommandExt, path::{Path, PathBuf}, process::{Command, Stdio}, time::{Duration, Instant}};

pub fn uid() -> u32 { unsafe { libc::getuid() } }

fn home() -> PathBuf { std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default() }
pub fn config() -> PathBuf { std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| home().join(".config")) }

pub fn data_dir() -> PathBuf { std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| home().join(".local/share")).join("dhaal") }

/// Is this program installed?
pub fn has(tool: &str) -> bool { std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file())) || ["/usr/sbin", "/sbin"].iter().any(|d| Path::new(d).join(tool).is_file()) }

/// One of the system's own programs. An AppImage brings its own libraries, which those must not get to see.
pub fn tool(name: &str) -> Command {
    let mut c = Command::new(name);
    if std::env::var_os("APPIMAGE").is_some() { for v in ["LD_LIBRARY_PATH", "GTK_PATH", "GIO_EXTRA_MODULES", "GDK_PIXBUF_MODULE_FILE", "GSETTINGS_SCHEMA_DIR", "GTK_EXE_PREFIX", "GTK_DATA_PREFIX", "GIO_MODULE_DIR"] { c.env_remove(v); } }
    c
}

/// What a program says, or nothing if it is not there or does not work.
fn ask(name: &str, args: &[&str]) -> Option<String> {
    let o = tool(name).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// How this program was started, in a form that is still right tomorrow: an AppImage runs from a folder that goes away.
pub fn program() -> PathBuf {
    if let Some(a) = std::env::var_os("APPIMAGE") { return a.into(); }
    let me = std::env::current_exe().unwrap_or_default();
    // After an update the running file is gone, and a new one is in its place.
    me.to_str().and_then(|p| p.strip_suffix(" (deleted)")).map(PathBuf::from).unwrap_or(me)
}

/// The command line part of Dhaal, which does everything that needs an administrator.
pub fn cli() -> PathBuf {
    let me = std::env::current_exe().unwrap_or_default();
    let next = me.with_file_name("dhaal-cli");
    if std::env::var_os("APPIMAGE").is_none() { return if me.file_name().is_some_and(|n| n != "dhaal-app") { me } else if next.exists() { next } else { "/usr/bin/dhaal".into() }; }
    // Nobody but the user can look into a running AppImage, not even an administrator.
    let copy = data_dir().join("bin/dhaal-cli");
    let _ = fs::create_dir_all(copy.parent().unwrap_or(Path::new("/"))).and_then(|_| fs::copy(&next, copy.with_extension("new"))).and_then(|_| fs::rename(copy.with_extension("new"), &copy));
    copy
}

// ---- the proxy setting

/// The desktop's proxy setting as it was before Dhaal: GNOME's (which Firefox reads on every desktop) and KDE's.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyState { gnome: Option<(String, String)>, kde: Option<(String, String)> }

const GNOME: &str = "org.gnome.system.proxy";
fn gnome(key: &str) -> Option<String> { Some(ask("gsettings", &["get", GNOME, key])?.trim_matches('\'').to_string()) }
fn kde_tool(what: &str) -> Option<String> { ["6", "5"].iter().map(|v| format!("k{what}config{v}")).find(|t| has(t)) }
fn kde(key: &str) -> Option<String> { ask(&kde_tool("read")?, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key]) }

pub fn read_proxy() -> ProxyState {
    ProxyState { gnome: gnome("mode").map(|m| (m, gnome("autoconfig-url").unwrap_or_default())), kde: kde("ProxyType").map(|t| (t, kde("Proxy Config Script").unwrap_or_default())) }
}

fn write_proxy(s: &ProxyState) -> Result<()> {
    if let Some((mode, url)) = &s.gnome {
        for (k, v) in [("autoconfig-url", url), ("mode", mode)] {
            let o = tool("gsettings").args(["set", GNOME, k, &format!("'{}'", v.replace(['\'', '\\'], ""))]).stdin(Stdio::null()).output()?;
            if !o.status.success() { bail!("gsettings: {}", String::from_utf8_lossy(&o.stderr).trim()); }
        }
    }
    if let (Some((kind, url)), Some(t)) = (&s.kde, kde_tool("write")) {
        for (k, v) in [("Proxy Config Script", url), ("ProxyType", kind)] { ask(&t, &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", k, if v.is_empty() { "--delete" } else { v }]); }
        // Tell running programs, so nobody has to sign in again.
        ask("dbus-send", &["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"]);
    }
    Ok(())
}

const MARK: &str = "proxy-before.json";
fn is_ours(url: &str) -> bool { url.starts_with("http://127.0.0.1:") && url.contains("/dhaal.pac") }
fn theirs(p: &Option<(String, String)>) -> bool { p.as_ref().is_some_and(|p| !is_ours(&p.1)) }

/// For desktops without a proxy setting (XFCE, i3, Sway…): there Chrome and its relatives read this variable when the
/// user signs in. Unlike `http_proxy` it knows a way around: without Dhaal they connect directly.
fn variable() -> PathBuf { config().join("environment.d/60-dhaal.conf") }

/// Uses an auto-config script with a `DIRECT` fallback: if Dhaal is not running, the internet still works.
pub fn turn_on(dir: &Path, port: u16) -> Result<()> {
    let (cur, url) = (read_proxy(), format!("http://127.0.0.1:{port}/dhaal.pac"));
    let before = fs::read_to_string(dir.join(MARK)).ok().and_then(|t| serde_json::from_str::<ProxyState>(&t).ok()).unwrap_or_default();
    let keep = ProxyState { gnome: if theirs(&cur.gnome) { cur.gnome.clone() } else { before.gnome }, kde: if theirs(&cur.kde) { cur.kde.clone() } else { before.kde } };
    crate::settings::write_safely(&dir.join(MARK), serde_json::to_string(&keep)?.as_bytes())?;
    let _ = entry("dhaal-restore", Some("--restore"));
    let v = variable();
    let _ = fs::create_dir_all(v.parent().unwrap_or(Path::new("/"))).and_then(|_| fs::write(&v, format!("# Written by Dhaal while it is on.\nauto_proxy={url}\n")));
    let fresh = format!("{url}?{}", crate::stats::now());
    ON.lock().take();
    write_proxy(&ProxyState { gnome: cur.gnome.map(|_| ("auto".into(), fresh.clone())), kde: cur.kde.map(|_| ("2".into(), fresh)) })
}

pub fn turn_off(dir: &Path) -> Result<()> {
    let before = fs::read_to_string(dir.join(MARK)).ok().and_then(|t| serde_json::from_str::<ProxyState>(&t).ok()).unwrap_or_default();
    // Another program or the user may have changed it meanwhile; then it is no longer ours to touch.
    let cur = read_proxy();
    let back = |cur: Option<(String, String)>, old: Option<(String, String)>, none: &str| cur.filter(|c| is_ours(&c.1)).map(|_| old.filter(|o| !is_ours(&o.1)).unwrap_or((none.into(), String::new())));
    ON.lock().take();
    let _ = fs::remove_file(variable());
    write_proxy(&ProxyState { gnome: back(cur.gnome, before.gnome, "none"), kde: back(cur.kde, before.kde, "0") })?;
    let _ = fs::remove_file(dir.join(MARK));
    let _ = entry("dhaal-restore", None);
    Ok(())
}

/// Asking the desktop starts a program, and the window asks all the time.
static ON: Mutex<Option<(Instant, u16, bool)>> = Mutex::new(None);

/// Does the desktop really send traffic to the shield on `port`?
pub fn is_on(port: u16) -> bool {
    let mut on = ON.lock();
    if let Some((t, p, yes)) = *on { if p == port && t.elapsed() < Duration::from_secs(5) { return yes; } }
    let (now, to) = (read_proxy(), format!("http://127.0.0.1:{port}/dhaal.pac"));
    let yes = match (&now.gnome, &now.kde) {
        (None, None) => fs::read_to_string(variable()).is_ok_and(|t| t.contains(&to)),
        (g, k) => g.as_ref().is_none_or(|g| g.0 == "auto" && g.1.starts_with(&to)) && k.as_ref().is_none_or(|k| k.0 == "2" && k.1.starts_with(&to)),
    };
    *on = Some((Instant::now(), port, yes));
    yes
}

/// On a desktop without a proxy setting, browsers other than Firefox see the change only after the next sign-in.
pub fn wants_new_session() -> bool {
    let d = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_uppercase();
    // No desktop at all, as on a server.
    if d.is_empty() && std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() { return false; }
    let knows = ["GNOME", "UNITY", "CINNAMON", "PANTHEON", "DEEPIN", "DDE", "UKUI", "KDE", "BUDGIE"].iter().any(|k| d.contains(k));
    !knows && variable().exists() && std::env::var_os("auto_proxy").is_none()
}

// ---- starting with the desktop

pub fn set_autostart(on: bool) -> Result<()> { entry("dhaal", on.then_some("--hidden")) }

/// Has the desktop run this program with `flag` at the next sign-in, or takes that back.
fn entry(name: &str, flag: Option<&str>) -> Result<()> {
    let f = config().join("autostart").join(format!("{name}.desktop"));
    let Some(flag) = flag else { return match fs::remove_file(f) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()), _ => Ok(()) } };
    fs::create_dir_all(f.parent().unwrap_or(Path::new("/")))?;
    Ok(fs::write(f, format!("[Desktop Entry]\nType=Application\nName=Dhaal\nComment=Ad and tracker shield\nExec={} {flag}\nIcon=dhaal\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n", quoted(&program().to_string_lossy())))?)
}

/// A path as the `Exec` line of a desktop entry wants it.
fn quoted(p: &str) -> String {
    let mut o = String::from("\"");
    // Read twice: once as text of the file, once as a command.
    for c in p.chars() { match c { '"' | '`' | '$' => { o.push_str("\\\\"); o.push(c) } '\\' => o.push_str("\\\\\\\\"), '%' => o.push_str("%%"), c => o.push(c) } }
    o + "\""
}

// ---- this program and others

/// Files of this program are for its user only.
pub fn harden() { unsafe { libc::umask(0o077); } }

/// When a process was started, in the kernel's own count: together with its number that names one process for good.
fn started(pid: u32) -> Option<String> { fs::read_to_string(format!("/proc/{pid}/stat")).ok()?.rsplit_once(')')?.1.split_ascii_whitespace().nth(19).map(str::to_string) }

/// Starts the small process below, apart from this one, so that it lives on when this one is ended together with its terminal.
pub fn start_watchdog() -> Result<()> {
    // The command line, because it is small and does not depend on the window's libraries.
    let mut c = Command::new(cli());
    c.args(["--watchdog", &std::process::id().to_string()]).current_dir("/").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe { c.pre_exec(|| { libc::setsid(); Ok(()) }); }
    let mut child = c.spawn()?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// Runs as a second tiny process: if Dhaal is killed, this puts the proxy setting back.
pub fn watchdog(dir: &Path, pid: u32) {
    let me = started(pid);
    while me.is_some() && started(pid) == me { std::thread::sleep(Duration::from_secs(2)); }
    // A new version may have taken over in the meantime.
    std::thread::sleep(Duration::from_secs(3));
    if dir.join(MARK).exists() && !crate::linux::control::is_running(dir) { let _ = turn_off(dir); }
}

/// Waits until a process has ended.
pub fn wait_for(pid: u32, limit: Duration) {
    let (me, t) = (started(pid), Instant::now());
    while me.is_some() && started(pid) == me && t.elapsed() < limit { std::thread::sleep(Duration::from_millis(100)); }
}

/// After a restart that Dhaal did not see coming, the desktop may still lead to it. If nobody is going to start it again, that is put back.
pub fn restore_after_crash(dir: &Path) {
    let comes_back = crate::settings::Settings::load(dir).autostart || config().join("systemd/user/dhaal.service").exists();
    if !comes_back && !crate::linux::control::is_running(dir) { let _ = turn_off(dir); }
}

/// The icon by the clock needs a library that not every desktop brings along.
pub fn has_tray_library() -> bool {
    [c"libayatana-appindicator3.so.1", c"libappindicator3.so.1"].iter().any(|l| !unsafe { libc::dlopen(l.as_ptr(), libc::RTLD_LAZY) }.is_null())
}

/// Starts a program of the system's and forgets about it.
fn start(name: &str, args: &[&str]) -> bool {
    match tool(name).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() { Ok(mut c) => { std::thread::spawn(move || c.wait()); true } Err(_) => false }
}

pub fn open_url(url: &str) { start("xdg-open", &[url]); }

/// A plain message, for when there is no window of ours.
pub fn say(text: &str) {
    eprintln!("{text}");
    let _ = start("zenity", &["--warning", "--no-markup", "--title=Dhaal", &format!("--text={text}")]) || start("kdialog", &["--title", "Dhaal", "--sorry", text]) || start("notify-send", &["Dhaal", text]);
}

/// Set by the window: then questions go to the screen, and not to a terminal it may have been started from.
pub static WINDOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs Dhaal's own command line as administrator and waits for it. The system asks the user first.
pub fn run_as_admin(args: &[&str]) -> Result<()> {
    let me = cli();
    let me = me.to_str().context("an odd path")?;
    let window = WINDOW.load(std::sync::atomic::Ordering::Relaxed);
    let (status, said) = if uid() == 0 { (Command::new(me).args(args).status()?, vec![]) }
        else if !window && unsafe { libc::isatty(0) } == 1 && has("sudo") { (tool("sudo").arg(me).args(args).status()?, vec![]) }
        // From a script: only where sudo asks for nothing.
        else if !window && ask("sudo", &["-n", "true"]).is_some() { (tool("sudo").arg("-n").arg(me).args(args).stdin(Stdio::null()).status()?, vec![]) }
        else if has("pkexec") {
            let mut c = tool("pkexec");
            c.arg(me).args(args).stdin(Stdio::null());
            // In a window nobody sees what it writes, so that becomes the message.
            if window { let o = c.output()?; (o.status, o.stderr) } else { (c.status()?, vec![]) }
        } else { bail!("missing-pkexec") };
    let said = String::from_utf8_lossy(&said).trim().trim_start_matches("dhaal: ").to_string();
    match status.code() { Some(0) => Ok(()), Some(126 | 127) => bail!("declined"), _ if !said.is_empty() => bail!("{said}"), c => bail!("ended with code {c:?}") }
}

/// Who asked for an administrator, when this program runs as one.
pub fn asked_by() -> Option<u32> { ["PKEXEC_UID", "SUDO_UID"].iter().find_map(|v| std::env::var(v).ok()?.parse().ok()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_paths_for_the_menu() {
        assert_eq!(quoted("/opt/My Apps/Dhaal.AppImage"), "\"/opt/My Apps/Dhaal.AppImage\"");
        assert_eq!(quoted("/a/100%$x"), "\"/a/100%%\\\\$x\"");
    }

    #[test]
    fn knows_a_process_for_good() {
        assert!(started(std::process::id()).is_some_and(|s| s.parse::<u64>().is_ok()));
        assert_eq!(started(u32::MAX), None);
        assert!(has("sh") && !has("no-such-program"));
    }

    /// Changes the real setting for a moment, so it only runs when asked for, inside `dbus-run-session`:
    /// `cargo test --lib proxy_comes_back -- --ignored`
    #[test]
    #[ignore]
    fn proxy_comes_back() {
        let dir = std::env::temp_dir().join(format!("dhaal-proxy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let own = ProxyState { gnome: Some(("auto".into(), "http://my.company/proxy.pac".into())), kde: None };
        let first = read_proxy();
        assert!(first.gnome.is_some(), "no gsettings here");
        write_proxy(&own).unwrap();
        turn_on(&dir, 9).unwrap();
        // Twice: the setting from before must survive the second time.
        turn_on(&dir, 9).unwrap();
        assert!(is_on(9) && !is_on(10) && variable().exists());
        turn_off(&dir).unwrap();
        assert_eq!(read_proxy().gnome, own.gnome);
        assert!(!is_on(9) && !variable().exists() && !dir.join(MARK).exists() && !config().join("autostart/dhaal-restore.desktop").exists());
        write_proxy(&first).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
