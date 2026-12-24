//! Asking Linux which program is behind a connection. Everything is read from /proc; only programs of the same user
//! can be seen, and only those can reach this user's shield in the first place.

use super::App;
use parking_lot::Mutex;
use std::{collections::HashMap, fs, path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant}};

pub const BROWSERS: &[&str] = &["chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chromium-bin", "ungoogled-chromium", "brave", "brave-browser", "msedge", "microsoft-edge", "firefox", "firefox-bin", "firefox-esr", "librewolf", "librewolf-bin", "waterfox", "waterfox-bin", "floorp", "floorp-bin", "zen", "zen-bin", "icecat", "palemoon", "opera", "vivaldi", "vivaldi-bin", "thorium", "thorium-browser", "falkon", "qutebrowser", "konqueror", "epiphany", "gnome-web", "midori", "helium", "yandex_browser", "seamonkey"];

/// Linux has no counterpart to Windows' script hosts: here `curl` and `python` are everyday tools.
pub const SCRIPT_TOOLS: &[&str] = &[];

/// These run other people's programs; the program is what the user knows.
const RUNNERS: &[&str] = &["python", "java", "node", "electron", "perl", "ruby", "bash", "sh", "dash", "gjs", "gjs-console", "mono", "dotnet", "wine-preloader", "wine64-preloader"];

/// The kernel's name for the socket at the local end `127.0.0.1:port` of a connection to us. Java and others use sockets
/// of the new kind for old addresses too; those are in a table of their own.
fn socket_of(table: &str, port: u16) -> Option<&str> {
    let ends = [format!("0100007F:{port:04X}"), format!("0000000000000000FFFF00000100007F:{port:04X}")];
    table.lines().skip(1).find_map(|l| {
        let mut p = l.split_ascii_whitespace();
        let here = p.nth(1)?;
        ends.iter().any(|e| e == here).then(|| p.nth(7)).flatten().filter(|i| *i != "0")
    })
}

fn holds(pid: u32, socket: &str) -> bool {
    let Ok(d) = fs::read_dir(format!("/proc/{pid}/fd")) else { return false };
    d.flatten().any(|f| fs::read_link(f.path()).is_ok_and(|l| l.as_os_str() == socket))
}

pub fn pid_of_port(port: u16) -> Option<u32> {
    // The programs that connected lately are asked first: a page opens dozens of connections from one process.
    static LATELY: Mutex<Vec<u32>> = Mutex::new(vec![]);
    let socket = ["/proc/net/tcp", "/proc/net/tcp6"].iter().find_map(|t| Some(format!("socket:[{}]", socket_of(&fs::read_to_string(t).ok()?, port)?)))?;
    let known = LATELY.lock().clone();
    let pid = known.iter().copied().find(|p| holds(*p, &socket)).or_else(|| {
        let all = fs::read_dir("/proc").ok()?.flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()).filter(|p| !known.contains(p));
        // New programs have high numbers.
        let mut all: Vec<u32> = all.collect();
        all.sort_unstable_by(|a, b| b.cmp(a));
        all.into_iter().find(|p| holds(*p, &socket))
    })?;
    let mut l = LATELY.lock();
    l.retain(|p| *p != pid);
    l.insert(0, pid);
    l.truncate(12);
    Some(pid)
}

fn parent(pid: u32) -> Option<u32> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name comes in brackets and may hold anything, brackets included.
    s.rsplit_once(')')?.1.split_ascii_whitespace().nth(1)?.parse().ok()
}

fn exe_of(pid: u32) -> Option<String> {
    let p = fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned();
    // After an update the running program's file is gone.
    Some(p.trim_end_matches(" (deleted)").to_string())
}

/// `/snap/firefox/4793/usr/bin/x` -> `firefox` and `/usr/bin/x`: the number in the middle changes with every update.
fn snap(path: &str) -> Option<(&str, &str)> {
    let (name, rest) = path.strip_prefix("/snap/").or_else(|| path.strip_prefix("/var/lib/snapd/snap/"))?.split_once('/')?;
    let (_, rest) = rest.split_once('/')?;
    Some((name, rest))
}

/// The name of the Flatpak app a process belongs to.
fn flatpak(pid: u32) -> Option<String> {
    let t = fs::read_to_string(format!("/proc/{pid}/root/.flatpak-info")).ok()?;
    let n = t.lines().find_map(|l| l.strip_prefix("name="))?.trim();
    (!n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))).then(|| n.to_string())
}

/// For an interpreter: the file it runs.
fn script(pid: u32) -> Option<String> {
    let c = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut args = c.split(|b| *b == 0).skip(1).map(|a| String::from_utf8_lossy(a).into_owned()).filter(|a| !a.is_empty());
    let first = args.find(|a| !a.starts_with('-') || a == "-m" || a == "-jar" || a == "-c")?;
    // Commands typed on the spot have no name of their own.
    let file = match first.as_str() { "-c" => return None, "-m" | "-jar" => args.next()?, _ => first };
    Some(super::file_name(&file).chars().take(60).collect())
}

/// The program with this process id.
pub fn app_of(mut pid: u32) -> Option<App> {
    let mut path = exe_of(pid)?;
    // Browser parts living inside another program; name the program.
    for _ in 0..4 {
        if !["WebKitNetworkProcess", "WebKitWebProcess", "QtWebEngineProcess", "bwrap", "xdg-dbus-proxy"].contains(&super::file_name(&path)) { break; }
        match parent(pid).filter(|p| *p > 1).and_then(|p| Some((p, exe_of(p)?))) { Some((p, e)) => { pid = p; path = e } None => break }
    }
    let file = super::file_name(&path).to_string();
    let low = file.to_lowercase();
    let menu = menu();
    let made = |id: String, key: String, name: Option<String>| App { id: id.to_lowercase(), browser: BROWSERS.contains(&low.as_str()), name: menu.get(&key).map(|e| e.0.clone()).or(name).unwrap_or_else(|| file.clone()), path: key };
    if let Some(f) = flatpak(pid) { let last = f.rsplit('.').next().map(str::to_string); return Some(made(format!("flatpak/{f}/{file}"), f, last)); }
    if let Some((s, _)) = snap(&path) { return Some(made(format!("snap/{s}/{file}"), format!("snap/{s}"), Some(s.into()))); }
    if RUNNERS.contains(&low.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')) {
        if let Some(s) = script(pid) { return Some(App { id: format!("{path}:{s}").to_lowercase(), browser: false, name: menu.get(&s).map_or_else(|| format!("{s} ({file})"), |e| e.0.clone()), path: s }); }
    }
    let key = if menu.contains_key(&path) { path.clone() } else if menu.contains_key(&file) { file.clone() } else { path.clone() };
    Some(App { path: if key == path { path.clone() } else { key.clone() }, id: path.to_lowercase(), ..made(String::new(), key, None) })
}

// ---- the names and pictures from the programs' menu

type Menu = HashMap<String, (String, String)>;

fn home() -> PathBuf { std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default() }

/// Path or file name of a program -> (its name in the menu, its icon). Read again now and then: programs come and go.
fn menu() -> Arc<Menu> {
    static MENU: Mutex<Option<(Instant, Arc<Menu>)>> = Mutex::new(None);
    let mut m = MENU.lock();
    if let Some((t, m)) = &*m { if t.elapsed() < Duration::from_secs(600) { return m.clone(); } }
    let h = home();
    let mut all = Menu::new();
    // What comes first counts, so the user's own entries go before the system's.
    for dir in [h.join(".local/share/applications"), h.join(".local/share/flatpak/exports/share/applications"), "/var/lib/flatpak/exports/share/applications".into(), "/var/lib/snapd/desktop/applications".into(), "/usr/local/share/applications".into(), "/usr/share/applications".into()] {
        for f in fs::read_dir(dir).into_iter().flatten().flatten().map(|f| f.path()).filter(|f| f.extension().is_some_and(|e| e == "desktop")) {
            let Some((keys, name, icon)) = fs::read_to_string(&f).ok().and_then(|t| entry(&t)) else { continue };
            let stem = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            for k in keys.into_iter().chain([stem]) { all.entry(k).or_insert_with(|| (name.clone(), icon.clone())); }
        }
    }
    let all = Arc::new(all);
    *m = Some((Instant::now(), all.clone()));
    all
}

/// One entry of the menu: what it starts (every way it could show up here), its name and its icon.
fn entry(text: &str) -> Option<(Vec<String>, String, String)> {
    let part = text.split("\n[").next().unwrap_or(text);
    let get = |k: &str| part.lines().find_map(|l| l.strip_prefix(k)?.trim_start().strip_prefix('=')).map(|v| v.trim().to_string());
    let (name, exec, icon) = (get("Name")?, get("Exec")?, get("Icon").unwrap_or_default());
    if name.is_empty() { return None; }
    let mut words = exec.split_ascii_whitespace().map(|w| w.trim_matches('"'));
    let mut cmd = words.next()?;
    if cmd.ends_with("env") { cmd = words.by_ref().find(|w| !w.contains('=') && !w.starts_with('-'))?; }
    // Started through an interpreter or a wrapper: the entry's own file name has to do.
    let file = super::file_name(cmd).to_string();
    if ["flatpak", "sh", "bash", "python3", "pkexec", "sudo", "java", "x-terminal-emulator", "xdg-open", "gapplication"].contains(&file.as_str()) { return Some((vec![], name, icon)); }
    if let Some(s) = cmd.strip_prefix("/snap/bin/") { return Some((vec![format!("snap/{}", s.split('.').next()?)], name, icon)); }
    let mut keys = vec![];
    let full = if cmd.starts_with('/') { Some(PathBuf::from(cmd)) } else { ["/usr/local/bin", "/usr/bin", "/bin", "/usr/games"].iter().map(|d| Path::new(d).join(cmd)).find(|p| p.exists()) };
    if let Some(f) = full {
        // `/usr/bin/google-chrome` leads to a script next to the program itself.
        if let Ok(real) = fs::canonicalize(&f) {
            if let Some(d) = real.parent().filter(|d| !["/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin"].iter().any(|b| Path::new(b) == *d)) {
                for n in ["chrome", "brave", "msedge", "vivaldi-bin", "opera", "firefox", "firefox-esr"].map(|n| d.join(n)).into_iter().filter(|p| p.exists()) { keys.push(n.to_string_lossy().into_owned()); }
            }
            keys.push(real.to_string_lossy().into_owned());
        }
        keys.push(f.to_string_lossy().into_owned());
    }
    keys.push(file);
    Some((keys, name, icon))
}

/// The program's icon, and what kind of picture it is.
pub fn icon(path: &str) -> Option<(&'static str, Vec<u8>)> {
    let menu = menu();
    let named = menu.get(path).or_else(|| menu.get(super::file_name(path))).map(|e| e.1.clone())?;
    let file = if named.starts_with('/') { Some(PathBuf::from(named)) } else { find_icon(&named) }?;
    let kind = match file.extension()?.to_str()? { "png" => "image/png", "svg" => "image/svg+xml", _ => return None };
    if fs::metadata(&file).ok()?.len() > 400_000 { return None; }
    Some((kind, fs::read(file).ok()?))
}

fn find_icon(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') { return None; }
    let h = home();
    let roots = [h.join(".local/share/icons"), h.join(".local/share/flatpak/exports/share/icons"), "/var/lib/flatpak/exports/share/icons".into(), "/usr/local/share/icons".into(), "/usr/share/icons".into()];
    for r in roots {
        for size in ["48x48", "64x64", "96x96", "128x128", "256x256", "scalable", "512x512", "32x32"] {
            for end in ["png", "svg"] {
                let f = r.join("hicolor").join(size).join("apps").join(format!("{name}.{end}"));
                if f.exists() { return Some(f); }
            }
        }
    }
    ["png", "svg"].iter().map(|e| PathBuf::from(format!("/usr/share/pixmaps/{name}.{e}"))).find(|f| f.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kernels_table() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:BACD 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 0000000000000000 20 4 30 10 -1\n   1: 0100007F:0050 0100007F:BACD 01 00000000:00000000 00:00000000 00000000  1000        0 0 1 0000000000000000 20 4 30 10 -1\n";
        assert_eq!(socket_of(t, 0xBACD), Some("98765"));
        // A closed one belongs to nobody any more.
        assert_eq!(socket_of(t, 0x50), None);
        assert_eq!(socket_of(t, 1), None);
    }

    #[test]
    fn understands_the_menu() {
        let (keys, name, icon) = entry("[Desktop Entry]\nName=Files\nName[bn]=ফাইল\nExec=env GDK=x11 /opt/files/files --new %U\nIcon=org.files\n\n[Desktop Action x]\nName=Other\nExec=other\n").unwrap();
        assert_eq!((name.as_str(), icon.as_str()), ("Files", "org.files"));
        assert!(keys.contains(&"/opt/files/files".to_string()) && keys.contains(&"files".to_string()));
        assert_eq!(entry("[Desktop Entry]\nName=Firefox\nExec=/snap/bin/firefox %u").unwrap().0, ["snap/firefox"]);
        assert!(entry("[Desktop Entry]\nName=App\nExec=/usr/bin/flatpak run org.app").unwrap().0.is_empty());
        assert!(entry("[Desktop Entry]\nType=Link").is_none());
    }

    #[test]
    fn a_snap_keeps_its_name_over_updates() {
        assert_eq!(snap("/snap/firefox/4793/usr/lib/firefox/firefox"), Some(("firefox", "usr/lib/firefox/firefox")));
        assert_eq!(snap("/usr/bin/snap"), None);
    }
}
