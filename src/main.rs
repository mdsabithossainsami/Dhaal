#![cfg_attr(windows, windows_subsystem = "windows")]
//! The app itself: window, tray icon and the switches behind the buttons.
//!
//!   dhaal                      normal start
//!   dhaal --hidden             start in the tray (used when the PC starts)
//!   dhaal --quit               ask the running copy to stop (used by the installer)
//!   dhaal --prepare            make this PC's certificate, so the installer can add it (exit code 0: add it, 2: not needed)
//!   dhaal --restore            after a restart without Dhaal: put Windows' proxy setting back
//!   dhaal --cleanup            put Windows' proxy setting back, remove the certificate and start-up entry
//!   dhaal --watchdog <pid>     wait for <pid>, then put the proxy setting back if that is still needed
//!   dhaal --sandbox <folder>   for tests: own data folder, and no setting of the system is touched
//!   dhaal --after <pid>        Linux: wait until <pid> has ended (used after an update)

use dhaal::{core::Core, lists::LISTS, procs::Procs, proxy, settings::{AppMode, Counting}, stats, system, updater};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::{atomic::Ordering::Relaxed, Arc}, time::Duration};
use tauri::{image::Image, menu::{Menu, MenuItem}, tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent}, AppHandle, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder};

const VERSION: &str = env!("DHAAL_VERSION");
const MAIL: &str = "mr.sabit.hosen.sami@proton.me";

struct Shell { core: Arc<Core>, sandbox: bool, error: Mutex<Option<String>> }
type Out<T = ()> = Result<T, String>;
fn text(e: impl std::fmt::Display) -> String { format!("{e:#}") }

#[cfg(target_os = "linux")]
use dhaal::{linux::{control, run, service}, roots, system::data_dir};

#[cfg(windows)]
fn data_dir() -> PathBuf { PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("Dhaal") }

impl Shell {
    /// Points the system at the shield, or puts its proxy setting back, to match the switches.
    fn apply(&self) -> Out {
        if self.sandbox { return Ok(()); }
        let on = { let s = self.core.settings.read(); s.enabled && s.onboarded };
        let port = self.core.port.load(Relaxed);
        let r = if on && port != 0 { system::turn_on(&self.core.dir, port) } else { system::turn_off(&self.core.dir) };
        *self.error.lock() = r.as_ref().err().map(text);
        r.map_err(text)
    }

    fn check_certificate(&self) -> bool {
        let t = self.sandbox || self.core.ca().is_trusted();
        self.core.trusted.store(t, Relaxed);
        t
    }

    /// Rebuilds the shield after a change to the lists, fetching any that are missing.
    fn rebuild(&self) {
        let core = self.core.clone();
        core.lists.lock().ready = false;
        tauri::async_runtime::spawn(async move { let _ = core.update_lists(false).await; });
    }
}

/// What only Linux has.
#[cfg(target_os = "linux")]
fn linux(c: &Core) -> Value {
    let dns = service::is_active();
    json!({ "dns": dns, "can": service::has_systemd(), "lan": dns && service::Config::load().lan, "at": service::home_addresses().first(), "pc": roots::pc_contains(&c.ca().der), "session": system::wants_new_session() })
}
#[cfg(windows)]
fn linux(_: &Core) -> Value { Value::Null }

// Off the window's thread: the answers partly come from other programs.
#[tauri::command(async)]
fn state(s: State<Shell>) -> Value {
    let c = &s.core;
    let trusted = s.check_certificate();
    let lists = c.lists.lock().clone();
    // A copy: what follows asks the system, and a change waiting meanwhile would hold up all traffic.
    let set = c.settings.read().clone();
    json!({
        "enabled": set.enabled, "onboarded": set.onboarded, "https": set.https, "trusted": trusted, "deep_all": set.deep_all,
        "gpc": set.gpc, "autostart": set.autostart, "lang": set.lang, "sites_off": set.sites_off, "sealed": set.sealed,
        "refused": set.refused, "custom_rules": set.custom_rules, "paused_until": c.paused_until.load(Relaxed), "now": stats::now(),
        "lists": lists, "error": *s.error.lock(),
        "untrusting": c.untrusting.lock().values().map(|a| json!({ "id": a.id, "name": a.name })).collect::<Vec<_>>(),
        // Something else (a VPN, another blocker) may have replaced the setting; then the shield sees nothing.
        "connected": s.sandbox || system::is_on(c.port.load(Relaxed)),
        "sources": LISTS.iter().map(|l| json!({ "id": l.id, "name": l.name, "category": l.category, "on": set.list_on(l), "core": l.core })).collect::<Vec<_>>(),
        "linux": linux(c), "silent": updater::silent(),
        "version": VERSION, "theme": set.theme, "auto_update": set.auto_update, "sites_history": set.sites_history, "hidden": set.hidden, "hide_adult": set.hide_adult, "wheel_repeats": set.wheel_repeats, "renew": trusted && set.https && !s.core.ca().limited, "update": *c.updater.state.lock(), "page": updater::PAGE,
    })
}

#[tauri::command]
async fn overview(s: State<'_, Shell>, since: u64, until: Option<u64>, step: u64) -> Out<Value> {
    let (st, until) = (&s.core.stats, until.unwrap_or(u64::MAX));
    let seq = st.newest();
    Ok(json!({ "seq": seq,
        "totals": st.totals(since, until).map_err(text)?, "series": st.series(since, until, step.max(3600)).map_err(text)?, "apps": st.apps(since, until).map_err(text)?,
        "hosts": st.hosts(None, since, until).map_err(text)?, "sites": st.sites(since, until).map_err(text)?, "life": st.life().map_err(text)?, "saved": st.saved(since, until).map_err(text)?, "saved_all": st.saved(0, u64::MAX).map_err(text)?, "saved_since": st.saved_since(),
    }))
}

/// Only the counts and the newest catches: light enough to ask for after every block.
#[tauri::command]
async fn pulse(s: State<'_, Shell>, since: u64, after: u64) -> Out<stats::Pulse> { s.core.stats.pulse(since, after).map_err(text) }

#[tauri::command]
async fn app_detail(s: State<'_, Shell>, id: String, since: u64) -> Out<Value> {
    let browser = Procs::is_browser(&id);
    let set = s.core.settings.read().clone();
    let row = s.core.stats.apps(since, u64::MAX).map_err(text)?.into_iter().find(|a| a.id == id);
    Ok(json!({
        "row": row, "counting": set.counting.get(&id),
        "hosts": s.core.stats.hosts(Some(&id), since, u64::MAX).map_err(text)?, "browser": browser, "mode": set.apps.get(&id),
        "default": if browser || set.deep_all { AppMode::Deep } else { AppMode::Light },
        "refused": set.refused.iter().filter_map(|r| r.split_once('|')).filter(|r| r.0 == id).map(|r| r.1).collect::<Vec<_>>(),
    }))
}

#[tauri::command]
fn live(s: State<Shell>, after: u64) -> Vec<stats::Event> { s.core.stats.live(after) }

#[tauri::command]
async fn icon(s: State<'_, Shell>, path: String) -> Out<Option<String>> { Ok(s.core.procs.icon(&path)) }

#[derive(Deserialize)]
#[serde(tag = "k", content = "v", rename_all = "snake_case")]
enum Change {
    Enabled(bool),
    Https(bool),
    DeepAll(bool),
    Gpc(bool),
    Autostart(bool),
    Lang(String),
    Theme(String),
    AutoUpdate(bool),
    SitesHistory(bool),
    Onboarded(bool),
    /// Never name this site, in the lists or on disk.
    Hide(String, bool),
    HideAdult(bool),
    /// The wheel also turns for tries that repeat without end.
    WheelRepeats(bool),
    /// Minutes; 0 ends the pause.
    Pause(u64),
    App(String, Option<AppMode>),
    /// How repeated tries of this program are counted.
    Count(String, Option<Counting>),
    Site(String, bool),
    Seal(String, bool),
    List(String, bool),
    Custom(String),
    /// Try the certificate again with the connections an app refused.
    Retry(String),
}

/// `https://www.Example.com/page` and `example.com` both name the site `example.com`.
fn site_name(s: &str) -> Out<String> {
    let s = s.trim();
    let u = url::Url::parse(&if s.contains("://") { s.to_string() } else { format!("https://{s}") }).map_err(|_| "bad-site".to_string())?;
    let h = u.host_str().unwrap_or("").trim_start_matches("www.").to_string();
    if h.contains('.') { Ok(h) } else { Err("bad-site".into()) }
}

fn put(set: &mut std::collections::BTreeSet<String>, item: String, on: bool) { if on { set.insert(item); } else { set.remove(&item); } }

#[tauri::command]
fn change(app: AppHandle, s: State<Shell>, change: Change) -> Out {
    let c = &s.core;
    let save = |f: &mut dyn FnMut(&mut dhaal::settings::Settings)| c.change(|x| f(x)).map_err(text);
    match change {
        Change::Enabled(v) => { save(&mut |x| x.enabled = v)?; c.paused_until.store(0, Relaxed); s.apply()?; }
        Change::Onboarded(v) => { save(&mut |x| x.onboarded = v)?; s.apply()?; }
        Change::Https(v) => save(&mut |x| x.https = v)?,
        Change::DeepAll(v) => save(&mut |x| x.deep_all = v)?,
        Change::Gpc(v) => save(&mut |x| x.gpc = v)?,
        Change::Autostart(v) => {
            #[cfg(windows)]
            if v && !s.sandbox { system::accept_start().map_err(text)?; }
            if !s.sandbox { system::set_autostart(v).map_err(text)?; }
            save(&mut |x| x.autostart = v)?;
        }
        Change::Lang(v) => save(&mut |x| x.lang = if v == "bn" { "bn".into() } else { "en".into() })?,
        Change::Theme(v) => save(&mut |x| x.theme = v.chars().filter(char::is_ascii_alphanumeric).take(20).collect())?,
        Change::AutoUpdate(v) => save(&mut |x| x.auto_update = v)?,
        // Switching it off also forgets the names kept so far.
        Change::SitesHistory(v) => { save(&mut |x| x.sites_history = v)?; if !v { c.stats.forget_sites().map_err(text)?; } }
        // The lists name websites by their short name, so that is what gets hidden.
        Change::Hide(h, on) => { let h = site_name(&h)?; let h = if on { stats::website(&h).to_string() } else { h }; save(&mut |x| put(&mut x.hidden, h.clone(), on))? }
        Change::HideAdult(v) => save(&mut |x| x.hide_adult = v)?,
        Change::WheelRepeats(v) => save(&mut |x| x.wheel_repeats = v)?,
        Change::Pause(min) => c.paused_until.store(if min == 0 { 0 } else { stats::now() + min.min(24 * 60) * 60 }, Relaxed),
        Change::App(id, mode) => save(&mut |x| match mode { Some(m) => { x.apps.insert(id.clone(), m); } None => { x.apps.remove(&id); } })?,
        Change::Count(id, how) => save(&mut |x| match how { Some(h) => { x.counting.insert(id.clone(), h.sane()); } None => { x.counting.remove(&id); } })?,
        Change::Site(h, off) => { let h = site_name(&h)?; save(&mut |x| put(&mut x.sites_off, h.clone(), off))? }
        Change::Seal(h, on) => { let h = site_name(&h)?; save(&mut |x| put(&mut x.sealed, h.clone(), on))? }
        Change::List(id, on) => { if dhaal::lists::by_id(&id).is_none() { return Err("no such list".into()); } save(&mut |x| { x.lists.insert(id.clone(), on); })?; s.rebuild(); }
        Change::Custom(t) => { save(&mut |x| x.custom_rules = t.clone())?; s.rebuild(); }
        Change::Retry(id) => { save(&mut |x| x.refused.retain(|r| r.split_once('|').is_none_or(|p| p.0 != id)))?; c.untrusting.lock().remove(&id); }
    }
    paint_tray(&app);
    Ok(())
}

/// What went wrong, in words the window can show.
fn why(e: anyhow::Error) -> String {
    #[cfg(target_os = "linux")]
    let e = roots::explain(e);
    if e.to_string().contains("0x800704C7") { "declined".into() } else { text(e) }
}

/// Adds the local certificate. Windows shows its own question, and "No" there means no.
#[tauri::command]
async fn trust(s: State<'_, Shell>) -> Out {
    if !s.sandbox {
        let c = s.core.clone();
        tauri::async_runtime::spawn_blocking(move || c.ca().install()).await.map_err(text)?.map_err(why)?;
    }
    if !s.check_certificate() { return Err("declined".into()); }
    s.core.untrusting.lock().clear();
    s.core.change(|x| x.https = true).map_err(text)
}

/// Swaps a certificate from an older version for one that is not valid for banks.
#[tauri::command]
async fn renew(s: State<'_, Shell>) -> Out {
    if s.sandbox { return Err("sandbox".into()); }
    let c = s.core.clone();
    let r = tauri::async_runtime::spawn_blocking(move || c.renew_ca()).await.map_err(text)?.map_err(why);
    s.check_certificate();
    r
}

#[tauri::command]
async fn untrust(s: State<'_, Shell>) -> Out {
    // First stop using it, so no page is left half-working while Windows asks.
    s.core.change(|x| x.https = false).map_err(text)?;
    if !s.sandbox {
        let c = s.core.clone();
        tauri::async_runtime::spawn_blocking(move || { let r = c.ca().uninstall(); let _ = dhaal::ca::Ca::remove_old(&c.dir); r }).await.map_err(text)?.or_else(|e| if e.to_string().contains("0x800704C7") { Ok(()) } else { Err(text(e)) })?;
        if s.check_certificate() { return Err("still-there".into()); }
    }
    Ok(())
}

#[tauri::command]
async fn update(s: State<'_, Shell>) -> Out { let c = s.core.clone(); c.update_lists(true).await.map_err(text) }

#[tauri::command]
async fn clear_history(s: State<'_, Shell>) -> Out { s.core.stats.clear().map_err(text) }

/// Forgets everything kept about one website; without a name, about all hidden ones.
#[tauri::command]
async fn forget(s: State<'_, Shell>, site: Option<String>) -> Out {
    let st = &s.core.stats;
    match site {
        Some(n) => { let one = std::collections::BTreeSet::from([site_name(&n)?]); st.forget(|h| dhaal::settings::Settings::covers(&one, h)) }
        None => { let set = s.core.settings.read(); let h = dhaal::hidden::Hidden { sites: set.hidden.clone(), adult: set.hide_adult }; drop(set); st.forget(|n| h.covers(n)) }
    }.map_err(text)
}

/// Starts the count of one app from zero.
#[tauri::command]
async fn forget_app(s: State<'_, Shell>, id: String) -> Out { s.core.stats.forget_app(&id).map_err(text) }

#[tauri::command]
fn reconnect(s: State<Shell>) -> Out { s.apply() }

/// Opens one of the app's own links in the browser. The window can only name them, not make up others.
#[tauri::command]
fn open(what: &str) {
    match what {
        "page" => system::open_url(updater::PAGE),
        "issues" => system::open_url(&format!("{}/issues", updater::PAGE)),
        "releases" => system::open_url(&format!("{}/releases", updater::PAGE)),
        "mail" => system::open_url(&format!("mailto:{MAIL}?subject=Dhaal%20{VERSION}")),
        _ => {}
    }
}

#[tauri::command]
async fn check_update(s: State<'_, Shell>) -> Out { let c = s.core.clone(); c.updater.check(&c.net, &c.dir, updater::NUMBER, true).await.map_err(text) }

#[tauri::command]
async fn install_update(s: State<'_, Shell>) -> Out {
    if s.sandbox { return Err("sandbox".into()); }
    let c = s.core.clone();
    tauri::async_runtime::spawn_blocking(move || c.updater.install(&c.dir, true)).await.map_err(text)?.map_err(why)
}

/// Linux: covers the programs that ignore the proxy (`dns`), other devices at home (`lan`), and trust in programs that are no browsers (`pc`).
#[tauri::command]
async fn cover(s: State<'_, Shell>, what: String, on: bool) -> Out {
    #[cfg(target_os = "linux")]
    if !s.sandbox {
        let c = s.core.clone();
        return tauri::async_runtime::spawn_blocking(move || match (what.as_str(), on) {
            ("dns" | "lan", _) => system::run_as_admin(&[&what, if on { "on" } else { "off" }]),
            ("pc", true) => roots::add_for_pc(&c.ca().der),
            ("pc", false) => system::run_as_admin(&["system-cert", "remove"]),
            _ => anyhow::bail!("no such thing"),
        }).await.map_err(text)?.map_err(why);
    }
    let _ = (s, what, on);
    Err("sandbox".into())
}

/// Gives the title bar the page's own colour (0xBBGGRR).
#[tauri::command]
fn caption(w: tauri::WebviewWindow, colour: u32, dark: bool) {
    #[cfg(target_os = "linux")]
    let _ = (w, colour, dark);
    #[cfg(windows)]
    {
    use windows::Win32::{Foundation::HWND, Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE}};
    if let Ok(h) = w.hwnd() {
        let (h, dark) = (HWND(h.0), dark as i32);
        unsafe {
            let _ = DwmSetWindowAttribute(h, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark as *const _ as _, 4);
            let _ = DwmSetWindowAttribute(h, DWMWA_CAPTION_COLOR, &colour as *const _ as _, 4);
        }
    }
    }
}

#[tauri::command]
fn quit(app: AppHandle) { app.exit(0); }

// ---- window and tray

/// The window exists only while it is open; in the tray the app keeps just the small proxy in memory.
fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") { let _ = w.unminimize(); let _ = w.show(); let _ = w.set_focus(); return; }
    let app = app.clone();
    // Creating a window from an event handler on this thread would deadlock on Windows.
    std::thread::spawn(move || {
        let store = app.state::<Shell>().core.dir.join("window");
        let w = WebviewWindowBuilder::new(&app, "main", WebviewUrl::App("index.html".into())).data_directory(store)
            .title("Dhaal").inner_size(1200.0, 820.0).min_inner_size(940.0, 620.0).background_color(tauri::window::Color(7, 17, 14, 255)).center()
            // The window shows Dhaal's own pages and nothing else.
            .on_navigation(|u| matches!(u.host_str(), Some("tauri.localhost")) || u.scheme() == "tauri").build();
        match w { Ok(w) => { let _ = w.set_focus(); } Err(e) => {
            eprintln!("the window did not open: {e}");
            // A click that does nothing at all would look like a broken program.
            #[cfg(windows)]
            if tauri::webview_version().is_err() {
                system::say("Dhaal is running and blocks ads and trackers. Only its window cannot open, because Microsoft's WebView2 is missing on this PC.\n\nPress OK to open Microsoft's download page. Choose \"Evergreen Bootstrapper\", install it, and open Dhaal again.");
                system::open_url("https://developer.microsoft.com/microsoft-edge/webview2/#download-section");
            }
        } }
    });
}

fn tray_look(c: &Core) -> (bool, String) {
    let bn = c.settings.read().lang == "bn";
    let on = c.active() && c.settings.read().onboarded;
    (on, match (on, bn) { (true, true) => "ঢাল: চালু", (true, false) => "Dhaal: on", (false, true) => "ঢাল: বন্ধ", (false, false) => "Dhaal: off" }.into())
}

fn paint_tray(app: &AppHandle) {
    let Some(t) = app.tray_by_id("tray") else { return };
    let (on, tip) = tray_look(&app.state::<Shell>().core);
    let _ = t.set_tooltip(Some(tip));
    let _ = t.set_icon(Image::from_bytes(if on { include_bytes!("../icons/tray-on.png") } else { include_bytes!("../icons/tray-off.png") }).ok());
    if let Ok(m) = tray_menu(app) { let _ = t.set_menu(Some(m)); }
}

fn tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let c = &app.state::<Shell>().core;
    let bn = c.settings.read().lang == "bn";
    let (open, pause, resume, off) = if bn { ("ঢাল খুলুন", "১৫ মিনিট থামান", "আবার চালু করুন", "ঢাল বন্ধ করে বের হন") } else { ("Open Dhaal", "Pause for 15 minutes", "Turn back on", "Turn off and quit") };
    let (on, ready) = (tray_look(c).0, c.settings.read().onboarded);
    Menu::with_items(app, &[
        &MenuItem::with_id(app, "open", open, true, None::<&str>)?,
        &MenuItem::with_id(app, if on { "pause" } else { "resume" }, if on { pause } else { resume }, ready, None::<&str>)?,
        &MenuItem::with_id(app, "quit", off, true, None::<&str>)?,
    ])
}

fn background(app: AppHandle, core: Arc<Core>) {
    let c = core.clone();
    tauri::async_runtime::spawn(async move {
        c.opened().await;
        loop {
            let ok = c.update_lists(false).await.is_ok() && c.lists.lock().error.is_none();
            tokio::time::sleep(Duration::from_secs(if ok { 1800 } else { 120 })).await;
        }
    });
    let (c, h) = (core.clone(), app.clone());
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(40)).await;
        let mut next = 0;
        loop {
            let auto = c.settings.read().auto_update;
            if auto && stats::now() >= next {
                let ok = c.updater.check(&c.net, &c.dir, updater::NUMBER, true).await.is_ok();
                next = stats::now() + if ok { 6 * 3600 } else { 3600 };
            }
            // Never under the user's hands: with the window open, it offers the update instead.
            if auto && updater::silent() && !h.state::<Shell>().sandbox && c.updater.state.lock().ready && h.get_webview_window("main").is_none() { let _ = c.updater.install(&c.dir, false); }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    let (c, h) = (core.clone(), app.clone());
    tauri::async_runtime::spawn(async move {
        loop {
            c.stats.news.notified().await;
            // The window asks for the numbers itself; a page full of ads rings once, not a hundred times.
            let Some(w) = h.get_webview_window("main") else { tokio::time::sleep(Duration::from_millis(100)).await; continue };
            // With nothing but repeated tries that are not to turn the wheel, once a second will do. Anything else ends the wait.
            let calm = !c.settings.read().wheel_repeats;
            for _ in 0..10 { if !calm || c.stats.fresh.load(Relaxed) { break; } tokio::time::sleep(Duration::from_millis(100)).await; }
            let quiet = !c.stats.fresh.swap(false, Relaxed) && calm;
            let _ = w.eval(format!("dispatchEvent(new CustomEvent('caught', {{ detail: {quiet} }}))"));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    tauri::async_runtime::spawn(async move {
        let (mut was, mut tidied) = (None, stats::now());
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let _ = core.stats.flush();
            if stats::now() > tidied + 86_400 { tidied = stats::now(); let _ = core.stats.tidy(); }
            let is = core.active();
            // A pause that ran out changes the icon too.
            if was.replace(is).is_some_and(|w| w != is) { paint_tray(&app); }
        }
    });
}

/// Another copy is running already. One with a window does what this start was for; one without makes way. Says whether to go on.
#[cfg(target_os = "linux")]
fn make_way(dir: &std::path::Path, quit: bool, hidden: bool) -> bool {
    let ask = |c: &str| control::ask(&control::socket(dir), &control::Order::new(c));
    let window = ask("status").is_ok_and(|v| v["window"] == true);
    if window && !quit { if !hidden { let _ = ask("show"); } return false; }
    let _ = ask("quit");
    for _ in 0..100 { if !control::is_running(dir) { break; } std::thread::sleep(Duration::from_millis(100)); }
    !quit
}

/// WebKit's fast way of drawing leaves the window empty with NVIDIA's driver and in many virtual machines.
#[cfg(target_os = "linux")]
fn prepare_screen() {
    let slow = std::path::Path::new("/sys/module/nvidia").exists() || std::fs::read_to_string("/proc/cpuinfo").is_ok_and(|t| t.contains(" hypervisor"));
    if slow && std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() { std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1"); }
}

fn main() {
    system::harden();
    #[cfg(target_os = "linux")]
    system::WINDOW.store(true, Relaxed);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let after = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
    if let Some(pid) = after("--watchdog").and_then(|p| p.parse().ok()) { return system::watchdog(&data_dir(), pid); }
    if args.iter().any(|a| a == "--restore") {
        let dir = data_dir();
        // With start-up on, the shield itself is about to come back.
        #[cfg(windows)]
        if !dhaal::settings::Settings::load(&dir).autostart { let _ = system::turn_off(&dir); }
        #[cfg(target_os = "linux")]
        system::restore_after_crash(&dir);
        return;
    }
    if args.iter().any(|a| a == "--prepare") {
        let dir = after("--sandbox").map_or_else(data_dir, PathBuf::from);
        let set = dhaal::settings::Settings::load(&dir);
        // Someone who already set the app up and left HTTPS filtering off keeps it that way.
        let code = if set.onboarded && !set.https { 2 } else { match dhaal::ca::Ca::load_limited(&dir) { Ok(ca) if ca.is_trusted() => 2, Ok(_) => 0, Err(_) => 1 } };
        std::process::exit(code);
    }
    // For the installer, once the new certificate is in: the one before it goes. Windows asks.
    if args.iter().any(|a| a == "--tidy") { std::process::exit(dhaal::ca::Ca::remove_old(&data_dir()).is_err() as i32); }
    if args.iter().any(|a| a == "--cleanup") {
        let dir = data_dir();
        let _ = system::turn_off(&dir);
        let _ = system::set_autostart(false);
        // Without its data folder there is no certificate of ours either; do not make a new one.
        if dir.join("ca.cer").exists() { if let Ok(ca) = dhaal::ca::Ca::load_or_create(&dir) { let _ = ca.uninstall(); } }
        let _ = dhaal::ca::Ca::remove_old(&dir);
        return;
    }
    let sandbox = after("--sandbox");
    let hidden = args.iter().any(|a| a == "--hidden");
    // Windows' own list of start-up apps has the last word, even though this start did not come from there.
    #[cfg(windows)]
    if args.iter().any(|a| a == "--sign-in") && system::start_refused() { return; }
    let quit_only = args.iter().any(|a| a == "--quit");
    let dir = sandbox.clone().map_or_else(data_dir, PathBuf::from);

    let sandboxed = sandbox.is_some();
    #[cfg(target_os = "linux")]
    {
        if let Some(pid) = after("--after").and_then(|p| p.parse().ok()) { system::wait_for(pid, Duration::from_secs(30)); }
        if control::is_running(&dir) && !make_way(&dir, quit_only, hidden) { return; }
        prepare_screen();
    }
    #[allow(unused_mut)]
    let mut b = tauri::Builder::default();
    // A second start only brings the first one's window up.
    #[cfg(windows)]
    if sandbox.is_none() { b = b.plugin(tauri_plugin_single_instance::init(|app, args, _| if args.iter().any(|a| a == "--quit") { app.exit(0) } else if !args.iter().any(|a| a == "--hidden") { show(app) })); }
    let app = b
        .invoke_handler(tauri::generate_handler![state, overview, pulse, app_detail, live, icon, change, trust, renew, untrust, update, clear_history, forget, forget_app, reconnect, open, check_update, install_update, cover, caption, quit])
        .setup(move |app| {
            // No other copy was running, so there is nothing to stop.
            if quit_only { std::process::exit(0); }
            let core = Arc::new(Core::new(&dir)?);
            core.open();
            let shell = Shell { core: core.clone(), sandbox: sandbox.is_some(), error: Default::default() };
            // Added by the installer, after its terms were accepted: the first start need not ask again.
            if shell.check_certificate() && sandbox.is_none() && !shell.core.settings.read().onboarded { let _ = shell.core.change(|x| x.https = true); }
            let port = core.settings.read().port;
            let listener = tauri::async_runtime::block_on(proxy::bind(port))?;
            core.port.store(listener.local_addr()?.port(), Relaxed);
            tauri::async_runtime::spawn(proxy::serve(core.clone(), listener));
            #[cfg(target_os = "linux")]
            {
                let h = app.handle().clone();
                let extra = Box::new(move |c: &str| { match c { "show" => show(&h), "quit" => h.exit(0), "apply" => { let _ = h.state::<Shell>().apply(); paint_tray(&h); } _ => return false } true });
                let _inside = tauri::async_runtime::handle().inner().enter();
                control::serve(core.clone(), &control::socket(&dir), control::Side::Shield { version: VERSION, window: true, extra })?;
                if !shell.sandbox { run::keep_certificate(core.clone()); let _ = system::start_watchdog(); tokio::spawn(control::follow_service(core.clone())); }
                let h = app.handle().clone();
                tokio::spawn(async move { run::stopped().await; h.exit(0); });
            }
            #[cfg(windows)]
            if !shell.sandbox {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new(std::env::current_exe()?).args(["--watchdog", &std::process::id().to_string()]).creation_flags(0x0800_0000).spawn();
            }
            let _ = shell.apply();
            // Dhaal may have been installed into another folder since; Windows has to start it from there.
            // Beside the start, because Windows takes a moment to answer.
            if !shell.sandbox && core.settings.read().autostart { std::thread::spawn(|| system::set_autostart(true)); }
            app.manage(shell);
            let h = app.handle();
            let (on, tip) = tray_look(&core);
            #[cfg(target_os = "linux")]
            let has_tray = system::has_tray_library();
            #[cfg(windows)]
            let has_tray = true;
            let tray = TrayIconBuilder::with_id("tray").tooltip(tip).menu(&tray_menu(h)?).show_menu_on_left_click(false)
                .icon(Image::from_bytes(if on { include_bytes!("../icons/tray-on.png") } else { include_bytes!("../icons/tray-off.png") })?)
                .on_menu_event(|app, e| {
                    let s = app.state::<Shell>();
                    match e.id().as_ref() {
                        "open" => show(app),
                        "pause" => { s.core.paused_until.store(stats::now() + 900, Relaxed); paint_tray(app); }
                        "resume" => { s.core.paused_until.store(0, Relaxed); let _ = s.core.change(|x| x.enabled = true); let _ = s.apply(); paint_tray(app); }
                        "quit" => app.exit(0),
                        _ => {}
                    }
                })
                .on_tray_icon_event(|t, e| if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e { show(t.app_handle()) });
            if has_tray { tray.build(app)?; }
            background(h.clone(), core);
            if !hidden { show(h); }
            Ok(())
        })
        .build(tauri::generate_context!());
    let app = match app { Ok(a) => a, Err(e) => {
        let e = text(e);
        let _ = std::fs::write(data_dir().join("start-error.txt"), &e);
        if sandboxed { return; }
        // Without this the shield would just stay away and nobody would know why.
        return system::say(&format!("Dhaal could not start, so nothing is being blocked right now.\n\n{e}"));
    } };
    app.run(|app, e| match e {
        // Closing the window leaves the shield running in the tray.
        RunEvent::ExitRequested { api, code: None, .. } => api.prevent_exit(),
        RunEvent::Exit => {
            let s = app.state::<Shell>();
            if !s.sandbox { let _ = system::turn_off(&s.core.dir); }
            #[cfg(target_os = "linux")]
            let _ = std::fs::remove_file(control::socket(&s.core.dir));
            let _ = s.core.stats.flush();
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_what_people_type_for_a_site() {
        for t in ["example.com", " https://www.Example.com/a?b ", "www.example.com"] { assert_eq!(site_name(t).unwrap(), "example.com"); }
        for t in ["", "foo", "http://"] { assert!(site_name(t).is_err(), "{t}"); }
    }

    #[test]
    fn reads_the_changes_the_window_sends() {
        let c: Change = serde_json::from_str(r#"{"k":"app","v":["c:\\a.exe","light"]}"#).unwrap();
        assert!(matches!(c, Change::App(_, Some(AppMode::Light))));
        assert!(matches!(serde_json::from_str(r#"{"k":"app","v":["a",null]}"#).unwrap(), Change::App(_, None)));
        assert!(matches!(serde_json::from_str(r#"{"k":"deep_all","v":true}"#).unwrap(), Change::DeepAll(true)));
        assert!(matches!(serde_json::from_str(r#"{"k":"count","v":["a",{"once":60}]}"#).unwrap(), Change::Count(_, Some(Counting::Once(60)))));
        assert!(matches!(serde_json::from_str(r#"{"k":"count","v":["a","quiet"]}"#).unwrap(), Change::Count(_, Some(Counting::Quiet))));
    }
}
