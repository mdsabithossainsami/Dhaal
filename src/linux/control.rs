//! How the `dhaal` command, the window and the name service talk to each other: one line of JSON there, one line back,
//! over a socket in the file system. Who may do what is decided by who asks, which the kernel tells us.

use super::{dns::Dns, service::Config, system};
use crate::{core::Core, settings::Settings, stats};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::{BufRead, BufReader, Write}, os::unix::{fs::PermissionsExt, net::UnixStream as Plain}, path::{Path, PathBuf}, sync::{atomic::Ordering::Relaxed, Arc}, time::Duration};
use tokio::{io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt}, net::UnixListener};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Order { pub cmd: String, pub arg: String, pub n: u64 }
impl Order { pub fn new(cmd: &str) -> Self { Self { cmd: cmd.into(), ..Default::default() } } }

type Extra = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// Which part of Dhaal is answering.
pub enum Side {
    /// The shield of one user, with a window or without. `extra` does what only the program around it can: show the window, end.
    Shield { version: &'static str, window: bool, extra: Extra },
    /// The name service, which belongs to the whole computer.
    Service { config: Config, dns: Arc<Dns> },
}

impl Side {
    /// After the switch was moved: the desktop's proxy setting follows.
    fn apply(&self) { if let Side::Shield { extra, .. } = self { extra("apply"); } }
}

pub fn socket(dir: &Path) -> PathBuf { dir.join("control.sock") }

/// Asks and waits for the answer.
pub fn ask(socket: &Path, order: &Order) -> Result<Value> {
    let mut s = Plain::connect(socket)?;
    s.set_read_timeout(Some(Duration::from_secs(120)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(format!("{}\n", serde_json::to_string(order)?).as_bytes())?;
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line)?;
    let v: Value = serde_json::from_str(&line).context("no answer")?;
    match v.get("error").and_then(Value::as_str) { Some(e) => Err(anyhow!("{e}")), None => Ok(v) }
}

/// Is there a shield at work with its data in this folder?
pub fn is_running(dir: &Path) -> bool { Plain::connect(socket(dir)).is_ok() }

pub fn serve(core: Arc<Core>, at: &Path, side: Side) -> Result<()> {
    // Left over from a copy that was killed.
    if Plain::connect(at).is_err() { let _ = fs::remove_file(at); }
    let l = UnixListener::bind(at).with_context(|| at.display().to_string())?;
    let shared = matches!(side, Side::Service { .. });
    fs::set_permissions(at, PermissionsExt::from_mode(if shared { 0o666 } else { 0o600 }))?;
    let side = Arc::new(side);
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { tokio::time::sleep(Duration::from_millis(50)).await; continue };
            let (core, side) = (core.clone(), side.clone());
            tokio::spawn(async move {
                let Ok(who) = s.peer_cred().map(|c| c.uid()) else { return };
                let (r, mut w) = s.into_split();
                let mut line = String::new();
                if !matches!(tokio::time::timeout(Duration::from_secs(5), tokio::io::BufReader::new(r.take(if may(&side, who) { 8 << 20 } else { 4096 })).read_line(&mut line)).await, Ok(Ok(1..))) { return; }
                let out = match serde_json::from_str::<Order>(&line) { Ok(o) => perform(&core, &side, &o, may(&side, who)).await, Err(e) => Err(e.into()) };
                let v = out.unwrap_or_else(|e| json!({ "error": format!("{e:#}") }));
                let _ = w.write_all(format!("{v}\n").as_bytes()).await;
            });
        }
    });
    Ok(())
}

/// May this user give orders, or only see whether the shield is up?
fn may(side: &Side, who: u32) -> bool { who == 0 || match side { Side::Shield { .. } => who == system::uid(), Side::Service { config, .. } => config.owners.contains(&who) } }

/// `https://www.Example.com/page` and `example.com` both name the site `example.com`.
pub fn site_name(s: &str) -> Result<String> {
    let s = s.trim();
    let u = url::Url::parse(&if s.contains("://") { s.to_string() } else { format!("https://{s}") }).map_err(|_| anyhow!("{s:?} is not a website"))?;
    let h = u.host_str().unwrap_or("").trim_start_matches("www.").to_string();
    if h.contains('.') && h.parse::<std::net::IpAddr>().is_err() { Ok(h) } else { bail!("{s:?} is not a website") }
}

/// Adds or removes one line of the user's own rules. Says whether that changed anything.
fn rule(s: &mut Settings, line: &str, on: bool) -> bool {
    let has = s.custom_rules.lines().any(|l| l.trim() == line);
    if on && !has { if !s.custom_rules.is_empty() && !s.custom_rules.ends_with('\n') { s.custom_rules.push('\n'); } s.custom_rules.push_str(line); s.custom_rules.push('\n'); }
    if !on && has { s.custom_rules = s.custom_rules.lines().filter(|l| l.trim() != line).flat_map(|l| [l, "\n"]).collect(); }
    on != has
}

async fn perform(core: &Arc<Core>, side: &Side, o: &Order, trusted: bool) -> Result<Value> {
    if o.cmd != "status" && !trusted { bail!("only the user who switched this on may do that"); }
    let done = json!({ "ok": true });
    match o.cmd.as_str() {
        "status" => {
            let (s, l) = (core.settings.read().clone(), core.lists.lock().clone());
            // Not named "error": that would say that there is no answer.
            let mut v = json!({ "on": s.enabled, "active": core.active(), "paused_until": core.paused_until.load(Relaxed), "now": stats::now(), "rules": l.rules, "ready": l.ready, "updating": l.updating, "updated": l.updated, "lists_error": l.error, "trusted_user": trusted });
            let more = match side {
                Side::Shield { version, window, .. } => { let port = core.port.load(Relaxed); json!({ "kind": "shield", "version": version, "window": window, "port": port, "https": s.https, "trusted": core.trusted.load(Relaxed), "onboarded": s.onboarded }) }
                Side::Service { config, dns } => json!({ "kind": "names", "version": env!("DHAAL_VERSION"), "lan": config.lan, "servers": if trusted { dns.upstream().iter().map(|a| a.ip().to_string()).collect() } else { vec![] }, "asked": super::service::is_active() }),
            };
            if let (Some(v), Value::Object(m)) = (v.as_object_mut(), more) { v.extend(m); }
            Ok(v)
        }
        "stats" => {
            core.stats.flush()?;
            let since = o.n;
            Ok(json!({ "totals": core.stats.totals(since, u64::MAX)?, "saved": core.stats.saved(since, u64::MAX)?, "apps": core.stats.apps(since, u64::MAX)?.into_iter().filter(|a| !a.quiet).collect::<Vec<_>>(), "hosts": core.stats.hosts(None, since, u64::MAX)?, "sites": core.stats.sites(since, u64::MAX)?, "life": core.stats.life()? }))
        }
        "events" => Ok(json!({ "newest": core.stats.newest().saturating_sub(1), "events": if o.n == u64::MAX { vec![] } else { core.stats.live(o.n) } })),
        "pause" => { core.paused_until.store(stats::now() + o.n.clamp(1, 24 * 60) * 60, Relaxed); Ok(done) }
        "resume" => { core.paused_until.store(0, Relaxed); core.change(|s| s.enabled = true)?; side.apply(); Ok(done) }
        "off" => { core.change(|s| s.enabled = false)?; side.apply(); Ok(done) }
        "allow" | "unallow" => { let h = site_name(&o.arg)?; let on = o.cmd == "allow"; let new = core.change(|s| if on { s.sites_off.insert(h.clone()) } else { s.sites_off.remove(&h) })?; Ok(json!({ "ok": true, "site": h, "new": new })) }
        "block" | "unblock" => {
            let h = site_name(&o.arg)?;
            let new = core.change(|s| rule(s, &format!("||{h}^"), o.cmd == "block"))?;
            if new { let c = core.clone(); tokio::task::spawn_blocking(move || c.load_lists()).await?; }
            Ok(json!({ "ok": true, "site": h, "new": new }))
        }
        "https" => {
            let c = core.clone();
            core.trusted.store(tokio::task::spawn_blocking(move || c.ca().is_trusted()).await?, Relaxed);
            core.untrusting.lock().clear();
            core.change(|s| s.https = o.n == 1)?;
            Ok(done)
        }
        // The shield's own choices, for the service to follow.
        "adopt" => {
            let a: Choices = serde_json::from_str(&o.arg)?;
            let new = { let s = core.settings.read(); s.custom_rules != a.custom_rules || s.lists != a.lists };
            core.paused_until.store(a.paused_until, Relaxed);
            core.change(|s| { s.enabled = a.enabled; s.sites_off = a.sites_off; s.custom_rules = a.custom_rules; s.lists = a.lists; s.hidden = a.hidden; s.hide_adult = a.hide_adult; })?;
            // Fetching a list can take a while, and nobody has to wait for it.
            if new { let c = core.clone(); tokio::spawn(async move { let first = c.clone(); let _ = tokio::task::spawn_blocking(move || first.load_lists()).await; let _ = c.update_lists(false).await; }); }
            Ok(done)
        }
        "lists" => { core.update_lists(true).await?; let l = core.lists.lock().clone(); Ok(json!({ "ok": true, "rules": l.rules, "note": l.error })) }
        other => match side { Side::Shield { extra, .. } if extra(other) => Ok(done), _ => bail!("not understood: {other}") },
    }
}

/// What the name service takes over from the shield of the user who is at work.
#[derive(Serialize, Deserialize)]
struct Choices { enabled: bool, paused_until: u64, sites_off: BTreeSet<String>, custom_rules: String, lists: BTreeMap<String, bool>, hidden: BTreeSet<String>, hide_adult: bool }

fn choices(core: &Core) -> String {
    let s = core.settings.read();
    serde_json::to_string(&Choices { enabled: s.enabled, paused_until: core.paused_until.load(Relaxed), sites_off: s.sites_off.clone(), custom_rules: s.custom_rules.clone(), lists: s.lists.clone(), hidden: s.hidden.clone(), hide_adult: s.hide_adult }).unwrap_or_default()
}

/// Brings what the name service catches into the counts of this user's shield, and has it follow this shield's switches.
pub async fn follow_service(core: Arc<Core>) {
    let at = Path::new(super::service::SOCKET);
    let (mut last, mut told): (Option<u64>, Option<String>) = (None, None);
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !at.exists() { (last, told) = (None, None); continue; }
        let after = last.unwrap_or(u64::MAX);
        let Ok(Ok(v)) = tokio::task::spawn_blocking(move || ask(at, &Order { n: after, ..Order::new("events") })).await else { continue };
        let newest = v["newest"].as_u64().unwrap_or(0);
        // It has started anew and counts from the beginning.
        if last.is_some_and(|l| newest < l) { (last, told) = (Some(0), None); continue; }
        let mut to = newest;
        // One may have come in while the answer was written.
        for e in v["events"].as_array().into_iter().flatten() { core.stats.relay(e); to = to.max(e["seq"].as_u64().unwrap_or(0)); }
        last = Some(to);
        let mine = choices(&core);
        if told.as_ref() != Some(&mine) {
            let o = Order { arg: mine.clone(), ..Order::new("adopt") };
            if matches!(tokio::task::spawn_blocking(move || ask(at, &o)).await, Ok(Ok(_))) { told = Some(mine); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_orders() {
        let dir = std::env::temp_dir().join(format!("dhaal-control-{}", std::process::id()));
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let core = Arc::new(Core::for_names(&dir).unwrap());
            let at = socket(&dir);
            serve(core.clone(), &at, Side::Shield { version: "1.2.3", window: false, extra: Box::new(|c| c == "show") }).unwrap();
            let say = |cmd: &str, arg: &str, n: u64| { let (at, o) = (at.clone(), Order { cmd: cmd.into(), arg: arg.into(), n }); async move { tokio::task::spawn_blocking(move || ask(&at, &o)).await.unwrap() } };
            assert!(is_running(&dir));
            assert_eq!(say("status", "", 0).await.unwrap()["version"], "1.2.3");
            // Lists that could not be fetched are no reason to think that the shield is gone.
            core.lists.lock().error = Some("easylist: timed out".into());
            assert_eq!(say("status", "", 0).await.unwrap()["lists_error"], "easylist: timed out");
            say("pause", "", 15).await.unwrap();
            assert!(!core.active());
            say("resume", "", 0).await.unwrap();
            assert!(core.active());
            assert_eq!(say("allow", "https://www.News.example/x", 0).await.unwrap()["site"], "news.example");
            assert!(core.site_off("img.news.example"));
            assert_eq!(say("unallow", "news.example", 0).await.unwrap()["new"], true);
            assert!(!core.site_off("news.example"));
            assert!(say("allow", "nonsense", 0).await.is_err());
            say("block", "bad.example", 0).await.unwrap();
            assert_eq!(core.settings.read().custom_rules, "||bad.example^\n");
            assert_eq!(core.shield().check_host("a.bad.example").unwrap().list, "My rules");
            say("unblock", "bad.example", 0).await.unwrap();
            assert!(core.shield().check_host("a.bad.example").is_none());
            say("show", "", 0).await.unwrap();
            assert!(say("dance", "", 0).await.is_err());
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn strangers_only_see_whether_it_is_on() {
        let c = Config { owners: [1000].into(), ..Default::default() };
        let dir = std::env::temp_dir().join(format!("dhaal-control2-{}", std::process::id()));
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let core = Arc::new(Core::for_names(&dir).unwrap());
            let side = Side::Service { config: c, dns: Dns::new(core.clone(), vec!["192.168.9.9:53".parse().unwrap()]) };
            assert!(may(&side, 0) && may(&side, 1000) && !may(&side, 1001));
            for cmd in ["stats", "events", "pause", "off", "allow"] { assert!(perform(&core, &side, &Order::new(cmd), false).await.is_err(), "{cmd}"); }
            assert!(!perform(&core, &side, &Order::new("status"), false).await.unwrap().to_string().contains("192.168.9.9"));
        });
        fs::remove_dir_all(dir).unwrap();
    }
}
