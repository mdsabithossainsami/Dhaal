//! Everything the proxy and the window share.

use crate::{ca::Ca, hidden::Hidden, lists::{self, Kind, ListDef, LISTS}, net::Net, procs::{App, Procs}, scriptlets, sensitive, settings::{write_safely, AppMode, Settings}, shield::Shield, stats::{now, Stats}};
use adblock::resources::Resource;
use anyhow::{bail, Context, Result};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::{collections::{HashMap, HashSet}, fs, hash::{BuildHasher, RandomState}, path::{Path, PathBuf}, sync::{atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering::Relaxed}, Arc}, time::{Duration, Instant, SystemTime}};

/// How often lists are fetched. The one about disguised trackers is large and changes slowly, so it waits twelve times as long.
const UPDATE_EVERY: Duration = Duration::from_secs(6 * 3600);

#[derive(Default, Clone, Serialize)]
pub struct ListState { pub rules: usize, pub updated: u64, pub updating: bool, pub error: Option<String>, pub ready: bool }

pub struct Core {
    pub dir: PathBuf,
    ca: RwLock<Arc<Ca>>,
    pub stats: Stats,
    pub procs: Procs,
    pub net: Net,
    pub updater: crate::updater::Updater,
    pub settings: RwLock<Settings>,
    /// The local certificate is in Windows' trusted roots.
    pub trusted: AtomicBool,
    pub paused_until: AtomicU64,
    pub port: AtomicU16,
    pub lists: Mutex<ListState>,
    /// Browsers that turned the local certificate down (Firefox family without the setting). Cleared on restart.
    pub untrusting: Mutex<HashMap<String, Arc<App>>>,
    /// Sites that turned the shield's own connection away (bot checks), and until when the browser
    /// connects to them by itself. In memory only: it names visited sites.
    direct: Mutex<HashMap<String, u64>>,
    strikes: Mutex<HashMap<String, u32>>,
    /// Blocked requests the browser is about to send a second time by itself: when each first try failed.
    resent: Mutex<HashMap<u64, Vec<Instant>>>,
    key: RandomState,
    updating: tokio::sync::Mutex<()>,
    /// Only names of servers are judged here, never pages: then the lists for pages are not needed.
    names_only: bool,
    /// Until when traffic waits for the lists at the start. None: it does not wait (any more).
    opening: tokio::sync::watch::Sender<Option<Instant>>,
}

/// Longer than reading the lists takes on a slow PC, and shorter than programs wait for an answer.
const OPENING: Duration = Duration::from_secs(20);

impl Core {
    pub fn new(dir: &Path) -> Result<Self> { Self::make(dir, false) }
    pub fn for_names(dir: &Path) -> Result<Self> { Self::make(dir, true) }

    fn make(dir: &Path, names_only: bool) -> Result<Self> {
        fs::create_dir_all(dir.join("lists"))?;
        #[cfg(unix)]
        fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let me = Self {
            ca: RwLock::new(Arc::new(Ca::load_or_create(dir)?)),
            stats: Stats::open(dir)?,
            updater: Default::default(),
            procs: Procs::default(),
            net: Net::new()?,
            settings: RwLock::new(Settings::load(dir)),
            trusted: AtomicBool::new(false),
            paused_until: AtomicU64::new(0),
            port: AtomicU16::new(0),
            lists: Default::default(),
            untrusting: Default::default(),
            direct: Default::default(),
            strikes: Default::default(),
            resent: Default::default(),
            key: RandomState::new(),
            updating: Default::default(),
            names_only,
            opening: tokio::sync::watch::channel(None).0,
            dir: dir.into(),
        };
        me.tell_stats(&me.settings.read());
        Ok(me)
    }

    pub fn shield(&self) -> Arc<Shield> { self.net.guard.shield.read().clone() }
    pub fn ca(&self) -> Arc<Ca> { self.ca.read().clone() }

    /// Puts a certificate with today's limits in the place of an older one. Windows asks twice: for the new one, and to
    /// take the old one away.
    pub fn renew_ca(&self) -> Result<()> {
        let new = Ca::renewed(&self.dir)?;
        new.port.store(self.port.load(Relaxed), Relaxed);
        *self.ca.write() = Arc::new(new);
        // Without its key the old one is harmless, so a "no" here is no failure.
        let _ = Ca::remove_old(&self.dir);
        Ok(())
    }

    pub fn change<T>(&self, f: impl FnOnce(&mut Settings) -> T) -> Result<T> {
        let mut s = self.settings.write();
        let out = f(&mut s);
        self.tell_stats(&s);
        s.save(&self.dir)?;
        Ok(out)
    }

    /// Which names may be written down.
    fn tell_stats(&self, s: &Settings) {
        self.stats.keep_sites.store(s.sites_history, Relaxed);
        *self.stats.hidden.write() = Hidden { sites: s.hidden.clone(), adult: s.hide_adult };
        self.stats.count_like(&s.counting);
    }

    pub fn active(&self) -> bool { self.settings.read().enabled && now() >= self.paused_until.load(Relaxed) }

    /// A name for our own paths on a site. It differs per site and per run, so that sites cannot
    /// use it to recognise the same visitor.
    pub fn token(&self, host: &str, purpose: &str) -> String { format!("{:016x}{:016x}", self.key.hash_one((host, purpose)), self.key.hash_one((purpose, host, 1))) }

    pub fn mode(&self, app: &App) -> AppMode {
        let s = self.settings.read();
        s.apps.get(&app.id).copied().unwrap_or(if app.browser || s.deep_all { AppMode::Deep } else { AppMode::Light })
    }

    /// May this connection be opened and filtered inside?
    pub fn may_open(&self, app: &App, host: &str) -> bool {
        self.may_answer(app) && !self.is_private(host) && !self.is_direct(host) && !self.settings.read().refused.contains(&format!("{}|{host}", app.id))
    }

    /// Would this program take an answer that comes from Dhaal itself?
    pub fn may_answer(&self, app: &App) -> bool {
        self.trusted.load(Relaxed) && self.settings.read().https && self.mode(app) == AppMode::Deep && !self.untrusting.lock().contains_key(&app.id)
    }

    /// Banks, passwords, papers, and what the user added: never opened, never changed, never written down.
    pub fn is_private(&self, host: &str) -> bool {
        if host.is_empty() { return false; }
        if sensitive::is_sensitive(host) || self.net.guard.is_bank(host) { return true; }
        let s = self.settings.read();
        Settings::covers(&s.sealed, host) || Settings::covers(&s.banks, host)
    }

    /// The server's certificate has just shown that it belongs to a bank. Remembered, so that the next visit is sealed from the start.
    pub fn found_bank(&self, host: &str) {
        if !self.settings.read().banks.contains(host) { let _ = self.change(|s| s.banks.insert(host.into())); }
    }

    /// A program did not accept our certificate for `host`: leave that connection sealed from now on,
    /// so the program works on its next try.
    pub fn refused(&self, app: &Arc<App>, host: &str, said_so: bool) {
        // Browsers also hang up when the user moves on; only an explicit "bad certificate" counts there.
        if app.browser && !said_so { return; }
        let key = if app.browser { app.id.clone() } else { format!("{}|{host}", app.id) };
        let n = { let mut s = self.strikes.lock(); let n = s.entry(key.clone()).or_default(); *n += 1; *n };
        if app.browser {
            if n >= 3 { self.untrusting.lock().insert(app.id.clone(), app.clone()); }
        } else {
            let _ = said_so;
            let _ = self.change(|s| {
                s.refused.insert(key);
                // A program with its own list of trusted certificates will refuse everywhere: leave it sealed as a whole.
                let own = format!("{}|", app.id);
                if s.refused.iter().filter(|r| r.starts_with(&own)).count() >= 3 && !s.apps.contains_key(&app.id) { s.apps.insert(app.id.clone(), AppMode::Light); }
            });
        }
    }

    /// The certificate worked, so earlier hang-ups were something else.
    pub fn accepted(&self, app: &App, host: &str) {
        let mut s = self.strikes.lock();
        if !s.is_empty() { s.remove(&app.id); s.remove(&format!("{}|{host}", app.id)); }
    }

    pub fn is_direct(&self, host: &str) -> bool { self.direct.lock().get(host).is_some_and(|t| *t > now()) }
    pub fn go_direct(&self, host: &str, secs: u64) {
        let mut d = self.direct.lock();
        if d.len() > 1000 { d.retain(|_, t| *t > now()); }
        d.insert(host.into(), now() + secs);
    }

    pub fn site_off(&self, site: &str) -> bool { Settings::covers(&self.settings.read().sites_off, site) }
    pub fn proceed(&self, host: &str) { self.net.guard.proceed.lock().insert(host.into()); }
    pub fn may_proceed(&self, host: &str) -> bool { self.net.guard.proceed.lock().contains(host) }

    /// Names one request of one app, for the two below.
    pub fn request_key(&self, app: &App, method: &str, url: &str) -> u64 { self.key.hash_one((&app.id, method, url)) }
    pub fn expect_again(&self, key: u64) {
        let mut m = self.resent.lock();
        m.retain(|_, v| { v.retain(|t| t.elapsed() < Duration::from_secs(1)); !v.is_empty() });
        m.entry(key).or_default().push(Instant::now());
    }
    /// Is this the second try of a request that was blocked, and counted, a moment ago?
    /// A first request on a connection is one only if that connection was `opened` after the first try had failed.
    pub fn is_again(&self, key: u64, opened: Option<Instant>) -> bool {
        let mut m = self.resent.lock();
        let Some(v) = m.get_mut(&key) else { return false };
        let Some(i) = v.iter().position(|t| t.elapsed() < Duration::from_secs(1) && opened.is_none_or(|o| o >= *t)) else { return false };
        v.remove(i);
        true
    }

    // ---- filter lists

    fn list_file(&self, l: &ListDef) -> PathBuf { self.dir.join("lists").join(format!("{}.txt", l.id)) }

    fn wanted(&self) -> Vec<&'static ListDef> { let s = self.settings.read(); LISTS.iter().filter(|l| s.list_on(l) && !(self.names_only && l.kind == Kind::Rules)).collect() }

    fn resources(&self) -> Vec<Resource> {
        fs::read_to_string(self.dir.join("resources.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    /// Builds the shield from the lists on disk. Heavy; call it off the async threads.
    /// Reads the lists on a thread of its own. Until they are there, requests wait in `opened`: at the start of the PC the
    /// first programs would otherwise slip through a shield that is still empty.
    pub fn open(self: &Arc<Self>) {
        self.opening.send_replace(Some(Instant::now() + OPENING));
        let me = self.clone();
        std::thread::spawn(move || {
            // Also when it fails: a shield without lists must not become a wall.
            struct Done(Arc<Core>);
            impl Drop for Done { fn drop(&mut self) { self.0.opening.send_replace(None); } }
            let done = Done(me);
            done.0.load_lists();
        });
    }

    /// Returns as soon as the lists have been read, and at once at any other time.
    pub async fn opened(&self) {
        let mut r = self.opening.subscribe();
        let until = *r.borrow();
        if let Some(until) = until { let _ = tokio::time::timeout_at(until.into(), r.wait_for(|o| o.is_none())).await; }
    }

    pub fn load_lists(&self) {
        let mut texts = vec![];
        let mut oldest = u64::MAX;
        for l in self.wanted() {
            if let Some(t) = l.own() { texts.push((l, t.to_string())); continue; }
            let f = self.list_file(l);
            let Ok(t) = fs::read(&f) else { continue };
            let age = fs::metadata(&f).and_then(|m| m.modified()).ok().and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
            if l.kind != Kind::Disguised { oldest = oldest.min(age); }
            texts.push((l, String::from_utf8_lossy(&t).into_owned()));
        }
        let custom = self.settings.read().custom_rules.clone();
        // Dhaal's own few rules alone are no shield.
        let ready = texts.iter().any(|t| t.0.own().is_none());
        if !ready && !self.names_only { return; }
        let s = Shield::build(&texts, &custom, self.resources());
        let mut st = self.lists.lock();
        st.rules = s.rules;
        st.updated = if oldest == u64::MAX { 0 } else { oldest };
        st.ready = ready;
        *self.net.guard.shield.write() = Arc::new(s);
    }

    fn stale(&self, l: &ListDef) -> bool {
        // After an update of Dhaal a list may come from somewhere else; then the old copy is not good any more.
        fs::read_to_string(self.list_file(l).with_extension("url")).map_or(true, |u| u != l.url) || fs::metadata(self.list_file(l)).and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok()).is_none_or(|e| e > if l.kind == Kind::Disguised { 12 * UPDATE_EVERY } else { UPDATE_EVERY })
    }

    async fn fetch_list(&self, l: &ListDef) -> Result<()> {
        let body = self.net.get(l.url).await.with_context(|| l.name.to_string())?;
        let text = String::from_utf8_lossy(&body);
        if !lists::looks_valid(l.kind, &text) { bail!("{}: not a filter list", l.name); }
        write_safely(&self.list_file(l), &body)?;
        write_safely(&self.list_file(l).with_extension("url"), l.url.as_bytes())
    }

    /// Downloads lists that are missing or old, then rebuilds the shield.
    pub async fn update_lists(self: &Arc<Self>, force: bool) -> Result<()> {
        let _one_at_a_time = self.updating.lock().await;
        let todo: Vec<_> = self.wanted().into_iter().filter(|l| l.own().is_none() && (force || self.stale(l))).collect();
        if todo.is_empty() && self.lists.lock().ready && (self.names_only || self.dir.join("resources.json").exists()) { return Ok(()); }
        self.lists.lock().updating = true;
        let mut jobs = tokio::task::JoinSet::new();
        for l in todo {
            let me = self.clone();
            jobs.spawn(async move { me.fetch_list(l).await });
        }
        let mut errors = vec![];
        while let Some(r) = jobs.join_next().await {
            if let Ok(Err(e)) = r { errors.push(format!("{e:#}")); }
        }
        if self.names_only {} else if let Err(e) = self.update_scriptlets().await { errors.push(format!("scriptlets: {e:#}")); }
        let me = self.clone();
        let built = tokio::task::spawn_blocking(move || me.load_lists()).await;
        let mut st = self.lists.lock();
        st.updating = false;
        built?;
        st.error = (!errors.is_empty()).then(|| errors.join("; "));
        match &st.error { Some(e) if !st.ready => bail!(e.clone()), _ => Ok(()) }
    }

    /// uBlock's and Brave's helpers for pages, at most once every three days. They come from their own projects
    /// and are not part of this program.
    async fn update_scriptlets(&self) -> Result<()> {
        let (file, stamp) = (self.dir.join("resources.json"), self.dir.join("resources.version"));
        if file.exists() && fs::metadata(&stamp).and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok()).is_some_and(|e| e < Duration::from_secs(3 * 86_400)) { return Ok(()); }
        #[derive(serde::Deserialize)] struct Release { tag_name: String }
        let tag = serde_json::from_slice::<Release>(&self.net.get("https://api.github.com/repos/gorhill/uBlock/releases/latest").await?)?.tag_name;
        if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)) { bail!("odd version {tag:?}"); }
        if file.exists() && fs::read_to_string(&stamp).is_ok_and(|t| t == tag) { write_safely(&stamp, tag.as_bytes())?; return Ok(()); }
        let base = format!("https://raw.githubusercontent.com/gorhill/uBlock/{tag}/src/js/");
        let import = regex::Regex::new(r"(?ms)^import (?:[^;]*? from )?'(\.\.?/[\w./-]+\.js)'").unwrap();
        let (mut todo, mut seen, mut files) = (vec!["resources/scriptlets.js".to_string()], HashSet::new(), vec![]);
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) { continue; }
            if seen.len() > 80 { bail!("too many source files"); }
            let text = String::from_utf8(self.net.get(&format!("{base}{p}")).await?.to_vec())?;
            for c in import.captures_iter(&text) {
                let dir = p.rsplit_once('/').map_or("", |d| d.0);
                todo.push(match c[1].strip_prefix("../") { Some(up) => up.into(), None if dir.is_empty() => c[1][2..].into(), None => format!("{dir}/{}", &c[1][2..]) });
            }
            files.push(text);
        }
        let mut found = scriptlets::parse_ubo(files.iter().map(|s| s.as_str()));
        let has = |n: &str| found.iter().any(|r| r.name == n);
        if found.len() < 100 || !["set-constant.js", "json-prune.js", "trusted-replace-xhr-response.js", "safe-self.fn"].iter().all(|n| has(n)) { bail!("uBlock {tag} has a layout this version cannot read"); }
        // The harmless stand-ins for blocked files.
        let list = scriptlets::parse_redirects(&String::from_utf8(self.net.get(&format!("{base}redirect-resources.js")).await?.to_vec())?);
        let mut jobs = tokio::task::JoinSet::new();
        for (name, aliases) in list.into_iter().filter(|(n, _)| n != "google-ima-dai.js" && !n.starts_with("click2load") && !n.contains(['/', '\\'])).take(120) {
            let (net, url) = (self.net.clone(), format!("https://raw.githubusercontent.com/gorhill/uBlock/{tag}/src/web_accessible_resources/{name}"));
            jobs.spawn(async move { net.get(&url).await.map(|b| scriptlets::redirect_resource(&name, aliases, &b)) });
        }
        while let Some(r) = jobs.join_next().await { if let Ok(Ok(r)) = r { found.push(r); } }
        if !found.iter().any(|r| r.name == "noop.js") { bail!("the stand-in files did not arrive"); }
        let brave: Vec<Resource> = serde_json::from_slice(&self.net.get("https://raw.githubusercontent.com/brave/adblock-resources/master/dist/resources.json").await?)?;
        let names: HashSet<String> = found.iter().map(|r| r.name.clone()).collect();
        found.extend(brave.into_iter().filter(|r| !names.contains(&r.name)));
        for old in ["scriptlets.json", "scriptlets.version"] { let _ = fs::remove_file(self.dir.join(old)); }
        write_safely(&file, serde_json::to_string(&found)?.as_bytes())?;
        write_safely(&stamp, tag.as_bytes())
    }
}
