//! What each program tried to send and what was stopped. Written to disk: servers that are on a
//! filter list, and (unless switched off) the websites that used them. Other browsing is counted, never named.

use crate::{companies, hidden::Hidden, lists::Category, procs::App, settings::Counting};
use parking_lot::{Mutex, RwLock};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::{collections::{BTreeMap, HashMap, VecDeque}, path::Path, sync::atomic::{AtomicBool, AtomicU64, Ordering}, time::{SystemTime, UNIX_EPOCH}};

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub seq: u64,
    pub time: u64,
    pub app: String,
    pub app_name: String,
    pub path: String,
    pub host: String,
    pub company: Option<&'static str>,
    pub category: &'static str,
    pub blocked: bool,
    pub rule: String,
    pub list: String,
    /// The page the request came from.
    pub site: String,
    /// From a hidden site: then no name is given.
    pub hidden: bool,
    /// One more try of a program that keeps asking the same server (see `keeps_trying`).
    pub again: bool,
}

#[derive(Default, Clone, Copy)]
struct Count { requests: u64, ads: u64, trackers: u64, malware: u64, annoyances: u64, blocked: u64 }

#[derive(Default)]
struct Pending {
    apps: HashMap<String, (String, String)>,
    hours: HashMap<(u64, String), Count>,
    hosts: HashMap<(String, String, &'static str), (u64, u64)>,
    sites: HashMap<(String, &'static str), (u64, u64)>,
    saved: HashMap<u64, Saved>,
}

impl Pending {
    fn add(&mut self, old: Pending) {
        for (k, v) in old.apps { self.apps.entry(k).or_insert(v); }
        for (k, v) in old.hours {
            let c = self.hours.entry(k).or_default();
            c.requests += v.requests; c.ads += v.ads; c.trackers += v.trackers; c.malware += v.malware; c.annoyances += v.annoyances; c.blocked += v.blocked;
        }
        for (k, v) in old.hosts { let h = self.hosts.entry(k).or_default(); h.0 += v.0; h.1 += v.1; }
        for (k, v) in old.sites { let s = self.sites.entry(k).or_default(); s.0 += v.0; s.1 += v.1; }
        for (k, v) in old.saved { self.saved.entry(k).or_default().add(v); }
    }
}

pub struct Stats {
    db: Mutex<Connection>,
    pending: Mutex<Pending>,
    live: Mutex<VecDeque<Event>>,
    seq: AtomicU64,
    pub keep_sites: AtomicBool,
    pub hidden: RwLock<Hidden>,
    /// How repeated tries are counted, for the programs where the user has chosen.
    counting: RwLock<BTreeMap<String, Counting>>,
    /// Program, server and kind: when it was last counted, and how many tries there have been.
    repeats: Mutex<HashMap<(String, String, &'static str), (u64, u64)>>,
    /// Program and server: the second of the last blocked try, and the 64 seconds up to it, one bit for each with a try in it.
    tries: Mutex<HashMap<(String, String), (u64, u64)>>,
    /// Something was caught that is no such repeated try, since the window was last told.
    pub fresh: AtomicBool,
    /// The sums of everything on disk, so that they are not added up anew after every catch. Used only while `db` is
    /// held, and emptied by whatever changes the table.
    ever: Mutex<Option<Totals>>,
    /// Rings after every catch, so that the window can show it at once.
    pub news: tokio::sync::Notify,
}

#[derive(Serialize, Default, Debug, Clone, PartialEq)]
pub struct Totals { pub requests: u64, pub ads: u64, pub trackers: u64, pub malware: u64, pub annoyances: u64, pub blocked: u64 }
#[derive(Serialize, Debug)]
pub struct AppRow { pub id: String, pub name: String, pub path: String, #[serde(flatten)] pub t: Totals, pub hosts: u64, pub last: u64, /** Not in the totals, on the user's wish. */ pub quiet: bool }
#[derive(Serialize, Debug)]
pub struct HostRow { pub host: String, pub company: Option<&'static str>, pub category: String, pub seen: u64, pub blocked: u64, pub last: u64 }
#[derive(Serialize, Debug)]
pub struct SiteRow { pub site: String, #[serde(flatten)] pub t: Totals }
#[derive(Serialize, Debug)]
pub struct Life { pub since: u64, pub requests: u64, pub blocked: u64 }
#[derive(Serialize, Debug)]
pub struct Bucket { pub at: u64, #[serde(flatten)] pub t: Totals }
/// What was not downloaded and not waited for. An estimate: nobody can weigh what never came.
#[derive(Serialize, Default, Debug, Clone, Copy, PartialEq)]
pub struct Saved { pub bytes: u64, pub ms: u64 }
impl Saved {
    fn add(&mut self, o: Saved) { self.bytes += o.bytes; self.ms += o.ms; }

    /// One blocked request. The sizes are rounded down from a measurement: seven large sites opened without any blocker in
    /// December 2026, and the 509 files this shield would have stopped weighed on the wire. The files those would have
    /// loaded in turn are left out.
    fn request(kind: &str, browser: bool) -> Self {
        let bytes = match kind {
            "script" => 40_000,
            "image" => 3_000,
            "subdocument" => 3_500,
            "ping" => 250,
            // Only the name was asked for; nobody knows what would have come.
            "name" => 0,
            // Too few of these were measured, so they count as the small ones do.
            _ => 1_500,
        };
        // Files load side by side, so each one costs far less than its own loading time. In other apps nobody waits for them.
        Self { bytes, ms: if browser && kind != "ping" { 50 } else { 0 } }
    }

    /// An ad cut out of a YouTube video: at least the five seconds until "Skip", and as much video in low quality.
    fn video() -> Self { Self { bytes: 600_000, ms: 5_000 } }
}

/// The numbers at one moment. A higher `seq` is newer.
#[derive(Serialize, Debug)]
pub struct Pulse { pub seq: u64, pub totals: Totals, pub life: Life, pub saved: Saved, pub saved_all: Saved, pub events: Vec<Event> }

pub fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

/// `news.example.com` -> `example.com`: what people call a website.
pub fn website(host: &str) -> &str {
    if host.parse::<std::net::IpAddr>().is_ok() { return host; }
    addr::parse_domain_name(host).ok().and_then(|d| d.root()).unwrap_or(host)
}

/// How far this PC's clock was, or is, ahead of UTC at the moment `t`, in seconds.
#[cfg(windows)]
fn offset(t: u64) -> i64 { time::OffsetDateTime::from_unix_timestamp(sql(t)).ok().and_then(|t| time::UtcOffset::local_offset_at(t).ok()).map_or(0, |o| o.whole_seconds() as i64) }
/// The `time` crate does not answer this on Linux in a program with several threads: another one could be changing the
/// environment meanwhile. This one never does.
#[cfg(target_os = "linux")]
fn offset(t: u64) -> i64 {
    let (t, mut out) = (t.min(u32::MAX as u64) as _, unsafe { std::mem::zeroed::<libc::tm>() });
    if unsafe { libc::localtime_r(&t, &mut out) }.is_null() { 0 } else { out.tm_gmtoff }
}

/// The start of today.
pub fn today() -> u64 { local_day(now()) }

/// Midnight of the day `t` falls on, by this PC's clock.
pub fn local_day(t: u64) -> u64 {
    let off = offset(t);
    ((t as i64 + off).div_euclid(86_400) * 86_400 - off).max(0) as u64
}

/// The start of the hour, by this PC's clock. Where that is half an hour off (India, Iran), a day does not begin with one of UTC's.
fn local_hour(t: u64) -> u64 { hour_at(t, offset(t)) }
fn hour_at(t: u64, off: i64) -> u64 { ((t as i64 + off).div_euclid(3600) * 3600 - off).max(0) as u64 }

/// In which column of a chart an hour belongs. Where the clock is changed twice a year, one day has 23 hours and one has 25, so
/// days are counted from midnight to midnight and not by their seconds.
fn bucket(at: u64, since: u64, step: u64, midnight: impl Fn(u64) -> u64) -> u64 {
    if step < 86_400 { return (at - since) / step; }
    (midnight(at).saturating_sub(since) + step / 2) / step
}

pub const KEEP_DAYS: u64 = 90;
fn sql(t: u64) -> i64 { t.min(i64::MAX as u64) as i64 }

const SUMS: &str = "coalesce(sum(requests),0),coalesce(sum(ads),0),coalesce(sum(trackers),0),coalesce(sum(malware),0),coalesce(sum(annoyances),0),coalesce(sum(blocked),0)";
/// Leaves out the programs that the user does not want to see in the totals.
const SHOWN: &str = "app NOT IN (SELECT id FROM quiet)";

/// Does this try count? `seen` remembers the last one that did, and how many there were.
fn counts(how: Counting, seen: &mut (u64, u64), t: u64) -> bool {
    let first = seen.1 == 0;
    seen.1 += 1;
    let yes = first || match how {
        // A clock that was set back must not stop the counting.
        Counting::Once(secs) => t.abs_diff(seen.0) >= secs as u64,
        Counting::OneIn(n) => (seen.1 - 1).is_multiple_of(n.max(1) as u64),
        Counting::Quiet => true,
    };
    if yes { seen.0 = t; }
    yes
}

/// Whether a try is one of a long row: tries at the same server in ten or more of the last 64 seconds. A page that loads asks a
/// server many times too, but within a few seconds, so that is none.
fn keeps_trying(seen: &mut (u64, u64), t: u64) -> bool {
    // A long silence, or a clock that was set back, starts the row anew.
    let before = t.checked_sub(seen.0).and_then(|gone| seen.1.checked_shl(gone.try_into().unwrap_or(u32::MAX))).unwrap_or(0);
    *seen = (t, before | 1);
    seen.1.count_ones() >= 10
}

fn totals(r: &rusqlite::Row, at: usize) -> rusqlite::Result<Totals> {
    let g = |i: usize| r.get::<_, i64>(at + i).map(|v| v as u64);
    Ok(Totals { requests: g(0)?, ads: g(1)?, trackers: g(2)?, malware: g(3)?, annoyances: g(4)?, blocked: g(5)? })
}

impl Stats {
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        Self::open_file(dir).or_else(|e| {
            use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
            // A damaged history must not keep the shield from starting. It is put aside, and counting starts anew.
            if !matches!(e.downcast_ref::<rusqlite::Error>().and_then(|e| e.sqlite_error_code()), Some(DatabaseCorrupt | NotADatabase)) { return Err(e); }
            std::fs::rename(dir.join("stats.db"), dir.join("stats.broken.db"))?;
            for f in ["stats.db-wal", "stats.db-shm"] { let _ = std::fs::remove_file(dir.join(f)); }
            Self::open_file(dir)
        })
    }

    fn open_file(dir: &Path) -> anyhow::Result<Self> {
        let db = Connection::open(dir.join("stats.db"))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS app(id TEXT PRIMARY KEY, name TEXT, path TEXT, last INTEGER);
            CREATE TABLE IF NOT EXISTS hour(at INTEGER, app TEXT, requests INTEGER, ads INTEGER, trackers INTEGER, malware INTEGER, annoyances INTEGER, blocked INTEGER, PRIMARY KEY(at, app)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS host(day INTEGER, app TEXT, host TEXT, category TEXT, seen INTEGER, blocked INTEGER, last INTEGER, PRIMARY KEY(day, app, host, category)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS site(day INTEGER, site TEXT, category TEXT, seen INTEGER, blocked INTEGER, PRIMARY KEY(day, site, category)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS saved(at INTEGER PRIMARY KEY, bytes INTEGER, ms INTEGER);
            CREATE TABLE IF NOT EXISTS life(k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS quiet(id TEXT PRIMARY KEY) WITHOUT ROWID;")?;
        db.execute("INSERT OR IGNORE INTO life VALUES('since', coalesce((SELECT min(at) FROM hour), ?1))", [now() as i64])?;
        db.execute("INSERT OR IGNORE INTO life VALUES('saved_since', ?1)", [now() as i64])?;
        Self::drop_old(&db, now())?;
        // As it was left. If the settings have been lost since, `count_like` sees the difference.
        let counting = db.prepare("SELECT id FROM quiet")?.query_map([], |r| Ok((r.get(0)?, Counting::Quiet)))?.collect::<Result<BTreeMap<_, _>, _>>()?;
        Ok(Self { db: Mutex::new(db), pending: Default::default(), live: Default::default(), seq: AtomicU64::new(1), keep_sites: AtomicBool::new(false), hidden: Default::default(), counting: RwLock::new(counting), repeats: Default::default(), tries: Default::default(), fresh: AtomicBool::new(false), ever: Default::default(), news: Default::default() })
    }

    /// Takes over how repeated tries are counted. Programs that are not to be shown leave the totals at once, with all
    /// they had before, and come back with it when they are shown again.
    pub fn count_like(&self, how: &BTreeMap<String, Counting>) {
        if *self.counting.read() == *how { return; }
        // The database first, as in `flush`: the totals add up what is on disk and what is not yet.
        let db = self.db.lock();
        let _ = (|| -> rusqlite::Result<()> {
            let tx = db.unchecked_transaction()?;
            tx.execute("DELETE FROM quiet", [])?;
            for (id, _) in how.iter().filter(|h| *h.1 == Counting::Quiet) { tx.execute("INSERT INTO quiet VALUES(?1)", [id])?; }
            tx.commit()
        })();
        *self.ever.lock() = None;
        *self.counting.write() = how.clone();
        self.repeats.lock().clear();
        self.live.lock().retain(|e| how.get(&e.app) != Some(&Counting::Quiet));
    }

    /// Dhaal may run for months without a restart, so this is also called once a day.
    pub fn tidy(&self) -> anyhow::Result<()> {
        let db = self.db.lock();
        *self.ever.lock() = None;
        Self::drop_old(&db, now())
    }

    /// Rows older than `KEEP_DAYS` go; only their sums stay, for the count since the first day.
    /// All of it or nothing: stopped half-way, the same rows would be added to the sums twice.
    fn drop_old(all: &Connection, now: u64) -> anyhow::Result<()> {
        let (db, old) = (all.unchecked_transaction()?, now.saturating_sub(KEEP_DAYS * 86_400));
        for k in ["requests", "blocked"] {
            db.execute(&format!("INSERT INTO life VALUES('{k}', (SELECT coalesce(sum({k}),0) FROM hour WHERE at < ?1 AND {SHOWN})) ON CONFLICT(k) DO UPDATE SET v=v+excluded.v"), [old as i64])?;
        }
        // Older savings become one sum without a date.
        db.execute("INSERT INTO saved SELECT 0, sum(bytes), sum(ms) FROM saved WHERE at < ?1 AND at > 0 HAVING count(*) > 0 ON CONFLICT(at) DO UPDATE SET bytes=bytes+excluded.bytes, ms=ms+excluded.ms", [old as i64])?;
        db.execute("DELETE FROM saved WHERE at < ?1 AND at > 0", [old as i64])?;
        db.execute("DELETE FROM site WHERE day < ?1", [old as i64])?;
        db.execute("DELETE FROM hour WHERE at < ?1", [old as i64])?;
        db.execute("DELETE FROM host WHERE day < ?1", [old as i64])?;
        db.commit()?;
        Ok(())
    }

    /// An ordinary request.
    pub fn plain(&self, app: &App) {
        let mut p = self.pending.lock();
        p.apps.entry(app.id.clone()).or_insert_with(|| (app.name.clone(), app.path.clone()));
        p.hours.entry((local_hour(now()), app.id.clone())).or_default().requests += 1;
    }

    /// A request that a filter list knows. `blocked` is false when it was let through on the user's wish.
    /// `kind` is what was asked for: a script, an image and so on.
    #[allow(clippy::too_many_arguments)]
    pub fn hit(&self, app: &App, host: &str, kind: &str, category: Category, blocked: bool, rule: &str, list: &str, site: &str) {
        self.note(app, host, category, blocked, rule, list, site, 1, if blocked { Saved::request(kind, app.browser) } else { Saved::default() });
    }

    /// Ads or trackers cut out of an answer. The request itself went through and has been counted by `plain`.
    pub fn cut(&self, app: &App, host: &str, category: Category, rule: &str, list: &str, site: &str) {
        let video = rule.contains("adPlacements") && matches!(website(host), "youtube.com" | "youtube-nocookie.com" | "googleapis.com");
        self.note(app, host, category, true, rule, list, site, 0, if video { Saved::video() } else { Saved::default() });
    }

    /// A catch of the name service, told in its own words (see `Event`).
    #[cfg(target_os = "linux")]
    pub fn relay(&self, e: &serde_json::Value) {
        let t = |k: &str| e[k].as_str().unwrap_or("");
        let Some(kind) = Category::named(t("category")) else { return };
        let app = App { id: t("app").into(), name: t("app_name").into(), path: String::new(), browser: false };
        self.hit(&app, t("host"), "name", kind, e["blocked"] == true, t("rule"), t("list"), "");
    }

    #[allow(clippy::too_many_arguments)]
    fn note(&self, app: &App, host: &str, category: Category, blocked: bool, rule: &str, list: &str, site: &str, requests: u64, saved: Saved) {
        let t = now();
        let again = blocked && {
            let mut r = self.tries.lock();
            if r.len() > 5000 { r.retain(|_, s| t.abs_diff(s.0) < 64); }
            if r.len() > 20_000 { r.clear(); }
            keeps_trying(r.entry((app.id.clone(), host.into())).or_default(), t)
        };
        let how = self.counting.read().get(&app.id).copied();
        let quiet = how == Some(Counting::Quiet);
        if let Some(how) = how.filter(|_| !quiet) {
            let mut r = self.repeats.lock();
            if r.len() > 5000 { r.clear(); }
            if !counts(how, r.entry((app.id.clone(), host.into(), category.as_str())).or_default(), t) { return; }
        }
        let hidden = host.is_empty() || { let h = self.hidden.read(); h.covers(host) || h.covers(site) };
        {
            let mut p = self.pending.lock();
            p.apps.entry(app.id.clone()).or_insert_with(|| (app.name.clone(), app.path.clone()));
            let hour = local_hour(t);
            let c = p.hours.entry((hour, app.id.clone())).or_default();
            c.requests += requests;
            c.blocked += blocked as u64;
            *match category { Category::Ad => &mut c.ads, Category::Tracker => &mut c.trackers, Category::Malware => &mut c.malware, Category::Annoyance => &mut c.annoyances } += 1;
            if saved != Saved::default() && !quiet { p.saved.entry(hour).or_default().add(saved); }
            if !hidden {
                let h = p.hosts.entry((app.id.clone(), host.into(), category.as_str())).or_default();
                h.0 += 1;
                h.1 += blocked as u64;
            }
            if !hidden && !quiet && !site.is_empty() && self.keep_sites.load(Ordering::Relaxed) {
                let s = p.sites.entry((website(site).into(), category.as_str())).or_default();
                s.0 += 1;
                s.1 += blocked as u64;
            }
        }
        if quiet { return; }
        let mut live = self.live.lock();
        if live.len() >= 400 { live.pop_front(); }
        let (host, rule, list, site) = if hidden { ("", "", "", "") } else { (host, rule, list, site) };
        live.push_back(Event {
            seq: self.seq.fetch_add(1, Ordering::Relaxed), time: t, app: app.id.clone(), app_name: app.name.clone(), path: app.path.clone(),
            host: host.into(), company: companies::owner(host), category: category.as_str(), blocked,
            rule: rule.chars().take(300).collect(), list: list.into(), site: site.into(), hidden, again,
        });
        drop(live);
        if !again { self.fresh.store(true, Ordering::Relaxed); }
        self.news.notify_one();
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        // The database first: whoever holds it sees every count exactly once, either there or still waiting.
        let mut db = self.db.lock();
        let p = std::mem::take(&mut *self.pending.lock());
        if p.hours.is_empty() { return Ok(()); }
        let r = Self::write(&mut db, &p);
        *self.ever.lock() = None;
        // A full or busy disk must not lose counts: they wait for the next try.
        if r.is_err() { self.pending.lock().add(p); }
        r
    }

    fn write(db: &mut Connection, p: &Pending) -> anyhow::Result<()> {
        let t = now();
        // The day the catches belong to, which just after midnight, or after a disk that was busy, is not the day they are written.
        let day = local_day(p.hours.keys().map(|k| k.0).max().unwrap_or(t));
        let tx = db.transaction()?;
        for (id, (name, path)) in &p.apps {
            tx.prepare_cached("INSERT INTO app VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET name=?2, path=?3, last=?4")?.execute(params![id, name, path, t as i64])?;
        }
        for ((at, app), c) in &p.hours {
            tx.prepare_cached("INSERT INTO hour VALUES(?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(at,app) DO UPDATE SET requests=requests+?3, ads=ads+?4, trackers=trackers+?5, malware=malware+?6, annoyances=annoyances+?7, blocked=blocked+?8")?
                .execute(params![*at as i64, app, c.requests as i64, c.ads as i64, c.trackers as i64, c.malware as i64, c.annoyances as i64, c.blocked as i64])?;
        }
        for ((app, host, cat), (seen, blocked)) in &p.hosts {
            tx.prepare_cached("INSERT INTO host VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(day,app,host,category) DO UPDATE SET seen=seen+?5, blocked=blocked+?6, last=?7")?
                .execute(params![day as i64, app, host, cat, *seen as i64, *blocked as i64, t as i64])?;
        }
        for ((site, cat), (seen, blocked)) in &p.sites {
            tx.prepare_cached("INSERT INTO site VALUES(?1,?2,?3,?4,?5) ON CONFLICT(day,site,category) DO UPDATE SET seen=seen+?4, blocked=blocked+?5")?
                .execute(params![day as i64, site, cat, *seen as i64, *blocked as i64])?;
        }
        for (at, s) in &p.saved {
            tx.prepare_cached("INSERT INTO saved VALUES(?1,?2,?3) ON CONFLICT(at) DO UPDATE SET bytes=bytes+?2, ms=ms+?3")?.execute(params![*at as i64, s.bytes as i64, s.ms as i64])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn saved(&self, since: u64, until: u64) -> anyhow::Result<Saved> {
        let db = self.db.lock();
        self.saved_of(&db, since, until)
    }

    fn saved_of(&self, db: &Connection, since: u64, until: u64) -> anyhow::Result<Saved> {
        let mut s = db.prepare_cached("SELECT coalesce(sum(bytes),0), coalesce(sum(ms),0) FROM saved WHERE at >= ?1 AND at < ?2")?
            .query_row([sql(since), sql(until)], |r| Ok(Saved { bytes: r.get::<_, i64>(0)? as u64, ms: r.get::<_, i64>(1)? as u64 }))?;
        for (at, v) in &self.pending.lock().saved { if *at >= since && *at < until { s.add(*v); } }
        Ok(s)
    }

    /// The day the savings started to be counted.
    pub fn saved_since(&self) -> u64 { self.db.lock().query_row("SELECT v FROM life WHERE k='saved_since'", [], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64 }

    pub fn totals(&self, since: u64, until: u64) -> anyhow::Result<Totals> {
        self.flush()?;
        Ok(self.db.lock().query_row(&format!("SELECT {SUMS} FROM hour WHERE at >= ?1 AND at < ?2 AND {SHOWN}"), [since as i64, sql(until)], |r| totals(r, 0))?)
    }

    /// The numbers the overview shows live, and the catches after `after`. Waits for no disk write.
    pub fn pulse(&self, since: u64, after: u64) -> anyhow::Result<Pulse> {
        let seq = self.newest();
        let db = self.db.lock();
        let sum = |since: u64| -> anyhow::Result<Totals> {
            let mut t = if since == 0 { self.ever(&db)? } else { Self::from(&db, since)? };
            let how = self.counting.read();
            for ((at, app), c) in &self.pending.lock().hours {
                if *at < since || how.get(app) == Some(&Counting::Quiet) { continue; }
                t.requests += c.requests; t.ads += c.ads; t.trackers += c.trackers; t.malware += c.malware; t.annoyances += c.annoyances; t.blocked += c.blocked;
            }
            Ok(t)
        };
        let life = Self::life_of(&db, &sum(0)?);
        Ok(Pulse { seq, totals: sum(since)?, life, saved: self.saved_of(&db, since, u64::MAX)?, saved_all: self.saved_of(&db, 0, u64::MAX)?, events: self.live(after) })
    }

    fn from(db: &Connection, since: u64) -> anyhow::Result<Totals> { Ok(db.prepare_cached(&format!("SELECT {SUMS} FROM hour WHERE at >= ?1 AND {SHOWN}"))?.query_row([sql(since)], |r| totals(r, 0))?) }

    fn ever(&self, db: &Connection) -> anyhow::Result<Totals> {
        let mut e = self.ever.lock();
        if e.is_none() { *e = Some(Self::from(db, 0)?); }
        Ok(e.clone().unwrap_or_default())
    }

    /// Grows with every catch.
    pub fn newest(&self) -> u64 { self.seq.load(Ordering::Relaxed) }

    fn life_of(db: &Connection, now: &Totals) -> Life {
        let g = |k: &str| db.query_row("SELECT v FROM life WHERE k=?1", [k], |r| r.get::<_, i64>(0)).unwrap_or(0) as u64;
        Life { since: g("since"), requests: g("requests") + now.requests, blocked: g("blocked") + now.blocked }
    }

    pub fn apps(&self, since: u64, until: u64) -> anyhow::Result<Vec<AppRow>> {
        self.flush()?;
        let db = self.db.lock();
        let mut q = db.prepare_cached(&format!("SELECT a.id, a.name, a.path, a.last, coalesce(n.hosts,0), a.id IN (SELECT id FROM quiet), {SUMS} FROM hour h JOIN app a ON a.id=h.app LEFT JOIN (SELECT app, count(DISTINCT host) hosts FROM host WHERE day >= ?2 AND day < ?3 GROUP BY app) n ON n.app=a.id WHERE h.at >= ?1 AND h.at < ?3 GROUP BY a.id ORDER BY sum(ads)+sum(trackers)+sum(malware)+sum(annoyances) DESC, sum(requests) DESC"))?;
        let rows = q.query_map(params![since as i64, local_day(since) as i64, sql(until)], |r| Ok(AppRow { id: r.get(0)?, name: r.get(1)?, path: r.get(2)?, last: r.get::<_, i64>(3)? as u64, hosts: r.get::<_, i64>(4)? as u64, quiet: r.get(5)?, t: totals(r, 6)? }))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn hosts(&self, app: Option<&str>, since: u64, until: u64) -> anyhow::Result<Vec<HostRow>> {
        self.flush()?;
        let db = self.db.lock();
        let mut q = db.prepare_cached("SELECT host, category, sum(seen), sum(blocked), max(last) FROM host WHERE (app=?1 OR ?1 IS NULL AND app NOT IN (SELECT id FROM quiet)) AND day >= ?2 AND day < ?3 GROUP BY host, category ORDER BY sum(seen) DESC")?;
        let rows = q.query_map(params![app, local_day(since) as i64, sql(until)], |r| {
            let host: String = r.get(0)?;
            Ok(HostRow { company: companies::owner(&host), host, category: r.get(1)?, seen: r.get::<_, i64>(2)? as u64, blocked: r.get::<_, i64>(3)? as u64, last: r.get::<_, i64>(4)? as u64 })
        })?;
        let hidden = self.hidden.read();
        Ok(rows.filter(|r| !r.as_ref().is_ok_and(|r| hidden.covers(&r.host))).take(300).collect::<Result<_, _>>()?)
    }

    /// Websites by how many ads and trackers they brought along.
    pub fn sites(&self, since: u64, until: u64) -> anyhow::Result<Vec<SiteRow>> {
        self.flush()?;
        let db = self.db.lock();
        let kind = |k: &str| format!("sum(CASE category WHEN '{k}' THEN seen ELSE 0 END)");
        let mut q = db.prepare_cached(&format!("SELECT site, sum(seen), {}, {}, {}, {}, sum(blocked) FROM site WHERE day >= ?1 AND day < ?2 GROUP BY site ORDER BY sum(seen) DESC", kind("ad"), kind("tracker"), kind("malware"), kind("annoyance")))?;
        let rows = q.query_map(params![local_day(since) as i64, sql(until)], |r| Ok(SiteRow { site: r.get(0)?, t: totals(r, 1)? }))?;
        let hidden = self.hidden.read();
        Ok(rows.filter(|r| !r.as_ref().is_ok_and(|r| hidden.covers(&r.site))).take(300).collect::<Result<_, _>>()?)
    }

    pub fn life(&self) -> anyhow::Result<Life> {
        self.flush()?;
        let db = self.db.lock();
        Ok(Self::life_of(&db, &self.ever(&db)?))
    }

    /// Erases every row that names a site for which `which` says yes. The totals stay: they name nobody.
    pub fn forget(&self, which: impl Fn(&str) -> bool) -> anyhow::Result<()> {
        // The database first, as in `flush`, so that nothing slips from memory to disk in between.
        let mut db = self.db.lock();
        {
            let mut p = self.pending.lock();
            p.sites.retain(|k, _| !which(&k.0));
            p.hosts.retain(|k, _| !which(&k.1));
        }
        self.live.lock().retain(|e| !which(&e.host) && !which(&e.site));
        let tx = db.transaction()?;
        for (table, column) in [("site", "site"), ("host", "host")] {
            let names: Vec<String> = tx.prepare(&format!("SELECT DISTINCT {column} FROM {table}"))?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
            for n in names.iter().filter(|n| which(n)) { tx.execute(&format!("DELETE FROM {table} WHERE {column}=?1"), [n])?; }
        }
        tx.commit()?;
        db.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Starts the count of one program anew.
    pub fn forget_app(&self, id: &str) -> anyhow::Result<()> {
        let mut db = self.db.lock();
        {
            let mut p = self.pending.lock();
            p.hours.retain(|k, _| k.1 != id);
            p.hosts.retain(|k, _| k.0 != id);
        }
        self.repeats.lock().retain(|k, _| k.0 != id);
        self.live.lock().retain(|e| e.app != id);
        let tx = db.transaction()?;
        for table in ["hour", "host"] { tx.execute(&format!("DELETE FROM {table} WHERE app=?1"), [id])?; }
        *self.ever.lock() = None;
        Ok(tx.commit()?)
    }

    pub fn forget_sites(&self) -> anyhow::Result<()> {
        self.pending.lock().sites.clear();
        self.db.lock().execute_batch("DELETE FROM site; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    pub fn series(&self, since: u64, until: u64, step: u64) -> anyhow::Result<Vec<Bucket>> {
        self.flush()?;
        let db = self.db.lock();
        let mut q = db.prepare_cached(&format!("SELECT at, {SUMS} FROM hour WHERE at >= ?1 AND at < ?2 AND {SHOWN} GROUP BY at ORDER BY at"))?;
        let mut out: Vec<Bucket> = vec![];
        for r in q.query_map([sql(since), sql(until)], |r| Ok((r.get::<_, i64>(0)? as u64, totals(r, 1)?)))? {
            let (at, t) = r?;
            let at = since + bucket(at, since, step, local_day) * step;
            match out.last_mut() {
                Some(b) if b.at == at => { let s = &mut b.t; s.requests += t.requests; s.ads += t.ads; s.trackers += t.trackers; s.malware += t.malware; s.annoyances += t.annoyances; s.blocked += t.blocked; }
                _ => out.push(Bucket { at, t }),
            }
        }
        Ok(out)
    }

    pub fn live(&self, after: u64) -> Vec<Event> {
        let h = self.hidden.read();
        self.live.lock().iter().filter(|e| e.seq > after).cloned().map(|e| {
            if e.hidden || !h.covers(&e.host) && !h.covers(&e.site) { return e; }
            // Hidden only after it was caught.
            Event { host: String::new(), company: None, rule: String::new(), list: String::new(), site: String::new(), hidden: true, ..e }
        }).collect()
    }

    pub fn clear(&self) -> anyhow::Result<()> {
        *self.pending.lock() = Default::default();
        self.live.lock().clear();
        let db = self.db.lock();
        *self.ever.lock() = None;
        db.execute_batch("DELETE FROM hour; DELETE FROM host; DELETE FROM app; DELETE FROM site; DELETE FROM saved; DELETE FROM life; VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
        db.execute("INSERT INTO life VALUES('since', ?1), ('saved_since', ?1)", [now() as i64])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_history_is_put_aside() {
        let dir = std::env::temp_dir().join(format!("dhaal-broken-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("stats.db"), vec![7u8; 9000]).unwrap();
        let s = Stats::open(&dir).unwrap();
        assert_eq!(s.totals(0, u64::MAX).unwrap(), Totals::default());
        assert!(dir.join("stats.broken.db").exists());
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_day_begins_at_midnight_everywhere() {
        // Half past midnight UTC: 06:30 in Dhaka, 06:00 in Delhi (+5:30).
        let t = 1_800_000_000 / 86_400 * 86_400 + 1800;
        assert_eq!((hour_at(t, 0), hour_at(t, 6 * 3600), hour_at(t, 19_800)), (t - 1800, t - 1800, t));
        // The first minute of a day in Delhi belongs to that day, not to the hour before.
        let midnight = t - 1800 - 19_800;
        assert_eq!((hour_at(midnight + 60, 19_800), hour_at(midnight - 60, 19_800)), (midnight, midnight - 3600));
    }

    #[test]
    fn the_sum_of_everything_is_never_an_old_one() {
        let dir = std::env::temp_dir().join(format!("dhaal-ever-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        let app = |id: &str| App { id: id.into(), name: id.into(), path: id.into(), browser: true };
        let hit = |id: &str, host: &str| s.hit(&app(id), host, "script", Category::Ad, true, "r", "l", "");
        let ever = || { let p = s.pulse(0, u64::MAX).unwrap().life.blocked; s.flush().unwrap(); assert_eq!((s.pulse(0, u64::MAX).unwrap().life.blocked, s.life().unwrap().blocked), (p, p)); p };
        assert_eq!(ever(), 0);
        hit("a", "x.com"); hit("a", "y.com"); hit("b", "x.com");
        assert_eq!(ever(), 3);
        let hosts: BTreeMap<String, u64> = s.apps(0, u64::MAX).unwrap().into_iter().map(|a| (a.id, a.hosts)).collect();
        assert_eq!(hosts, BTreeMap::from([("a".into(), 2), ("b".into(), 1)]));
        s.count_like(&BTreeMap::from([("b".into(), Counting::Quiet)]));
        assert_eq!(ever(), 2);
        s.count_like(&BTreeMap::new());
        assert_eq!(ever(), 3);
        s.forget_app("a").unwrap();
        assert_eq!(ever(), 1);
        s.clear().unwrap();
        assert_eq!(ever(), 0);
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Many connections count at once while the disk is written and the window reads: nothing is lost,
    /// nothing is counted twice, and the number never goes back.
    #[test]
    fn every_catch_is_counted_once_even_under_load() {
        let dir = std::env::temp_dir().join(format!("dhaal-load-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        let a = App { id: "a".into(), name: "A".into(), path: "a".into(), browser: true };
        let done = AtomicBool::new(false);
        std::thread::scope(|sc| {
            sc.spawn(|| while !done.load(Ordering::Relaxed) { s.flush().unwrap(); });
            sc.spawn(|| { let mut last = 0; while !done.load(Ordering::Relaxed) { let n = s.pulse(0, u64::MAX).unwrap().totals.blocked; assert!(n >= last, "{n} after {last}"); last = n; } });
            let work: Vec<_> = (0..8).map(|_| sc.spawn(|| for i in 0..500 { if i % 5 == 0 { s.plain(&a); s.cut(&a, "v.com", Category::Ad, "r", "l", ""); } else { s.hit(&a, "x.com", "script", Category::Tracker, true, "r", "l", ""); } })).collect();
            for w in work { w.join().unwrap(); }
            done.store(true, Ordering::Relaxed);
        });
        let want = Totals { requests: 4000, ads: 800, trackers: 3200, blocked: 4000, ..Default::default() };
        assert_eq!((s.pulse(0, 0).unwrap().totals, s.totals(0, u64::MAX).unwrap()), (want.clone(), want));
        assert_eq!(s.pulse(0, 3990).unwrap().events.len(), 10);
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_write_loses_nothing() {
        let dir = std::env::temp_dir().join(format!("dhaal-busy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        let a = App { id: "a".into(), name: "A".into(), path: "a".into(), browser: true };
        s.hit(&a, "x.com", "script", Category::Ad, true, "r", "l", "");
        s.db.lock().execute_batch("ALTER TABLE host RENAME TO away").unwrap();
        assert!(s.flush().is_err());
        s.hit(&a, "x.com", "script", Category::Ad, true, "r", "l", "");
        assert_eq!(s.pulse(0, 0).unwrap().totals.blocked, 2);
        s.db.lock().execute_batch("ALTER TABLE away RENAME TO host").unwrap();
        assert_eq!((s.totals(0, u64::MAX).unwrap().blocked, s.hosts(None, 0, u64::MAX).unwrap()[0].seen), (2, 2));
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn counts_per_app_and_never_names_ordinary_sites() {
        let dir = std::env::temp_dir().join(format!("dhaal-stats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        let a = App { id: "c:\\a.exe".into(), name: "A".into(), path: "C:\\a.exe".into(), browser: true };
        let b = App { id: "c:\\b.exe".into(), name: "B".into(), ..a.clone() };
        for _ in 0..3 { s.hit(&a, "google-analytics.com", "script", Category::Tracker, true, "||google-analytics.com^", "EasyPrivacy", "secret-site.example"); }
        s.hit(&a, "ads.x.com", "script", Category::Ad, false, "r", "l", "");
        s.plain(&a);
        s.flush().unwrap();
        s.hit(&b, "google-analytics.com", "script", Category::Tracker, true, "r", "l", "");
        assert_eq!(s.totals(0, u64::MAX).unwrap(), Totals { requests: 6, ads: 1, trackers: 4, blocked: 4, ..Default::default() });
        let apps = s.apps(0, u64::MAX).unwrap();
        assert_eq!((apps[0].name.as_str(), apps[0].t.trackers, apps[0].hosts), ("A", 3, 2));
        assert_eq!(apps[1].t.trackers, 1);
        let h = s.hosts(Some(&a.id), 0, u64::MAX).unwrap();
        assert_eq!((h[0].seen, h[0].blocked, h[0].company), (3, 3, Some("Google")));
        assert_eq!(s.hosts(None, 0, u64::MAX).unwrap()[0].seen, 4);
        assert_eq!(s.series(now() / 3600 * 3600, u64::MAX, 3600).unwrap().len(), 1);
        assert_eq!(s.live(4).len(), 1);
        assert!(s.sites(0, u64::MAX).unwrap().is_empty());
        assert!(s.apps(now() + 7200, u64::MAX).unwrap().is_empty() && s.hosts(None, 0, 1).unwrap().is_empty());
        assert_eq!((s.life().unwrap().requests, s.life().unwrap().blocked), (6, 4));
        drop(s);
        let disk: Vec<u8> = std::fs::read_dir(&dir).unwrap().flat_map(|f| std::fs::read(f.unwrap().path()).unwrap()).collect();
        assert!(!disk.windows(11).any(|w| w == b"secret-site"));
        // With the user's wish, the website is kept too, by its short name.
        let s = Stats::open(&dir).unwrap();
        s.keep_sites.store(true, Ordering::Relaxed);
        s.hit(&a, "x.ads.example", "script", Category::Ad, true, "r", "l", "www.news.com.bd");
        s.hit(&a, "x.ads.example", "script", Category::Tracker, false, "r", "l", "news.com.bd");
        let w = s.sites(0, u64::MAX).unwrap();
        assert_eq!((w[0].site.as_str(), w[0].t.clone()), ("news.com.bd", Totals { requests: 2, ads: 1, trackers: 1, blocked: 1, ..Default::default() }));
        s.forget_sites().unwrap();
        assert!(s.sites(0, u64::MAX).unwrap().is_empty());
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_day_stays_one_day_when_the_clock_is_changed() {
        const H: u64 = 3600;
        let since = 1_800_000_000 / 86_400 * 86_400;
        // Set back on the third day, which then has 25 hours, or forward: then it has 23.
        for long in [25, 23] {
            let starts = [0, 24, 48, 48 + long, 72 + long].map(|h| since + h * H);
            let midnight = |t: u64| *starts.iter().rev().find(|s| **s <= t).unwrap();
            for (day, w) in starts.windows(2).enumerate() { for at in (w[0]..w[1]).step_by(H as usize) { assert_eq!(bucket(at, since, 86_400, midnight), day as u64, "{long} {day}"); } }
        }
        assert_eq!(bucket(since + 5 * H, since, H, |_| unreachable!()), 5);
        // What this PC says about now, and that a day begins at its own beginning, at any time of the year.
        #[cfg(windows)]
        assert_eq!(offset(now()), time::UtcOffset::current_local_offset().unwrap().whole_seconds() as i64);
        for i in 0..366 { let d = local_day(now() - i * 86_400); assert_eq!(local_day(d), d); }
    }

    #[test]
    fn a_server_that_is_tried_without_end_is_told_from_a_page_that_loads() {
        let last = |at: &mut dyn Iterator<Item = u64>| { let mut seen = (0, 0); at.map(|t| keeps_trying(&mut seen, t)).last().unwrap() };
        // Seventy a second: known after ten seconds, and from then on.
        assert!(!last(&mut (0..9).flat_map(|s| [1000 + s; 70])) && last(&mut (0..10).flat_map(|s| [1000 + s; 70])) && last(&mut (0..500).flat_map(|s| [1000 + s; 70])));
        // Once in five seconds is a row as well; once in ten is not.
        assert!(last(&mut (0..20).map(|i| 1000 + i * 5)) && !last(&mut (0..200).map(|i| 1000 + i * 10)));
        // Two hundred at once from one page, and a new page every minute.
        assert!(!last(&mut (0..50).flat_map(|p| (0..200).map(move |i| 1000 + p * 60 + i / 100))));
        // After a silence, and after the clock was set back, it starts anew.
        assert!(!last(&mut (0..60).map(|s| 1000 + s).chain([1123])) && !last(&mut (0..60).map(|s| 5000 + s).chain([1000])));
        assert!(!last(&mut (0..60).map(|s| 1000 + s).chain([u64::MAX])));

        let dir = std::env::temp_dir().join(format!("dhaal-tries-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        let a = App { id: "a".into(), name: "A".into(), path: "a".into(), browser: false };
        s.tries.lock().insert(("a".into(), "x.com".into()), (now(), u64::MAX));
        // A repeated try counts like any other and is only marked; another server of the same program is not.
        s.hit(&a, "x.com", "sealed", Category::Tracker, true, "r", "l", "");
        assert!(!s.fresh.load(Ordering::Relaxed));
        s.hit(&a, "y.com", "sealed", Category::Tracker, true, "r", "l", "");
        assert!(s.fresh.load(Ordering::Relaxed));
        assert_eq!(s.live(0).iter().map(|e| e.again).collect::<Vec<_>>(), [true, false]);
        assert_eq!(s.pulse(0, 0).unwrap().totals.blocked, 2);
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn repeated_tries_count_as_the_user_likes() {
        let tries = |how: Counting, at: &[u64]| { let mut seen = (0, 0); at.iter().filter(|t| counts(how, &mut seen, **t)).count() };
        // Forty a second for two minutes.
        let storm: Vec<u64> = (0..120).flat_map(|s| [1000 + s; 40]).collect();
        assert_eq!((tries(Counting::Once(1), &storm), tries(Counting::Once(60), &storm), tries(Counting::Once(3600), &storm)), (120, 2, 1));
        assert_eq!((tries(Counting::OneIn(10), &storm), tries(Counting::OneIn(100), &storm), tries(Counting::OneIn(1000), &storm)), (480, 48, 5));
        // A clock that was set back.
        assert_eq!(tries(Counting::Once(60), &[5000, 5001, 1000, 1001]), 2);

        let dir = std::env::temp_dir().join(format!("dhaal-counting-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        s.keep_sites.store(true, Ordering::Relaxed);
        let (a, b) = (App { id: "a".into(), name: "A".into(), path: "a".into(), browser: false }, App { id: "b".into(), name: "B".into(), path: "b".into(), browser: true });
        let hit = |s: &Stats, app: &App, host: &str| s.hit(app, host, "sealed", Category::Tracker, true, "r", "l", "news.example");
        let all = |s: &Stats| (s.pulse(0, 0).unwrap().totals.blocked, s.totals(0, u64::MAX).unwrap().blocked, s.life().unwrap().blocked, s.series(0, u64::MAX, 86_400).unwrap().iter().map(|b| b.t.blocked).sum::<u64>());
        let like = |s: &Stats, how: Option<Counting>| s.count_like(&how.map(|h| ("a".to_string(), h)).into_iter().collect());
        like(&s, Some(Counting::OneIn(100)));
        for _ in 0..250 { hit(&s, &a, "x.com"); }
        // Another server, and another program, are not repeats.
        hit(&s, &a, "y.com");
        for _ in 0..5 { hit(&s, &b, "x.com"); }
        assert_eq!(all(&s), (9, 9, 9, 9));
        assert_eq!((s.live(0).len(), s.saved(0, u64::MAX).unwrap().bytes), (9, 9 * 1_500));

        // Not shown: gone from every total and list, with what was there before, but kept for its own page.
        like(&s, Some(Counting::Quiet));
        assert_eq!(all(&s), (5, 5, 5, 5));
        assert!(s.live(0).len() == 5 && s.live(0).iter().all(|e| e.app == "b"));
        let (seq, sites) = (s.newest(), s.sites(0, u64::MAX).unwrap()[0].t.blocked);
        for _ in 0..7 { hit(&s, &a, "x.com"); }
        assert_eq!((all(&s), s.newest()), ((5, 5, 5, 5), seq));
        assert_eq!((s.sites(0, u64::MAX).unwrap()[0].t.blocked, s.saved(0, u64::MAX).unwrap().bytes), (sites, 9 * 1_500));
        assert_eq!(s.apps(0, u64::MAX).unwrap().iter().map(|r| (r.id.as_str(), r.t.blocked, r.quiet)).collect::<Vec<_>>(), [("a", 11, true), ("b", 5, false)]);
        assert_eq!((s.hosts(None, 0, u64::MAX).unwrap()[0].seen, s.hosts(Some("a"), 0, u64::MAX).unwrap()[0].seen), (5, 10));
        // Also after a restart, and no longer when the settings say nothing of it.
        drop(s);
        let s = Stats::open(&dir).unwrap();
        assert_eq!(all(&s), (5, 5, 5, 5));
        like(&s, None);
        assert_eq!(all(&s), (16, 16, 16, 16));
        s.forget_app("a").unwrap();
        assert_eq!((all(&s), s.apps(0, u64::MAX).unwrap().len()), ((5, 5, 5, 5), 1));
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn savings_come_only_from_what_was_stopped() {
        let dir = std::env::temp_dir().join(format!("dhaal-saved-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        let web = App { id: "b".into(), name: "B".into(), browser: true, path: "p".into() };
        let other = App { id: "c".into(), name: "C".into(), browser: false, path: "p".into() };
        let of = |s: &Stats| s.saved(0, u64::MAX).unwrap();
        s.plain(&web);
        s.hit(&web, "x.com", "script", Category::Ad, false, "r", "l", "");
        assert_eq!(of(&s), Saved::default());
        s.hit(&web, "x.com", "script", Category::Ad, true, "r", "l", "");
        s.hit(&web, "x.com", "ping", Category::Tracker, true, "r", "l", "");
        s.hit(&other, "x.com", "sealed", Category::Tracker, true, "r", "l", "");
        assert_eq!(of(&s), Saved { bytes: 41_750, ms: 50 });
        // Only an ad inside a YouTube video counts as a video ad.
        s.cut(&web, "www.youtube.com", Category::Ad, "||www.youtube.com/x$replace=/\"adSlots\"/\"no_ads\"/", "l", "");
        s.cut(&web, "news.example", Category::Ad, "adPlacements", "l", "");
        assert_eq!(of(&s), Saved { bytes: 41_750, ms: 50 });
        s.cut(&web, "www.youtube.com", Category::Ad, "ytInitialPlayerResponse.adPlacements", "l", "");
        let all = Saved { bytes: 641_750, ms: 5_050 };
        assert_eq!(of(&s), all);
        // The same from memory and from disk, and after a restart.
        s.flush().unwrap();
        assert_eq!((of(&s), s.pulse(0, 0).unwrap().saved), (all, all));
        s.db.lock().execute("UPDATE saved SET at = 3600", []).unwrap();
        drop(s);
        for _ in 0..2 {
            let s = Stats::open(&dir).unwrap();
            // Too old for a date, still in the sum.
            assert_eq!((of(&s), s.saved(1, u64::MAX).unwrap()), (all, Saved::default()));
        }
        let s = Stats::open(&dir).unwrap();
        s.clear().unwrap();
        assert_eq!(of(&s), Saved::default());
        assert!(s.saved_since() > 0);
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_names_go_while_dhaal_keeps_running() {
        let dir = std::env::temp_dir().join(format!("dhaal-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        s.keep_sites.store(true, Ordering::Relaxed);
        let a = App { id: "b".into(), name: "B".into(), browser: true, path: "p".into() };
        s.hit(&a, "ads.example", "image", Category::Ad, true, "r", "l", "news.example");
        s.flush().unwrap();
        s.tidy().unwrap();
        assert_eq!(s.sites(0, u64::MAX).unwrap().len(), 1);
        for _ in 0..2 { Stats::drop_old(&s.db.lock(), now() + (KEEP_DAYS + 2) * 86_400).unwrap(); }
        assert!(s.sites(0, u64::MAX).unwrap().is_empty() && s.hosts(None, 0, u64::MAX).unwrap().is_empty());
        assert_eq!((s.totals(0, u64::MAX).unwrap().blocked, s.life().unwrap().blocked), (0, 1));
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_hidden_site_is_counted_but_never_named() {
        let dir = std::env::temp_dir().join(format!("dhaal-hidden-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Stats::open(&dir).unwrap();
        s.keep_sites.store(true, Ordering::Relaxed);
        let a = App { id: "b".into(), name: "B".into(), browser: true, path: "p".into() };
        let hit = |host: &str, site: &str| s.hit(&a, host, "image", Category::Ad, true, "||rule-of-it^", "l", site);
        let on_disk = |name: &str| std::fs::read_dir(&dir).unwrap().any(|f| std::fs::read(f.unwrap().path()).unwrap().windows(name.len()).any(|w| w == name.as_bytes()));
        // Caught before it was hidden.
        hit("ads.early.example", "early.example");
        hit("ads.example", "news.example");
        s.flush().unwrap();
        assert!(on_disk("early.example"));
        *s.hidden.write() = Hidden { sites: ["early.example".into(), "secret.example".into()].into(), adult: true };
        // Its own servers, and others that were reached from it.
        hit("img.secret.example", "secret.example");
        hit("adserver-of-it.example", "secret.example");
        hit("cdn.some-porn.example", "");
        s.flush().unwrap();
        for name in ["secret.example", "adserver-of-it", "some-porn"] { assert!(!on_disk(name), "{name}"); }
        let names = |s: &Stats| (s.hosts(None, 0, u64::MAX).unwrap().into_iter().map(|h| h.host).collect::<Vec<_>>(), s.sites(0, u64::MAX).unwrap().into_iter().map(|h| h.site).collect::<Vec<_>>());
        assert_eq!(names(&s), (vec!["ads.example".to_string()], vec!["news.example".to_string()]));
        // Counted like any other.
        assert_eq!(s.totals(0, u64::MAX).unwrap().blocked, 5);
        let live = s.live(0);
        assert_eq!(live.iter().map(|e| e.hidden).collect::<Vec<_>>(), [true, false, true, true, true]);
        assert!(live.iter().filter(|e| e.hidden).all(|e| e.host.is_empty() && e.site.is_empty() && e.rule.is_empty() && e.company.is_none()));
        // Shown again: what was kept from before comes back, the rest was never written.
        *s.hidden.write() = Hidden::default();
        assert_eq!(names(&s).1.len(), 2);
        // Reset: gone from the lists, the disk and the feed. The totals stay.
        s.forget(|n| n.ends_with("early.example")).unwrap();
        assert_eq!(names(&s), (vec!["ads.example".to_string()], vec!["news.example".to_string()]));
        assert!(!on_disk("early.example") && s.live(0).iter().all(|e| !e.host.contains("early")));
        assert_eq!(s.totals(0, u64::MAX).unwrap().blocked, 5);
        assert!(on_disk("news.example"));
        s.forget_sites().unwrap();
        assert!(!on_disk("\0news"));
        s.clear().unwrap();
        assert!(!on_disk("ads.example") && !on_disk("news.example"));
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
