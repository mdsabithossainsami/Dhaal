//! What each program tried to send and what was stopped. Written to disk: servers that are on a
//! filter list, and (unless switched off) the websites that used them. Other browsing is counted, never named.

use crate::{companies, lists::Category, procs::App};
use parking_lot::Mutex;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::{collections::{HashMap, VecDeque}, path::Path, sync::atomic::{AtomicBool, AtomicU64, Ordering}, time::{SystemTime, UNIX_EPOCH}};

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
}

#[derive(Default, Clone, Copy)]
struct Count { requests: u64, ads: u64, trackers: u64, malware: u64, annoyances: u64, blocked: u64 }

#[derive(Default)]
struct Pending {
    apps: HashMap<String, (String, String)>,
    hours: HashMap<(u64, String), Count>,
    hosts: HashMap<(String, String, &'static str), (u64, u64)>,
    sites: HashMap<(String, &'static str), (u64, u64)>,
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
    }
}

pub struct Stats {
    db: Mutex<Connection>,
    pending: Mutex<Pending>,
    live: Mutex<VecDeque<Event>>,
    seq: AtomicU64,
    pub keep_sites: AtomicBool,
    /// Rings after every catch, so that the window can show it at once.
    pub news: tokio::sync::Notify,
}

#[derive(Serialize, Default, Debug, Clone, PartialEq)]
pub struct Totals { pub requests: u64, pub ads: u64, pub trackers: u64, pub malware: u64, pub annoyances: u64, pub blocked: u64 }
#[derive(Serialize, Debug)]
pub struct AppRow { pub id: String, pub name: String, pub path: String, #[serde(flatten)] pub t: Totals, pub hosts: u64, pub last: u64 }
#[derive(Serialize, Debug)]
pub struct HostRow { pub host: String, pub company: Option<&'static str>, pub category: String, pub seen: u64, pub blocked: u64, pub last: u64 }
#[derive(Serialize, Debug)]
pub struct SiteRow { pub site: String, #[serde(flatten)] pub t: Totals }
#[derive(Serialize, Debug)]
pub struct Life { pub since: u64, pub requests: u64, pub blocked: u64 }
#[derive(Serialize, Debug)]
pub struct Bucket { pub at: u64, #[serde(flatten)] pub t: Totals }
/// The numbers at one moment. A higher `seq` is newer.
#[derive(Serialize, Debug)]
pub struct Pulse { pub seq: u64, pub totals: Totals, pub life: Life, pub events: Vec<Event> }

pub fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

/// `news.example.com` -> `example.com`: what people call a website.
fn website(host: &str) -> &str {
    if host.parse::<std::net::IpAddr>().is_ok() { return host; }
    addr::parse_domain_name(host).ok().and_then(|d| d.root()).unwrap_or(host)
}

/// Midnight of the day `t` falls on, by this PC's clock.
fn local_day(t: u64) -> u64 {
    let off = time::UtcOffset::current_local_offset().map_or(0, |o| o.whole_seconds() as i64);
    ((t as i64 + off).div_euclid(86_400) * 86_400 - off).max(0) as u64
}

pub const KEEP_DAYS: u64 = 90;
fn sql(t: u64) -> i64 { t.min(i64::MAX as u64) as i64 }

const SUMS: &str = "coalesce(sum(requests),0),coalesce(sum(ads),0),coalesce(sum(trackers),0),coalesce(sum(malware),0),coalesce(sum(annoyances),0),coalesce(sum(blocked),0)";
fn totals(r: &rusqlite::Row, at: usize) -> rusqlite::Result<Totals> {
    let g = |i: usize| r.get::<_, i64>(at + i).map(|v| v as u64);
    Ok(Totals { requests: g(0)?, ads: g(1)?, trackers: g(2)?, malware: g(3)?, annoyances: g(4)?, blocked: g(5)? })
}

impl Stats {
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let db = Connection::open(dir.join("stats.db"))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS app(id TEXT PRIMARY KEY, name TEXT, path TEXT, last INTEGER);
            CREATE TABLE IF NOT EXISTS hour(at INTEGER, app TEXT, requests INTEGER, ads INTEGER, trackers INTEGER, malware INTEGER, annoyances INTEGER, blocked INTEGER, PRIMARY KEY(at, app)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS host(day INTEGER, app TEXT, host TEXT, category TEXT, seen INTEGER, blocked INTEGER, last INTEGER, PRIMARY KEY(day, app, host, category)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS site(day INTEGER, site TEXT, category TEXT, seen INTEGER, blocked INTEGER, PRIMARY KEY(day, site, category)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS life(k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID;")?;
        let old = now().saturating_sub(KEEP_DAYS * 86_400);
        // Old rows go; only their sums stay, for the count since the first day.
        db.execute("INSERT OR IGNORE INTO life VALUES('since', coalesce((SELECT min(at) FROM hour), ?1))", [now() as i64])?;
        for k in ["requests", "blocked"] {
            db.execute(&format!("INSERT INTO life VALUES('{k}', (SELECT coalesce(sum({k}),0) FROM hour WHERE at < ?1)) ON CONFLICT(k) DO UPDATE SET v=v+excluded.v"), [old as i64])?;
        }
        db.execute("DELETE FROM site WHERE day < ?1", [old as i64])?;
        db.execute("DELETE FROM hour WHERE at < ?1", [old as i64])?;
        db.execute("DELETE FROM host WHERE day < ?1", [old as i64])?;
        Ok(Self { db: Mutex::new(db), pending: Default::default(), live: Default::default(), seq: AtomicU64::new(1), keep_sites: AtomicBool::new(false), news: Default::default() })
    }

    /// An ordinary request.
    pub fn plain(&self, app: &App) {
        let mut p = self.pending.lock();
        p.apps.entry(app.id.clone()).or_insert_with(|| (app.name.clone(), app.path.clone()));
        p.hours.entry((now() / 3600 * 3600, app.id.clone())).or_default().requests += 1;
    }

    /// A request that a filter list knows. `blocked` is false when it was let through on the user's wish.
    #[allow(clippy::too_many_arguments)]
    pub fn hit(&self, app: &App, host: &str, category: Category, blocked: bool, rule: &str, list: &str, site: &str) {
        self.note(app, host, category, blocked, rule, list, site, 1);
    }

    /// Ads or trackers cut out of an answer. The request itself went through and has been counted by `plain`.
    pub fn cut(&self, app: &App, host: &str, category: Category, rule: &str, list: &str, site: &str) {
        self.note(app, host, category, true, rule, list, site, 0);
    }

    #[allow(clippy::too_many_arguments)]
    fn note(&self, app: &App, host: &str, category: Category, blocked: bool, rule: &str, list: &str, site: &str, requests: u64) {
        let t = now();
        {
            let mut p = self.pending.lock();
            p.apps.entry(app.id.clone()).or_insert_with(|| (app.name.clone(), app.path.clone()));
            let c = p.hours.entry((t / 3600 * 3600, app.id.clone())).or_default();
            c.requests += requests;
            c.blocked += blocked as u64;
            *match category { Category::Ad => &mut c.ads, Category::Tracker => &mut c.trackers, Category::Malware => &mut c.malware, Category::Annoyance => &mut c.annoyances } += 1;
            let h = p.hosts.entry((app.id.clone(), host.into(), category.as_str())).or_default();
            h.0 += 1;
            h.1 += blocked as u64;
            if !site.is_empty() && self.keep_sites.load(Ordering::Relaxed) {
                let s = p.sites.entry((website(site).into(), category.as_str())).or_default();
                s.0 += 1;
                s.1 += blocked as u64;
            }
        }
        let mut live = self.live.lock();
        if live.len() >= 400 { live.pop_front(); }
        live.push_back(Event {
            seq: self.seq.fetch_add(1, Ordering::Relaxed), time: t, app: app.id.clone(), app_name: app.name.clone(), path: app.path.clone(),
            host: host.into(), company: companies::owner(host), category: category.as_str(), blocked,
            rule: rule.chars().take(300).collect(), list: list.into(), site: site.into(),
        });
        drop(live);
        self.news.notify_one();
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        // The database first: whoever holds it sees every count exactly once, either there or still waiting.
        let mut db = self.db.lock();
        let p = std::mem::take(&mut *self.pending.lock());
        if p.hours.is_empty() { return Ok(()); }
        let r = Self::write(&mut db, &p);
        // A full or busy disk must not lose counts: they wait for the next try.
        if r.is_err() { self.pending.lock().add(p); }
        r
    }

    fn write(db: &mut Connection, p: &Pending) -> anyhow::Result<()> {
        let t = now();
        let day = local_day(t);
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
        tx.commit()?;
        Ok(())
    }

    pub fn totals(&self, since: u64, until: u64) -> anyhow::Result<Totals> {
        self.flush()?;
        Ok(self.db.lock().query_row(&format!("SELECT {SUMS} FROM hour WHERE at >= ?1 AND at < ?2"), [since as i64, sql(until)], |r| totals(r, 0))?)
    }

    /// The numbers the overview shows live, and the catches after `after`. Waits for no disk write.
    pub fn pulse(&self, since: u64, after: u64) -> anyhow::Result<Pulse> {
        let seq = self.newest();
        let db = self.db.lock();
        let sum = |since: u64| -> anyhow::Result<Totals> {
            let mut t = db.prepare_cached(&format!("SELECT {SUMS} FROM hour WHERE at >= ?1"))?.query_row([sql(since)], |r| totals(r, 0))?;
            for ((at, _), c) in &self.pending.lock().hours {
                if *at < since { continue; }
                t.requests += c.requests; t.ads += c.ads; t.trackers += c.trackers; t.malware += c.malware; t.annoyances += c.annoyances; t.blocked += c.blocked;
            }
            Ok(t)
        };
        let life = Self::life_of(&db, &sum(0)?);
        Ok(Pulse { seq, totals: sum(since)?, life, events: self.live(after) })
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
        let mut q = db.prepare_cached(&format!("SELECT a.id, a.name, a.path, a.last, (SELECT count(DISTINCT host) FROM host WHERE app=a.id AND day >= ?2 AND day < ?3), {SUMS} FROM hour h JOIN app a ON a.id=h.app WHERE h.at >= ?1 AND h.at < ?3 GROUP BY a.id ORDER BY sum(ads)+sum(trackers)+sum(malware)+sum(annoyances) DESC, sum(requests) DESC"))?;
        let rows = q.query_map(params![since as i64, local_day(since) as i64, sql(until)], |r| Ok(AppRow { id: r.get(0)?, name: r.get(1)?, path: r.get(2)?, last: r.get::<_, i64>(3)? as u64, hosts: r.get::<_, i64>(4)? as u64, t: totals(r, 5)? }))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn hosts(&self, app: Option<&str>, since: u64, until: u64) -> anyhow::Result<Vec<HostRow>> {
        self.flush()?;
        let db = self.db.lock();
        let mut q = db.prepare_cached("SELECT host, category, sum(seen), sum(blocked), max(last) FROM host WHERE (?1 IS NULL OR app=?1) AND day >= ?2 AND day < ?3 GROUP BY host, category ORDER BY sum(seen) DESC LIMIT 300")?;
        let rows = q.query_map(params![app, local_day(since) as i64, sql(until)], |r| {
            let host: String = r.get(0)?;
            Ok(HostRow { company: companies::owner(&host), host, category: r.get(1)?, seen: r.get::<_, i64>(2)? as u64, blocked: r.get::<_, i64>(3)? as u64, last: r.get::<_, i64>(4)? as u64 })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Websites by how many ads and trackers they brought along.
    pub fn sites(&self, since: u64, until: u64) -> anyhow::Result<Vec<SiteRow>> {
        self.flush()?;
        let db = self.db.lock();
        let kind = |k: &str| format!("sum(CASE category WHEN '{k}' THEN seen ELSE 0 END)");
        let mut q = db.prepare_cached(&format!("SELECT site, sum(seen), {}, {}, {}, {}, sum(blocked) FROM site WHERE day >= ?1 AND day < ?2 GROUP BY site ORDER BY sum(seen) DESC LIMIT 300", kind("ad"), kind("tracker"), kind("malware"), kind("annoyance")))?;
        let rows = q.query_map(params![local_day(since) as i64, sql(until)], |r| Ok(SiteRow { site: r.get(0)?, t: totals(r, 1)? }))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn life(&self) -> anyhow::Result<Life> {
        let now = self.totals(0, u64::MAX)?;
        Ok(Self::life_of(&self.db.lock(), &now))
    }

    pub fn forget_sites(&self) -> anyhow::Result<()> {
        self.pending.lock().sites.clear();
        self.db.lock().execute_batch("DELETE FROM site; VACUUM;")?;
        Ok(())
    }

    pub fn series(&self, since: u64, until: u64, step: u64) -> anyhow::Result<Vec<Bucket>> {
        self.flush()?;
        let db = self.db.lock();
        let mut q = db.prepare_cached(&format!("SELECT (at-?1)/?2, {SUMS} FROM hour WHERE at >= ?1 AND at < ?3 GROUP BY 1 ORDER BY 1"))?;
        let rows = q.query_map(params![since as i64, step as i64, sql(until)], |r| Ok(Bucket { at: since + r.get::<_, i64>(0)? as u64 * step, t: totals(r, 1)? }))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn live(&self, after: u64) -> Vec<Event> { self.live.lock().iter().filter(|e| e.seq > after).cloned().collect() }

    pub fn clear(&self) -> anyhow::Result<()> {
        *self.pending.lock() = Default::default();
        self.live.lock().clear();
        self.db.lock().execute_batch("DELETE FROM hour; DELETE FROM host; DELETE FROM app; DELETE FROM site; DELETE FROM life; VACUUM;")?;
        self.db.lock().execute("INSERT INTO life VALUES('since', ?1)", [now() as i64])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let work: Vec<_> = (0..8).map(|_| sc.spawn(|| for i in 0..500 { if i % 5 == 0 { s.plain(&a); s.cut(&a, "v.com", Category::Ad, "r", "l", ""); } else { s.hit(&a, "x.com", Category::Tracker, true, "r", "l", ""); } })).collect();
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
        s.hit(&a, "x.com", Category::Ad, true, "r", "l", "");
        s.db.lock().execute_batch("ALTER TABLE host RENAME TO away").unwrap();
        assert!(s.flush().is_err());
        s.hit(&a, "x.com", Category::Ad, true, "r", "l", "");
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
        for _ in 0..3 { s.hit(&a, "google-analytics.com", Category::Tracker, true, "||google-analytics.com^", "EasyPrivacy", "secret-site.example"); }
        s.hit(&a, "ads.x.com", Category::Ad, false, "r", "l", "");
        s.plain(&a);
        s.flush().unwrap();
        s.hit(&b, "google-analytics.com", Category::Tracker, true, "r", "l", "");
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
        s.hit(&a, "x.ads.example", Category::Ad, true, "r", "l", "www.news.com.bd");
        s.hit(&a, "x.ads.example", Category::Tracker, false, "r", "l", "news.com.bd");
        let w = s.sites(0, u64::MAX).unwrap();
        assert_eq!((w[0].site.as_str(), w[0].t.clone()), ("news.com.bd", Totals { requests: 2, ads: 1, trackers: 1, blocked: 1, ..Default::default() }));
        s.forget_sites().unwrap();
        assert!(s.sites(0, u64::MAX).unwrap().is_empty());
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
