//! A name service of our own. Many programs on Linux pay no attention to the proxy setting, but every one of them has to
//! ask for a server's address first. Known ad, tracker and malware servers get no address here; every other question
//! goes on, unchanged, to the name server this network uses anyway.
//!
//! It answers on an address of its own in 127.0.0.0/8, so that it is in nobody's way, and passes everything on unfiltered at a
//! second port: the shield's proxy asks there, because it decides for itself, and more exactly, what to stop.

use crate::{core::Core, lists::Category, net::{is_inside, old_kind}, procs::App, sensitive, shield::Verdict};
use anyhow::{bail, Context, Result};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use std::{collections::HashSet, fs, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, num::NonZeroUsize, sync::{atomic::{AtomicUsize, Ordering::Relaxed}, Arc}, time::{Duration, Instant}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream, UdpSocket}, sync::Semaphore};

pub const HERE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 77);
/// Answers are not filtered here.
pub const CLEAN: u16 = 5380;
/// Always leads to `HERE`: that shows whether this computer really asks us.
pub const SIGN: &str = "status.dhaal.home.arpa";
/// Only for a computer where no name server can be found out.
const PUBLIC: [SocketAddr; 2] = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53), SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)];

/// Seconds. Short, because the system keeps answers too, and a website that was just allowed should work soon.
const NOWHERE_FOR: u32 = 10;
/// Firefox asks for this name to find out whether the network wants to answer names itself, as this one does.
const CANARY: &str = "use-application-dns.net";

const A: u16 = 1;
const CNAME: u16 = 5;
const AAAA: u16 = 28;
const OPT: u16 = 41;

// ---- reading and writing messages (RFC 1035)

fn u16_at(m: &[u8], at: usize) -> Option<u16> { Some(u16::from_be_bytes([*m.get(at)?, *m.get(at + 1)?])) }

/// The name at `at`, in lower case, and where the message goes on after it.
fn name_at(m: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut name, mut after, mut jumps) = (String::new(), None, 0);
    loop {
        let len = *m.get(at)? as usize;
        match len {
            0 => return Some((name, after.unwrap_or(at + 1))),
            1..=63 => {
                let label = m.get(at + 1..at + 1 + len)?;
                if name.len() + len > 254 { return None; }
                if !name.is_empty() { name.push('.'); }
                // Anything odd (a dot inside a label, for example) must not turn into another name.
                name.extend(label.iter().map(|b| if b.is_ascii_graphic() && *b != b'.' { b.to_ascii_lowercase() as char } else { '?' }));
                at += 1 + len;
            }
            192.. => {
                after.get_or_insert(at + 2);
                jumps += 1;
                // A name that points at itself would never end.
                if jumps > 20 { return None; }
                at = (u16_at(m, at)? & 0x3fff) as usize;
            }
            _ => return None,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Question { name: String, kind: u16, end: usize }

fn question(m: &[u8]) -> Option<Question> {
    // One question, of the ordinary kind.
    if m.len() < 17 || u16_at(m, 4)? != 1 { return None; }
    let (name, at) = name_at(m, 12)?;
    Some(Question { name, kind: u16_at(m, at)?, end: at + 4 }).filter(|q| q.end <= m.len())
}
fn is_query(m: &[u8]) -> bool { m.len() > 12 && m[2] & 0xf8 == 0 }

struct Record { kind: u16, ttl_at: usize, data: std::ops::Range<usize>, answer: bool }

fn records(m: &[u8]) -> Option<Vec<Record>> {
    let mut at = question(m)?.end;
    let answers = u16_at(m, 6)? as usize;
    let all = answers + u16_at(m, 8)? as usize + u16_at(m, 10)? as usize;
    let mut out = vec![];
    for i in 0..all {
        at = name_at(m, at)?.1;
        let len = u16_at(m, at + 8)? as usize;
        let data = at + 10..at + 10 + len;
        if data.end > m.len() { return None; }
        out.push(Record { kind: u16_at(m, at)?, ttl_at: at + 4, data: data.clone(), answer: i < answers });
        at = data.end;
    }
    Some(out)
}

/// An answer made here: this address, or that there is none.
fn own_answer(query: &[u8], q: &Question, ip: Option<IpAddr>, code: u8, ttl: u32) -> Vec<u8> {
    let mut m = query[..q.end].to_vec();
    // An answer, with the "recursion wished" of the question, and "recursion possible".
    m[2] = 0x80 | query[2] & 0x01;
    m[3] = 0x80 | code;
    m[6..12].fill(0);
    let data = match (q.kind, ip) { (A, Some(IpAddr::V4(a))) => a.octets().to_vec(), (AAAA, Some(IpAddr::V6(a))) => a.octets().to_vec(), _ => return m };
    m[7] = 1;
    m.extend([0xc0, 12]);
    m.extend(q.kind.to_be_bytes());
    m.extend([0, 1]);
    m.extend(ttl.to_be_bytes());
    m.extend((data.len() as u16).to_be_bytes());
    m.extend(data);
    m
}

/// The shortest time that something in this answer is good for, in seconds. `None`: do not keep it.
fn good_for(m: &[u8]) -> Option<u32> {
    // Whole, and either an answer or "there is no such name".
    if m[2] & 0x02 != 0 || !matches!(m[3] & 0x0f, 0 | 3) { return None; }
    let r = records(m)?;
    let least = r.iter().filter(|r| r.kind != OPT).filter_map(|r| Some(u32::from_be_bytes(m.get(r.ttl_at..r.ttl_at + 4)?.try_into().ok()?))).min()?;
    // "Nothing there" is not kept long: the name may just be on its way.
    Some(least.min(if r.iter().any(|r| r.answer) { 3600 } else { 60 }))
}

fn aged(m: &mut [u8], secs: u32) {
    for r in records(m).unwrap_or_default().iter().filter(|r| r.kind != OPT) {
        let left = u32::from_be_bytes([m[r.ttl_at], m[r.ttl_at + 1], m[r.ttl_at + 2], m[r.ttl_at + 3]]).saturating_sub(secs);
        m[r.ttl_at..r.ttl_at + 4].copy_from_slice(&left.to_be_bytes());
    }
}

/// Names this answer leads through, and the addresses it gives.
fn leads_to(m: &[u8]) -> (Vec<String>, Vec<IpAddr>) {
    let (mut names, mut ips) = (vec![], vec![]);
    for r in records(m).unwrap_or_default().iter().filter(|r| r.answer) {
        let d = &m[r.data.clone()];
        match r.kind {
            CNAME => names.extend(name_at(m, r.data.start).map(|n| n.0)),
            A => ips.extend(<[u8; 4]>::try_from(d).map(IpAddr::from)),
            AAAA => ips.extend(<[u8; 16]>::try_from(d).map(IpAddr::from)),
            _ => {}
        }
    }
    (names, ips)
}

fn ask_for(name: &str, kind: u16) -> Option<Vec<u8>> {
    let mut m = rand::random::<[u8; 2]>().to_vec();
    m.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.trim_end_matches('.').split('.') {
        if l.is_empty() || l.len() > 63 || !l.is_ascii() { return None; }
        m.push(l.len() as u8);
        m.extend(l.bytes());
    }
    m.push(0);
    m.extend(kind.to_be_bytes());
    m.extend([0, 1]);
    (m.len() < 272).then_some(m)
}

// ---- asking on

/// One question to one server. The number and the port are new every time, so that nobody can guess them and answer first.
async fn ask(server: SocketAddr, query: &[u8], tcp: bool, limit: Duration) -> Result<Vec<u8>> {
    let mut q = query.to_vec();
    let id = rand::random::<[u8; 2]>();
    q[..2].copy_from_slice(&id);
    let asked = question(query).context("no question")?;
    let fits = |a: &[u8]| a.len() > 12 && a[..2] == id && a[2] & 0x80 != 0 && question(a).is_some_and(|b| b.name == asked.name && b.kind == asked.kind);
    let mut answer = tokio::time::timeout(limit, async {
        if tcp {
            let mut s = TcpStream::connect(server).await?;
            let mut all = (q.len() as u16).to_be_bytes().to_vec();
            all.extend(&q);
            s.write_all(&all).await?;
            let mut a = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut a).await?;
            if fits(&a) { Ok(a) } else { bail!("an answer to something else") }
        } else {
            let any: SocketAddr = if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
            let s = UdpSocket::bind(any).await?;
            s.connect(server).await?;
            s.send(&q).await?;
            let mut buf = vec![0; 65_535];
            loop {
                let n = s.recv(&mut buf).await?;
                if fits(&buf[..n]) { buf.truncate(n); return Ok(buf); }
            }
        }
    }).await??;
    answer[..2].copy_from_slice(&query[..2]);
    Ok(answer)
}

/// Does the service answer at all?
pub async fn is_answering() -> bool {
    let Some(q) = ask_for(SIGN, A) else { return false };
    ask((HERE, 53).into(), &q, false, Duration::from_secs(3)).await.is_ok_and(|a| leads_to(&a).1 == [IpAddr::from(HERE)])
}

/// For the shield's own proxy: where does this name lead, whatever the filters think of it?
/// `None` when the name service is not in use here, or does not know; then the system is asked as usual.
pub async fn unfiltered(host: &str) -> Option<Vec<IpAddr>> {
    // Names of the home network are the system's own business.
    if !host.contains('.') || host.ends_with(".local") || host.parse::<IpAddr>().is_ok() || !super::service::is_active() || in_hosts_file(host) { return None; }
    let at = SocketAddr::from((HERE, CLEAN));
    let one = |kind| async move {
        let q = ask_for(host, kind)?;
        let a = ask(at, &q, false, Duration::from_secs(6)).await.ok()?;
        let a = if a[2] & 0x02 != 0 { ask(at, &q, true, Duration::from_secs(6)).await.ok()? } else { a };
        Some(leads_to(&a).1)
    };
    let (six, four) = tokio::join!(one(AAAA), one(A));
    let mut all = four.unwrap_or_default();
    // Both kinds, taking turns, as the system itself would give them.
    for (i, a) in six.unwrap_or_default().into_iter().enumerate() { if has_new_kind() { all.insert((i * 2).min(all.len()), a); } }
    (!all.is_empty()).then_some(all)
}

fn in_hosts_file(host: &str) -> bool { fs::read_to_string("/etc/hosts").is_ok_and(|t| t.lines().any(|l| l.split('#').next().unwrap_or("").split_ascii_whitespace().skip(1).any(|n| n.eq_ignore_ascii_case(host)))) }

/// Can this computer reach addresses of the new kind at all?
fn has_new_kind() -> bool { std::net::UdpSocket::bind("[::]:0").and_then(|s| s.connect("[2606:4700:4700::1111]:53")).is_ok() }

// ---- where to ask on

/// The name servers in a `resolv.conf`, without us and without systemd's own stand-in.
fn servers_in(text: &str) -> Vec<SocketAddr> {
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")?.split_ascii_whitespace().next().and_then(address)).filter(|a| !is_ours(a.ip())).collect()
}
fn is_ours(ip: IpAddr) -> bool { matches!(ip, IpAddr::V4(a) if a == HERE || a == Ipv4Addr::new(127, 0, 0, 53) || a == Ipv4Addr::new(127, 0, 0, 54)) }

/// `fe80::1%eth0` too: many routers give themselves that way.
fn address(s: &str) -> Option<SocketAddr> {
    if let Some((ip, scope)) = s.split_once('%') {
        let index = scope.parse().ok().or_else(|| { let c = std::ffi::CString::new(scope).ok()?; Some(unsafe { libc::if_nametoindex(c.as_ptr()) }).filter(|i| *i > 0) })?;
        return Some(std::net::SocketAddrV6::new(ip.parse().ok()?, 53, 0, index).into());
    }
    Some(SocketAddr::new(s.parse().ok()?, 53))
}

/// NetworkManager knows the servers of every connection. A VPN's come first: only they know the names inside it.
fn from_network_manager(text: &str) -> Vec<SocketAddr> {
    let (mut vpn, mut rest, mut kind) = (vec![], vec![], String::new());
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        if k == "GENERAL.TYPE" { kind = v.into(); }
        if k.starts_with("IP4.DNS") || k.starts_with("IP6.DNS") {
            let Some(a) = address(&v.replace("\\:", ":")).filter(|a| !is_ours(a.ip())) else { continue };
            if matches!(kind.as_str(), "tun" | "wireguard" | "vpn" | "ppp") { vpn.push(a) } else { rest.push(a) }
        }
    }
    vpn.extend(rest);
    vpn
}

/// Where the way to the internet starts, by the kernel's table.
fn router(table: &str) -> Option<Ipv4Addr> {
    table.lines().skip(1).find_map(|l| { let p: Vec<&str> = l.split_ascii_whitespace().collect(); (*p.get(1)? == "00000000" && *p.get(2)? != "00000000").then(|| u32::from_str_radix(p[2], 16).ok().map(|a| Ipv4Addr::from(a.swap_bytes())))? })
}

async fn servers() -> Vec<SocketAddr> {
    let file = |f: &str| fs::read_to_string(f).map(|t| servers_in(&t)).unwrap_or_default();
    let mut all = file("/run/systemd/resolve/resolv.conf");
    if all.is_empty() && super::system::has("nmcli") {
        let o = tokio::time::timeout(Duration::from_secs(5), tokio::process::Command::new("nmcli").args(["-t", "-f", "GENERAL.TYPE,IP4.DNS,IP6.DNS", "device", "show"]).stdin(std::process::Stdio::null()).kill_on_drop(true).output()).await;
        if let Ok(Ok(o)) = o { all = from_network_manager(&String::from_utf8_lossy(&o.stdout)); }
    }
    if all.is_empty() { all = file("/etc/resolv.conf"); }
    if all.is_empty() { all = file(super::service::BEFORE); }
    // Without a program that keeps track of the network, those may be from another one. The router nearly always knows names.
    all.truncate(3);
    all.extend(fs::read_to_string("/proc/net/route").ok().and_then(|t| router(&t)).filter(|a| is_inside(IpAddr::V4(*a))).map(|a| SocketAddr::new(a.into(), 53)));
    let mut seen = HashSet::new();
    all.retain(|a| seen.insert(*a));
    all
}

// ---- the service

struct Kept { answer: Vec<u8>, since: Instant, secs: u32 }

pub struct Dns {
    core: Arc<Core>,
    /// Fixed by the user; otherwise found out, again and again.
    fixed: Vec<SocketAddr>,
    servers: RwLock<Vec<SocketAddr>>,
    /// Where we answer ourselves. A router that names this computer as the name server for the home names it to this computer too.
    mine: RwLock<HashSet<SocketAddr>>,
    /// The one that answered last goes first.
    best: AtomicUsize,
    kept: Mutex<LruCache<Vec<u8>, Kept>>,
    /// A program asks for one server two or three times over, and again when it gets none. That is one catch.
    counted: Mutex<LruCache<(IpAddr, String), Instant>>,
    busy: Arc<Semaphore>,
}

const AGAIN: Duration = Duration::from_secs(60);

impl Dns {
    pub fn new(core: Arc<Core>, fixed: Vec<SocketAddr>) -> Arc<Self> {
        let n = |n| NonZeroUsize::new(n).unwrap();
        Arc::new(Self { core, servers: RwLock::new(fixed.clone()), fixed, mine: Default::default(), best: Default::default(), kept: Mutex::new(LruCache::new(n(4000))), counted: Mutex::new(LruCache::new(n(4000))), busy: Arc::new(Semaphore::new(600)) })
    }

    pub fn upstream(&self) -> Vec<SocketAddr> { self.servers.read().clone() }

    /// Follows the network: another Wi-Fi has another name server.
    pub async fn follow(self: Arc<Self>) {
        let mut i = 0u32;
        loop {
            i = i.wrapping_add(1);
            self.look_around().await;
            // The first server is the right one, if it is well again.
            if i % 20 == 0 { self.best.store(0, Relaxed); }
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }
    pub async fn look_around(&self) {
        if !self.fixed.is_empty() { return; }
        let new = servers().await;
        if new != *self.servers.read() {
            *self.servers.write() = new;
            self.best.store(0, Relaxed);
            // Another network may give other answers.
            self.kept.lock().clear();
        }
    }

    /// Answers at this address until the program ends.
    pub async fn listen(self: &Arc<Self>, at: SocketAddr, clean: bool) -> Result<()> {
        let udp = Arc::new(UdpSocket::bind(at).await.with_context(|| format!("{at} is taken"))?);
        // Port 0 is for tests: both must have the same one.
        let at = udp.local_addr()?;
        let tcp = TcpListener::bind(at).await.with_context(|| format!("{at} is taken"))?;
        self.mine.write().insert(at);
        let me = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 4096];
            loop {
                let Ok((n, from)) = udp.recv_from(&mut buf).await else { tokio::time::sleep(Duration::from_millis(20)).await; continue };
                if !is_inside(from.ip()) || !is_query(&buf[..n]) { continue; }
                let Ok(turn) = me.busy.clone().try_acquire_owned() else { continue };
                let (me, udp, q) = (me.clone(), udp.clone(), buf[..n].to_vec());
                tokio::spawn(async move {
                    if let Some(a) = me.answer(&q, from.ip(), false, clean).await { let _ = udp.send_to(&a, from).await; }
                    drop(turn);
                });
            }
        });
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, from)) = tcp.accept().await else { tokio::time::sleep(Duration::from_millis(20)).await; continue };
                if !is_inside(from.ip()) { continue; }
                let Ok(turn) = me.busy.clone().try_acquire_owned() else { continue };
                let me = me.clone();
                tokio::spawn(async move {
                    // Several questions may come over one connection.
                    while let Ok(Ok(len)) = tokio::time::timeout(Duration::from_secs(10), s.read_u16()).await {
                        let mut q = vec![0; len as usize];
                        if !matches!(tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut q)).await, Ok(Ok(_))) || !is_query(&q) { break; }
                        let Some(a) = me.answer(&q, from.ip(), true, clean).await else { break };
                        let mut all = (a.len() as u16).to_be_bytes().to_vec();
                        all.extend(a);
                        if s.write_all(&all).await.is_err() { break; }
                    }
                    drop(turn);
                });
            }
        });
        Ok(())
    }

    fn catch(&self, name: &str) -> Option<Verdict> {
        if sensitive::is_known(name) || self.core.site_off(name) { return None; }
        self.core.shield().check_host(name)
    }

    fn count(&self, from: IpAddr, name: &str, v: &Verdict) {
        let mut c = self.counted.lock();
        if c.get(&(from, name.to_string())).is_some_and(|t| t.elapsed() < AGAIN) { return; }
        c.put((from, name.into()), Instant::now());
        drop(c);
        self.core.stats.hit(&who(from), name, "name", v.category, true, &v.rule, v.list, "");
    }

    async fn answer(&self, query: &[u8], from: IpAddr, tcp: bool, clean: bool) -> Option<Vec<u8>> {
        let q = question(query)?;
        if q.name == SIGN { return Some(own_answer(query, &q, Some(HERE.into()), 0, 0)); }
        if q.name == CANARY && !clean { return Some(own_answer(query, &q, None, 3, 60)); }
        let filter = !clean && self.core.active();
        // "Nowhere", which programs understand at once, instead of an error that they would try again.
        let nowhere = || own_answer(query, &q, Some(if q.kind == AAAA { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }), 0, NOWHERE_FOR);
        if filter {
            if let Some(v) = self.catch(&q.name) { self.count(from, &q.name, &v); return Some(nowhere()); }
        }
        let Some(answer) = self.look_up(query, from, tcp).await else { return Some(own_answer(query, &q, None, 2, 0)) };
        if filter {
            let (names, ips) = leads_to(&answer);
            // A tracker behind a name of the website's own.
            let hidden = names.iter().find_map(|n| self.catch(n)).or_else(|| {
                if sensitive::is_known(&q.name) || self.core.site_off(&q.name) { return None; }
                let shield = self.core.shield();
                ips.iter().find_map(|ip| Some(Verdict { category: Category::Malware, rule: ip.to_string(), list: shield.bad_network(*ip)?, redirect: None, disguised: false }))
            });
            if let Some(v) = hidden { self.count(from, &q.name, &v); return Some(nowhere()); }
            if q.kind == A { self.core.stats.plain(&who(from)); }
        }
        Some(answer)
    }

    /// Whom to ask for somebody at `from`. Never ourselves, and nobody who sends his own questions to us: they would go round in circles.
    fn others(&self, from: IpAddr) -> Vec<SocketAddr> {
        let mine = self.mine.read();
        let all: Vec<SocketAddr> = self.servers.read().iter().copied().filter(|s| !mine.contains(s) && (old_kind(s.ip()).map(IpAddr::V4).unwrap_or(s.ip()) != from || from.is_loopback())).collect();
        if all.is_empty() { PUBLIC.to_vec() } else { all }
    }

    async fn look_up(&self, query: &[u8], from: IpAddr, tcp: bool) -> Option<Vec<u8>> {
        // Everything but the number has to be the same, wishes for signatures included.
        let key: Vec<u8> = query[2..].iter().map(u8::to_ascii_lowercase).collect();
        if let Some(k) = self.kept.lock().get(&key) {
            let age = k.since.elapsed().as_secs() as u32;
            if age < k.secs {
                let mut a = k.answer.clone();
                a[..2].copy_from_slice(&query[..2]);
                aged(&mut a, age);
                return Some(a);
            }
        }
        let all = self.others(from);
        let first = self.best.load(Relaxed) % all.len();
        for round in 0..2 {
            for i in 0..all.len() {
                let i = (first + i) % all.len();
                let Ok(a) = ask(all[i], query, tcp, Duration::from_millis(if round == 0 { 1200 } else { 2500 })).await else { continue };
                // This one has trouble; another may know better.
                if matches!(a[3] & 0x0f, 2 | 5) && all.len() > 1 && round == 0 { continue; }
                self.best.store(i, Relaxed);
                if let Some(secs) = good_for(&a).filter(|s| *s > 0) { self.kept.lock().put(key, Kept { answer: a.clone(), since: Instant::now(), secs }); }
                return Some(a);
            }
        }
        None
    }
}

/// In the numbers: this computer, or another one at home that uses this service.
fn who(from: IpAddr) -> App {
    if from.is_loopback() { App { id: "names".into(), name: "Whole computer (DNS)".into(), path: String::new(), browser: false } }
    else { let ip = old_kind(from).map_or(from, IpAddr::V4); App { id: format!("device/{ip}"), name: format!("Device {ip}"), path: String::new(), browser: false } }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YES: Ipv4Addr = Ipv4Addr::new(93, 184, 215, 14);

    /// A name server that knows every name, and counts how often it was asked.
    async fn fake(asked: Arc<AtomicUsize>) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0; 1024];
            loop {
                let (n, from) = s.recv_from(&mut b).await.unwrap();
                asked.fetch_add(1, Relaxed);
                let q = question(&b[..n]).unwrap();
                let mut a = own_answer(&b[..n], &q, Some(match q.name.as_str() { "bad-net.example" => Ipv4Addr::new(9, 9, 1, 1), _ => YES }.into()), 0, 300);
                if q.name == "cloaked.example" {
                    // The name leads to track.example first.
                    a.truncate(q.end);
                    let name = b"\x05track\x07example\x00";
                    a.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 1, 0, 0, name.len() as u8]);
                    a.extend(name);
                }
                s.send_to(&a, from).await.unwrap();
            }
        });
        at
    }

    #[test]
    fn blocks_names_and_passes_the_rest_on() {
        let dir = std::env::temp_dir().join(format!("dhaal-dns-{}", std::process::id()));
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let asked = Arc::new(AtomicUsize::new(0));
            let up = fake(asked.clone()).await;
            let core = Arc::new(Core::for_names(&dir).unwrap());
            *core.net.guard.shield.write() = Arc::new(crate::shield::tests::sample());
            let d = Dns::new(core.clone(), vec![up]);
            // Any free port for the test, on the usual address.
            let me = IpAddr::from([127, 0, 0, 1]);
            let get = |name: &'static str, kind, clean| { let d = d.clone(); async move { let q = ask_for(name, kind).unwrap(); let a = d.answer(&q, me, false, clean).await.unwrap(); assert_eq!(a[..2], q[..2]); (a[3] & 15, leads_to(&a).1) } };
            let (yes, no): (IpAddr, IpAddr) = (YES.into(), Ipv4Addr::UNSPECIFIED.into());
            assert_eq!(get("news.example", A, false).await, (0, vec![yes]));
            assert_eq!(asked.load(Relaxed), 1);
            // The second time it is known already.
            assert_eq!(get("news.example", A, false).await, (0, vec![yes]));
            assert_eq!(asked.load(Relaxed), 1);
            for _ in 0..3 { assert_eq!(get("eu.telemetry.vendor.example", A, false).await, (0, vec![no])); }
            assert_eq!(get("eu.telemetry.vendor.example", AAAA, false).await, (0, vec![Ipv6Addr::UNSPECIFIED.into()]));
            // Any other kind of question gets an empty answer.
            assert_eq!(get("eu.telemetry.vendor.example", 65, false).await, (0, vec![]));
            assert_eq!(get("cloaked.example", A, false).await, (0, vec![no]));
            assert_eq!(get("bad-net.example", A, false).await, (0, vec![no]));
            assert_eq!(asked.load(Relaxed), 3, "a blocked name is not even asked for");
            // However often it was asked for, one catch per name.
            let t = core.stats.totals(0, u64::MAX);
            core.stats.flush().unwrap();
            assert_eq!((t.is_ok(), core.stats.totals(0, u64::MAX).unwrap().blocked), (true, 3));
            assert_eq!(core.stats.saved(0, u64::MAX).unwrap().bytes, 0, "nobody knows what it would have weighed");
            // The proxy's own door.
            assert_eq!(get("eu.telemetry.vendor.example", A, true).await, (0, vec![yes]));
            assert_eq!(get(CANARY, A, false).await, (3, vec![]));
            assert_eq!(get(SIGN, A, false).await, (0, vec![HERE.into()]));
            // What the user allows, and a pause.
            core.change(|s| s.sites_off.insert("telemetry.vendor.example".into())).unwrap();
            assert_eq!(get("eu.telemetry.vendor.example", A, false).await, (0, vec![yes]));
            core.paused_until.store(crate::stats::now() + 60, Relaxed);
            assert_eq!(get("evil.example", A, false).await, (0, vec![yes]));
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn answers_over_both_kinds_of_connection() {
        let dir = std::env::temp_dir().join(format!("dhaal-dns2-{}", std::process::id()));
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let d = Dns::new(Arc::new(Core::for_names(&dir).unwrap()), vec!["127.0.0.1:9".parse().unwrap()]);
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            d.listen(port, false).await.unwrap();
            assert!(d.listen(port, false).await.unwrap_err().to_string().contains("is taken"));
            for tcp in [false, true] { assert_eq!(leads_to(&ask(port, &ask_for(SIGN, A).unwrap(), tcp, Duration::from_secs(5)).await.unwrap()).1, [IpAddr::from(HERE)]); }
            // The server behind us is dead: that is said, instead of keeping the program waiting for ever.
            assert_eq!(ask(port, &ask_for("news.example", A).unwrap(), false, Duration::from_secs(20)).await.unwrap()[3] & 15, 2);
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn never_asks_in_a_circle() {
        let dir = std::env::temp_dir().join(format!("dhaal-dns3-{}", std::process::id()));
        let (this, router): (SocketAddr, SocketAddr) = ("192.168.0.5:53".parse().unwrap(), "192.168.0.1:53".parse().unwrap());
        let d = Dns::new(Arc::new(Core::for_names(&dir).unwrap()), vec![this, router]);
        let here = IpAddr::from([127, 0, 0, 1]);
        // Another program's server on this computer is fine.
        assert_eq!(d.others(here), [this, router]);
        d.mine.write().insert(this);
        assert_eq!(d.others(here), [router]);
        // The router itself asks: only somebody out there can know.
        assert_eq!(d.others(router.ip()), PUBLIC);
        drop(d);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn broken_messages_do_no_harm() {
        let q = ask_for("a.b.example", A).unwrap();
        assert_eq!(question(&q).unwrap(), Question { name: "a.b.example".into(), kind: A, end: q.len() });
        for n in 0..q.len() { assert!(question(&q[..n]).is_none()); let _ = records(&q[..n]); }
        // A name that points at itself.
        let mut round = q.clone();
        round[12] = 0xc0; round[13] = 12;
        assert!(question(&round).is_none());
        let a = own_answer(&q, &question(&q).unwrap(), Some(YES.into()), 0, 300);
        for n in 0..a.len() { let mut cut = a[..n].to_vec(); let _ = (records(&cut), leads_to(&cut)); aged(&mut cut, 5); }
        // Every possible wrong byte.
        for i in 2..a.len() { for v in [0, 1, 63, 64, 191, 192, 255] { let mut x = a.clone(); x[i] = v; let _ = (leads_to(&x), good_for(&x)); aged(&mut x, 9); } }
        assert_eq!(good_for(&a), Some(300));
        let mut old = a.clone();
        aged(&mut old, 100);
        assert_eq!(good_for(&old), Some(200));
    }

    #[test]
    fn finds_the_networks_own_servers() {
        assert_eq!(servers_in("# x\nnameserver 127.0.0.53\nnameserver 127.0.0.77\nnameserver 192.168.0.1\nnameserver  fd00::1 # y\noptions edns0\n"), ["192.168.0.1:53".parse().unwrap(), "[fd00::1]:53".parse().unwrap()]);
        assert_eq!(address("fe80::1%1").unwrap().to_string(), "[fe80::1%1]:53");
        assert_eq!(router("Iface\tDestination\tGateway\tFlags\neth0\t0000A8C0\t00000000\t0001\neth0\t00000000\t0100A8C0\t0003\n"), Some(Ipv4Addr::new(192, 168, 0, 1)));
        let nm = "GENERAL.TYPE:wifi\nIP4.DNS[1]:192.168.0.1\nIP6.DNS[1]:fd00\\:\\:1\n\nGENERAL.TYPE:tun\nIP4.DNS[1]:10.8.0.1\n";
        assert_eq!(from_network_manager(nm), ["10.8.0.1:53".parse().unwrap(), "192.168.0.1:53".parse().unwrap(), "[fd00::1]:53".parse().unwrap()]);
    }
}
