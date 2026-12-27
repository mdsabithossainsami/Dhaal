//! Outgoing connections. Certificates of real servers are checked by the system, exactly as strictly
//! as a browser would, because the browser can no longer see them itself. The address a name leads to
//! is checked too: a browser behind a proxy never learns it.

use crate::{sensitive, shield::Shield};
use anyhow::{bail, Result};
use bytes::Bytes;
use http::{header, Request, Response};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full, Limited};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{client::legacy::{connect::{dns::Name, HttpConnector}, Client}, rt::{TokioExecutor, TokioTimer}};
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{collections::{HashSet, VecDeque}, future::Future, net::{IpAddr, Ipv4Addr, SocketAddr}, num::NonZeroUsize, pin::Pin, sync::Arc, task::{Context, Poll}, time::{Duration, Instant}};
use tokio::{io::AsyncReadExt, net::TcpStream};
use tokio_rustls::rustls::{self, client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}, pki_types::{CertificateDer, ServerName, UnixTime}, ClientConfig, DigitallySignedStruct, SignatureScheme};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, Error>;

pub fn empty() -> Body { Empty::new().map_err(|e| match e {}).boxed_unsync() }
pub fn full(b: impl Into<Bytes>) -> Body { Full::new(b.into()).map_err(|e| match e {}).boxed_unsync() }
pub fn incoming(b: Incoming) -> Body { b.map_err(Into::into).boxed_unsync() }

/// Why Dhaal itself did not connect.
#[derive(Debug, Clone, PartialEq)]
pub enum Refused {
    /// The name leads to an address on this list.
    Address(IpAddr, &'static str),
    /// A name that led to the internet a moment ago now leads into the home network: a trick to let a web page
    /// reach the router or this PC.
    Inside(IpAddr),
}
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { Self::Address(ip, list) => write!(f, "{ip} is on the list {list}"), Self::Inside(ip) => write!(f, "leads into the home network ({ip})") }
    }
}
impl std::error::Error for Refused {}
impl Refused {
    pub fn list(&self) -> &'static str { match self { Self::Address(_, l) => l, Self::Inside(_) => "Dhaal" } }
    /// Finds it inside the network library's own errors.
    pub fn of<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a Self> { std::iter::successors(Some(e), |e| e.source()).find_map(|e| e.downcast_ref()) }
}

/// Does the server's certificate come from somebody unknown, or is one missing in between?
#[cfg(target_os = "linux")]
pub fn unknown_issuer(e: &(dyn std::error::Error + 'static)) -> bool {
    // The network library hides it inside I/O errors, which do not give it away as their source.
    fn inside<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a (dyn std::error::Error + 'static)> { match e.downcast_ref::<std::io::Error>().and_then(|e| e.get_ref()) { Some(e) => Some(e), None => e.source() } }
    std::iter::successors(Some(e), |e| inside(*e)).any(|e| matches!(e.downcast_ref(), Some(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))))
}

/// The old kind of address that a new one may carry inside it. Written that way, it would slip past a check.
pub fn old_kind(ip: IpAddr) -> Option<Ipv4Addr> {
    let a = match ip { IpAddr::V4(a) => return Some(a), IpAddr::V6(a) => a };
    let s = a.segments();
    let two = |x: u16, y: u16| Some(Ipv4Addr::from((x as u32) << 16 | y as u32));
    match s {
        // ::ffff:1.2.3.4, ::1.2.3.4 (but not ::1), 64:ff9b::1.2.3.4 and 2002:0102:0304::
        [0, 0, 0, 0, 0, 0xffff, x, y] | [0x64, 0xff9b, 0, 0, 0, 0, x, y] => two(x, y),
        [0, 0, 0, 0, 0, 0, x, y] if x != 0 => two(x, y),
        [0x2002, x, y, ..] => two(x, y),
        _ => None,
    }
}

/// Not on the internet: this PC, the home network, or no single computer at all.
pub fn is_inside(ip: IpAddr) -> bool {
    if let Some(a) = old_kind(ip) { return a.is_private() || a.is_loopback() || a.is_link_local() || a.octets()[0] == 0 || a.is_multicast() || a.is_broadcast() || a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64; }
    let IpAddr::V6(a) = ip else { return false };
    a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.segments()[0] & 0xfe00 == 0xfc00 || a.segments()[0] & 0xff80 == 0xfe80
}

/// How long a name that led to the internet may not lead into the home network. A web page can stay open and wait.
const REMEMBER: Duration = Duration::from_secs(2 * 3600);

/// What every outgoing connection is checked against.
pub struct Guard {
    pub shield: RwLock<Arc<Shield>>,
    /// Dangerous sites the user chose to open anyway, until Dhaal is closed.
    pub proceed: Mutex<HashSet<String>>,
    /// Servers whose own certificate was given to a bank.
    banks: Mutex<HashSet<String>>,
    /// Names that led to the internet, and when.
    outside: Mutex<LruCache<String, Instant>>,
}

impl Guard {
    pub fn new() -> Self { Self { shield: RwLock::new(Arc::new(Shield::empty())), proceed: Default::default(), banks: Default::default(), outside: Mutex::new(LruCache::new(NonZeroUsize::new(5000).unwrap())) } }

    pub fn is_bank(&self, host: &str) -> bool { self.banks.lock().contains(host) }

    /// Did this name lead to the internet lately?
    pub fn was_outside(&self, host: &str) -> bool {
        match host.trim_matches(['[', ']']).parse::<IpAddr>() { Ok(ip) => !is_inside(ip), _ => self.outside.lock().peek(host).is_some_and(|t| t.elapsed() < REMEMBER) }
    }

    /// Does a page of `site`, which is on the internet, ask for something in the home network under the name `host`?
    /// Without a proxy the browser itself would see that and ask the user.
    pub async fn reaches_inside(&self, site: &str, host: &str) -> Option<Refused> {
        if site.is_empty() || site == host || HOME.iter().any(|h| host.ends_with(h)) || !self.was_outside(site) || self.was_outside(host) || self.proceed.lock().contains(site) { return None; }
        let found = look_up(host.trim_matches(['[', ']']), 0).await.ok()?;
        let first = found.first()?.ip();
        if found.iter().all(|a| is_inside(a.ip())) { return Some(Refused::Inside(first)); }
        // Remembered, so that the next request on a connection that stays open need not look the name up again.
        self.outside.lock().put(host.into(), Instant::now());
        None
    }

    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
        let found = look_up(host, port).await?;
        self.allowed(host, found, Instant::now()).map_err(Into::into)
    }

    #[cfg(test)]
    pub fn seen_outside(&self, host: &str) { self.outside.lock().put(host.into(), Instant::now()); }

    fn allowed(&self, host: &str, mut found: Vec<SocketAddr>, now: Instant) -> Result<Vec<SocketAddr>, Refused> {
        if host.parse::<IpAddr>().is_ok() || self.proceed.lock().contains(host) { return Ok(found); }
        if let Some(first) = found.first().copied() {
            // Home-network names (a router, a company's own servers) are fine, as long as they always were that.
            if found.iter().all(|a| is_inside(a.ip())) {
                if self.outside.lock().peek(host).is_some_and(|t| now.duration_since(*t) < REMEMBER) { return Err(Refused::Inside(first.ip())); }
            } else {
                found.retain(|a| !is_inside(a.ip()));
                self.outside.lock().put(host.into(), now);
            }
        }
        if !sensitive::is_known(host) {
            let shield = self.shield.read().clone();
            if let Some(r) = found.iter().find_map(|a| Some(Refused::Address(a.ip(), shield.bad_network(a.ip())?))) { return Err(r); }
        }
        Ok(found)
    }

    /// A plain connection, for traffic that is passed on unopened.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, Error> {
        let to = self.resolve(host, port).await?;
        let tcp = tokio::time::timeout(Duration::from_secs(20), first_to_answer(to)).await??;
        let _ = tcp.set_nodelay(true);
        // The program behind the shield cannot notice any more that a server is gone, after a change of network for example.
        let _ = socket2::SockRef::from(&tcp).set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(Duration::from_secs(60)));
        Ok(tcp)
    }
}

/// Connects to whichever address answers first. Tried strictly in turn, one that swallows everything (IPv6 on many home
/// networks) would use up all the time there is. Browsers do the same.
async fn first_to_answer(to: Vec<SocketAddr>) -> std::io::Result<TcpStream> {
    let kind = to.first().is_some_and(SocketAddr::is_ipv6);
    let (mut a, mut b): (VecDeque<_>, VecDeque<_>) = to.into_iter().partition(|x| x.is_ipv6() == kind);
    let mut next = move || { let x = a.pop_front().or_else(|| b.pop_front()); std::mem::swap(&mut a, &mut b); x };
    let mut going = FuturesUnordered::new();
    let mut waiting = next();
    let mut error = std::io::Error::new(std::io::ErrorKind::NotFound, "the name has no address");
    loop {
        if going.is_empty() {
            let Some(x) = waiting.take() else { return Err(error) };
            going.push(TcpStream::connect(x));
            waiting = next();
        }
        tokio::select! {
            Some(r) = going.next() => match r { Ok(s) => return Ok(s), Err(e) => error = e },
            _ = tokio::time::sleep(Duration::from_millis(300)), if waiting.is_some() => if let Some(x) = waiting.take() { going.push(TcpStream::connect(x)); waiting = next(); }
        }
    }
}

/// Names made for reaching one's own device at home from its maker's website.
const HOME: &[&str] = &[".plex.direct", ".ui.direct"];

async fn look_up(host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
    // With Dhaal's own name service on, the system would answer "nowhere" for names that the proxy has decided to let through.
    #[cfg(target_os = "linux")]
    if let Some(ips) = crate::linux::dns::unfiltered(host).await { return Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()); }
    let found: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(20), tokio::net::lookup_host((host, port))).await??.collect();
    // "Nowhere" from a name service that blocks is no address. Without this it would look like a trick to reach this computer.
    #[cfg(target_os = "linux")]
    if host.parse::<IpAddr>().is_err() && !found.is_empty() && found.iter().all(|a| a.ip().is_unspecified()) { return Err("the name service blocks this name".into()); }
    Ok(found)
}

#[derive(Clone)]
struct Dns(Arc<Guard>);
impl tower_service::Service<Name> for Dns {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Error>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Error>> { Poll::Ready(Ok(())) }
    fn call(&mut self, name: Name) -> Self::Future { let g = self.0.clone(); Box::pin(async move { Ok(g.resolve(name.as_str(), 0).await?.into_iter()) }) }
}

/// The system's check of a server's certificate, and one more: is this a bank? Then the connection ends here,
/// before anything has been asked, and the browser is sent there by itself.
struct Checked { system: rustls_platform_verifier::Verifier, guard: Arc<Guard> }
impl std::fmt::Debug for Checked { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("Checked") } }
impl ServerCertVerifier for Checked {
    fn verify_server_cert(&self, cert: &CertificateDer<'_>, chain: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let ok = self.system.verify_server_cert(cert, chain, name, ocsp, now)?;
        if sensitive::owner(cert) {
            self.guard.banks.lock().insert(name.to_str().to_ascii_lowercase());
            return Err(rustls::Error::General("this server belongs to a bank".into()));
        }
        Ok(ok)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { self.system.verify_tls12_signature(m, c, d) }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { self.system.verify_tls13_signature(m, c, d) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.system.supported_verify_schemes() }
}

type Http = Client<HttpsConnector<HttpConnector<Dns>>, Body>;

#[derive(Clone)]
pub struct Net {
    http: Http,
    /// WebSocket handshakes need HTTP/1.1.
    ws: Http,
    pub guard: Arc<Guard>,
}

/// Larger than any filter list or setup file has reason to be.
const MAX_DOWNLOAD: usize = 80 << 20;

impl Net {
    pub fn new() -> Result<Self> {
        let guard = Arc::new(Guard::new());
        let tls = || -> Result<ClientConfig> {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let check = Checked { system: rustls_platform_verifier::Verifier::new(provider.clone())?, guard: guard.clone() };
            let mut c = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?
                .dangerous().with_custom_certificate_verifier(Arc::new(check)).with_no_client_auth();
            c.resumption = rustls::client::Resumption::in_memory_sessions(2048);
            Ok(c)
        };
        let tcp = || {
            let mut h = HttpConnector::new_with_resolver(Dns(guard.clone()));
            h.enforce_http(false);
            h.set_nodelay(true);
            h.set_connect_timeout(Some(Duration::from_secs(20)));
            h.set_keepalive(Some(Duration::from_secs(45)));
            h
        };
        let mut b = Client::builder(TokioExecutor::new());
        b.pool_timer(TokioTimer::new()).timer(TokioTimer::new()).pool_idle_timeout(Duration::from_secs(55)).pool_max_idle_per_host(16)
            .http2_adaptive_window(true).http2_max_header_list_size(512 * 1024).http1_max_buf_size(1024 * 1024);
        Ok(Self {
            http: b.build(HttpsConnectorBuilder::new().with_tls_config(tls()?).https_or_http().enable_all_versions().wrap_connector(tcp())),
            ws: b.build(HttpsConnectorBuilder::new().with_tls_config(tls()?).https_or_http().enable_http1().wrap_connector(tcp())),
            guard,
        })
    }

    pub async fn send(&self, req: Request<Body>, websocket: bool) -> Result<Response<Incoming>, hyper_util::client::legacy::Error> {
        if websocket { self.ws.request(req).await } else { self.http.request(req).await }
    }

    /// A small download for Dhaal itself. Sends nothing that names the user or this PC.
    pub async fn get(&self, url: &str) -> Result<Bytes> { self.get_within(url, Duration::from_secs(90)).await }

    pub async fn get_within(&self, url: &str, limit: Duration) -> Result<Bytes> {
        let mut url = url.to_string();
        for _ in 0..5 {
            if !url.starts_with("https://") { bail!("redirect away from https"); }
            let req = Request::get(&url).header(header::USER_AGENT, "Dhaal").header(header::ACCEPT_ENCODING, "gzip").body(empty())?;
            let work = async {
                let res = self.http.request(req).await?;
                let (head, body) = res.into_parts();
                Ok::<_, anyhow::Error>((head, Limited::new(body, MAX_DOWNLOAD).collect().await.map_err(|e| anyhow::anyhow!(e))?.to_bytes()))
            };
            let (head, body) = tokio::time::timeout(limit, work).await??;
            if head.status.is_redirection() {
                let Some(to) = head.headers.get(header::LOCATION).and_then(|l| l.to_str().ok()) else { bail!("redirect to nowhere") };
                url = url::Url::parse(&url)?.join(to)?.into();
                continue;
            }
            if !head.status.is_success() { bail!("{} said {}", url, head.status); }
            if head.headers.get(header::CONTENT_ENCODING).is_some_and(|e| e == "gzip") {
                let mut out = vec![];
                async_compression::tokio::bufread::GzipDecoder::new(&body[..]).take(MAX_DOWNLOAD as u64 + 1).read_to_end(&mut out).await?;
                if out.len() > MAX_DOWNLOAD { bail!("{url}: too large"); }
                return Ok(out.into());
            }
            return Ok(body);
        }
        bail!("too many redirects")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn notices_a_missing_link_in_the_chain() {
        let of = |e| std::io::Error::other(std::io::Error::other(rustls::Error::InvalidCertificate(e)));
        assert!(unknown_issuer(&of(rustls::CertificateError::UnknownIssuer)));
        assert!(!unknown_issuer(&of(rustls::CertificateError::Expired)));
    }

    /// Addresses that never answer (192.0.2.x belongs to nobody) must not hold up the good one.
    #[tokio::test]
    async fn a_dead_address_does_not_hold_up_the_others() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (good, t) = (l.local_addr().unwrap(), Instant::now());
        first_to_answer(vec!["192.0.2.1:9".parse().unwrap(), "192.0.2.2:9".parse().unwrap(), good]).await.unwrap();
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(first_to_answer(vec![]).await.is_err());
        drop(l);
        assert!(tokio::time::timeout(Duration::from_secs(10), first_to_answer(vec![good])).await.unwrap().is_err());
    }

    #[test]
    fn a_web_page_cannot_reach_into_the_home_network() {
        let g = Guard::new();
        let at = |s: &str| -> SocketAddr { SocketAddr::new(s.parse().unwrap(), 443) };
        let (out, home, now) = (at("93.184.215.14"), at("192.168.1.1"), Instant::now());
        // A router's own name always was inside.
        assert_eq!(g.allowed("router.example", vec![home], now).unwrap(), [home]);
        // Outside first, then suddenly inside.
        assert_eq!(g.allowed("trick.example", vec![out], now).unwrap(), [out]);
        for bad in [home, at("127.0.0.1"), at("::1"), at("::ffff:10.0.0.1"), at("fe80::1"), at("0.0.0.0"), at("64:ff9b::c0a8:101"), at("2002:7f00:1::"), at("::10.0.0.1"), at("255.255.255.255")] { assert_eq!(g.allowed("trick.example", vec![bad], now), Err(Refused::Inside(bad.ip()))); }
        assert_eq!(g.allowed("both.example", vec![home, out], now).unwrap(), [out]);
        // Much later it may really have moved, as with a company network behind a VPN.
        assert!(g.allowed("trick.example", vec![home], now + Duration::from_secs(700)).is_err());
        assert!(g.allowed("trick.example", vec![home], now + REMEMBER).is_ok());
        assert!(!is_inside("2606:4700::1111".parse().unwrap()) && !is_inside("64:ff9b::808:808".parse().unwrap()));
    }
}
