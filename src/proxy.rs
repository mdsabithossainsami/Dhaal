//! The local proxy every program's traffic passes through.

use crate::{core::Core, lists::Category, net::{empty, full, incoming, is_inside, Body, Error, Refused}, page::{self, Why}, procs::App, rewrite, sensitive, settings::AppMode, stats, shield::{Decision, Shield}};
use anyhow::Result;
use base64::{prelude::BASE64_STANDARD, Engine as _};
use bytes::{Bytes, BytesMut};
use futures_util::TryStreamExt;
use http::{header::{self, HeaderMap, HeaderName, HeaderValue}, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, StreamBody};
use hyper::{body::{Frame, Incoming}, service::service_fn};
use hyper_util::{rt::{TokioExecutor, TokioIo, TokioTimer}, server::conn::auto};
use std::{collections::HashSet, io, net::IpAddr, pin::Pin, sync::{atomic::{AtomicU32, Ordering::Relaxed}, Arc}, task::{Context, Poll}, time::{Duration, Instant}};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf}, net::TcpListener};
use tokio_rustls::{rustls::{self, AlertDescription}, LazyConfigAcceptor};
use tokio_util::io::{ReaderStream, StreamReader};

const MAX_PAGE: usize = 24 * 1024 * 1024;

/// One client connection.
#[derive(Clone)]
struct Conn { core: Arc<Core>, app: Arc<App>, scheme: &'static str, authority: String, close: Arc<tokio::sync::Notify>,
    opened: Instant,
    /// Requests answered on this connection so far.
    served: Arc<AtomicU32>,
    /// The server's names on an opened connection: as the program asked for it, and as it said in its first message.
    names: Option<Arc<[String; 2]>>,
    /// This connection leads nowhere but to a warning.
    stop: Option<Arc<Stop>> }

/// Why a dangerous page was not opened.
struct Stop { why: Why, rule: String, list: &'static str }
impl From<&Refused> for Stop {
    fn from(r: &Refused) -> Self { Self { why: if matches!(r, Refused::Inside(_)) { Why::Inside } else { Why::Listed }, rule: r.to_string(), list: r.list() } }
}

pub async fn bind(port: u16) -> io::Result<TcpListener> {
    // Loopback only: nobody else on the network can use this proxy.
    match TcpListener::bind(("127.0.0.1", port)).await { Ok(l) => Ok(l), Err(_) => TcpListener::bind(("127.0.0.1", 0)).await }
}

pub async fn serve(core: Arc<Core>, listener: TcpListener) {
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    core.port.store(port, std::sync::atomic::Ordering::Relaxed);
    core.ca().port.store(port, std::sync::atomic::Ordering::Relaxed);
    loop {
        let Ok((tcp, peer)) = listener.accept().await else { tokio::time::sleep(Duration::from_millis(50)).await; continue };
        // Before anything that may wait: a connection that was open when another one failed is no second try (see `handle`).
        let (core, opened) = (core.clone(), Instant::now());
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let app = core.procs.of_connection(peer.port(), port).await;
            let conn = Conn { core, app, scheme: "http", authority: String::new(), close: Default::default(), opened, served: Default::default(), names: None, stop: None };
            let svc = service_fn(move |req| { let c = conn.clone(); async move { first_hop(c, req).await } });
            let _ = hyper::server::conn::http1::Builder::new().timer(TokioTimer::new()).max_buf_size(1024 * 1024).preserve_header_case(true)
                .serve_connection(TokioIo::new(tcp), svc).with_upgrades().await;
        });
    }
}

fn status(s: StatusCode) -> Response<Body> { let mut r = Response::new(empty()); *r.status_mut() = s; r }

fn pac(port: u16) -> String {
    format!(r#"function FindProxyForURL(url, host) {{
  if (isPlainHostName(host) || host.indexOf(":") >= 0 || shExpMatch(host, "*.local") || shExpMatch(host, "*.localhost") || shExpMatch(host, "*.lan") ||
      /^(127|10|169\.254|192\.168|172\.(1[6-9]|2\d|3[01]))\.[\d.]+$/.test(host)) return "DIRECT";
  if (/^(https?|wss?):/i.test(url)) return "PROXY 127.0.0.1:{port}; DIRECT";
  return "DIRECT";
}}"#)
}

/// Returned for a blocked request: hyper then drops the request without an answer, which is what a
/// page sees from any ad blocker and what the filter lists are written for.
#[derive(Debug)]
struct Blocked;
impl std::fmt::Display for Blocked { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("blocked") } }
impl std::error::Error for Blocked {}
type Answer = Result<Response<Body>, Blocked>;

/// Firefox does not take silence for an answer: it asks five times more, and then goes around the proxy, straight to the tracker.
/// So it is told "no", in a form that a page of another origin sees as the same failure.
fn refused_aloud(h: &HeaderMap, a: Answer) -> Answer {
    if a.is_ok() || !text(h, header::USER_AGENT).contains(" Gecko/") { return a; }
    let mut r = status(StatusCode::FORBIDDEN);
    r.headers_mut().insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

/// Windows' script tools stay offline, unless the user has said otherwise for one of them.
fn tool_stopped(c: &Conn, req: &Request<Incoming>) -> bool {
    let Some(tool) = c.app.script_tool() else { return false };
    if !c.core.active() || c.core.settings.read().apps.contains_key(&c.app.id) { return false; }
    let host = req.uri().host().unwrap_or("").to_ascii_lowercase();
    c.core.stats.hit(&c.app, &host, "tool", Category::Malware, true, tool, "Dhaal", "");
    true
}

async fn first_hop(c: Conn, req: Request<Incoming>) -> Answer {
    let ours = req.method() != Method::CONNECT && req.uri().scheme_str() != Some("http");
    if !ours && c.core.active() { c.core.opened().await; }
    if !ours && tool_stopped(&c, &req) { return Ok(status(StatusCode::FORBIDDEN)); }
    if req.method() == Method::CONNECT { return Ok(connect(c, req).await); }
    if !ours {
        let authority = req.uri().authority().map(|a| a.to_string()).unwrap_or_default();
        return handle(Conn { authority, ..c }, req).await;
    }
    // Windows and browsers fetch these two by themselves. A web page that asks only wants to find out whether Dhaal is here.
    // `none`: no page asked, but the browser itself. Firefox says that when it fetches the proxy script.
    let from_page = ["origin", "referer"].iter().any(|n| req.headers().contains_key(*n)) || req.headers().get_all("sec-fetch-site").iter().any(|v| v != "none");
    if from_page || text(req.headers(), header::HOST).split(':').next() != Some("127.0.0.1") { return Ok(status(StatusCode::NOT_FOUND)); }
    if req.uri().path() == "/dhaal.pac" {
        let mut r = Response::new(full(pac(c.core.port.load(std::sync::atomic::Ordering::Relaxed))));
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ns-proxy-autoconfig"));
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(r);
    }
    // For a small display in another program, such as a menu bar: whether the shield is on, and sums that name nobody.
    if req.uri().path() == "/dhaal.now" {
        let since = stats::local_day(stats::now());
        let Ok(p) = c.core.stats.pulse(since, u64::MAX) else { return Ok(status(StatusCode::SERVICE_UNAVAILABLE)) };
        let all = serde_json::json!({ "on": c.core.active(), "since": since, "today": p.totals, "ever": p.life.blocked });
        let mut r = Response::new(full(all.to_string()));
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(r);
    }
    if req.uri().path() == "/dhaal.crl" {
        let mut r = Response::new(full(c.core.ca().crl().unwrap_or_default()));
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/pkix-crl"));
        return Ok(r);
    }
    Ok(status(StatusCode::NOT_FOUND))
}

async fn connect(c: Conn, req: Request<Incoming>) -> Response<Body> {
    let Some(auth) = req.uri().authority().cloned() else { return status(StatusCode::BAD_REQUEST) };
    let (host, port) = (auth.host().trim_matches(['[', ']']).to_ascii_lowercase(), auth.port_u16().unwrap_or(443));
    let core = &c.core;
    let open = core.active() && core.may_open(&c.app, &host);
    if !open {
        // Sealed connection: all we have is the name. A site that is known to be genuine is never stopped.
        let found = if sensitive::is_known(&host) { None } else {
            core.shield().check_host(&host).map(|v| (v.category, Stop { why: Why::Listed, rule: v.rule, list: v.list }))
                .or_else(|| c.app.browser.then(|| disguise(&host)).flatten().map(|s| (Category::Malware, s)))
        };
        match found {
            Some((kind, stop)) => {
                let block = core.active() && core.mode(&c.app) != AppMode::Off && !core.site_off(&host) && !(kind == Category::Malware && core.may_proceed(&host));
                core.stats.hit(&c.app, &host, "sealed", kind, block, &stop.rule, stop.list, "");
                if block { return if kind == Category::Malware { warn(c, req, host, port, stop) } else { status(StatusCode::FORBIDDEN) }; }
            }
            None => core.stats.plain(&c.app),
        }
        // Connect first, so a dead server is reported as one.
        let mut up = match core.net.guard.connect(&host, port).await {
            Ok(up) => up,
            Err(e) => {
                let Some(r) = Refused::of(&*e) else { return status(StatusCode::BAD_GATEWAY) };
                core.stats.cut(&c.app, &host, Category::Malware, &r.to_string(), r.list(), "");
                let stop = r.into();
                return warn(c, req, host, port, stop);
            }
        };
        tokio::spawn(async move {
            let Ok(down) = hyper::upgrade::on(req).await else { return };
            let mut down = TokioIo::new(down);
            if port == 443 && host.parse::<IpAddr>().is_ok() && c.core.active() && c.core.mode(&c.app) != AppMode::Off {
                let (name, head) = first_message(&mut down).await;
                if name.is_some_and(|n| stopped_by_name(&c, &n)) || up.write_all(&head).await.is_err() { return; }
            }
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut down, &mut up, 32 * 1024, 32 * 1024).await;
        });
        return Response::new(empty());
    }
    tokio::spawn(async move {
        if let Ok(down) = hyper::upgrade::on(req).await { let _ = opened(c, TokioIo::new(down), host, port).await; }
    });
    Response::new(empty())
}

/// What a program says first on a connection it asked for by number, and the server's name if that is in it.
async fn first_message<T: AsyncRead + Unpin>(io: &mut T) -> (Option<String>, Vec<u8>) {
    let (mut hello, mut head, mut buf) = (rustls::server::Acceptor::default(), vec![], vec![0; 4096]);
    // Some protocols wait for the server to speak first.
    while let Ok(Ok(n @ 1..)) = tokio::time::timeout(Duration::from_secs(3), io.read(&mut buf)).await {
        head.extend_from_slice(&buf[..n]);
        let mut new = &buf[..n];
        if head[0] != 0x16 || head.len() > 32 * 1024 || hello.read_tls(&mut new).is_err() { break; }
        match hello.accept() {
            Ok(None) => {}
            Ok(Some(a)) => return (a.client_hello().server_name().map(|n| n.trim_end_matches('.').to_ascii_lowercase()), head),
            Err(_) => break,
        }
    }
    (None, head)
}

/// The same check as for a connection asked for by name.
fn stopped_by_name(c: &Conn, name: &str) -> bool {
    if sensitive::is_known(name) || c.core.site_off(name) || c.core.may_proceed(name) { return false; }
    let Some(v) = c.core.shield().check_host(name) else { return false };
    c.core.stats.cut(&c.app, name, v.category, &v.rule, v.list, "");
    true
}

/// An address dressed up as a well-known one.
fn disguise(host: &str) -> Option<Stop> { sensitive::pretends(host).map(|n| Stop { why: Why::Disguise(n), rule: format!("not {n}"), list: "Dhaal" }) }

/// A dangerous site behind an encrypted connection. Where Dhaal may answer, the browser gets a page that says so,
/// and no connection to the site is made at all.
fn warn(c: Conn, req: Request<Incoming>, host: String, port: u16, stop: Stop) -> Response<Body> {
    if !c.app.browser || !c.core.may_answer(&c.app) { return status(StatusCode::FORBIDDEN); }
    let c = Conn { stop: Some(Arc::new(stop)), ..c };
    tokio::spawn(async move { if let Ok(down) = hyper::upgrade::on(req).await { let _ = opened(c, TokioIo::new(down), host, port).await; } });
    Response::new(empty())
}

/// Gives back bytes that were read ahead to see what kind of traffic this is, and keeps a copy of all that was read
/// until it is clear whether the connection may be opened.
struct Rewound<T> { head: Bytes, io: T, copy: Option<Vec<u8>> }
impl<T: AsyncRead + Unpin> AsyncRead for Rewound<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let from = buf.filled().len();
        let r = if self.head.is_empty() { Pin::new(&mut self.io).poll_read(cx, buf) } else {
            let n = self.head.len().min(buf.remaining());
            buf.put_slice(&self.head.split_to(n));
            Poll::Ready(Ok(()))
        };
        if let Some(c) = &mut self.copy { c.extend_from_slice(&buf.filled()[from..]); }
        r
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Rewound<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> { Pin::new(&mut self.io).poll_write(cx, b) }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.io).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { Pin::new(&mut self.io).poll_shutdown(cx) }
}

/// How long a program may take over the first messages of an encrypted connection.
const HELLO: Duration = Duration::from_secs(20);

async fn opened<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(c: Conn, mut io: T, host: String, port: u16) -> Result<()> {
    let mut head = [0u8; 8];
    // Some protocols wait for the server to speak first.
    let n = tokio::time::timeout(Duration::from_secs(3), io.read(&mut head)).await.unwrap_or(Ok(0))?;
    let mut io = Rewound { head: Bytes::copy_from_slice(&head[..n]), io, copy: Some(vec![]) };
    let named = |scheme: &'static str, default: u16, name: String| Conn { scheme, authority: if port == default { host.clone() } else { format!("{host}:{port}") }, names: Some(Arc::new([host.clone(), name])), ..c.clone() };
    if n > 1 && head[0] == 0x16 && head[1] == 3 {
        let hello = tokio::time::timeout(HELLO, LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io)).await?;
        let mut start = match hello { Ok(s) => s, Err(_) => return Ok(()) };
        let name = start.client_hello().server_name().map(|n| n.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_else(|| host.clone());
        // Asked for by number or under another name, and only now does it turn out to be a bank.
        if name != host && c.stop.is_none() && !c.core.may_open(&c.app, &name) {
            let (mut down, mut up) = (start.io, c.core.net.guard.connect(&host, port).await.map_err(|e| anyhow::anyhow!(e))?);
            up.write_all(&down.copy.take().unwrap_or_default()).await?;
            tokio::io::copy_bidirectional(&mut down, &mut up).await?;
            return Ok(());
        }
        start.io.copy = None;
        let tls = match tokio::time::timeout(HELLO, start.into_stream(c.core.ca().server_config(&name)?)).await? {
            Ok(t) => t,
            Err(e) => {
                let said_so = matches!(e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()), Some(rustls::Error::AlertReceived(
                    AlertDescription::UnknownCA | AlertDescription::BadCertificate | AlertDescription::CertificateUnknown | AlertDescription::UnsupportedCertificate | AlertDescription::AccessDenied)));
                c.core.refused(&c.app, &host, said_so);
                return Ok(());
            }
        };
        c.core.accepted(&c.app, &host);
        serve_opened(named("https", 443, name), tls).await;
    } else if n > 2 && head[..n.min(3)].iter().all(|b| b.is_ascii_uppercase()) {
        io.copy = None;
        serve_opened(named("http", 80, host.clone()), io).await;
    } else if c.stop.is_none() {
        io.copy = None;
        let mut up = c.core.net.guard.connect(&host, port).await.map_err(|e| anyhow::anyhow!(e))?;
        tokio::io::copy_bidirectional(&mut io, &mut up).await?;
    }
    Ok(())
}

async fn serve_opened<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(c: Conn, io: T) {
    let close = Arc::new(tokio::sync::Notify::new());
    let c = Conn { close: close.clone(), served: Default::default(), ..c };
    let svc = service_fn(move |req| { let c = c.clone(); async move { handle(c, req).await } });
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1().timer(TokioTimer::new()).max_buf_size(1024 * 1024);
    b.http2().timer(TokioTimer::new()).max_concurrent_streams(256).initial_stream_window_size(4 * 1024 * 1024).initial_connection_window_size(16 * 1024 * 1024).max_header_list_size(512 * 1024).max_send_buf_size(1024 * 1024);
    let conn = b.serve_connection_with_upgrades(TokioIo::new(io), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = close.notified() => { conn.as_mut().graceful_shutdown(); let _ = conn.await; }
    }
}

/// Sends the browser to the same address again on a new connection, which then stays sealed: the site
/// sees the browser itself and can check it, instead of seeing the shield.
fn by_yourself(c: &Conn, url: &str) -> Response<Body> {
    let mut r = status(StatusCode::TEMPORARY_REDIRECT);
    if let Ok(l) = HeaderValue::from_str(url) { r.headers_mut().insert(header::LOCATION, l); }
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    c.close.notify_one();
    r
}

/// Did the site refuse to talk to the shield? Gives how long to stay away.
fn turned_away(s: StatusCode, h: &HeaderMap, page: bool) -> Option<u64> {
    if h.contains_key("cf-mitigated") || s == StatusCode::FORBIDDEN && h.contains_key("x-datadome") { return Some(7 * 86_400); }
    (page && matches!(s, StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS)).then_some(3600)
}

fn text<'a>(h: &'a HeaderMap, k: impl header::AsHeaderName) -> &'a str { h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("") }

/// What the page wants this file for, in the filter lists' words.
fn kind(h: &HeaderMap, method: &Method, path: &str) -> &'static str {
    if text(h, header::UPGRADE).eq_ignore_ascii_case("websocket") { return "websocket"; }
    match text(h, "sec-fetch-dest") {
        "document" => return "document",
        "iframe" | "frame" | "fencedframe" => return "subdocument",
        "script" | "worker" | "sharedworker" | "serviceworker" | "audioworklet" | "paintworklet" => return "script",
        "style" => return "stylesheet",
        "image" => return "image",
        "font" => return "font",
        "audio" | "video" | "track" => return "media",
        "object" | "embed" => return "object",
        "empty" => return if text(h, "sec-fetch-mode") == "no-cors" && method == Method::POST { "ping" } else { "xmlhttprequest" },
        _ => {}
    }
    // Plain http pages and programs do not say.
    let accept = text(h, header::ACCEPT);
    if accept.contains("text/html") { return "document"; }
    if accept.starts_with("text/css") { return "stylesheet"; }
    if accept.starts_with("image/") { return "image"; }
    match path.rsplit('/').next().and_then(|f| f.rsplit_once('.')).map(|e| e.1) {
        Some("js" | "mjs") => "script", Some("css") => "stylesheet", Some("gif" | "png" | "jpg" | "jpeg" | "webp" | "svg" | "ico" | "avif") => "image",
        Some("woff" | "woff2" | "ttf") => "font", Some("mp4" | "webm" | "mp3" | "m4s" | "ts") => "media", _ => "xmlhttprequest",
    }
}

fn host_of(url: &str) -> String { url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_default() }

const HOP: [&str; 7] = ["connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "transfer-encoding", "upgrade"];

async fn handle(c: Conn, req: Request<Incoming>) -> Answer {
    let authority = req.uri().authority().map(|a| a.to_string()).filter(|a| !a.is_empty()).unwrap_or_else(|| {
        let h = text(req.headers(), header::HOST);
        if h.is_empty() { c.authority.clone() } else { h.to_string() }
    });
    let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let url = format!("{}://{authority}{path}", c.scheme);
    let host = host_of(&url);
    let core = c.core.clone();
    // The connection was opened for one server. What is meant for another one gets a connection, and a check, of its own.
    if c.names.as_ref().is_some_and(|n| !n.iter().any(|n| n.trim_end_matches('.') == host.trim_matches(['[', ']']).trim_end_matches('.'))) { return Ok(status(StatusCode::MISDIRECTED_REQUEST)); }
    if let Some(rest) = path.strip_prefix("/.dhaal-") { return Ok(ours(&c, &host, rest, req).await); }

    let k = kind(req.headers(), req.method(), req.uri().path());
    if let Some(s) = &c.stop { return if k == "document" { Ok(warning(&core, &host, &url, s)) } else { refused_aloud(req.headers(), Err(Blocked)) }; }
    if c.scheme == "https" && matches!(k, "document" | "subdocument") && req.method() == Method::GET && core.is_direct(&host) { return Ok(by_yourself(&c, &url)); }
    let referer = text(req.headers(), header::REFERER);
    let origin = text(req.headers(), header::ORIGIN);
    let source = match k {
        "document" => url.clone(),
        _ if !referer.is_empty() => referer.to_string(),
        _ if origin.starts_with("http") => origin.to_string(),
        _ if text(req.headers(), "sec-fetch-site") == "same-origin" => url.clone(),
        _ => String::new(),
    };
    let site = if k == "document" { host.clone() } else { host_of(&source) };
    let guard = core.active() && core.mode(&c.app) != AppMode::Off && !core.site_off(&site) && !(k != "document" && core.site_off(&host));
    // A bank's page over plain http, or something a bank's page asks for: only danger is stopped, the rest passes untouched and unnamed.
    let hands_off = core.is_private(&site) || c.scheme == "http" && core.is_private(&host);
    let filter = guard && !hands_off;
    let shield = core.shield();
    let (h1, reused) = (req.version() < http::Version::HTTP_2, c.served.fetch_add(1, Relaxed) > 0);
    let checked = Shield::request(&if k == "websocket" { url.replacen("http", "ws", 1) } else { url.clone() }, &source, k, req.method().as_str());

    if k == "document" && guard && !core.may_proceed(&host) {
        if let Some(s) = disguise(&host) {
            core.stats.hit(&c.app, &host, k, Category::Malware, true, &s.rule, s.list, &site);
            return Ok(warning(&core, &host, &url, &s));
        }
    }
    let mut send_url = url.clone();
    match checked.as_ref().map(|r| shield.check(r)) {
        // A whole page is only stopped when it is dangerous; an ad network's own website may be visited.
        Some(Decision::Block(v)) if k != "document" || v.category == Category::Malware => {
            let block = if v.category == Category::Malware { guard && !core.may_proceed(&host) } else { filter };
            if !block && hands_off { core.stats.plain(&c.app); return Ok(forward(c, req, send_url, url, site, k, filter, checked, shield).await); }
            let answer = if !block { None } else if k == "document" {
                Some(Ok(warning(&core, &host, &url, &Stop { why: Why::Listed, rule: v.rule.clone(), list: v.list })))
            } else { Some(refused_aloud(req.headers(), blocked(k, v.redirect.as_deref(), origin))) };
            // When an HTTP/1 connection that was used before closes without an answer, a browser sends the same
            // request again on a new one. Some programs (.NET) do so after a first request too.
            // That is still one block: the second try is not counted.
            let key = h1.then(|| core.request_key(&c.app, req.method().as_str(), &url));
            let again = key.is_some_and(|k| core.is_again(k, (!reused).then_some(c.opened)));
            if !again { core.stats.hit(&c.app, &host, k, v.category, block, &v.rule, v.list, &site); }
            if let (Some(k), Some(Err(_)), true) = (key, &answer, reused || !again) { core.expect_again(k); }
            if let Some(a) = answer { return a; }
        }
        Some(Decision::Allow { rewritten: Some(u) }) if filter => { core.stats.plain(&c.app); send_url = u; }
        _ => core.stats.plain(&c.app),
    }
    if guard && k != "document" {
        if let Some(r) = core.net.guard.reaches_inside(&site, &host).await {
            core.stats.cut(&c.app, &host, Category::Malware, &r.to_string(), r.list(), &site);
            return Ok(status(StatusCode::FORBIDDEN));
        }
    }

    Ok(forward(c, req, send_url, url, site, k, filter, checked, shield).await)
}

/// The page shown in place of a dangerous one, with a way past it.
fn warning(core: &Core, host: &str, url: &str, s: &Stop) -> Response<Body> {
    let go = format!("/.dhaal-{}/go?{}", core.token(host, "go"), url::form_urlencoded::Serializer::new(String::new()).append_pair("u", url).finish());
    let mut r = html(StatusCode::FORBIDDEN, page::blocked_page(host, &s.why, &s.rule, s.list, &go, core.settings.read().lang == "bn"));
    // No other page may show this one inside itself and trick somebody into the click.
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"));
    r.headers_mut().insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    r
}

fn html(s: StatusCode, body: String) -> Response<Body> {
    let mut r = Response::new(full(body));
    *r.status_mut() = s;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn blocked(kind: &str, stand_in: Option<&str>, origin: &str) -> Answer {
    let mut r = if let Some((mime, data)) = stand_in.and_then(|d| d.strip_prefix("data:")?.split_once(";base64,")) {
        let mut r = Response::new(full(BASE64_STANDARD.decode(data).unwrap_or_default()));
        if let Ok(m) = HeaderValue::from_str(mime) { r.headers_mut().insert(header::CONTENT_TYPE, m); }
        r
    } else if kind == "subdocument" {
        html(StatusCode::OK, "<!doctype html><meta name=color-scheme content='light dark'><title></title>".into())
    } else { return Err(Blocked) };
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Pages that wait for an answer get one instead of hanging.
    if let Ok(o) = HeaderValue::from_str(if origin.is_empty() { "*" } else { origin }) {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        if !origin.is_empty() { h.insert(header::ACCESS_CONTROL_ALLOW_CREDENTIALS, HeaderValue::from_static("true")); }
    }
    Ok(r)
}

/// Requests from our own script inside pages, and the "enter anyway" link.
async fn ours(c: &Conn, host: &str, rest: &str, req: Request<Incoming>) -> Response<Body> {
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let param = |k: &str| url::form_urlencoded::parse(query.as_bytes()).find(|p| p.0 == k).map(|p| p.1.into_owned()).unwrap_or_default();
    let core = &c.core;
    if path == format!("{}/go", core.token(host, "go")) {
        core.proceed(host);
        // The next connection is a real one.
        if c.stop.is_some() { c.close.notify_one(); }
        let to = param("u");
        let mut r = status(StatusCode::FOUND);
        if host_of(&to) == host { if let Ok(l) = HeaderValue::from_str(&to) { r.headers_mut().insert(header::LOCATION, l); } }
        return r;
    }
    if path != format!("{}/q", core.token(host, "ask")) { return status(StatusCode::NOT_FOUND); }
    #[derive(serde::Deserialize)] struct Ask { c: Vec<String>, i: Vec<String>, f: Vec<(String, String)> }
    #[derive(serde::Serialize)] struct Reply { s: Vec<String>, b: Vec<usize> }
    let Ok(body) = http_body_util::Limited::new(req.into_body(), 2 << 20).collect().await else { return status(StatusCode::BAD_REQUEST) };
    let Ok(ask) = serde_json::from_slice::<Ask>(&body.to_bytes()) else { return status(StatusCode::BAD_REQUEST) };
    let (shield, page_url) = (core.shield(), param("u"));
    let except = if ask.c.is_empty() && ask.i.is_empty() { HashSet::new() } else { shield.page(&page_url).exceptions };
    let s = shield.generic_selectors(&ask.c, &ask.i, &except);
    let b = ask.f.iter().take(3000).enumerate().filter(|(_, (u, k))| Shield::request(u, &page_url, k, "GET").is_some_and(|r| matches!(shield.check(&r), Decision::Block(_)))).map(|x| x.0).collect();
    let mut r = Response::new(full(serde_json::to_vec(&Reply { s, b }).unwrap_or_default()));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[allow(clippy::too_many_arguments)]
async fn forward(c: Conn, mut req: Request<Incoming>, send_url: String, url: String, site: String, k: &'static str, filter: bool, checked: Option<adblock::request::Request>, shield: Arc<Shield>) -> Response<Body> {
    let ws = k == "websocket";
    let is_page = matches!(k, "document" | "subdocument");
    let down = ws.then(|| hyper::upgrade::on(&mut req));
    let (mut head, body) = req.into_parts();
    let Ok(uri) = send_url.parse::<Uri>().or_else(|_| url.parse()) else { return status(StatusCode::BAD_REQUEST) };
    let h = &mut head.headers;
    let also: Vec<HeaderName> = h.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).filter_map(|n| n.trim().parse().ok()).filter(|n| !(ws && *n == header::UPGRADE)).collect();
    for n in also { h.remove(n); }
    for n in HOP { if !(ws && matches!(n, "connection" | "upgrade")) { h.remove(n); } }
    h.remove(header::HOST);
    // HTTP/2 may split cookies into several headers; HTTP/1.1 servers expect one.
    if h.get_all(header::COOKIE).iter().count() > 1 {
        let all = h.get_all(header::COOKIE).iter().map(|v| v.as_bytes()).collect::<Vec<_>>().join(&b"; "[..]);
        if let Ok(v) = HeaderValue::from_bytes(&all) { h.insert(header::COOKIE, v); }
    }
    let replace: Vec<_> = if filter { checked.as_ref().map(|r| shield.rewriter.replace_rules(r)).unwrap_or_default() } else { vec![] };
    let change = filter && head.method == Method::GET && is_page || !replace.is_empty() && head.method != Method::HEAD;
    if change {
        // A "not modified" answer would leave an old copy with an old script in it.
        for n in [header::IF_NONE_MATCH, header::IF_MODIFIED_SINCE, header::RANGE, header::IF_RANGE] { h.remove(n); }
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate, br, zstd"));
    }
    if filter {
        h.remove("x-client-data"); // Chrome's own identifier for Google's sites
        if c.core.settings.read().gpc { h.insert("sec-gpc", HeaderValue::from_static("1")); }
    }
    let get = head.method == Method::GET;
    let mut out = Request::new(incoming(body));
    *out.method_mut() = head.method.clone();
    *out.uri_mut() = uri;
    *out.headers_mut() = head.headers;

    let mut res = match c.core.net.send(out, ws).await {
        Ok(r) => r,
        Err(e) => {
            let host = host_of(&url);
            if c.scheme == "https" && c.core.net.guard.is_bank(&host) {
                // Nothing has been sent to it yet. The browser goes there again, by itself.
                c.core.found_bank(&host);
                let r = by_yourself(&c, &url);
                return if ws { status(StatusCode::MISDIRECTED_REQUEST) } else { r };
            }
            // Many sites forget to send a certificate from the middle of the chain. Browsers know how to get it, and Windows does;
            // here nobody does, so the browser goes there by itself and decides.
            #[cfg(target_os = "linux")]
            if c.scheme == "https" && !ws && crate::net::unknown_issuer(&e) {
                c.core.go_direct(&host, 86_400);
                return by_yourself(&c, &url);
            }
            if let Some(r) = Refused::of(&e) {
                c.core.stats.cut(&c.app, &host, Category::Malware, &r.to_string(), r.list(), &site);
                return if k == "document" { warning(&c.core, &host, &url, &r.into()) } else { status(StatusCode::FORBIDDEN) };
            }
            return failed(&url, &e, k == "document", c.core.settings.read().lang == "bn");
        }
    };
    if ws && res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let up = hyper::upgrade::on(&mut res);
        tokio::spawn(async move {
            if let (Ok(d), Ok(u)) = (down.unwrap().await, up.await) { let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(d), &mut TokioIo::new(u)).await; }
        });
        let (h, _) = res.into_parts();
        return Response::from_parts(h, empty());
    }
    if c.scheme == "https" {
        if let Some(secs) = turned_away(res.status(), res.headers(), k == "document") {
            c.core.go_direct(&host_of(&url), secs);
            if is_page && get { return by_yourself(&c, &url); }
            c.close.notify_one();
        }
    }
    let (mut head, body) = res.into_parts();
    head.version = http::Version::HTTP_11;
    for n in HOP { head.headers.remove(n); }
    // HTTP/3 would go around the proxy.
    head.headers.remove(header::ALT_SVC);

    let ctype = text(&head.headers, header::CONTENT_TYPE).to_ascii_lowercase();
    let is_html = ctype.starts_with("text/html");
    let ok = change && !matches!(head.status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED | StatusCode::PARTIAL_CONTENT) && !head.status.is_informational();
    if ok && is_page && is_html {
        return page_response(&c, head, body, &url, &site, &checked, &shield, &replace).await;
    }
    let host = host_of(&url);
    if filter && is_page && !is_html && !c.core.may_proceed(&host) {
        if let Some(name) = trap(&head.headers, &url).or_else(|| from_nowhere(&head.headers, &url)) {
            c.core.stats.cut(&c.app, &host, Category::Malware, &name, "Dhaal", &site);
            return if k == "document" { warning(&c.core, &host, &url, &Stop { why: Why::File, rule: name, list: "Dhaal" }) } else { html(StatusCode::OK, String::new()) };
        }
    }
    if ok && !replace.is_empty() && (ctype.is_empty() || ["text/", "json", "javascript", "xml", "mpegurl"].iter().any(|t| ctype.contains(t))) {
        return text_response(&c, head, body, &host, &site, &replace).await;
    }
    // A program that calls itself a picture or a text. No honest server does that, but malware fetches its next part this way.
    let posing = ["image/", "text/", "font/", "audio/", "video/"].iter().any(|t| ctype.starts_with(t)) && !PROGRAMS.contains(&extension(&url));
    // The other way of malware: a program from a server without a name. A browser has already shown its warning above.
    let unnamed = !is_page && is_unnamed(&host);
    if filter && (posing || unnamed) && !head.headers.contains_key(header::CONTENT_ENCODING) && !c.core.may_proceed(&host) {
        let what = if posing { format!("program sent as {ctype}") } else { "program from a server without a name".into() };
        let alarm = move || c.core.stats.cut(&c.app, &host, Category::Malware, &what, "Dhaal", &site);
        return Response::from_parts(head, Sniffed { inner: body, held: vec![], alarm: Some(alarm) }.boxed_unsync());
    }
    Response::from_parts(head, incoming(body))
}

/// Kinds of files that Windows runs.
const PROGRAMS: [&str; 26] = ["exe", "dll", "msi", "sys", "scr", "pif", "com", "bat", "cmd", "ps1", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "lnk", "cpl", "scf", "jar", "msix", "appx", "ocx", "efi", "mui"];
/// Of these, the ones nobody offers for download with good intentions.
const NEVER: [&str; 11] = ["scr", "pif", "hta", "jse", "vbe", "wsf", "wsh", "lnk", "cpl", "scf", "vbs"];
/// What a dangerous file likes to be taken for.
const PAPERS: [&str; 24] = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "webp", "bmp", "mp3", "mp4", "avi", "mkv", "mov", "wav", "html", "epub"];

fn extension(url: &str) -> &str { url.split(['?', '#']).next().unwrap_or("").rsplit('/').next().and_then(|f| f.rsplit_once('.')).map_or("", |e| e.1) }

/// A server on the internet that is only a number.
fn is_unnamed(host: &str) -> bool { host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| !is_inside(ip)) }

/// The file's name, if it is a program and comes from a server without a name.
fn from_nowhere(h: &HeaderMap, url: &str) -> Option<String> {
    let name = file_name(h, url);
    let end = name.trim_end_matches(['.', ' ']).rsplit_once('.').map(|e| e.1.to_ascii_lowercase()).unwrap_or_default();
    (PROGRAMS.contains(&end.as_str()) && end != "js" && is_unnamed(&host_of(url))).then_some(name)
}

/// The name a download would get.
fn file_name(h: &HeaderMap, url: &str) -> String {
    let given = h.get(header::CONTENT_DISPOSITION).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
    let coded = |s: &str| url::form_urlencoded::parse(format!("n={}", s.replace('+', "%2B").replace('&', "%26")).as_bytes()).next().map(|p| p.1.into_owned()).unwrap_or_default();
    let part = |key: &str| rewrite::find_ci(&given, key, 0).map(|p| given[p + key.len()..].split(';').next().unwrap_or("").trim().trim_matches('"').to_string()).filter(|n| !n.is_empty());
    part("filename*=").map(|n| coded(n.rsplit("''").next().unwrap_or(&n))).or_else(|| part("filename="))
        .unwrap_or_else(|| coded(url.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or("")))
}

/// The file's name, if it is made to deceive: `bill.pdf.exe`, a screen saver, or letters that turn the ending around.
fn trap(h: &HeaderMap, url: &str) -> Option<String> {
    let name = file_name(h, url);
    let low = name.trim_end_matches(['.', ' ']).to_lowercase();
    let mut ends = low.rsplit('.').map(str::trim);
    let (last, before) = (ends.next()?, ends.next()?);
    let bad = low.contains('\u{202e}') || NEVER.contains(&last) || PROGRAMS.contains(&last) && ends.next().is_some() && PAPERS.contains(&before);
    bad.then_some(name)
}

/// Does this begin like a Windows program?
fn is_program(b: &[u8]) -> bool {
    if b.len() < 0x40 || !b.starts_with(b"MZ") { return false; }
    let at = u32::from_le_bytes([b[0x3c], b[0x3d], b[0x3e], b[0x3f]]) as usize;
    b.get(at..at.saturating_add(4)) == Some(b"PE\0\0")
}

/// Looks at the first piece of a body, and cuts it off if it is a program.
/// The first piece may be tiny, so what could still become one is held back until that is clear.
struct Sniffed<F, B = Incoming> { inner: B, held: Vec<u8>, alarm: Option<F> }
/// Every real program says what it is well within this.
const START: usize = 4096;
impl<F: FnOnce() + Unpin, B: hyper::body::Body<Data = Bytes> + Unpin> hyper::body::Body for Sniffed<F, B> where B::Error: Into<Error> {
    type Data = Bytes;
    type Error = Error;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        loop {
            let r = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
            if self.alarm.is_none() { return Poll::Ready(r.map(|r| r.map_err(Into::into))); }
            let over = match r {
                Some(Ok(f)) => match f.into_data() {
                    Ok(d) => { self.held.extend_from_slice(&d); false }
                    // Trailers after a body too short to be anything.
                    Err(f) => { if self.held.is_empty() { return Poll::Ready(Some(Ok(f))); } true }
                },
                Some(Err(e)) => return Poll::Ready(Some(Err(e.into()))),
                None if self.held.is_empty() => return Poll::Ready(None),
                None => true,
            };
            if is_program(&self.held) { if let Some(a) = self.alarm.take() { a(); } return Poll::Ready(Some(Err(Box::new(Blocked)))); }
            let open = self.held.len() < START && b"MZ".starts_with(&self.held[..self.held.len().min(2)]);
            if over || !open { self.alarm = None; return Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut self.held).into())))); }
        }
    }
    fn is_end_stream(&self) -> bool { self.held.is_empty() && self.inner.is_end_stream() }
    fn size_hint(&self) -> hyper::body::SizeHint {
        let (s, held) = (self.inner.size_hint(), self.held.len() as u64);
        let mut out = hyper::body::SizeHint::new();
        out.set_lower(s.lower() + held);
        if let Some(u) = s.upper() { out.set_upper(u + held); }
        out
    }
}

fn failed(url: &str, e: &hyper_util::client::legacy::Error, page: bool, bn: bool) -> Response<Body> {
    if !page { return status(StatusCode::BAD_GATEWAY); }
    let mut why = String::new();
    let mut s: Option<&dyn std::error::Error> = Some(e);
    while let Some(x) = s { why = x.to_string(); s = x.source(); }
    let cert = why.to_ascii_lowercase().contains("certificate");
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;");
    html(StatusCode::BAD_GATEWAY, format!(r#"<!doctype html><html lang="{}"><meta charset="utf-8"><title>{}</title><style>body{{font:16px/1.6 "Segoe UI","Nirmala UI",sans-serif;max-width:36rem;margin:15vh auto;padding:0 1.5rem;color-scheme:light dark}}code{{opacity:.7;overflow-wrap:anywhere}}</style><h1>{}</h1><p>{}</p><code>{}</code>"#,
        if bn { "bn" } else { "en" }, if bn { "সাইটটা খোলা গেল না" } else { "This site could not be opened" }, esc(&host_of(url)), match (cert, bn) {
            (true, false) => "This site's security certificate is not valid, so Dhaal did not connect.",
            (true, true) => "এই সাইটের নিরাপত্তা সার্টিফিকেট ঠিক নেই, তাই ঢাল সংযোগ দেয়নি।",
            (false, false) => "The server could not be reached. Check your internet connection and try again.",
            (false, true) => "সার্ভারের সাথে সংযোগ করা যায়নি। ইন্টারনেট ঠিক আছে কিনা দেখে আবার চেষ্টা করুন।",
        }, esc(&why)))
}

type Reader = Pin<Box<dyn AsyncRead + Send>>;

/// The body in plain form. Returns the untouched body if its encoding is unknown.
fn decoded(h: &mut HeaderMap, body: Incoming) -> Result<Reader, Incoming> {
    let enc = text(h, header::CONTENT_ENCODING).trim().to_ascii_lowercase();
    if !["", "identity", "gzip", "x-gzip", "br", "deflate", "zstd"].contains(&enc.as_str()) { return Err(body); }
    let raw = StreamReader::new(body.into_data_stream().map_err(io::Error::other));
    use async_compression::tokio::bufread::*;
    let r: Reader = match enc.as_str() {
        "gzip" | "x-gzip" => { let mut d = GzipDecoder::new(raw); d.multiple_members(true); Box::pin(d) }
        "br" => Box::pin(BrotliDecoder::new(raw)),
        "deflate" => Box::pin(ZlibDecoder::new(raw)),
        "zstd" => { let mut d = ZstdDecoder::new(raw); d.multiple_members(true); Box::pin(d) }
        _ => Box::pin(raw),
    };
    for n in [header::CONTENT_ENCODING, header::CONTENT_LENGTH, header::ETAG, header::ACCEPT_RANGES, HeaderName::from_static("content-md5"), HeaderName::from_static("digest")] { h.remove(n); }
    Ok(r)
}

fn streamed(first: Vec<Bytes>, rest: Reader) -> Body {
    let head = futures_util::stream::iter(first.into_iter().map(Ok::<_, io::Error>));
    let all = futures_util::StreamExt::chain(head, ReaderStream::with_capacity(rest, 32 * 1024));
    BodyExt::boxed_unsync(StreamBody::new(all.map_ok(Frame::data).map_err(Error::from)))
}

/// Reads until `done` says stop, the body ends, or `max` is reached. True if the body ended.
async fn read_some(r: &mut Reader, buf: &mut BytesMut, max: usize, mut done: impl FnMut(&[u8]) -> bool) -> io::Result<bool> {
    while buf.len() < max {
        buf.reserve(32 * 1024);
        match r.read_buf(buf).await {
            Ok(0) => return Ok(true),
            Ok(_) => {}
            // Said to be compressed, and then there is nothing at all.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && buf.is_empty() => return Ok(true),
            Err(e) => return Err(e),
        }
        if done(buf) { return Ok(false); }
    }
    Ok(false)
}

/// Applies the rules one after another. An answer that carried ads counts as one block, however many rules it took.
fn replaced(text: &str, rules: &[&rewrite::ReplaceRule]) -> (Option<String>, Option<rewrite::Credit>) {
    let (mut new, mut credit): (Option<String>, _) = (None, None);
    for rule in rules {
        let now = new.as_deref().unwrap_or(text);
        let Some(n) = rule.run(now) else { continue };
        if credit.is_none() && rule.credit.is_some() && rule.takes(now) { credit = rule.credit.clone(); }
        new = Some(n);
    }
    (new, credit)
}

/// Ads that come inside a page and are thrown away there by a filter list's script: what the script names, and what
/// the page then holds. Seen in the page as it passes, so a page without ads counts nothing.
const INSIDE: [(&str, &[u8]); 1] = [("ytInitialPlayerResponse.adPlacements", br#""adPlacements":[{"#)];

/// Lets a body through unchanged and calls `found` once if `needle` is in it.
struct Watched<F> { inner: Reader, needle: &'static [u8], tail: Vec<u8>, found: Option<F> }
impl<F: FnOnce()> Watched<F> {
    fn look(&mut self, more: &[u8]) {
        if self.found.is_none() { return; }
        self.tail.extend_from_slice(more);
        if self.tail.windows(self.needle.len()).any(|w| w == self.needle) { self.tail = vec![]; if let Some(f) = self.found.take() { f() } return; }
        let old = self.tail.len().saturating_sub(self.needle.len() - 1);
        self.tail.drain(..old);
    }
}
impl<F: FnOnce() + Unpin> AsyncRead for Watched<F> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let from = buf.filled().len();
        let r = self.inner.as_mut().poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) { self.look(&buf.filled()[from..]); }
        r
    }
}

async fn text_response(c: &Conn, mut head: http::response::Parts, body: Incoming, host: &str, site: &str, rules: &[&rewrite::ReplaceRule]) -> Response<Body> {
    let mut r = match decoded(&mut head.headers, body) { Ok(r) => r, Err(b) => return Response::from_parts(head, incoming(b)) };
    let mut buf = BytesMut::new();
    match read_some(&mut r, &mut buf, MAX_PAGE, |_| false).await {
        Ok(true) => {}
        Ok(false) => return Response::from_parts(head, streamed(vec![buf.freeze()], r)),
        Err(_) => return status(StatusCode::BAD_GATEWAY),
    }
    let Ok(t) = std::str::from_utf8(&buf) else { return Response::from_parts(head, full(buf.freeze())) };
    let (new, credit) = replaced(t, rules);
    if let Some(k) = credit { c.core.stats.cut(&c.app, host, k.category, &k.rule, k.list, site); }
    let out = match new { Some(n) => Bytes::from(n), None => buf.freeze() };
    Response::from_parts(head, full(out))
}

#[allow(clippy::too_many_arguments)]
async fn page_response(c: &Conn, mut head: http::response::Parts, body: Incoming, url: &str, site: &str, checked: &Option<adblock::request::Request>, shield: &Shield, replace: &[&rewrite::ReplaceRule]) -> Response<Body> {
    let host = host_of(url);
    let mut r = match decoded(&mut head.headers, body) { Ok(r) => r, Err(b) => return Response::from_parts(head, incoming(b)) };
    let mut buf = BytesMut::new();
    let html_rules = shield.rewriter.html_rules(&host);
    let whole = !html_rules.is_empty() || !replace.is_empty();
    // Offsets in this copy are offsets in the bytes, whatever the page's encoding is.
    let ascii = |b: &[u8]| -> String { b.iter().map(|b| if b.is_ascii() { *b as char } else { '?' }).collect() };
    let read = if whole { read_some(&mut r, &mut buf, MAX_PAGE, |_| false).await } else { read_some(&mut r, &mut buf, 512 * 1024, |b| page::insert_at(&ascii(b), false).is_some()).await };
    let Ok(ended) = read else { return status(StatusCode::BAD_GATEWAY) };
    if buf.is_empty() && ended { return Response::from_parts(head, empty()); }
    if buf.starts_with(&[0xff, 0xfe]) || buf.starts_with(&[0xfe, 0xff]) { return Response::from_parts(head, streamed(vec![buf.freeze()], r)); }

    let mut buf = buf.freeze();
    if whole && ended {
        if let Ok(t) = std::str::from_utf8(&buf) {
            let (mut new, mut credits) = rewrite::strip_html(t, &html_rules).map_or((None, vec![]), |(n, k)| (Some(n), k));
            let (n, credit) = replaced(new.as_deref().unwrap_or(t), replace);
            new = n.or(new);
            credits.extend(credit);
            for k in credits { c.core.stats.cut(&c.app, &host, k.category, &k.rule, k.list, site); }
            if let Some(n) = new { buf = n.into(); }
        }
    }
    let start = ascii(&buf[..buf.len().min(512 * 1024)]);
    let ctype = text(&head.headers, header::CONTENT_TYPE).to_string();
    if !ctype.to_ascii_lowercase().contains("charset") {
        if let Some(cs) = page::meta_charset(&start) { if let Ok(v) = HeaderValue::from_str(&format!("text/html; charset={cs}")) { head.headers.insert(header::CONTENT_TYPE, v); } }
    }
    let nonce = page::nonce();
    let origin = url::Url::parse(url).map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    let ask_base = format!("{origin}/.dhaal-{}/", c.core.token(&host, "ask"));
    for n in ["content-security-policy", "x-webkit-csp"] {
        let all: Vec<HeaderValue> = head.headers.get_all(n).iter().map(|v| v.to_str().ok().and_then(|s| HeaderValue::from_str(&page::patch_csp(s, &nonce, &ask_base)).ok()).unwrap_or_else(|| v.clone())).collect();
        head.headers.remove(n);
        for v in all { head.headers.append(HeaderName::from_static(n), v); }
    }
    if let Some(extra) = checked.as_ref().and_then(|r| shield.csp(r)) {
        if let Ok(v) = HeaderValue::from_str(&page::patch_csp(&extra, &nonce, &ask_base)) { head.headers.append(header::CONTENT_SECURITY_POLICY, v); }
    }
    let short: String = url.split(['?', '#']).next().unwrap_or(url).chars().take(500).collect();
    let ask = format!("{ask_base}q?{}", url::form_urlencoded::Serializer::new(String::new()).append_pair("u", &short).finish());
    let rules = shield.page(url);
    let tag = page::script_tag(&rules, &ask, c.core.settings.read().gpc, &nonce);
    let at = page::insert_at(&start, true).unwrap_or(0).max(if buf.starts_with(&[0xef, 0xbb, 0xbf]) { 3 } else { 0 });
    let rest = buf.split_off(at);
    if let Some((rule, needle)) = INSIDE.iter().find(|i| rules.injected_script.contains(i.0)) {
        let (c, host, site) = (c.clone(), host.clone(), site.to_string());
        let mut w = Watched { inner: r, needle, tail: vec![], found: Some(move || c.core.stats.cut(&c.app, &host, Category::Ad, rule, "uBlock filters – Ads", &site)) };
        w.look(&rest);
        r = Box::pin(w);
    }
    Response::from_parts(head, streamed(vec![buf, tag.into(), rest], r))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::{procs::Procs, stats::Totals};
    use tokio::net::TcpStream;

    /// A web server for the tests: an answer with ads, one without, and anything else is "ok".
    async fn server() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { while let Ok((s, _)) = l.accept().await { tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(|r: Request<Incoming>| async move {
            if r.uri().query() == Some("program") {
                let mut exe = vec![0u8; 200];
                exe[..2].copy_from_slice(b"MZ"); exe[0x3c] = 0x80; exe[0x80..0x84].copy_from_slice(b"PE\0\0");
                let mut a = Response::new(full(exe));
                a.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
                return Ok::<_, std::convert::Infallible>(a);
            }
            if r.uri().query() == Some("page") { let mut a = Response::new(full("<html><head></head>hello</html>")); a.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html")); return Ok(a); }
            if r.uri().query() == Some("empty") { let mut a = Response::new(full("")); a.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html")); a.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip")); return Ok(a); }
            if r.uri().query() == Some("file") { let mut a = Response::new(full("x")); a.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"bill.pdf.exe\"")); a.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")); return Ok(a); }
            Ok(Response::new(full(match r.uri().query() { Some("ads") => r#"{"adPlacements":[{"a":1}],"adPlacements":[{"a":2}]}"#, Some("none") => r#"{"adPlacements":[]}"#, _ => "ok" })))
        }))); } });
        port
    }

    async fn ask(io: &mut TcpStream, line: &str) -> String { ask_with(io, line, "").await }
    async fn ask_with(io: &mut TcpStream, line: &str, more: &str) -> String {
        use tokio::io::AsyncWriteExt;
        io.write_all(format!("{line} HTTP/1.1\r\nHost: 127.0.0.1\r\n{more}\r\n").as_bytes()).await.unwrap();
        let mut out = vec![0; 4096];
        let mut n = 0;
        loop {
            let more = io.read(&mut out[n..]).await.unwrap_or(0);
            n += more;
            let t = String::from_utf8_lossy(&out[..n]).into_owned();
            let whole = t.split_once("\r\n\r\n").is_some_and(|(h, b)| b.len() >= h.to_ascii_lowercase().split_once("content-length: ").map_or(0, |l| l.1.lines().next().unwrap().parse().unwrap()));
            if more == 0 || whole { return t; }
        }
    }

    async fn started(name: &str) -> (Arc<Core>, u16, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("dhaal-{name}-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        std::fs::write(dir.join("lists/ubo-filters.txt"), "/banner-ad.\n||ads.example^\n/player?$replace=/\"adPlacements\"/\"no_ads\"/").unwrap();
        let core = Arc::new(Core::new(&dir).unwrap());
        core.load_lists();
        let l = bind(0).await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(serve(core.clone(), l));
        (core, port, dir)
    }
    fn counts(c: &Core) -> Totals { c.stats.pulse(0, 0).unwrap().totals }

    #[tokio::test(flavor = "multi_thread")]
    async fn firefox_gets_a_no_that_it_does_not_go_around() {
        let (core, port, dir) = started("firefox").await;
        let ad = format!("GET http://127.0.0.1:{}/banner-ad.gif", server().await);
        let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // It never repeats a request that was answered, so two are two.
        for n in 1..=2 {
            let a = ask_with(&mut io, &ad, "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0\r\n").await.to_ascii_lowercase();
            assert!(a.contains(" 403 ") && a.contains("cross-origin-resource-policy: same-origin") && !a.contains("access-control-allow-origin"), "{a}");
            assert_eq!(counts(&core).blocked, n);
        }
        // Chrome says "like Gecko", and understands silence.
        assert_eq!(ask_with(&mut io, &ad, "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36\r\n").await, "");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// When the PC starts, programs ask before the lists have been read. They wait that moment instead of slipping through.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_slips_through_while_the_lists_are_read() {
        let dir = std::env::temp_dir().join(format!("dhaal-opening-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("lists")).unwrap();
        // Long enough to take a moment.
        let many: String = (0..60_000).map(|i| format!("||t{i}.example^\n")).collect();
        std::fs::write(dir.join("lists/ubo-filters.txt"), many + "||ads.example^\n").unwrap();
        let core = Arc::new(Core::new(&dir).unwrap());
        core.open();
        let l = bind(0).await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(serve(core.clone(), l));
        assert!(!core.lists.lock().ready, "read before the question came");
        // The script with the proxy's address does not wait, or Windows would go around.
        let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ask(&mut io, "GET /dhaal.pac").await.contains("FindProxyForURL"));
        let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ask(&mut io, "CONNECT ads.example:443").await.contains(" 403 "));
        assert_eq!(counts(&core).blocked, 1);
        let t = Instant::now();
        core.opened().await;
        assert!(t.elapsed() < Duration::from_millis(100));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Some servers call an empty answer compressed.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_page_is_no_failure() {
        let (_core, port, dir) = started("empty").await;
        let origin = format!("http://127.0.0.1:{}", server().await);
        for (method, path) in [("GET", "/?empty"), ("HEAD", "/?empty"), ("GET", "/player?empty"), ("HEAD", "/player?empty")] {
            let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let a = ask_with(&mut io, &format!("{method} {origin}{path}"), if path == "/?empty" { "Accept: text/html\r\nConnection: close\r\n" } else { "Accept: */*\r\nConnection: close\r\n" }).await;
            assert!(a.starts_with("HTTP/1.1 200"), "{method} {path}: {a}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_counter_equals_what_was_really_blocked() {
        let (core, port, dir) = started("count").await;
        let origin = format!("http://127.0.0.1:{}", server().await);
        // 200 blocked requests, 100 blocked sealed connections and 100 ordinary requests, all at the same time.
        let mut all = tokio::task::JoinSet::new();
        for i in 0..400 {
            let origin = origin.clone();
            all.spawn(async move {
                let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                match i % 4 {
                    0 | 1 => { assert_eq!(ask(&mut io, &format!("GET {origin}/banner-ad.gif?{i}")).await, ""); (1, 1) }
                    2 => { assert!(ask(&mut io, "CONNECT ads.example:443").await.contains(" 403 ")); (1, 1) }
                    _ => { assert!(ask(&mut io, &format!("GET {origin}/page?{i}")).await.ends_with("ok")); (1, 0) }
                }
            });
        }
        let (mut requests, mut blocked) = (0, 0);
        while let Some(r) = all.join_next().await { let r = r.unwrap(); requests += r.0; blocked += r.1; }
        assert_eq!((requests, blocked), (400, 300));
        assert_eq!(counts(&core), Totals { requests, ads: blocked, blocked, ..Default::default() });
        // The window was told.
        tokio::time::timeout(Duration::from_secs(1), core.stats.news.notified()).await.unwrap();
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_browsers_own_second_try_is_the_same_block() {
        let (core, port, dir) = started("again").await;
        let origin = format!("http://127.0.0.1:{}", server().await);
        let ad = format!("GET {origin}/banner-ad.js");
        let new = || async { TcpStream::connect(("127.0.0.1", port)).await.unwrap() };
        let mut kept = new().await;
        assert!(ask(&mut kept, &format!("GET {origin}/page")).await.ends_with("ok"));
        assert_eq!(ask(&mut kept, &ad).await, "");
        assert_eq!(ask(&mut new().await, &ad).await, "");
        assert_eq!(counts(&core).blocked, 1);
        // Two at the same moment are two blocks: neither connection was opened after the other had failed.
        let twice = format!("{ad}?twice");
        let (mut a, mut b) = (new().await, new().await);
        tokio::time::sleep(Duration::from_millis(50)).await;
        for (io, n) in [(&mut a, 2), (&mut b, 3)] { ask(io, &twice).await; assert_eq!(counts(&core).blocked, n); }
        // Asked for again by the page itself: new blocks.
        for n in 4..6 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            // The second one is what .NET adds by itself.
            for _ in 0..2 { ask(&mut new().await, &ad).await; assert_eq!(counts(&core).blocked, n); }
        }
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ads_cut_out_of_an_answer_count_once_and_only_if_there_were_any() {
        let (core, port, dir) = started("cut").await;
        let origin = format!("http://127.0.0.1:{}", server().await);
        let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ask(&mut io, &format!("GET {origin}/player?ads")).await.contains(r#""no_ads":[{"a":1}]"#));
        assert_eq!(counts(&core), Totals { requests: 1, ads: 1, blocked: 1, ..Default::default() });
        assert!(ask(&mut io, &format!("GET {origin}/player?none")).await.contains("no_ads"));
        assert_eq!(counts(&core), Totals { requests: 2, ads: 1, blocked: 1, ..Default::default() });
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stays_out_of_what_belongs_to_a_bank() {
        let (core, port, dir) = started("bank").await;
        let origin = format!("http://127.0.0.1:{}", server().await);
        let new = || async { TcpStream::connect(("127.0.0.1", port)).await.unwrap() };
        let doc = "Sec-Fetch-Dest: document\r\n";
        // An ordinary page gets the script, and an ad is stopped.
        assert!(ask_with(&mut new().await, &format!("GET {origin}/?page"), doc).await.contains("<script"));
        assert_eq!(ask_with(&mut new().await, &format!("GET {origin}/banner-ad.js"), "Referer: https://news.example/\r\n").await, "");
        // The same file for a bank's page passes, and nothing is noted.
        let before = counts(&core).blocked;
        assert!(ask_with(&mut new().await, &format!("GET {origin}/banner-ad.js"), "Referer: https://www.bkash.com/\r\n").await.ends_with("ok"));
        core.change(|s| s.sealed.insert("127.0.0.1".into())).unwrap();
        assert!(ask_with(&mut new().await, &format!("GET {origin}/?page"), doc).await.ends_with("<html><head></head>hello</html>"));
        assert_eq!(counts(&core).blocked, before);
        assert!(core.stats.sites(0, u64::MAX).unwrap().iter().all(|s| !s.site.contains("bkash")));
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bank_asked_for_by_number_stays_sealed() {
        let (core, port, dir) = started("sni").await;
        core.trusted.store(true, Relaxed);
        core.change(|s| { s.https = true; s.deep_all = true; }).unwrap();
        // A server that answers with the first bytes it gets.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = l.local_addr().unwrap().port();
        tokio::spawn(async move { while let Ok((mut s, _)) = l.accept().await { tokio::spawn(async move { let mut b = vec![0; 8192]; let n = s.read(&mut b).await.unwrap_or(0); let _ = s.write_all(&b[..n]).await; }); } });
        let cfg = Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth());
        for (name, sealed) in [("www.bkash.com", true), ("ibank.example.com", true), ("www.example.com", false)] {
            let mut hello = vec![];
            rustls::ClientConnection::new(cfg.clone(), name.to_string().try_into().unwrap()).unwrap().write_tls(&mut hello).unwrap();
            let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert!(ask(&mut io, &format!("CONNECT 127.0.0.1:{to}")).await.contains(" 200 "));
            io.write_all(&hello).await.unwrap();
            let mut b = vec![0; 8192];
            let n = io.read(&mut b).await.unwrap();
            // Sealed: the very same bytes reached the server. Opened: Dhaal answered itself.
            assert_eq!(b[..n] == hello[..], sealed, "{name}");
        }
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stops_files_that_pretend() {
        let (core, port, dir) = started("trap").await;
        let origin = format!("http://127.0.0.1:{}", server().await);
        let new = || async { TcpStream::connect(("127.0.0.1", port)).await.unwrap() };
        assert!(!ask(&mut new().await, &format!("GET {origin}/photo.png?program")).await.contains("MZ"));
        assert!(ask(&mut new().await, &format!("GET {origin}/setup.exe?program")).await.contains("MZ"));
        assert_eq!(counts(&core).malware, 1);
        let doc = "Sec-Fetch-Dest: document\r\n";
        let page = ask_with(&mut new().await, &format!("GET {origin}/get?file"), doc).await;
        assert!(page.contains(" 403 ") && page.contains("bill.pdf.exe") && page.contains("frame-ancestors 'none'"), "{page}");
        // "Download it anyway" works.
        let go = page.split("href=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
        assert!(ask(&mut new().await, &format!("GET {origin}{go}")).await.contains(" 302 "));
        assert!(ask_with(&mut new().await, &format!("GET {origin}/get?file"), doc).await.contains(" 200 "));
        assert_eq!(counts(&core).malware, 2);
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_page_from_the_internet_cannot_ask_for_things_at_home() {
        let (core, port, dir) = started("home").await;
        let to = server().await;
        core.net.guard.seen_outside("site.example");
        for (from, ok) in [("Referer: http://site.example/\r\n", false), ("Origin: http://site.example\r\n", false), ("Referer: http://8.8.8.8/\r\n", false), ("Referer: http://nas.example/\r\n", true), ("Referer: http://localhost/\r\n", true), ("", true)] {
            let mut io = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert_eq!(ask_with(&mut io, &format!("GET http://localhost:{to}/x"), from).await.contains(" 200 "), ok, "{from}");
        }
        assert_eq!(counts(&core).malware, 3);
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sees_a_program_however_small_the_pieces_are() {
        let mut exe = vec![7u8; 300];
        exe[..2].copy_from_slice(b"MZ"); exe[0x3c..0x40].copy_from_slice(&[0x80, 0, 0, 0]); exe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let mut near = exe.clone(); near[0x80] = b'x';
        for (what, bad) in [(exe, true), (near, false), (b"M".to_vec(), false), (b"MZ is a text".to_vec(), false), (vec![], false), (b"GIF89a".repeat(2000), false)] {
            for size in [1, 50, 9999] {
                let rang = Arc::new(AtomicU32::new(0));
                let r = rang.clone();
                let pieces: Vec<Result<Frame<Bytes>, Error>> = what.chunks(size).map(|c| Ok(Frame::data(Bytes::copy_from_slice(c)))).collect();
                let got = Sniffed { inner: StreamBody::new(futures_util::stream::iter(pieces)), held: vec![], alarm: Some(move || { r.fetch_add(1, Relaxed); }) }.collect().await;
                assert_eq!((got.is_err(), rang.load(Relaxed)), (bad, bad as u32));
                if let Ok(g) = got { assert_eq!(g.to_bytes(), what); }
            }
        }
    }

    #[test]
    fn programs_from_a_server_without_a_name() {
        let h = HeaderMap::new();
        for u in ["http://8.8.4.4/a.exe", "http://8.8.4.4:8080/x/update.MSI?1", "http://[2606:4700::1]/a.ps1"] { assert!(from_nowhere(&h, u).is_some(), "{u}"); }
        for u in ["http://example.com/a.exe", "http://192.168.1.5/a.exe", "http://127.0.0.1/a.exe", "http://8.8.4.4/a.pdf", "http://8.8.4.4/app.js", "http://8.8.4.4/"] { assert!(from_nowhere(&h, u).is_none(), "{u}"); }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_shown_late_is_checked_too() {
        let (core, port, dir) = started("late").await;
        let mut said = vec![];
        let cfg = Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth());
        for name in ["cdn.ads.example", "www.example.com"] {
            let mut hello = vec![];
            rustls::ClientConnection::new(cfg.clone(), name.to_string().try_into().unwrap()).unwrap().write_tls(&mut hello).unwrap();
            // In two pieces, as on a slow line.
            let (mut there, mut here) = tokio::io::duplex(100);
            let sent = hello.clone();
            tokio::spawn(async move { let _ = there.write_all(&sent).await; });
            let (got, head) = first_message(&mut here).await;
            assert_eq!((got.as_deref(), head), (Some(name), hello));
            let c = Conn { core: core.clone(), app: Procs::unknown(), scheme: "http", authority: String::new(), close: Default::default(), opened: Instant::now(), served: Default::default(), names: None, stop: None };
            said.push(stopped_by_name(&c, name));
        }
        assert_eq!(said, [true, false]);
        assert_eq!(counts(&core).blocked, 1);
        // Something else than an encrypted connection passes at once.
        let (mut there, mut here) = tokio::io::duplex(100);
        there.write_all(b"SSH-2.0").await.unwrap();
        assert_eq!(first_message(&mut here).await, (None, b"SSH-2.0".to_vec()));
        let mut late = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(ask_with(&mut late, "GET /dhaal.pac", "").await.contains("PROXY"));
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn names_that_deceive() {
        let h = |v: &str| { let mut h = HeaderMap::new(); if !v.is_empty() { h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_bytes(v.as_bytes()).unwrap()); } h };
        for (d, u) in [("attachment; filename=\"Bill.PDF.exe\"", "https://a.com/x"), ("attachment; filename*=UTF-8''photo%2Ejpg.scr; size=1", "https://a.com/x"), ("", "https://a.com/files/cv.docx.js?x=1"), ("attachment; filename=offer.hta", "https://a.com/"), ("attachment; filename=\"a\u{202e}fdp.exe\"", "https://a.com/"), ("", "https://a.com/my%20cv.pdf.exe")] {
            assert!(trap(&h(d), u).is_some(), "{d} {u}");
        }
        for (d, u) in [("attachment; filename=\"setup.exe\"", "https://a.com/x"), ("", "https://a.com/report.pdf"), ("", "https://a.com/jquery.min.js"), ("attachment; filename=app-1.2.3.msi", "https://a.com/x"), ("", "https://a.com/"), ("attachment; filename=backup.tar.gz", "https://a.com/x")] {
            assert!(trap(&h(d), u).is_none(), "{d} {u}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_web_page_cannot_find_out_about_dhaal() {
        let (core, port, dir) = started("pac").await;
        let new = || async { TcpStream::connect(("127.0.0.1", port)).await.unwrap() };
        assert!(ask(&mut new().await, "GET /dhaal.pac").await.contains("FindProxyForURL"));
        // The way Firefox asks for it.
        assert!(ask_with(&mut new().await, "GET /dhaal.pac", "Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: no-cors\r\nSec-Fetch-Site: none\r\n").await.contains("FindProxyForURL"));
        for sent in ["Sec-Fetch-Site: none\r\nSec-Fetch-Site: cross-site\r\n", "Sec-Fetch-Site: same-origin\r\n", "Sec-Fetch-Site: cross-site\r\n", "Origin: https://a.com\r\n", "Referer: https://a.com/\r\n"] { for path in ["GET /dhaal.pac", "GET /dhaal.now"] { assert!(ask_with(&mut new().await, path, sent).await.contains(" 404 ")); } }
        // Another program on this PC may show the sums.
        core.stats.hit(&App { id: "a".into(), name: "A".into(), path: "a".into(), browser: false }, "x.com", "sealed", Category::Ad, true, "r", "l", "");
        let now = ask(&mut new().await, "GET /dhaal.now").await;
        assert!(now.contains("\"blocked\":1") && now.contains("\"on\":true") && !now.contains("x.com"), "{now}");
        drop(core);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn sees_ads_inside_a_page_wherever_the_pieces_are_cut() {
        let page = br#"<head></head>{"adPlacements":[{"x":1}]}{"adPlacements":[{"x":2}]}"#;
        for (text, size, want) in [(&page[..], 1, 1), (&page[..], 7, 1), (&page[..], 999, 1), (&br#"{"adPlacements":[]}"#[..], 3, 0)] {
            let seen = Arc::new(AtomicU32::new(0));
            let (tx, rx) = tokio::io::duplex(size);
            let s = seen.clone();
            let mut w = Watched { inner: Box::pin(rx), needle: INSIDE[0].1, tail: vec![], found: Some(move || { s.fetch_add(1, Relaxed); }) };
            let (_, out) = tokio::join!(async move { let mut tx = tx; tokio::io::AsyncWriteExt::write_all(&mut tx, text).await.unwrap(); }, async { let mut out = vec![]; w.read_to_end(&mut out).await.unwrap(); out });
            assert_eq!((out.as_slice(), seen.load(Relaxed)), (text, want));
        }
    }

    #[test]
    fn steps_aside_only_when_a_site_turns_it_away() {
        let (none, mut cf) = (HeaderMap::new(), HeaderMap::new());
        cf.insert("cf-mitigated", HeaderValue::from_static("challenge"));
        assert!(turned_away(StatusCode::FORBIDDEN, &cf, false).is_some());
        assert_eq!(turned_away(StatusCode::TOO_MANY_REQUESTS, &none, true), Some(3600));
        // A script or picture that is simply not allowed says nothing about the site.
        assert!(turned_away(StatusCode::FORBIDDEN, &none, false).is_none());
        for s in [StatusCode::OK, StatusCode::NOT_FOUND, StatusCode::UNAUTHORIZED] { assert!(turned_away(s, &none, true).is_none()); }
    }
}
