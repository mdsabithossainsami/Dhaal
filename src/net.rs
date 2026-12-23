//! Outgoing connections. Certificates of real servers are checked by Windows, exactly as strictly
//! as a browser would, because the browser can no longer see them itself.

use anyhow::{bail, Result};
use bytes::Bytes;
use http::{header, Request, Response};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper_rustls::{ConfigBuilderExt, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{client::legacy::{connect::HttpConnector, Client}, rt::{TokioExecutor, TokioTimer}};
use std::{sync::Arc, time::Duration};
use tokio_rustls::rustls::{self, ClientConfig};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, Error>;

pub fn empty() -> Body { Empty::new().map_err(|e| match e {}).boxed_unsync() }
pub fn full(b: impl Into<Bytes>) -> Body { Full::new(b.into()).map_err(|e| match e {}).boxed_unsync() }
pub fn incoming(b: Incoming) -> Body { b.map_err(Into::into).boxed_unsync() }

type Http = Client<HttpsConnector<HttpConnector>, Body>;

#[derive(Clone)]
pub struct Net {
    http: Http,
    /// WebSocket handshakes need HTTP/1.1.
    ws: Http,
}

impl Net {
    pub fn new() -> Result<Self> {
        let tls = || -> Result<ClientConfig> {
            let mut c = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?.try_with_platform_verifier()?.with_no_client_auth();
            c.resumption = rustls::client::Resumption::in_memory_sessions(2048);
            Ok(c)
        };
        let tcp = || {
            let mut h = HttpConnector::new();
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
            let req = Request::get(&url).header(header::USER_AGENT, "Dhaal").header(header::ACCEPT_ENCODING, "gzip").body(empty())?;
            let work = async {
                let res = self.http.request(req).await?;
                let (head, body) = res.into_parts();
                Ok::<_, anyhow::Error>((head, body.collect().await?.to_bytes()))
            };
            let (head, body) = tokio::time::timeout(limit, work).await??;
            if head.status.is_redirection() {
                let Some(to) = head.headers.get(header::LOCATION).and_then(|l| l.to_str().ok()) else { bail!("redirect to nowhere") };
                url = url::Url::parse(&url)?.join(to)?.into();
                if !url.starts_with("https://") { bail!("redirect away from https"); }
                continue;
            }
            if !head.status.is_success() { bail!("{} said {}", url, head.status); }
            if head.headers.get(header::CONTENT_ENCODING).is_some_and(|e| e == "gzip") {
                let mut out = vec![];
                tokio::io::AsyncReadExt::read_to_end(&mut async_compression::tokio::bufread::GzipDecoder::new(&body[..]), &mut out).await?;
                return Ok(out.into());
            }
            return Ok(body);
        }
        bail!("too many redirects")
    }
}
