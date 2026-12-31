//! Which program is behind a connection: port -> process -> name and icon.

use base64::{prelude::BASE64_STANDARD, Engine as _};
use parking_lot::Mutex;
use serde::Serialize;
use std::{collections::HashMap, sync::Arc, time::{Duration, Instant}};

#[cfg(windows)]
#[path = "procs_windows.rs"]
mod os;
#[cfg(target_os = "linux")]
#[path = "linux/procs.rs"]
mod os;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct App {
    /// Lower-case path of the program; the key for its settings and numbers.
    pub id: String,
    pub name: String,
    pub path: String,
    pub browser: bool,
}

impl App {
    /// The name of the script tool, if this is one.
    pub fn script_tool(&self) -> Option<&'static str> { let n = file_name(&self.id); os::SCRIPT_TOOLS.iter().copied().find(|t| *t == n) }
}

#[derive(Default)]
pub struct Procs {
    cache: Mutex<HashMap<u32, (Instant, Arc<App>)>>,
    icons: Mutex<HashMap<String, Option<String>>>,
    #[cfg(windows)]
    look: tokio::sync::Mutex<Look>,
}

/// The last look at Windows' table of connections.
#[cfg(windows)]
#[derive(Default)]
struct Look { began: Option<Instant>, took: Duration, owners: HashMap<u16, u32> }

fn file_name(path: &str) -> &str { path.rsplit(['\\', '/']).next().unwrap_or(path) }

impl Procs {
    /// Is this a browser? `id` is the lower-case path of its program.
    pub fn is_browser(id: &str) -> bool { os::BROWSERS.contains(&file_name(id)) }

    pub fn unknown() -> Arc<App> { Arc::new(App { id: "unknown".into(), name: "Unknown app".into(), path: String::new(), browser: false }) }

    /// The program behind a connection from `from` to our own port `to`.
    #[cfg(target_os = "linux")]
    pub async fn of_connection(&self, from: u16, _to: u16) -> Arc<App> { os::pid_of_port(from).map(|p| self.by_pid(p)).unwrap_or_else(Self::unknown) }

    /// The program behind a connection from `from` to our own port `to`. Windows only gives its whole table, with every connection
    /// of the last two minutes. A program that opens new ones without end makes it long, so whoever waits meanwhile shares
    /// one look, and looking at a long table takes no more than about a quarter of the time.
    #[cfg(windows)]
    pub async fn of_connection(&self, from: u16, to: u16) -> Arc<App> {
        let here = Instant::now();
        let pid = {
            let mut l = self.look.lock().await;
            // A look from before this connection does not know it, or knows an older one from the same port.
            if l.began.is_none_or(|b| b < here) {
                if let Some(b) = l.began.filter(|_| l.took > Duration::from_millis(3)) { tokio::time::sleep_until((b + l.took * 4).min(here + Duration::from_millis(150)).into()).await; }
                let began = Instant::now();
                l.owners = tokio::task::spawn_blocking(move || os::owners(to)).await.unwrap_or_default();
                (l.began, l.took) = (Some(began), began.elapsed());
            }
            l.owners.get(&from).copied()
        };
        pid.map(|p| self.by_pid(p)).unwrap_or_else(Self::unknown)
    }

    pub fn by_pid(&self, pid: u32) -> Arc<App> {
        // A process id can be reused, so an entry is only good for a short time.
        if let Some((t, a)) = self.cache.lock().get(&pid) { if t.elapsed() < Duration::from_secs(60) { return a.clone(); } }
        let Some(app) = os::app_of(pid).map(Arc::new) else { return Self::unknown() };
        let mut c = self.cache.lock();
        if c.len() > 500 { c.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(60)); }
        c.insert(pid, (Instant::now(), app.clone()));
        app
    }

    /// The program's own icon as a `data:` URL.
    pub fn icon(&self, path: &str) -> Option<String> {
        if let Some(i) = self.icons.lock().get(path) { return i.clone(); }
        let url = os::icon(path).map(|(kind, data)| format!("data:{kind};base64,{}", BASE64_STANDARD.encode(data)));
        self.icons.lock().insert(path.into(), url.clone());
        url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn finds_our_own_process() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (to, p) = (l.local_addr().unwrap(), Arc::new(Procs::default()));
        // Many at once, some of them over already: each one that is open finds its program.
        let all: Vec<_> = (0..60).map(|i| { let p = p.clone(); tokio::spawn(async move {
            let c = std::net::TcpStream::connect(to).unwrap();
            if i % 3 == 0 { return None; }
            let app = p.of_connection(c.local_addr().unwrap().port(), to.port()).await;
            drop(c);
            Some(app)
        }) }).collect();
        for t in all { if let Some(app) = t.await.unwrap() { assert!(app.id.contains("dhaal"), "{app:?}"); } }
        // Nobody's port.
        assert_eq!(p.of_connection(1, to.port()).await.id, "unknown");
    }
}
