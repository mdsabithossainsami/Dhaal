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
}

fn file_name(path: &str) -> &str { path.rsplit(['\\', '/']).next().unwrap_or(path) }

impl Procs {
    /// Is this a browser? `id` is the lower-case path of its program.
    pub fn is_browser(id: &str) -> bool { os::BROWSERS.contains(&file_name(id)) }

    pub fn unknown() -> Arc<App> { Arc::new(App { id: "unknown".into(), name: "Unknown app".into(), path: String::new(), browser: false }) }

    pub fn by_port(&self, port: u16) -> Arc<App> { os::pid_of_port(port).map(|p| self.by_pid(p)).unwrap_or_else(Self::unknown) }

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

    #[test]
    fn finds_our_own_process() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert_eq!(os::pid_of_port(c.local_addr().unwrap().port()), Some(std::process::id()));
        let app = Procs::default().by_port(c.local_addr().unwrap().port());
        assert!(app.id.contains("dhaal"), "{app:?}");
    }
}
