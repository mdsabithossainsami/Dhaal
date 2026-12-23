//! Test runner: the proxy without a window and without touching any Windows setting.
//!   headless <data dir> <port> [--deep-all]
//! It treats the local certificate as trusted; test clients are told about it separately.
use dhaal::{core::Core, proxy};
use std::{path::Path, sync::{atomic::Ordering::Relaxed, Arc}, time::{Duration, Instant}};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let dir = Path::new(&a[1]).to_path_buf();
    let core = Arc::new(Core::new(&dir)?);
    core.trusted.store(true, Relaxed);
    let deep = a.iter().any(|x| x == "--deep-all");
    core.change(|s| { s.https = true; s.deep_all = deep; s.refused.clear(); })?;
    let listener = proxy::bind(a[2].parse()?).await?;
    println!("listening on {}", listener.local_addr()?);
    tokio::spawn(proxy::serve(core.clone(), listener));
    let t = Instant::now();
    if let Err(e) = core.update_lists(false).await { println!("lists: {e:#}"); }
    let s = core.shield();
    println!("ready: {} rules in {:?}, rewrite rules {:?}, note {:?}", s.rules, t.elapsed(), s.rewriter.counts(), core.lists.lock().error);
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let r = serde_json::json!({ "saved": core.stats.saved(0, u64::MAX).unwrap_or_default(), "totals": core.stats.totals(0, u64::MAX)?, "apps": core.stats.apps(0, u64::MAX)?, "hosts": core.stats.hosts(None, 0, u64::MAX)?, "live": core.stats.live(0), "refused": core.settings.read().refused, "banks": core.settings.read().banks, "untrusting": core.untrusting.lock().keys().collect::<Vec<_>>() });
        std::fs::write(dir.join("report.json"), serde_json::to_string_pretty(&r)?)?;
    }
}
