//! The shield without a window, for `dhaal run`.

use super::{control, system};
use crate::{core::Core, proxy, stats};
use anyhow::{bail, Result};
use std::{path::Path, sync::{atomic::Ordering::Relaxed, Arc}, time::Duration};
use tokio::signal::unix::{signal, SignalKind};

/// Loads the lists and keeps them fresh.
pub fn keep_lists(core: Arc<Core>) {
    tokio::spawn(async move {
        let first = core.clone();
        let _ = tokio::task::spawn_blocking(move || first.load_lists()).await;
        loop {
            let ok = core.update_lists(false).await.is_ok() && core.lists.lock().error.is_none();
            tokio::time::sleep(Duration::from_secs(if ok { 1800 } else { 60 })).await;
        }
    });
}

pub fn keep_counts(core: Arc<Core>) {
    tokio::spawn(async move {
        let mut tidied = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let _ = core.stats.flush();
            if stats::now() > tidied + 86_400 { tidied = stats::now(); let _ = core.stats.tidy(); }
        }
    });
}

/// New browsers and new profiles get the certificate too, once the user has said yes to it.
pub fn keep_certificate(core: Arc<Core>) {
    tokio::spawn(async move {
        loop {
            if core.settings.read().https {
                let c = core.clone();
                let _ = tokio::task::spawn_blocking(move || { let ca = c.ca(); let t = ca.is_trusted(); c.trusted.store(t, Relaxed); if t { crate::roots::spread(&ca.der); } }).await;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

/// Waits until the system, or the user with Ctrl+C, wants this program to end.
pub async fn stopped() {
    let (Ok(mut a), Ok(mut b), Ok(mut c)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt()), signal(SignalKind::hangup())) else { return std::future::pending().await };
    tokio::select! { _ = a.recv() => {} _ = b.recv() => {} _ = c.recv() => {} }
}

/// Runs until it is told to stop. With `desktop`, the desktop's proxy setting leads here meanwhile.
pub async fn run(dir: &Path, version: &'static str, desktop: bool) -> Result<()> {
    if control::is_running(dir) { bail!("Dhaal is already running."); }
    let core = Arc::new(Core::new(dir)?);
    core.trusted.store(core.ca().is_trusted(), Relaxed);
    let port = core.settings.read().port;
    let listener = proxy::bind(port).await?;
    let port = listener.local_addr()?.port();
    core.port.store(port, Relaxed);
    let end = Arc::new(tokio::sync::Notify::new());
    let (e, d, c) = (end.clone(), dir.to_path_buf(), core.clone());
    control::serve(core.clone(), &control::socket(dir), control::Side::Shield { version, window: false, extra: Box::new(move |o| {
        match o {
            "quit" => e.notify_one(),
            "apply" => if desktop { let _ = if c.settings.read().enabled { system::turn_on(&d, port) } else { system::turn_off(&d) }; }
            _ => return false,
        }
        true
    }) })?;
    tokio::spawn(proxy::serve(core.clone(), listener));
    if desktop { let _ = system::start_watchdog(); if core.settings.read().enabled { system::turn_on(dir, port)?; } }
    println!("Dhaal {version} is on at http://127.0.0.1:{port}{}", if desktop { "" } else { " (the desktop's proxy setting was left alone)" });
    keep_lists(core.clone());
    keep_counts(core.clone());
    keep_certificate(core.clone());
    tokio::spawn(control::follow_service(core.clone()));
    tokio::select! { _ = stopped() => {} _ = end.notified() => {} }
    if desktop { system::turn_off(dir)?; }
    let _ = std::fs::remove_file(control::socket(dir));
    core.stats.flush()
}
