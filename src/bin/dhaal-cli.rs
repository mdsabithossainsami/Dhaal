//! The `dhaal` command on Linux: talks to the running shield, runs it without a window, and does what needs an administrator.

#[cfg(not(target_os = "linux"))]
fn main() { eprintln!("On Windows, use the Dhaal window."); }

#[cfg(target_os = "linux")]
fn main() { std::process::exit(cli::main()) }

#[cfg(target_os = "linux")]
mod cli {
    use anyhow::{anyhow, bail, Context, Result};
    use dhaal::{ca::Ca, linux::{control::{self, Order}, run, service, system}, roots, settings::Settings, stats, updater};
    use serde_json::Value;
    use std::{fs, io::{IsTerminal, Write}, path::{Path, PathBuf}, process::{Command, Stdio}, time::Duration};

    const VERSION: &str = env!("DHAAL_VERSION");
    const HELP: &str = "Dhaal: blocks ads, trackers and malware on the whole computer.

  dhaal                      open the window (or show the status where there is none)
  dhaal status               is it on, and what covers what
  dhaal stats [today|week|month|all]
  dhaal log                  show what is being blocked, as it happens (Ctrl+C ends it)

  dhaal pause [15m|2h]       pause (15 minutes if you do not say)
  dhaal resume               back on
  dhaal off                  off until you say resume
  dhaal allow <site>         let everything through on a website; undo with: unallow
  dhaal block <site>         block a website or server; undo with: unblock

  dhaal cert install         let Dhaal look into encrypted pages in your browsers (add --system for all programs)
  dhaal cert remove          take that back everywhere
  dhaal dns on|off           also cover programs that ignore the proxy: terminal, games, Snap, Flatpak  [administrator]
  dhaal lan on|off           let other devices at home use this computer as their DNS server            [administrator]

  dhaal run                  run the shield without a window, until Ctrl+C
  dhaal service on|off       do that in the background, from every sign-in on
  dhaal update               fetch the newest filter lists
  dhaal upgrade              fetch the newest Dhaal
  dhaal doctor               look for problems
  dhaal restore              put every setting of this computer back the way it was
  dhaal version
";

    pub fn main() -> i32 {
        // Rust would otherwise complain loudly when the reader of a pipe has seen enough (`dhaal stats | head`).
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL); }
        let args: Vec<String> = std::env::args().skip(1).collect();
        match go(&args.iter().map(String::as_str).collect::<Vec<_>>()) { Ok(()) => 0, Err(e) => { eprintln!("dhaal: {e:#}"); 1 } }
    }

    fn window() -> Option<PathBuf> {
        let me = std::env::current_exe().ok()?;
        [me.with_file_name("dhaal-app"), "/usr/lib/dhaal/dhaal-app".into()].into_iter().find(|p| p.is_file())
    }
    fn has_screen() -> bool { ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty())) }

    fn go(a: &[&str]) -> Result<()> {
        let dir = system::data_dir();
        // Files this program makes for the user are nobody else's business. As root it writes for everybody.
        if system::uid() != 0 { system::harden(); }
        let arg = a.get(1).copied().unwrap_or("");
        match a.first().copied().unwrap_or("") {
            "" if window().is_some() && has_screen() => open(&[]),
            "" => status(&dir).map(|_| println!("\nAll commands: dhaal help")),
            "open" => open(&a[1..]),
            "status" => status(&dir),
            "stats" => show_stats(&dir, arg),
            "log" => log(&dir),
            "pause" => { let n = minutes(arg)?; tell(&dir, &Order { n, ..Order::new("pause") })?; println!("Paused for {}. It comes back on by itself.", span(n)); Ok(()) }
            "resume" | "on" => { tell(&dir, &Order::new("resume"))?; println!("On."); Ok(()) }
            "off" => { tell(&dir, &Order::new("off"))?; println!("Off, until you say: dhaal resume"); Ok(()) }
            c @ ("allow" | "unallow" | "block" | "unblock") => {
                if arg.is_empty() { bail!("which website? For example: dhaal {c} example.com"); }
                let site = control::site_name(arg)?;
                let v = tell(&dir, &Order { arg: site.clone(), ..Order::new(c) })?;
                let new = v["new"] == true;
                println!("{}", match (c, new) {
                    ("allow", true) => format!("Nothing is blocked on {site} any more."), ("allow", false) => format!("{site} was allowed already."),
                    ("unallow", true) => format!("Dhaal is back on {site}."), ("block", true) => format!("{site} is blocked."), ("block", false) => format!("{site} was blocked already."),
                    ("unblock", true) => format!("{site} is no longer on your own list."), _ => format!("{site} was not on your list."),
                });
                Ok(())
            }
            "update" => { let v = tell(&dir, &Order::new("lists"))?; println!("{} rules.", number(&v["rules"])); if let Some(n) = v["note"].as_str() { println!("Not everything could be fetched: {n}"); } Ok(()) }
            "upgrade" => upgrade(&dir),
            "cert" => cert(&dir, arg, a.contains(&"--system")),
            "dns" | "lan" if a.len() < 2 || arg == "status" => { print_names(&names()); Ok(()) }
            "dns" | "lan" => names_service(a[0], arg, a.get(2..).unwrap_or(&[])),
            "run" => { let desktop = !a.contains(&"--no-desktop") && system::uid() != 0; runtime()?.block_on(run::run(&dir, VERSION, desktop)) }
            "service" => background(arg),
            "doctor" => doctor(&dir),
            "restore" => { restore(&dir, false)?; println!("Everything is as it was before Dhaal."); Ok(()) }
            "uninstall" => uninstall(&dir),
            "version" | "--version" | "-V" => { println!("Dhaal {VERSION}"); Ok(()) }
            "help" | "--help" | "-h" => { print!("{HELP}"); Ok(()) }
            // ---- not for people
            "serve" => runtime()?.block_on(service::serve()),
            "hook" => if arg == "start" { service::hook() } else { service::unhook(); Ok(()) },
            "system-cert" => { if system::uid() != 0 { bail!("this needs an administrator"); } roots::as_admin(system::asked_by().unwrap_or(0), if arg == "add" { Some(Path::new(a.get(2).context("no file")?)) } else { None }) }
            "install-update" => { let [_, file, version, sig] = a else { bail!("not enough given") }; if system::uid() != 0 { bail!("this needs an administrator"); } updater::install_package(Path::new(file), version, sig, updater::NUMBER) }
            "purge" => service::purge(),
            "leave" => { leave(&dir)?; if let Ok(der) = fs::read(dir.join("ca.cer")) { roots::take_out_of_browsers(&der)?; } Ok(()) }
            // Installed anew: the service has to run the new program.
            "refresh" => { if service::is_active() { service::turn_on(|_| {})?; } Ok(()) }
            "--watchdog" => { system::watchdog(&dir, arg.parse()?); Ok(()) }
            "--restore" => { system::restore_after_crash(&dir); Ok(()) }
            c if c.starts_with("--") && window().is_some() => open(a),
            other => bail!("{other:?} is not a command. All commands: dhaal help"),
        }
    }

    fn runtime() -> Result<tokio::runtime::Runtime> { Ok(tokio::runtime::Runtime::new()?) }

    fn open(args: &[&str]) -> Result<()> {
        let w = window().context("this Dhaal has no window. All commands: dhaal help")?;
        if !has_screen() { bail!("there is no screen here. Without a window: dhaal run"); }
        // Apart from this terminal, so that closing it does not end the shield.
        let mut c = Command::new(w);
        c.args(args).stdin(Stdio::null()).stdout(Stdio::null());
        unsafe { std::os::unix::process::CommandExt::pre_exec(&mut c, || { libc::setsid(); Ok(()) }); }
        c.spawn()?;
        Ok(())
    }

    // ---- talking to what is running

    fn shield(dir: &Path) -> Option<Value> { control::ask(&control::socket(dir), &Order::new("status")).ok() }
    fn names() -> Option<Value> { control::ask(Path::new(service::SOCKET), &Order::new("status")).ok() }

    /// Gives an order to the shield and to the name service, whichever there is.
    fn tell(dir: &Path, o: &Order) -> Result<Value> {
        let own = control::socket(dir);
        let (a, b) = (shield(dir).map(|_| control::ask(&own, o)), names().map(|_| control::ask(Path::new(service::SOCKET), o)));
        match (a, b) {
            (None, None) => Err(anyhow!("Dhaal is not running. Start it with: dhaal   (or without a window: dhaal run)")),
            // With a shield of one's own, the service may well belong to somebody else.
            (Some(r), _) | (None, Some(r)) => r,
        }
    }

    // ---- output

    fn number(v: &Value) -> String {
        let s = v.as_u64().unwrap_or(0).to_string();
        s.as_bytes().rchunks(3).rev().map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(",")
    }
    fn size(b: u64) -> String { let b = b as f64; if b >= 1e9 { format!("{:.2} GB", b / 1e9) } else if b >= 1e6 { format!("{:.1} MB", b / 1e6) } else { format!("{:.0} KB", b / 1e3) } }
    fn span(min: u64) -> String { let (h, m) = (min / 60, min % 60); let n = |n: u64, w: &str| format!("{n} {w}{}", if n == 1 { "" } else { "s" }); match (h, m) { (0, m) => n(m, "minute"), (h, 0) => n(h, "hour"), (h, m) => format!("{} {}", n(h, "hour"), n(m, "minute")) } }

    /// `15`, `15m`, `2h` and `1h30m`.
    fn minutes(s: &str) -> Result<u64> {
        if s.is_empty() { return Ok(15); }
        let (mut sum, mut n) = (0u64, String::new());
        for c in s.trim().to_lowercase().chars() {
            if c.is_ascii_digit() { n.push(c); continue; }
            let v: u64 = n.parse().map_err(|_| anyhow!("{s:?} is no time. For example: 15m, 2h"))?;
            sum = sum.saturating_add(v.saturating_mul(match c { 'm' => 1, 'h' => 60, _ => bail!("{s:?} is no time. For example: 15m, 2h") }));
            n.clear();
        }
        if !n.is_empty() { sum = sum.saturating_add(n.parse().map_err(|_| anyhow!("{s:?} is too long"))?); }
        if (1..=24 * 60).contains(&sum) { Ok(sum) } else { bail!("a pause can last from one minute to a day") }
    }

    fn line(what: &str, how: impl std::fmt::Display) { println!("{what:<16}{how}"); }

    fn status(dir: &Path) -> Result<()> {
        let (s, n) = (shield(dir), names());
        let how = |v: &Value| {
            let left = v["paused_until"].as_u64().unwrap_or(0).saturating_sub(stats::now());
            if v["on"] != true { "off".to_string() } else if left > 0 { format!("paused for {} more", span(left.div_ceil(60))) } else if v["ready"] != true { if v["lists_error"].is_string() { "on, but its lists could not be fetched yet. Is there a connection?" } else { "on, but still fetching its lists" }.into() } else { format!("on, {} rules", number(&v["rules"])) }
        };
        match &s {
            None => line("Shield", "not running"),
            Some(v) => {
                line("Shield", how(v));
                let port = v["port"].as_u64().unwrap_or(0) as u16;
                line("Desktop proxy", if system::is_on(port) { format!("leads to Dhaal (127.0.0.1:{port})") } else { format!("does not lead to Dhaal; it listens at 127.0.0.1:{port}") });
                line("Encrypted pages", match (v["https"] == true, v["trusted"] == true) { (true, true) => "cleaned in your browsers", (true, false) => "not cleaned: the certificate is missing (dhaal cert install)", _ => "only whole servers are blocked (dhaal cert install)" });
            }
        }
        print_names(&n);
        if system::wants_new_session() && s.is_some() { println!("\nThis desktop has no proxy setting of its own. Firefox is covered already; for Chrome and its\nrelatives, sign out and in again once."); }
        Ok(())
    }

    fn print_names(n: &Option<Value>) {
        let Some(v) = n else { return line("Other programs", "not covered (dhaal dns on)") };
        line("Other programs", if v["asked"] != true { "the name service runs, but this computer does not ask it (dhaal doctor)".into() } else if v["active"] == true { format!("covered through DNS, {} rules", number(&v["rules"])) } else { "covered through DNS, but paused or off".to_string() });
        line("Home network", if v["lan"] == true { format!("covered: enter {} as DNS server in the router", service::home_addresses().first().map_or("this computer's address".into(), |a| a.to_string())) } else { "not covered (dhaal lan on)".into() });
    }

    fn show_stats(dir: &Path, period: &str) -> Result<()> {
        let now = stats::now();
        let (since, title) = match period { "" | "today" => (stats::today(), "Today"), "week" => (now - 7 * 86_400, "The last 7 days"), "month" => (now - 30 * 86_400, "The last 30 days"), "all" => (0, "Since the beginning"), p => bail!("{p:?}? There is: today, week, month, all") };
        let v = tell(dir, &Order { n: since, ..Order::new("stats") })?;
        let t = &v["totals"];
        println!("{title}: {} blocked, of {} requests", number(&t["blocked"]), number(&t["requests"].as_u64().unwrap_or(0).max(t["blocked"].as_u64().unwrap_or(0)).into()));
        for (k, name) in [("ads", "ads"), ("trackers", "trackers"), ("malware", "malware"), ("annoyances", "annoyances")] { if t[k].as_u64().is_some_and(|n| n > 0) { println!("  {:>9} {name}", number(&t[k])); } }
        let b = v["saved"]["bytes"].as_u64().unwrap_or(0);
        if b > 0 { println!("  about {} not downloaded (an estimate)", size(b)); }
        for (key, name, title) in [("apps", "name", "Programs that wanted them"), ("hosts", "host", "Blocked most")] {
            let mut all: Vec<(&str, u64)> = v[key].as_array().into_iter().flatten().filter_map(|a| Some((a[name].as_str().filter(|n| !n.is_empty())?, a["blocked"].as_u64()?))).filter(|a| a.1 > 0).collect();
            all.sort_by_key(|a| std::cmp::Reverse(a.1));
            if !all.is_empty() { println!("\n{title}"); }
            for (n, c) in all.iter().take(10) { println!("  {:>9} {n}", number(&(*c).into())); }
        }
        Ok(())
    }

    fn log(dir: &Path) -> Result<()> {
        let own = control::socket(dir);
        let at = if shield(dir).is_some() { own.as_path() } else { Path::new(service::SOCKET) };
        let mut after = control::ask(at, &Order { n: u64::MAX, ..Order::new("events") }).map_err(|e| if at.exists() { e } else { anyhow!("Dhaal is not running.") })?["newest"].as_u64().unwrap_or(0);
        eprintln!("Waiting for something to block. Ctrl+C ends this.");
        loop {
            let v = control::ask(at, &Order { n: after, ..Order::new("events") })?;
            let mut out = std::io::stdout().lock();
            for e in v["events"].as_array().into_iter().flatten() {
                after = after.max(e["seq"].as_u64().unwrap_or(0));
                if e["blocked"] != true { continue; }
                writeln!(out, "{:<10} {:<24} {}", e["category"].as_str().unwrap_or(""), e["app_name"].as_str().unwrap_or("").chars().take(24).collect::<String>(), e["host"].as_str().filter(|h| !h.is_empty()).unwrap_or("(hidden)"))?;
            }
            out.flush()?;
            drop(out);
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    // ---- the certificate

    fn cert(dir: &Path, what: &str, everywhere: bool) -> Result<()> {
        if system::uid() == 0 { bail!("please run this as yourself, not as root: the certificate goes into your own browsers"); }
        match what {
            "install" => {
                let ca = Ca::load_limited(dir)?;
                println!("This lets Dhaal look into encrypted pages to take ads out of them. The certificate was made on this\ncomputer, its key stays here, and it is not valid for banks and governments.");
                roots::add(&ca.der).map_err(roots::explain)?;
                if everywhere { roots::add_for_pc(&ca.der).map_err(roots::explain)?; }
                if shield(dir).is_some() { control::ask(&control::socket(dir), &Order { n: 1, ..Order::new("https") })?; } else { let mut s = Settings::load(dir); s.https = true; s.save(dir)?; }
                println!("Done. Restart browsers that are open.");
            }
            "remove" => {
                // First stop using it, so that no page is left half-working.
                if shield(dir).is_some() { control::ask(&control::socket(dir), &Order { n: 0, ..Order::new("https") })?; } else { let mut s = Settings::load(dir); s.https = false; s.save(dir)?; }
                if dir.join("ca.cer").exists() { Ca::load_or_create(dir)?.uninstall().map_err(roots::explain)?; }
                Ca::remove_old(dir).map_err(roots::explain)?;
                println!("The certificate is gone.");
            }
            "" | "status" => {
                let der = fs::read(dir.join("ca.cer")).unwrap_or_default();
                line("Your browsers", if roots::contain(&der) { "trust it" } else { "do not have it (dhaal cert install)" });
                line("Other programs", if roots::pc_contains(&der) { "trust it" } else { "do not have it (dhaal cert install --system)" });
            }
            w => bail!("{w:?}? There is: install, remove, status"),
        }
        Ok(())
    }

    // ---- the name service

    fn names_service(which: &str, what: &str, more: &[&str]) -> Result<()> {
        if !["on", "off", "servers"].contains(&what) || which == "lan" && what == "servers" { bail!("{what:?}? There is: on, off, status"); }
        if system::uid() != 0 {
            let all: Vec<&str> = [which, what].into_iter().chain(more.iter().copied()).collect();
            return system::run_as_admin(&all).map_err(|e| if e.to_string().starts_with("ended") { anyhow!("nothing was changed") } else { roots::explain(e) });
        }
        match (which, what) {
            ("dns", "on") => { service::turn_on(|_| {})?; println!("On: every program on this computer is covered now. Switching it off, or removing Dhaal, puts everything back."); }
            ("dns", "off") => { service::turn_off()?; println!("Off. Names are looked up the way they were before."); }
            ("dns", _) => {
                let servers = more.iter().map(|s| s.parse().map_err(|_| anyhow!("{s:?} is not an address like 9.9.9.9"))).collect::<Result<Vec<std::net::IpAddr>>>()?;
                service::turn_on(|c| c.servers = servers.clone())?;
                println!("{}", if servers.is_empty() { "Questions go to the network's own name servers.".into() } else { format!("Questions go to {servers:?}.") });
            }
            (_, "on") => {
                service::turn_on(|c| c.lan = true)?;
                println!("On. In your router's settings, enter this address as DNS server (often under DHCP or LAN):\n");
                for a in service::home_addresses() { println!("  {a}"); }
                println!("\nHave the router always give this computer the same address, and keep the computer on: devices at home ask it for every name.");
                if system::has("ufw") { println!("With the firewall ufw in use:  sudo ufw allow from 192.168.0.0/16 to any port 53"); }
                if system::has("firewall-cmd") { println!("With firewalld in use:  sudo firewall-cmd --permanent --add-service=dns && sudo firewall-cmd --reload"); }
            }
            _ => { if service::is_active() { service::turn_on(|c| c.lan = false)?; } println!("Off. Take this computer's address out of the router's DNS setting too."); }
        }
        Ok(())
    }

    // ---- running in the background without a window

    fn unit_file() -> PathBuf { system::config().join("systemd/user/dhaal.service") }
    fn user_ctl(args: &[&str]) -> bool { Command::new("systemctl").arg("--user").args(args).stdin(Stdio::null()).status().is_ok_and(|s| s.success()) }

    fn background(what: &str) -> Result<()> {
        match what {
            "on" => {
                if system::uid() == 0 { bail!("please run this as yourself, not as root"); }
                let f = unit_file();
                fs::create_dir_all(f.parent().context("no folder")?)?;
                fs::write(&f, format!("[Unit]\nDescription=Dhaal: ad, tracker and malware shield\n\n[Service]\nExecStart=\"{}\" run\nRestart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n", system::cli().display()))?;
                if !user_ctl(&["daemon-reload"]) || !user_ctl(&["enable", "--now", "dhaal.service"]) { let _ = fs::remove_file(f); bail!("this needs systemd with a session of your own. Without it: dhaal run"); }
                println!("On, now and after every sign-in.");
            }
            "off" => { user_ctl(&["disable", "--now", "dhaal.service"]); let _ = fs::remove_file(unit_file()); user_ctl(&["daemon-reload"]); println!("Off."); }
            w => bail!("{w:?}? There is: on, off"),
        }
        Ok(())
    }

    fn upgrade(dir: &Path) -> Result<()> {
        if system::uid() == 0 { bail!("please run this as yourself; it asks for the administrator when it needs one"); }
        runtime()?.block_on(async {
            let core = std::sync::Arc::new(dhaal::core::Core::new(dir)?);
            core.updater.check(&core.net, dir, updater::NUMBER, true).await?;
            let s = core.updater.state.lock().clone();
            match (s.ready, s.version) {
                (true, Some(v)) => {
                    let running = shield(dir);
                    println!("Dhaal {v} is there, and its signature is right.");
                    core.updater.place(dir).map_err(roots::explain)?;
                    println!("Installed.");
                    if running.is_some() { println!("Start Dhaal again to use it."); }
                }
                (_, Some(v)) => println!("Dhaal {v} is out. This copy did not come from a package, so please get it at {}/releases", updater::PAGE),
                _ => println!("Dhaal {VERSION} is the newest."),
            }
            Ok(())
        })
    }

    // ---- looking for problems, and leaving

    fn doctor(dir: &Path) -> Result<()> {
        let mut bad = 0;
        let mut check = |ok: bool, what: &str, help: &str| { println!("{} {what}", if ok { "ok " } else { "NO " }); if !ok { bad += 1; println!("      {help}"); } };
        let s = shield(dir);
        check(s.is_some(), "the shield is running", "Start it: dhaal   (or without a window: dhaal run)");
        if let Some(v) = &s {
            check(v["ready"] == true, "the filter lists are there", "Is there a connection? Then: dhaal update");
            check(system::is_on(v["port"].as_u64().unwrap_or(0) as u16), "the desktop sends its traffic through Dhaal", "Another program (a VPN, for example) may have changed the proxy setting. Off and on again helps: dhaal off; dhaal resume");
            // No fault, and nothing that Dhaal could do about it.
            if system::wants_new_session() { println!("--  this desktop has no proxy setting of its own\n      For Chrome and its relatives, sign out and in again once."); }
            if system::has("firefox") || system::has("firefox-esr") { check(system::has("gsettings"), "Firefox can be told about it", "Install the program `gsettings` (libglib2.0-bin on Debian and its relatives, glib2-tools on openSUSE)"); }
            check(system::has("certutil"), "the program that gives browsers a certificate is there", roots::certutil_help());
            if v["https"] == true { check(roots::contain(&fs::read(dir.join("ca.cer")).unwrap_or_default()), "your browsers have the certificate", "dhaal cert install"); }
        }
        match names() {
            None => check(!service::is_active(), "names are looked up as usual", "The name service has gone away without cleaning up: sudo dhaal dns off"),
            Some(v) => {
                check(v["ready"] == true, "the name service has its lists", "Is there a connection? Then: dhaal update");
                check(service::works(), "this computer asks the name service", "Another program (a VPN, for example) may be in charge of names. Off and on again helps: dhaal dns off; dhaal dns on");
            }
        }
        use std::net::ToSocketAddrs;
        check(("github.com", 443).to_socket_addrs().is_ok(), "names can be looked up", "If this only happens with Dhaal, `dhaal dns off` puts everything back, and we would like to hear about it.");
        if bad == 0 { println!("\nNo problem found."); Ok(()) } else { bail!("{bad} problem{} found", if bad == 1 { "" } else { "s" }) }
    }

    /// Ends the shield and puts back what it changed for this user.
    fn leave(dir: &Path) -> Result<()> {
        if unit_file().exists() { user_ctl(&["disable", "--now", "dhaal.service"]); let _ = fs::remove_file(unit_file()); }
        if shield(dir).is_some() {
            let _ = control::ask(&control::socket(dir), &Order::new("quit"));
            for _ in 0..50 { if !control::is_running(dir) { break; } std::thread::sleep(Duration::from_millis(100)); }
        }
        system::turn_off(dir)?;
        system::set_autostart(false)
    }

    /// Puts back everything that Dhaal changed, and with `all` the certificate too.
    fn restore(dir: &Path, all: bool) -> Result<()> {
        if system::uid() == 0 { return service::turn_off(); }
        leave(dir)?;
        if all && dir.join("ca.cer").exists() { Ca::load_or_create(dir)?.uninstall().map_err(roots::explain)?; Ca::remove_old(dir).map_err(roots::explain)?; }
        if service::is_active() || Path::new(service::CONFIG).exists() { system::run_as_admin(&[if all { "purge" } else { "dns" }, "off"]).map_err(roots::explain)?; }
        Ok(())
    }

    fn package(file: &str) -> &'static str { if file.starts_with("Dhaal-server") { "dhaal-server" } else { "dhaal" } }

    fn uninstall(dir: &Path) -> Result<()> {
        if system::uid() == 0 { bail!("please run this as yourself; it asks for the administrator when it needs one"); }
        if std::io::stdin().is_terminal() {
            print!("This puts every setting back, takes the certificate out of your browsers, and deletes Dhaal's own data\n({}). Go on? [y/N] ", dir.display());
            std::io::stdout().flush()?;
            let mut l = String::new();
            std::io::stdin().read_line(&mut l)?;
            if !["y", "yes"].contains(&l.trim().to_lowercase().as_str()) { println!("Nothing was changed."); return Ok(()); }
        }
        restore(dir, true)?;
        if dir.join("settings.json").exists() || dir.join("ca.cer").exists() { fs::remove_dir_all(dir)?; }
        println!("Done. Now remove the program itself:\n  {}", match fs::read_to_string("/usr/lib/dhaal/package").unwrap_or_default().trim() {
            p if p.ends_with(".deb") => format!("sudo apt remove {}", package(p)), p if p.ends_with(".rpm") => format!("sudo rpm -e {}", package(p)), p if p.ends_with(".zst") => format!("sudo pacman -R {}", package(p)), _ => "delete its file".into(),
        });
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn understands_times() {
            for (t, m) in [("", 15), ("15", 15), ("15m", 15), ("2h", 120), ("1H30m", 90), ("24h", 1440)] { assert_eq!(minutes(t).unwrap(), m, "{t}"); }
            for t in ["x", "0", "25h", "m", "15s", "-3", "99999999999999999999999"] { assert!(minutes(t).is_err(), "{t}"); }
            assert_eq!((span(1), span(60), span(90)), ("1 minute".into(), "1 hour".into(), "1 hour 30 minutes".into()));
        }

        #[test]
        fn writes_numbers_for_people() {
            assert_eq!([0u64, 999, 1000, 1234567].map(|n| number(&n.into())), ["0", "999", "1,000", "1,234,567"]);
        }
    }
}
