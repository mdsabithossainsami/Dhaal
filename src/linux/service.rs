//! The name service as a part of the system: how it is switched on and off, and how the computer comes to ask it.
//!
//! Every change to the system is made in /run, which is empty after a restart, or with a mount that a restart ends too. And
//! systemd undoes them when the service ends, however that happens. So a broken Dhaal can never leave a computer without names.

use super::{control, dns::{self, Dns, HERE}, system};
use crate::core::Core;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, net::{IpAddr, SocketAddr}, os::unix::fs::PermissionsExt, path::{Path, PathBuf}, process::{Command, Stdio}, sync::Arc, time::Duration};

const UNIT: &str = "dhaal-dns.service";
pub const CONFIG: &str = "/etc/dhaal/service.json";
/// The service's copy of a program that is not installed in /usr.
const OWN: &str = "/usr/local/libexec/dhaal";
/// What the administrator's half writes: `active` while the computer asks us, and the `resolv.conf` from before.
const STATE: &str = "/run/dhaal-net";
pub const BEFORE: &str = "/run/dhaal-net/before";
const RESOLVED: &str = "/run/systemd/resolved.conf.d/dhaal.conf";
const NM: &str = "/run/NetworkManager/conf.d/dhaal.conf";
const RESOLV: &str = "/etc/resolv.conf";
pub const SOCKET: &str = "/run/dhaal/control.sock";

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// Answer other devices at home too.
    pub lan: bool,
    /// Who may give orders to the service, besides root.
    pub owners: BTreeSet<u32>,
    /// Name servers to use instead of the network's own.
    pub servers: Vec<IpAddr>,
}
impl Config {
    pub fn load() -> Self { fs::read_to_string(CONFIG).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default() }
    fn save(&self) -> Result<()> {
        fs::create_dir_all("/etc/dhaal")?;
        fs::set_permissions("/etc/dhaal", PermissionsExt::from_mode(0o755))?;
        put(CONFIG, &serde_json::to_string_pretty(self)?)
    }
}

/// Does this computer ask us at the moment?
pub fn is_active() -> bool { Path::new(STATE).join("active").exists() }

/// A file for everybody to read.
fn put(file: &str, text: &str) -> Result<()> {
    if let Some(d) = Path::new(file).parent() { fs::create_dir_all(d)?; }
    fs::write(file, text).with_context(|| file.to_string())?;
    Ok(fs::set_permissions(file, PermissionsExt::from_mode(0o644))?)
}

fn systemctl(args: &[&str]) -> bool { Command::new("systemctl").args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) }
fn is_up(unit: &str) -> bool { systemctl(&["is-active", "--quiet", unit]) }
pub fn has_systemd() -> bool { Path::new("/run/systemd/system").is_dir() }
fn asks_us(text: &str) -> bool { text.lines().any(|l| l.split_ascii_whitespace().eq(["nameserver", &HERE.to_string()])) }

/// The text of the unit. `DynamicUser`: the service itself has no rights but to answer at port 53; the two hooks have.
fn unit(program: &str) -> String {
    format!("# Written by Dhaal.\n[Unit]\nDescription=Dhaal: ad, tracker and malware protection for every program (DNS)\nDocumentation=https://github.com/mdsabithossainsami/Dhaal\nAfter=network.target systemd-resolved.service NetworkManager.service\nStartLimitIntervalSec=120\nStartLimitBurst=5\n\n\
[Service]\nType=notify\nExecStart={program} serve\nExecStartPost=+{program} hook start\nExecStopPost=+{program} hook stop\nRestart=on-failure\nRestartSec=3\nWatchdogSec=30\nTimeoutStartSec=30\nTimeoutStopSec=15\n\
DynamicUser=yes\nStateDirectory=dhaal\nRuntimeDirectory=dhaal\nRuntimeDirectoryMode=0755\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\nProtectClock=yes\nProtectHostname=yes\nRestrictNamespaces=yes\nRestrictRealtime=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\nSystemCallArchitectures=native\nSystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\nMemoryMax=400M\n\n\
[Install]\nWantedBy=multi-user.target\n")
}

fn root() -> Result<()> { if system::uid() == 0 { Ok(()) } else { bail!("this needs an administrator") } }

/// Where the service runs from: a place that only root can write to.
fn program() -> Result<String> {
    let me = std::env::current_exe()?;
    if me.starts_with("/usr/") { return Ok(me.to_string_lossy().into_owned()); }
    let to = OWN;
    if let Some(d) = Path::new(to).parent().filter(|d| !d.exists()) { fs::create_dir_all(d)?; fs::set_permissions(d, PermissionsExt::from_mode(0o755))?; }
    // A running file cannot be written to, but another one can take its place.
    fs::copy(&me, format!("{to}.new"))?;
    fs::set_permissions(format!("{to}.new"), PermissionsExt::from_mode(0o755))?;
    fs::rename(format!("{to}.new"), to)?;
    relabel(to);
    Ok(to.into())
}

/// Switches it on, or changes how it runs. As administrator.
pub fn turn_on(change: impl FnOnce(&mut Config)) -> Result<()> {
    root()?;
    if !has_systemd() { bail!("This needs systemd. Without it, `dhaal serve` runs the name service in the foreground; point /etc/resolv.conf at {HERE} yourself."); }
    // Its questions would leave the computer unencrypted from then on. That is not ours to decide.
    if is_up("systemd-resolved") && resolved_encrypts() { bail!("systemd-resolved is set to encrypted DNS (DNSOverTLS=yes). Dhaal cannot do that yet, so nothing was changed. Everything that uses the proxy is protected as before."); }
    let mut c = Config::load();
    c.owners.extend(system::asked_by());
    change(&mut c);
    c.save()?;
    put(&format!("/etc/systemd/system/{UNIT}"), &unit(&program()?))?;
    systemctl(&["daemon-reload"]);
    systemctl(&["reset-failed", UNIT]);
    systemctl(&["enable", UNIT]);
    if !systemctl(&["restart", UNIT]) || !is_up(UNIT) {
        let why = Command::new("journalctl").args(["-u", UNIT, "-n", "8", "--no-pager", "-o", "cat"]).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        systemctl(&["disable", "--now", UNIT]);
        bail!("the service did not start:\n{why}");
    }
    if !works() { turn_off()?; bail!("the computer still asks somebody else for names, so everything was put back. Another program (a VPN, for example) may be in charge of them."); }
    Ok(())
}

pub fn turn_off() -> Result<()> {
    root()?;
    systemctl(&["disable", "--now", UNIT]);
    // Again, in case the unit was gone already.
    unhook();
    // A computer without names is the one thing that must not be left behind.
    if systemctl(&["is-enabled", "--quiet", "systemd-resolved"]) {
        for _ in 0..20 { if is_up("systemd-resolved") { break; } std::thread::sleep(Duration::from_millis(100)); }
        if !is_up("systemd-resolved") { systemctl(&["reset-failed", "systemd-resolved"]); systemctl(&["start", "systemd-resolved"]); }
    }
    for f in [format!("/etc/systemd/system/{UNIT}"), OWN.into()] { let _ = fs::remove_file(f); }
    systemctl(&["daemon-reload"]);
    Ok(())
}

/// The users of this PC who have Dhaal's data: name, number, group and home.
fn users() -> Vec<(String, u32, u32, PathBuf)> {
    fs::read_to_string("/etc/passwd").unwrap_or_default().lines().filter_map(|l| {
        let p: Vec<&str> = l.split(':').collect();
        let (uid, gid, home) = (p.get(2)?.parse().ok()?, p.get(3)?.parse().ok()?, PathBuf::from(p.get(5)?));
        (uid >= 1000 && home.join(".local/share/dhaal").is_dir()).then(|| (p[0].to_string(), uid, gid, home))
    }).collect()
}

/// Before the program is removed: puts back what was changed, for every user and for the whole computer. Settings and
/// counts of the users stay, as with any other program.
pub fn purge() -> Result<()> {
    root()?;
    let me = std::env::current_exe()?;
    for (name, uid, gid, home) in users() {
        use std::os::unix::process::CommandExt;
        let run = format!("/run/user/{uid}");
        let mut c = Command::new(&me);
        c.arg("leave").env_clear().env("PATH", "/usr/local/bin:/usr/bin:/bin").env("HOME", &home).env("USER", &name).current_dir("/").uid(uid).gid(gid).stdin(Stdio::null());
        if Path::new(&run).join("bus").exists() { c.env("XDG_RUNTIME_DIR", &run).env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={run}/bus")); }
        let Ok(mut child) = c.spawn() else { continue };
        // Nothing of a user's may keep the system's package manager waiting.
        let mut left = 200;
        while matches!(child.try_wait(), Ok(None)) {
            left -= 1;
            if left == 0 { let _ = child.kill(); let _ = child.wait(); break; }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    crate::roots::clear_pc();
    turn_off()?;
    let _ = (fs::remove_file(CONFIG), fs::remove_dir("/etc/dhaal"));
    for d in ["/var/lib/private/dhaal", "/var/lib/dhaal"] { if fs::symlink_metadata(d).is_ok_and(|m| m.is_symlink()) { let _ = fs::remove_file(d); } else { let _ = fs::remove_dir_all(d); } }
    Ok(())
}

/// Is a name asked in the ordinary way answered by us?
pub fn works() -> bool {
    use std::net::ToSocketAddrs;
    (0..12).any(|i| { if i > 0 { std::thread::sleep(Duration::from_millis(400)); } (dns::SIGN, 0).to_socket_addrs().is_ok_and(|mut a| a.any(|a| a.ip() == IpAddr::V4(HERE))) })
}

fn resolved_encrypts() -> bool {
    Command::new("resolvectl").arg("dnsovertls").stdin(Stdio::null()).output().is_ok_and(|o| String::from_utf8_lossy(&o.stdout).lines().any(|l| l.trim_end().ends_with(": yes")))
}

// ---- the two hooks, run by systemd as root

/// systemd gives the hooks a view of the file system of their own, where a mount would be seen by nobody else.
fn join_everybody() {
    if let Ok(f) = fs::File::open("/proc/1/ns/mnt") { unsafe { libc::setns(std::os::fd::AsRawFd::as_raw_fd(&f), libc::CLONE_NEWNS); } }
}

/// Has the computer ask us. The service is already answering.
pub fn hook() -> Result<()> {
    root()?;
    join_everybody();
    unhook();
    let before = fs::read_to_string(RESOLV).unwrap_or_default();
    put(BEFORE, &before)?;
    let link = fs::canonicalize(RESOLV).unwrap_or_default();
    let resolved = is_up("systemd-resolved");
    if resolved {
        put(RESOLVED, &format!("# Written by Dhaal while its name service runs.\n[Resolve]\nDNS={HERE}\nDomains=~.\n"))?;
        relabel(RESOLVED);
        // Waits for one that the last stop may have ordered, so that the new setting is certainly read.
        refresh_resolved(&[]);
    }
    let through_resolved = resolved && (link.starts_with("/run/systemd/resolve") || before.contains("nameserver 127.0.0.53"));
    if !through_resolved {
        if is_up("NetworkManager") && (link.starts_with("/run/NetworkManager") || before.contains("NetworkManager")) {
            put(NM, &format!("# Written by Dhaal while its name service runs.\n[global-dns-domain-*]\nservers={HERE}\n"))?;
            relabel(NM);
            systemctl(&["--no-block", "reload", "NetworkManager"]);
            for _ in 0..10 { if asks_us(&fs::read_to_string(RESOLV).unwrap_or_default()) { break; } std::thread::sleep(Duration::from_millis(200)); }
        }
        if !asks_us(&fs::read_to_string(RESOLV).unwrap_or_default()) {
            // Laid over the file, which itself is not touched.
            let keep: String = before.lines().filter(|l| l.starts_with("search") || l.starts_with("options") || l.starts_with("domain")).flat_map(|l| [l, "\n"]).collect();
            let ours = format!("{STATE}/resolv.conf");
            put(&ours, &format!("# Dhaal's name service is on. The file from before is underneath and comes back by itself.\nnameserver {HERE}\n{keep}"))?;
            if !link.is_file() { bail!("there is no {RESOLV}"); }
            if !Command::new("mount").args(["--bind", &ours]).arg(&link).status()?.success() { bail!("{RESOLV} could not be covered"); }
            // Other programs that keep this file would otherwise write into ours.
            let _ = Command::new("mount").args(["-o", "remount,bind,ro"]).arg(&link).status();
        }
    }
    put(&format!("{STATE}/active"), "")
}

/// Has systemd-resolved read its settings. systemd refuses to start something many times in a row, which must not happen to this.
fn refresh_resolved(how: &[&str]) {
    systemctl(&["reset-failed", "systemd-resolved"]);
    systemctl(&[how, &["reload-or-restart", "systemd-resolved"]].concat());
}

/// Fedora and its relatives look at labels too.
fn relabel(file: &str) { if system::has("restorecon") { let _ = Command::new("restorecon").arg("-F").args(Path::new(file).parent()).arg(file).stderr(Stdio::null()).status(); } }

/// Puts everything back. Does no harm when there is nothing to put back.
pub fn unhook() {
    join_everybody();
    let _ = fs::remove_file(format!("{STATE}/active"));
    // Without waiting: systemd lets it start only after this service has ended, and that waits for this hook.
    if fs::remove_file(RESOLVED).is_ok() { refresh_resolved(&["--no-block"]); }
    if fs::remove_file(NM).is_ok() { systemctl(&["--no-block", "reload", "NetworkManager"]); }
    // Only our own cover, and as many as there may be.
    let link = fs::canonicalize(RESOLV).unwrap_or_else(|_| RESOLV.into());
    for _ in 0..5 {
        let covered = fs::read_to_string("/proc/self/mountinfo").is_ok_and(|t| t.lines().any(|l| { let mut p = l.split(' '); p.nth(3).is_some_and(|r| r.ends_with("dhaal-net/resolv.conf")) && p.next().map(Path::new) == Some(&link) }));
        if !covered || !Command::new("umount").arg(&link).status().is_ok_and(|s| s.success()) { break; }
    }
    let _ = fs::remove_dir_all(STATE);
}

// ---- the service itself

/// Tells systemd how things are.
fn tell(what: &str) {
    let Some(to) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(s) = std::os::unix::net::UnixDatagram::unbound() else { return };
    let name = to.to_string_lossy();
    if let Some(n) = name.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(a) = std::os::unix::net::SocketAddr::from_abstract_name(n) { let _ = s.send_to_addr(what.as_bytes(), &a); }
    } else { let _ = s.send_to(what.as_bytes(), Path::new(&to)); }
}

/// Addresses other devices at home can reach this computer at.
pub fn home_addresses() -> Vec<IpAddr> {
    let mut out = vec![];
    unsafe {
        let mut list = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 { return out; }
        let mut p = list;
        while !p.is_null() {
            let i = &*p;
            p = i.ifa_next;
            let name = std::ffi::CStr::from_ptr(i.ifa_name).to_string_lossy();
            // Not the inner networks of containers and virtual machines.
            if i.ifa_addr.is_null() || i.ifa_flags & libc::IFF_UP as u32 == 0 || i.ifa_flags & libc::IFF_LOOPBACK as u32 != 0 || ["docker", "br-", "virbr", "veth", "podman", "lxc", "cni"].iter().any(|n| name.starts_with(n)) { continue; }
            if (*i.ifa_addr).sa_family as i32 == libc::AF_INET {
                let a = &*(i.ifa_addr as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
                if ip.is_private() { out.push(ip.into()); }
            }
        }
        libc::freeifaddrs(list);
    }
    out
}

/// `dhaal serve`: runs until it is told to stop.
pub async fn serve() -> Result<()> {
    let dir = std::env::var_os("STATE_DIRECTORY").map(PathBuf::from).unwrap_or_else(|| "/var/lib/dhaal".into());
    let config = Config::load();
    let core = Arc::new(Core::for_names(&dir).with_context(|| dir.display().to_string())?);
    let d = Dns::new(core.clone(), config.servers.iter().map(|a| SocketAddr::new(*a, 53)).collect());
    d.look_around().await;
    d.listen((HERE, 53).into(), false).await?;
    d.listen((HERE, dns::CLEAN).into(), true).await?;
    let run = std::env::var_os("RUNTIME_DIRECTORY").map(PathBuf::from).unwrap_or_else(|| "/run/dhaal".into());
    let _ = fs::create_dir_all(&run);
    control::serve(core.clone(), &run.join("control.sock"), control::Side::Service { config: config.clone(), dns: d.clone() })?;
    tokio::spawn(d.clone().follow());
    if config.lan {
        let d = d.clone();
        tokio::spawn(async move {
            let (mut have, mut told) = (BTreeSet::new(), BTreeSet::new());
            loop {
                for ip in home_addresses() {
                    if have.contains(&ip) { continue; }
                    match d.listen((ip, 53).into(), false).await {
                        Ok(()) => { println!("answering the home network at {ip}"); have.insert(ip); }
                        Err(e) => if told.insert(ip) { eprintln!("{e:#}"); }
                    }
                }
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
        });
    }
    tell("READY=1");
    println!("answering at {HERE}, asking {:?}", d.upstream());
    // Alive means: a question gets an answer. Otherwise systemd starts it anew.
    tokio::spawn(async move { loop { if dns::is_answering().await { tell("WATCHDOG=1"); } tokio::time::sleep(Duration::from_secs(8)).await; } });
    super::run::keep_lists(core.clone());
    super::run::keep_counts(core.clone());
    super::run::stopped().await;
    tell("STOPPING=1");
    core.stats.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_when_the_computer_asks_us() {
        assert!(asks_us("# x\nnameserver 127.0.0.77\nsearch home\n"));
        assert!(!asks_us("nameserver 127.0.0.7\n") && !asks_us("#nameserver 127.0.0.77\n") && !asks_us(""));
        assert!(unit("/usr/bin/dhaal").contains("ExecStopPost=+/usr/bin/dhaal hook stop\n"));
        assert!(!is_active());
    }
}
