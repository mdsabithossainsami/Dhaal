//! Windows' own proxy setting, start-up entry, and putting everything back.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use windows::{core::{w, HSTRING, PCWSTR, PWSTR}, Win32::{Foundation::*, Networking::WinInet::*, System::{Registry::*, Threading::*}}};

/// Windows' proxy setting as it was before Dhaal.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyState { pub flags: u32, pub server: String, pub bypass: String, pub pac: String }

unsafe fn take(p: PWSTR) -> String {
    if p.is_null() { return String::new(); }
    let s = p.to_string().unwrap_or_default();
    let _ = GlobalFree(Some(HGLOBAL(p.0 as _)));
    s
}

pub fn read_proxy() -> Result<ProxyState> {
    unsafe {
        let mut o = [INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_PROXY_SERVER, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_AUTOCONFIG_URL]
            .map(|k| INTERNET_PER_CONN_OPTIONW { dwOption: k, ..Default::default() });
        let mut l = INTERNET_PER_CONN_OPTION_LISTW { dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32, dwOptionCount: 4, pOptions: o.as_mut_ptr(), ..Default::default() };
        let mut n = l.dwSize;
        InternetQueryOptionW(None, INTERNET_OPTION_PER_CONNECTION_OPTION, Some(&mut l as *mut _ as _), &mut n)?;
        Ok(ProxyState { flags: o[0].Value.dwValue, server: take(o[1].Value.pszValue), bypass: take(o[2].Value.pszValue), pac: take(o[3].Value.pszValue) })
    }
}

fn write_proxy(s: &ProxyState) -> Result<()> {
    let mut w: Vec<Vec<u16>> = [&s.server, &s.bypass, &s.pac].iter().map(|t| t.encode_utf16().chain([0]).collect()).collect();
    unsafe {
        let mut o = [INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_PROXY_SERVER, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_AUTOCONFIG_URL]
            .map(|k| INTERNET_PER_CONN_OPTIONW { dwOption: k, ..Default::default() });
        o[0].Value.dwValue = s.flags;
        for i in 0..3 { o[i + 1].Value.pszValue = PWSTR(w[i].as_mut_ptr()); }
        let l = INTERNET_PER_CONN_OPTION_LISTW { dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32, dwOptionCount: 4, pOptions: o.as_mut_ptr(), ..Default::default() };
        InternetSetOptionW(None, INTERNET_OPTION_PER_CONNECTION_OPTION, Some(&l as *const _ as _), l.dwSize)?;
        // Tell running programs, so nobody has to restart a browser.
        InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)?;
        InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)?;
    }
    Ok(())
}

const MARK: &str = "proxy-before.json";
fn is_ours(p: &ProxyState) -> bool { p.pac.starts_with("http://127.0.0.1:") && p.pac.contains("/dhaal.pac") }

/// Uses an auto-config script with a `DIRECT` fallback: if Dhaal is not running, the internet still works.
pub fn turn_on(dir: &Path, port: u16) -> Result<()> {
    let cur = read_proxy()?;
    let _ = registry(w!("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"), w!("DhaalRestore"), Some("--restore"));
    if !is_ours(&cur) { fs::write(dir.join(MARK), serde_json::to_string(&cur)?)?; }
    write_proxy(&ProxyState { flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL, server: cur.server.clone(), bypass: cur.bypass.clone(), pac: format!("http://127.0.0.1:{port}/dhaal.pac?{}", crate::stats::now()) })
}

pub fn turn_off(dir: &Path) -> Result<()> {
    let before = fs::read_to_string(dir.join(MARK)).ok().and_then(|t| serde_json::from_str::<ProxyState>(&t).ok());
    // Another program or the user may have changed it meanwhile; then it is no longer ours to touch.
    if is_ours(&read_proxy()?) { write_proxy(&before.filter(|b| !is_ours(b)).unwrap_or(ProxyState { flags: PROXY_TYPE_DIRECT, ..Default::default() }))?; }
    let _ = fs::remove_file(dir.join(MARK));
    let _ = registry(w!("Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"), w!("DhaalRestore"), None);
    Ok(())
}

/// Is Windows really sending traffic to the shield on `port`?
pub fn is_on(port: u16) -> bool { read_proxy().is_ok_and(|p| p.flags & PROXY_TYPE_AUTO_PROXY_URL != 0 && p.pac.starts_with(&format!("http://127.0.0.1:{port}/dhaal.pac"))) }

/// Windows holds the programs of its start-up list back for up to a minute after the sign-in, and until then nothing would be
/// blocked. A task starts at once. The entry in the list stays: it is what people see in the Task Manager, and it still
/// starts Dhaal if there is no task. Whoever comes second leaves again.
pub fn set_autostart(on: bool) -> Result<()> {
    registry(w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"), w!("Dhaal"), on.then_some("--hidden"))?;
    if let Err(e) = sign_in_task(on) { eprintln!("the task for the sign-in: {e:#}"); }
    Ok(())
}

/// The user has switched the start-up on in Dhaal itself: an older "off" under "Startup apps" in Windows no longer counts.
/// Without this the switch would say "on" and nothing would start.
pub fn accept_start() -> Result<()> { registry(w!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run"), w!("Dhaal"), None) }

/// Dhaal was switched off under "Startup apps" in Windows.
pub fn start_refused() -> bool {
    let (mut v, mut n) = ([0u8; 12], 12u32);
    let r = unsafe { RegGetValueW(HKEY_CURRENT_USER, w!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run"), w!("Dhaal"), RRF_RT_REG_BINARY, None, Some(v.as_mut_ptr() as _), Some(&mut n)) };
    // Even: on. Odd: off.
    r.is_ok() && n > 0 && v[0] & 1 == 1
}

fn sign_in_task(on: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let user = std::env::var("USERNAME")?;
    // Each person who uses this PC has a task of their own.
    let name = format!("Dhaal ({user})");
    let run = |args: &[&str]| -> Result<bool> {
        let tool = Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())).join("System32\\schtasks.exe");
        Ok(std::process::Command::new(tool).args(args).creation_flags(0x0800_0000).output()?.status.success())
    };
    if !on {
        if run(&["/Query", "/TN", &name])? && !run(&["/Delete", "/TN", &name, "/F"])? { anyhow::bail!("not removed"); }
        return Ok(());
    }
    let xml = task_xml(&format!("{}\\{user}", std::env::var("USERDOMAIN")?), &std::env::current_exe()?.to_string_lossy());
    let file = std::env::temp_dir().join(format!("dhaal-task-{}.xml", std::process::id()));
    fs::write(&file, [0xfeff].into_iter().chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect::<Vec<_>>())?;
    let made = run(&["/Create", "/TN", &name, "/XML", &file.to_string_lossy(), "/F"]);
    let _ = fs::remove_file(file);
    if made? { Ok(()) } else { Err(anyhow::anyhow!("Windows did not take it")) }
}

/// With ordinary rights, on battery too, never ended by Windows, and at the usual pace: tasks run slower unless they say so.
fn task_xml(user: &str, exe: &str) -> String {
    let safe = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let (user, exe) = (safe(user), safe(exe));
    format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Starts Dhaal, the ad and tracker shield, right at the sign-in.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="me"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="me"><Exec><Command>{exe}</Command><Arguments>--hidden --sign-in</Arguments></Exec></Actions>
</Task>
"#)
}

/// Has Windows run this program with `flag` at the next sign-in, or takes that back.
fn registry(key: PCWSTR, name: PCWSTR, flag: Option<&str>) -> Result<()> {
    unsafe {
        let mut k = HKEY::default();
        RegCreateKeyW(HKEY_CURRENT_USER, key, &mut k).ok()?;
        let r = if let Some(flag) = flag {
            let cmd: Vec<u16> = format!("\"{}\" {flag}", std::env::current_exe()?.display()).encode_utf16().chain([0]).collect();
            RegSetValueExW(k, name, None, REG_SZ, Some(std::slice::from_raw_parts(cmd.as_ptr() as _, cmd.len() * 2))).ok()
        } else {
            match RegDeleteValueW(k, name) { ERROR_FILE_NOT_FOUND => Ok(()), e => e.ok() }
        };
        let _ = RegCloseKey(k);
        Ok(r?)
    }
}

/// Closes ways to slip foreign code into this program: Windows' own files come from Windows' folder first, and nothing
/// is loaded from the network, from the current folder, or from files that a sandboxed program wrote.
pub fn harden() {
    let policy: u32 = 1 | 2 | 4; // NoRemoteImages, NoLowMandatoryLabelImages, PreferSystem32Images
    unsafe {
        let _ = windows::Win32::System::LibraryLoader::SetDllDirectoryW(w!(""));
        let _ = SetProcessMitigationPolicy(ProcessImageLoadPolicy, &policy as *const _ as _, 4);
    }
}

/// Runs as a second tiny process: if Dhaal is killed, this puts the proxy setting back.
pub fn watchdog(dir: &Path, pid: u32) {
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            WaitForSingleObject(h, INFINITE);
            let _ = CloseHandle(h);
        }
    }
    if dir.join(MARK).exists() { let _ = turn_off(dir); }
}

pub fn open_url(url: &str) {
    unsafe { windows::Win32::UI::Shell::ShellExecuteW(None, w!("open"), &HSTRING::from(url), None, None, windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL); }
}

/// A plain message from Windows, for when there is no window of ours.
pub fn say(text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_SETFOREGROUND};
    unsafe { MessageBoxW(None, &HSTRING::from(text), w!("Dhaal"), MB_ICONWARNING | MB_SETFOREGROUND); }
}

/// Runs one of Windows' own tools as administrator and waits for it. Windows asks the user first.
pub fn run_as_admin(tool: &str, args: &str) -> Result<()> {
    use windows::{core::{w, HSTRING, PCWSTR}, Win32::{Foundation::CloseHandle, System::Threading::{GetExitCodeProcess, WaitForSingleObject}, UI::{Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW}, WindowsAndMessaging::SW_HIDE}}};
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let (file, args) = (HSTRING::from(format!("{root}\\System32\\{tool}")), HSTRING::from(args));
    let mut i = SHELLEXECUTEINFOW { cbSize: size_of::<SHELLEXECUTEINFOW>() as u32, fMask: SEE_MASK_NOCLOSEPROCESS, lpVerb: w!("runas"), lpFile: PCWSTR(file.as_ptr()), lpParameters: PCWSTR(args.as_ptr()), nShow: SW_HIDE.0, ..Default::default() };
    let mut code = 1;
    unsafe {
        ShellExecuteExW(&mut i)?;
        WaitForSingleObject(i.hProcess, 60_000);
        let _ = GetExitCodeProcess(i.hProcess, &mut code);
        let _ = CloseHandle(i.hProcess);
    }
    if code == 0 { Ok(()) } else { Err(anyhow::anyhow!("{tool} ended with code {code}")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_proxy_setting() { read_proxy().unwrap(); assert!(!is_on(1)); }

    #[test]
    fn a_folder_with_an_ampersand_does_not_break_the_task() {
        let x = task_xml("PC\\Tom & Co", "D:\\R&D\\dhaal.exe");
        assert!(x.contains("<Command>D:\\R&amp;D\\dhaal.exe</Command>") && x.matches("PC\\Tom &amp; Co</UserId>").count() == 2);
    }

    /// Makes the task for the next sign-in, looks at it and takes it back. An ordinary user must be allowed to do that:
    /// `cargo test --lib the_task_can_be_made -- --ignored`. Not on a PC whose own Dhaal starts by such a task.
    #[test]
    #[ignore]
    fn the_task_can_be_made() {
        let there = || std::process::Command::new("schtasks.exe").args(["/Query", "/XML", "/TN", &format!("Dhaal ({})", std::env::var("USERNAME").unwrap())]).output().unwrap();
        assert!(!there().status.success(), "this PC has one already");
        sign_in_task(true).unwrap();
        let t = there();
        sign_in_task(false).unwrap();
        let x = String::from_utf8_lossy(&t.stdout).into_owned();
        assert!(t.status.success() && x.contains("--sign-in") && x.contains("LogonTrigger"), "{x}");
        assert!(!there().status.success());
        sign_in_task(false).unwrap();
    }

    /// Switches the real Windows setting for a moment, so it only runs when asked for:
    /// `cargo test --lib proxy_comes_back -- --ignored`
    #[test]
    #[ignore]
    fn proxy_comes_back() {
        let dir = std::env::temp_dir().join(format!("dhaal-proxy-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let before = read_proxy().unwrap();
        turn_on(&dir, 9).unwrap();
        let (on, twice) = (is_on(9), turn_on(&dir, 9).is_ok() && is_on(9));
        turn_off(&dir).unwrap();
        let after = read_proxy().unwrap();
        assert!(on && twice);
        assert_eq!((before.flags, before.server, before.pac), (after.flags, after.server, after.pac));
        assert!(!dir.join(MARK).exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
