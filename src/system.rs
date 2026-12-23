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

pub fn set_autostart(on: bool) -> Result<()> { registry(w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"), w!("Dhaal"), on.then_some("--hidden")) }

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
