//! Asking Windows which program is behind a connection.

use super::{file_name, App};
use std::{collections::HashMap, sync::atomic::{AtomicU32, Ordering::Relaxed}};
use windows::{core::{HSTRING, PCWSTR, PWSTR}, Win32::{
    Foundation::*, Graphics::Gdi::*, NetworkManagement::IpHelper::*, Storage::FileSystem::*,
    System::{Diagnostics::ToolHelp::*, Threading::*}, UI::{Shell::*, WindowsAndMessaging::*},
}};

pub const BROWSERS: &[&str] = &["chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "librewolf.exe", "opera.exe", "vivaldi.exe", "arc.exe", "zen.exe", "waterfox.exe", "thorium.exe", "chromium.exe", "browser.exe", "floorp.exe", "iexplore.exe", "ungoogled-chromium.exe", "cent.exe", "maxthon.exe", "palemoon.exe", "comet.exe", "whale.exe"];

/// Windows' own tools for running scripts. At home they never need the internet, but malware loads its next part with them.
pub const SCRIPT_TOOLS: &[&str] = &["mshta.exe", "wscript.exe", "cscript.exe", "regsvr32.exe", "certutil.exe", "cmstp.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msxsl.exe"];

/// Which process is behind each connection to our port `to`: its own port -> process.
pub fn owners(to: u16) -> HashMap<u16, u32> {
    unsafe {
        // The size that was enough last time: asking for it anew would make Windows collect everything twice.
        static ENOUGH: AtomicU32 = AtomicU32::new(0);
        let mut size = ENOUGH.load(Relaxed);
        for _ in 0..4 {
            size += 4096;
            let mut buf = vec![0u32; size as usize / 4 + 1];
            if GetExtendedTcpTable(Some(buf.as_mut_ptr() as _), &mut size, false, 2, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == 0 {
                ENOUGH.store(size, Relaxed);
                let t = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
                // Connections that are over stay in the table for a while, without an owner.
                return rows.iter()
                    .filter(|r| u16::from_be(r.dwRemotePort as u16) == to && r.dwRemoteAddr == u32::from_ne_bytes([127, 0, 0, 1]) && r.dwOwningPid != 0)
                    .map(|r| (u16::from_be(r.dwLocalPort as u16), r.dwOwningPid)).collect();
            }
        }
        HashMap::new()
    }
}

fn path_of(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let (mut buf, mut len) = ([0u16; 1024], 1024u32);
        let r = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len);
        let _ = CloseHandle(h);
        r.ok().map(|_| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// (parent, exe name) from the process list; works for processes that cannot be opened.
fn snapshot_entry(pid: u32) -> Option<(u32, String)> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let (mut ok, mut out) = (Process32FirstW(snap, &mut e).is_ok(), None);
        while ok {
            if e.th32ProcessID == pid {
                let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(0);
                out = Some((e.th32ParentProcessID, String::from_utf16_lossy(&e.szExeFile[..n])));
                break;
            }
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
        out
    }
}

fn description(path: &str) -> Option<String> {
    unsafe {
        let file = HSTRING::from(path);
        let size = GetFileVersionInfoSizeW(&file, None);
        if size == 0 { return None; }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(&file, None, size, data.as_mut_ptr() as _).ok()?;
        let (mut p, mut n) = (std::ptr::null_mut(), 0u32);
        if !VerQueryValueW(data.as_ptr() as _, &HSTRING::from("\\VarFileInfo\\Translation"), &mut p, &mut n).as_bool() || n < 4 { return None; }
        let (lang, page) = (*(p as *const u16), *(p as *const u16).add(1));
        for key in ["FileDescription", "ProductName"] {
            let q = HSTRING::from(format!("\\StringFileInfo\\{lang:04x}{page:04x}\\{key}"));
            if VerQueryValueW(data.as_ptr() as _, &q, &mut p, &mut n).as_bool() && n > 1 {
                let s = PCWSTR(p as _).to_string().ok()?.trim().to_string();
                if !s.is_empty() && s.len() < 60 { return Some(s); }
            }
        }
        None
    }
}

/// The program with this process id.
pub fn app_of(mut pid: u32) -> Option<App> {
    let mut path = path_of(pid);
    // WebView2 is a browser living inside another program; name the program.
    for _ in 0..4 {
        if !path.as_deref().is_some_and(|p| file_name(p).eq_ignore_ascii_case("msedgewebview2.exe")) { break; }
        match snapshot_entry(pid).and_then(|(parent, _)| Some((parent, path_of(parent)?))) { Some((pp, p)) => { pid = pp; path = Some(p) } None => break }
    }
    let path = path.or_else(|| snapshot_entry(pid).map(|e| e.1))?;
    let exe = file_name(&path).to_ascii_lowercase();
    let stem = file_name(&path).trim_end_matches(".exe").trim_end_matches(".EXE").to_string();
    Some(App { id: path.to_lowercase(), name: description(&path).unwrap_or(stem), browser: BROWSERS.contains(&exe.as_str()), path })
}

/// The program's own icon, and what kind of picture it is.
pub fn icon(path: &str) -> Option<(&'static str, Vec<u8>)> { Some(("image/png", icon_png(path)?)) }

fn icon_png(path: &str) -> Option<Vec<u8>> {
    unsafe {
        let mut info = SHFILEINFOW::default();
        if SHGetFileInfoW(&HSTRING::from(path), FILE_FLAGS_AND_ATTRIBUTES(0), Some(&mut info), size_of::<SHFILEINFOW>() as u32, SHGFI_ICON | SHGFI_LARGEICON) == 0 { return None; }
        let mut ii = ICONINFO::default();
        let got = GetIconInfo(info.hIcon, &mut ii);
        let _ = DestroyIcon(info.hIcon);
        got.ok()?;
        let mut bm = BITMAP::default();
        GetObjectW(ii.hbmColor.into(), size_of::<BITMAP>() as i32, Some(&mut bm as *mut _ as _));
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        let mut px = vec![0u8; (w * h * 4).max(0) as usize];
        let mut bi = BITMAPINFO { bmiHeader: BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: w, biHeight: -h, biPlanes: 1, biBitCount: 32, ..Default::default() }, ..Default::default() };
        let dc = GetDC(None);
        let lines = GetDIBits(dc, ii.hbmColor, 0, h as u32, Some(px.as_mut_ptr() as _), &mut bi, DIB_RGB_COLORS);
        ReleaseDC(None, dc);
        let _ = DeleteObject(ii.hbmColor.into());
        let _ = DeleteObject(ii.hbmMask.into());
        if lines == 0 || px.is_empty() { return None; }
        let no_alpha = px.chunks(4).all(|p| p[3] == 0);
        for p in px.chunks_mut(4) { p.swap(0, 2); if no_alpha { p[3] = 255 } }
        let mut out = vec![];
        let mut e = png::Encoder::new(&mut out, w as u32, h as u32);
        e.set_color(png::ColorType::Rgba);
        e.write_header().ok()?.write_image_data(&px).ok()?;
        Some(out)
    }
}

#[test]
fn names_and_icons() {
    assert!(description("C:\\Windows\\explorer.exe").unwrap().contains("Explorer"));
    assert!(icon_png("C:\\Windows\\explorer.exe").unwrap().starts_with(b"\x89PNG"));
    assert!(icon_png("C:\\nope\\nope.exe").is_none());
}
