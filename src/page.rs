//! Puts the shield inside a web page: builds the script, opens the page's CSP just enough for it,
//! and finds where it goes.

use crate::rewrite::{attr_value, find_ci, tag_end};
use adblock::cosmetic_filter_cache::{ProceduralOrActionFilter, UrlSpecificResources};
use rand::Rng;

const CONTENT: &str = include_str!("../inject/shield.js");

pub fn nonce() -> String { let mut r = rand::rng(); (0..22).map(|_| r.sample(rand::distr::Alphanumeric) as char).collect() }

/// Safe inside `<script>` in a page of any ASCII-compatible encoding.
fn embed(js: &str) -> String {
    let mut out = String::with_capacity(js.len() + 64);
    let mut buf = [0u16; 2];
    for c in js.chars() {
        if c.is_ascii() { out.push(c) } else { for u in c.encode_utf16(&mut buf) { out += &format!("\\u{u:04x}"); } }
    }
    let mut i = 0;
    while let Some(p) = find_ci(&out, "</script", i) { out.replace_range(p..p + 2, "<\\/"); i = p + 3; }
    out.replace("<!--", "<\\!--")
}

pub fn script_tag(rules: &UrlSpecificResources, ask: &str, gpc: bool, nonce: &str) -> String {
    let mut css: Vec<(String, String)> = rules.hide_selectors.iter().map(|s| (s.clone(), String::new())).collect();
    let mut procedural = vec![];
    for p in &rules.procedural_actions {
        match serde_json::from_str::<ProceduralOrActionFilter>(p) {
            Ok(f) => match f.as_css() { Some(c) => css.push(c), None => procedural.push(p.as_str()) },
            Err(_) => continue,
        }
    }
    let mut js = String::from("(function(){try{document.currentScript.remove()}catch(e){}\n");
    if !rules.injected_script.is_empty() {
        js += "try{(function(){const scriptletGlobals={};\n";
        js += &rules.injected_script;
        js += "\n})()}catch(e){}\n";
    }
    js += "try{";
    js += CONTENT.trim_end().trim_end_matches(';');
    js += &format!("({{\"css\":{},\"proc\":[{}],\"generic\":{},\"ask\":{},\"gpc\":{gpc}}})", serde_json::to_string(&css).unwrap(), procedural.join(","), !rules.generichide, serde_json::to_string(ask).unwrap());
    js += "}catch(e){}\n})();";
    format!("<script nonce=\"{nonce}\">{}</script>", embed(&js))
}

/// Lets one script with our nonce run, and nothing else that was not allowed before.
pub fn patch_csp(header: &str, nonce: &str, ask: &str) -> String {
    header.split(',').map(|policy| {
        let mut dirs: Vec<(String, Vec<String>)> = policy.split(';').filter_map(|d| {
            let mut w = d.split_ascii_whitespace();
            Some((w.next()?.to_ascii_lowercase(), w.map(String::from).collect()))
        }).collect();
        let get = |dirs: &[(String, Vec<String>)], n: &str| dirs.iter().find(|d| d.0 == n).map(|d| d.1.clone());
        let default = get(&dirs, "default-src");
        let mut add = |name: &str, source: &str, needed: &dyn Fn(&[String]) -> bool| {
            let Some(mut v) = get(&dirs, name).or_else(|| default.clone()) else { return };
            if !needed(&v) { return; }
            v.retain(|s| !s.eq_ignore_ascii_case("'none'"));
            v.push(source.into());
            match dirs.iter_mut().find(|d| d.0 == name) { Some(d) => d.1 = v, None => dirs.push((name.into(), v)) }
        };
        let blocks_inline = |v: &[String]| {
            let l: Vec<String> = v.iter().map(|s| s.to_ascii_lowercase()).collect();
            let strict = l.iter().any(|s| s.starts_with("'nonce-") || s.starts_with("'sha") || s == "'strict-dynamic'");
            strict || !l.iter().any(|s| s == "'unsafe-inline'")
        };
        let n = format!("'nonce-{nonce}'");
        let has_elem = policy.to_ascii_lowercase().contains("script-src-elem");
        add(if has_elem { "script-src-elem" } else { "script-src" }, &n, &blocks_inline);
        add("connect-src", ask, &|v| !v.iter().any(|s| s == "*" || s.eq_ignore_ascii_case("'self'")));
        dirs.into_iter().map(|(n, v)| if v.is_empty() { n } else { format!("{n} {}", v.join(" ")) }).collect::<Vec<_>>().join("; ")
    }).collect::<Vec<_>>().join(", ")
}

/// Where the script goes: right after `<head>`. `None` means the start of the page has not all arrived yet.
pub fn insert_at(html: &str, complete: bool) -> Option<usize> {
    let tag = |name: &str| {
        let mut from = 0;
        while let Some(p) = find_ci(html, name, from) {
            let next = html.as_bytes().get(p + name.len());
            if next.is_some_and(|b| b.is_ascii_whitespace() || *b == b'>') { return tag_end(html, p); }
            next?;
            from = p + 1;
        }
        None
    };
    if let Some(p) = tag("<head") { return Some(p); }
    // A page may leave <head> out; any of these starts its content.
    let body = ["<body", "<script", "<meta", "<title", "<link", "<style", "<div"].iter().filter_map(|t| find_ci(html, t, 0)).min();
    if body.is_some() || complete { return Some(tag("<html").or_else(|| find_ci(html, "<!doctype", 0).and_then(|p| tag_end(html, p))).unwrap_or(0).min(body.unwrap_or(usize::MAX))); }
    None
}

/// The page's own charset. Our script pushes `<meta charset>` out of the first 1024 bytes where
/// browsers look for it, so it has to move to the header.
pub fn meta_charset(html: &str) -> Option<String> {
    let mut from = 0;
    while let Some(p) = find_ci(html, "<meta", from) {
        let end = tag_end(html, p)?;
        let t = &html[p..end];
        let cs = attr_value(t, "charset").or_else(|| attr_value(t, "content").and_then(|c| find_ci(&c, "charset=", 0).map(|i| c[i + 8..].split([';', ' ', '"']).next().unwrap_or("").to_string())));
        if let Some(c) = cs { if !c.is_empty() && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b)) { return Some(c); } }
        from = end;
    }
    None
}

/// Why a page was not opened.
pub enum Why {
    /// It is on a list of dangerous sites.
    Listed,
    /// Its name now leads into the home network.
    Inside,
    /// It dresses up as this site.
    Disguise(&'static str),
    /// The file it wants to hand over has a deceiving name.
    File,
}

pub fn blocked_page(host: &str, why: &Why, rule: &str, list: &str, proceed: &str, bn: bool) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
    let (title, back, go) = match (why, bn) {
        (Why::File, true) => ("Dhaal এই file-টা আটকে দিয়েছে", "ফিরে যান", "ঝুঁকি নিয়ে নামাব"),
        (Why::File, false) => ("Dhaal stopped this download", "Go back", "Download it anyway"),
        (_, true) => ("Dhaal এই সাইটটা আটকে দিয়েছে", "ফিরে যান", "ঝুঁকি নিয়ে ঢুকব"),
        (_, false) => ("Dhaal stopped this site", "Go back", "Open it anyway"),
    };
    let why = match (why, bn) {
        (Why::Listed, true) => "ক্ষতিকর সাইটের তালিকায় আছে। এখানে ভাইরাস বা প্রতারণা থাকতে পারে।".into(),
        (Why::Listed, false) => "is on a list of dangerous sites. It may carry malware or be a scam.".into(),
        (Why::Inside, true) => "হঠাৎ আপনার বাসার network-এর ভেতরে ঢুকতে চাইছে। Router বা এই PC-তে হাত দেওয়ার কৌশল হতে পারে।".into(),
        (Why::Inside, false) => "suddenly leads into your home network. That can be a trick to reach your router or this PC.".into(),
        (Why::Disguise(n), true) => format!("দেখতে {n}-এর মতো, কিন্তু আসলে {n} নয়। এখানে password বা PIN দেবেন না।"),
        (Why::Disguise(n), false) => format!("looks like {n}, but it is not {n}. Do not type a password or PIN here."),
        (Why::File, true) => "থেকে এমন একটা file আসছে, যার নাম বা ধরন সাধারণত ভাইরাসের হয়।".into(),
        (Why::File, false) => "is sending a file whose name or kind is typical of a virus.".into(),
    };
    format!(r#"<!doctype html><html lang="{}"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(60rem 40rem at 20% 0,#0f4a36,transparent),radial-gradient(50rem 40rem at 90% 100%,#5a1a26,transparent),#08110e;color:#eef5f1;font:16px/1.6 "Segoe UI Variable Text","Segoe UI","Nirmala UI",sans-serif}}main{{max-width:34rem;margin:1rem;padding:2.2rem;border-radius:22px;background:#ffffff12;border:1px solid #ffffff24;backdrop-filter:blur(24px)}}h1{{font-size:1.7rem;line-height:1.3;margin:0 0 .6rem}}b{{color:#ff9b91}}code{{display:block;margin:1.2rem 0;padding:.7rem 1rem;background:#0005;border-radius:10px;overflow-wrap:anywhere;font-size:.85rem;color:#b5c7be}}a{{color:#b5c7be}}button{{font:inherit;font-weight:600;padding:.6rem 1.3rem;border:0;border-radius:10px;background:#3ddc97;color:#04150d;cursor:pointer;margin-right:1rem}}</style>
<main><h1>{title}</h1><p><b>{}</b> {why}</p><code>{} · {}</code><button onclick="history.length>1?history.back():close()">{back}</button><a href="{}">{go}</a></main>"#, if bn { "bn" } else { "en" }, esc(host), esc(rule), esc(list), esc(proceed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp() {
        let p = |h: &str| patch_csp(h, "N", "https://a.com/x/");
        assert_eq!(p("script-src 'self'"), "script-src 'self' 'nonce-N'");
        // Adding a nonce would switch 'unsafe-inline' off and break the page.
        assert_eq!(p("script-src 'self' 'unsafe-inline'"), "script-src 'self' 'unsafe-inline'");
        assert_eq!(p("script-src 'unsafe-inline' 'nonce-Z'"), "script-src 'unsafe-inline' 'nonce-Z' 'nonce-N'");
        assert_eq!(p("default-src 'none'; img-src *"), "default-src 'none'; img-src *; script-src 'nonce-N'; connect-src https://a.com/x/");
        assert_eq!(p("default-src 'self'"), "default-src 'self'; script-src 'self' 'nonce-N'");
        assert_eq!(p("frame-ancestors 'self'"), "frame-ancestors 'self'");
        assert_eq!(p("script-src a.com, script-src b.com"), "script-src a.com 'nonce-N', script-src b.com 'nonce-N'");
        assert_eq!(p("script-src 'none'; script-src-elem b.com"), "script-src 'none'; script-src-elem b.com 'nonce-N'");
    }

    #[test]
    fn insertion_point() {
        fn at(h: &str) -> Option<&str> { insert_at(h, false).map(|p| &h[p..]) }
        assert_eq!(at("<!DOCTYPE html><html lang=en><HEAD data-x='>'><title>"), Some("<title>"));
        assert_eq!(at("<!doctype html><html><header></header><body>"), Some("<header></header><body>"));
        assert_eq!(at("<!doctype html><html><hea"), None);
        assert_eq!(at("<!doctype html><title>x"), Some("<title>x"));
        assert_eq!(insert_at("plain", true), Some(0));
    }

    #[test]
    fn script_cannot_break_out_of_its_tag() {
        let r = UrlSpecificResources { injected_script: "a('</ScRipt><b>','<!--','আ😀')".into(), ..Default::default() };
        let t = script_tag(&r, "/q", true, "N");
        assert!(t.is_ascii());
        assert_eq!(find_ci(&t, "</script", 0), Some(t.len() - 9));
        assert!(t.contains("\\u0986\\ud83d\\ude00") && !t.contains("<!--"));
    }

    #[test]
    fn charset() {
        assert_eq!(meta_charset(r#"<head><meta name=a content="b"><meta http-equiv="Content-Type" content="text/html; charset=windows-1252">"#).unwrap(), "windows-1252");
        assert_eq!(meta_charset("<meta charset=\"utf-8\">").unwrap(), "utf-8");
    }
}
