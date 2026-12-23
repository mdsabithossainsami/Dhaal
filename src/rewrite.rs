//! Rules that change what a server sent: `$replace=/a/b/` and `##^script:has-text(...)`.
//! A browser extension on Chrome cannot do this at all; a proxy can.

use crate::lists::{Category, ListDef};
use adblock::{lists::{FilterSet, ParseOptions}, request::Request, Engine};
use fancy_regex::Regex;
use std::{collections::{HashMap, HashSet}, sync::LazyLock};

/// What a rule took out, for the counter. Many rules repair a page or calm an "ad blocker found" message;
/// only those that themselves name an ad or a tracker count as a block.
#[derive(Debug, Clone, PartialEq)]
pub struct Credit { pub category: Category, pub list: &'static str, pub rule: String }

fn credit(def: &ListDef, what: &str, raw: &str) -> Option<Credit> {
    static ADS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?:^|[^A-Za-z])[Aa]ds?(?:[^a-z]|$)|[a-z]Ads?(?:[^a-z]|$)|\bVAST\b|(?i:topads|adsbygoogle|googletag|google_ad|pagead|doubleclick|googlesyndication|adserver|popunder|popmagic|wpadmngr|preroll|postroll|vpaid|sponsor|criteo|exoclick)").unwrap());
    static WALL: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)ad[-_s]*block|block[-_]*ad|anti[-_]*ad").unwrap());
    let real = match def.category {
        _ if def.id == "ubo-unbreak" => false,
        Category::Tracker | Category::Malware => true,
        _ => ADS.is_match(what) && !WALL.is_match(what),
    };
    real.then(|| Credit { category: def.category, list: def.name, rule: raw.into() })
}

/// JavaScript regex source -> Rust regex source.
fn js_regex(src: &str, flags: &str) -> Option<Regex> {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::new();
    let inline: String = flags.chars().filter(|f| "ims".contains(*f)).collect();
    if !inline.is_empty() { out += &format!("(?{inline})"); }
    let (mut i, mut class) = (0, false);
    while i < c.len() {
        match c[i] {
            '\\' if i + 1 < c.len() => {
                // `\-`, `\/`, `\"` mean the character itself; letters and digits keep their meaning.
                if c[i + 1] == '/' || c[i + 1] == '"' || c[i + 1] == '\'' || c[i + 1] == ',' || c[i + 1] == ' ' || c[i + 1] == ':' || c[i + 1] == '=' {
                    out.push(c[i + 1]);
                } else { out.push('\\'); out.push(c[i + 1]); }
                i += 2;
                continue;
            }
            '[' if !class => {
                if c[i + 1..].starts_with(&['^', ']']) { out += "[\\s\\S]"; i += 3; continue; }
                class = true;
                out.push('[');
                if c.get(i + 1) == Some(&'^') { out.push('^'); i += 1; }
            }
            ']' if class => { class = false; out.push(']') }
            '[' => out += "\\[",
            '&' | '~' if class => { out.push('\\'); out.push(c[i]) }
            '{' if !class => {
                let quant: String = c[i + 1..].iter().take_while(|x| **x != '}').collect();
                let is_quant = !quant.is_empty() && quant.chars().all(|x| x.is_ascii_digit() || x == ',') && quant.starts_with(|x: char| x.is_ascii_digit());
                if is_quant && i > 0 { out.push('{'); out += &quant; out.push('}'); i += quant.chars().count() + 2; continue; }
                out += "\\{";
            }
            '}' if !class => out += "\\}",
            ch => out.push(ch),
        }
        i += 1;
    }
    Regex::new(&out).ok()
}

pub struct ReplaceRule {
    matcher: Engine,
    find: Regex,
    with: String,
    all: bool,
    pub credit: Option<Credit>,
}

impl ReplaceRule {
    pub fn parse(def: &ListDef, line: &str) -> Option<Self> {
        if line.starts_with("@@") || line.starts_with('!') || !line.contains("replace=/") { return None; }
        // A pattern that starts with a slash is a regex only when another slash ends it.
        let option = line.find("replace=/")?;
        let at = line.starts_with('/').then(|| line[..option].find("/$").map(|p| p + 1)).flatten().or_else(|| line.find('$'))?;
        let (pattern, opts) = (&line[..at], &line[at + 1..]);
        // Commas inside the regex are not always escaped, so cut the option out by its slashes.
        let from = opts.find("replace=/")?;
        let (mut cuts, mut esc) = (vec![], false);
        for (i, ch) in opts[from..].char_indices() {
            if esc { esc = false } else if ch == '\\' { esc = true } else if ch == '/' { cuts.push(from + i); if cuts.len() == 3 { break } }
        }
        let &[a, b, c] = cuts.as_slice() else { return None };
        let flags_end = opts[c..].find(',').map_or(opts.len(), |p| c + p);
        let parts = ["", &opts[a + 1..b], &opts[b + 1..c], &opts[c + 1..flags_end]].map(|p| p.replace("\\,", ","));
        let rest: Vec<&str> = opts[..from].split(',').chain(opts[flags_end..].split(',')).filter(|o| !o.is_empty()).collect();
        let find = js_regex(&parts[1], &parts[3])?;
        // JavaScript's `$1` is `${1}` here, so that `$1x` is not read as a group called "1x".
        let mut with = String::new();
        let r: Vec<char> = parts[2].chars().collect();
        let mut i = 0;
        while i < r.len() {
            match (r[i], r.get(i + 1)) {
                ('\\', Some('$')) if r.get(i + 2).is_some_and(|d| d.is_ascii_digit()) => { with += &format!("${{{}}}", r[i + 2]); i += 3 }
                ('\\', Some('n')) => { with.push('\n'); i += 2 }
                ('\\', Some(x)) => { with.push(*x); i += 2 }
                ('$', Some(d)) if d.is_ascii_digit() => { with += &format!("${{{d}}}"); i += 2 }
                ('$', Some('&')) => { with += "${0}"; i += 2 }
                ('$', _) => { with += "$$"; i += 1 }
                (x, _) => { with.push(x); i += 1 }
            }
        }
        let rule = if rest.is_empty() { pattern.to_string() } else { format!("{pattern}${}", rest.join(",")) };
        let mut set = FilterSet::new(false);
        set.add_filter_list(rule, ParseOptions::default());
        Some(Self { matcher: Engine::new_with_filter_set(set), find, with, all: parts[3].contains('g'), credit: credit(def, &format!("{pattern} {}", parts[1]), line) })
    }

    pub fn applies(&self, req: &Request) -> bool {
        self.matcher.check_network_request(req).should_block()
    }

    /// `None` when nothing in the text matched.
    pub fn run(&self, text: &str) -> Option<String> {
        if !self.find.is_match(text).unwrap_or(false) { return None; }
        let n = if self.all { 0 } else { 1 };
        self.find.try_replacen(text, n, self.with.as_str()).ok().map(|c| c.into_owned())
    }

    /// Was there really something in what `run` takes out of this text? An answer may name its ads and have none: `"adSlots":[]`.
    pub fn takes(&self, text: &str) -> bool {
        self.find.find_iter(text).take(if self.all { usize::MAX } else { 1 }).flatten()
            .any(|m| !text[m.end()..].trim_start().strip_prefix(':').is_some_and(|v| ["[]", "{}", "null"].iter().any(|e| v.trim_start().starts_with(e))))
    }
}

enum Text { Plain(String), Re(Regex) }
struct Attr { name: String, op: char, value: String }
pub struct HtmlRule { tag: String, attrs: Vec<Attr>, texts: Vec<Text>, pub raw: String, pub credit: Option<Credit> }

impl HtmlRule {
    /// Supports what the lists use in practice: a tag, attribute tests and `:has-text()`.
    fn parse(def: &ListDef, sel: &str) -> Option<Self> {
        let tag: String = sel.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if !["script", "meta", "source", "link", "iframe"].contains(&tag.as_str()) { return None; }
        let mut rest = &sel[tag.len()..];
        let (mut attrs, mut texts) = (vec![], vec![]);
        let re = regex::Regex::new(r#"^\[([\w-]+)(?:([\^$*]?)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\]"']+))?\]"#).unwrap();
        while !rest.is_empty() {
            if let Some(c) = re.captures(rest) {
                attrs.push(Attr {
                    name: c[1].to_ascii_lowercase(),
                    op: match (c.get(2), c.get(3)) { (_, None) => '?', (Some(o), _) => o.as_str().chars().next().unwrap_or('='), _ => '=' },
                    value: c.get(3).map(|v| v.as_str().trim_matches(['"', '\'']).replace("\\\"", "\"")).unwrap_or_default(),
                });
                rest = &rest[c[0].len()..];
            } else if let Some(r) = rest.strip_prefix(":has-text(") {
                // The argument runs to the last `)`, or to the one before a chained `:has-text(`.
                let end = r.find("):has-text(").or_else(|| r.rfind(')'))?;
                let arg = &r[..end];
                texts.push(match arg.strip_prefix('/').and_then(|a| a.rfind('/').map(|p| (&a[..p], &a[p + 1..]))) {
                    Some((src, flags)) if flags.chars().all(|f| f.is_ascii_lowercase()) => Text::Re(js_regex(src, flags)?),
                    _ => Text::Plain(arg.trim_matches('"').into()),
                });
                rest = &r[end + 1..];
            } else { return None; }
        }
        if attrs.is_empty() && texts.is_empty() { return None; }
        Some(Self { tag, attrs, texts, raw: sel.into(), credit: credit(def, sel, &format!("##^{sel}")) })
    }

    fn matches(&self, tag_src: &str, body: &str) -> bool {
        self.attrs.iter().all(|a| match (attr_value(tag_src, &a.name), a.op) {
            (Some(_), '?') => true,
            (Some(v), '^') => v.starts_with(&a.value),
            (Some(v), '$') => v.ends_with(&a.value),
            (Some(v), '*') => v.contains(&a.value),
            (Some(v), _) => v == a.value,
            (None, _) => false,
        }) && self.texts.iter().all(|t| match t { Text::Plain(p) => body.contains(p.as_str()), Text::Re(r) => r.is_match(body).unwrap_or(false) })
    }
}

/// Value of an attribute inside an opening tag such as `<script src="x" defer>`.
pub fn attr_value(tag: &str, name: &str) -> Option<String> {
    let b = tag.as_bytes();
    let mut i = tag.find(|c: char| c.is_ascii_whitespace())?;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') { i += 1 }
        let s = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' && b[i] != b'>' { i += 1 }
        let key = &tag[s..i];
        if key.is_empty() { return None; }
        while i < b.len() && b[i].is_ascii_whitespace() { i += 1 }
        let mut val = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() { i += 1 }
            let q = b.get(i).copied().unwrap_or(0);
            let s;
            if q == b'"' || q == b'\'' {
                i += 1; s = i;
                while i < b.len() && b[i] != q { i += 1 }
                val = tag[s..i].into();
                i += 1;
            } else {
                s = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' { i += 1 }
                val = tag[s..i].into();
            }
        }
        if key.eq_ignore_ascii_case(name) { return Some(val.replace("&amp;", "&")); }
        if i < b.len() && b[i] == b'>' { return None; }
    }
    None
}

/// End of an opening tag that starts at `from`, honouring quoted attribute values.
pub fn tag_end(html: &str, from: usize) -> Option<usize> {
    let mut q = 0u8;
    for (i, c) in html.as_bytes()[from..].iter().enumerate() {
        match (*c, q) {
            (b'"' | b'\'', 0) => q = *c,
            (c, _) if c == q => q = 0,
            (b'>', 0) => return Some(from + i + 1),
            _ => {}
        }
    }
    None
}

/// Case-insensitive ASCII search.
pub fn find_ci(hay: &str, needle: &str, from: usize) -> Option<usize> {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    (from..=h.len().checked_sub(n.len())?).find(|&i| h[i].eq_ignore_ascii_case(&n[0]) && h[i..i + n.len()].eq_ignore_ascii_case(n))
}

#[derive(Default)]
pub struct Rewriter {
    pub replace: Vec<ReplaceRule>,
    html: Vec<HtmlRule>,
    by_domain: HashMap<String, Vec<usize>>,
    except: HashSet<(String, String)>,
}

impl Rewriter {
    pub fn add_list(&mut self, def: &ListDef, text: &str) {
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('!') { continue; }
            if let Some(p) = l.find("#@#^") {
                for d in l[..p].split(',') { self.except.insert((d.trim().into(), l[p + 4..].into())); }
            } else if let Some(p) = l.find("##^") {
                if p == 0 || l[..p].contains('/') { continue; }
                let Some(rule) = HtmlRule::parse(def, &l[p + 3..]) else { continue };
                self.html.push(rule);
                for d in l[..p].split(',') {
                    let d = d.trim();
                    match d.strip_prefix('~') {
                        Some(n) => { self.except.insert((n.into(), l[p + 3..].into())); }
                        None => self.by_domain.entry(d.into()).or_default().push(self.html.len() - 1),
                    }
                }
            // Such a rule can put any script into any page, so only the lists that uBlock itself trusts may use it.
            } else if def.trusted && l.contains("replace=/") {
                self.replace.extend(ReplaceRule::parse(def, l));
            }
        }
    }

    pub fn counts(&self) -> (usize, usize) { (self.replace.len(), self.html.len()) }

    pub fn html_rules(&self, host: &str) -> Vec<&HtmlRule> {
        if self.html.is_empty() { return vec![]; }
        let keys = domain_keys(host);
        keys.iter()
            .filter_map(|k| self.by_domain.get(k)).flatten().map(|i| &self.html[*i])
            .filter(|r| !keys.iter().any(|k| self.except.contains(&(k.clone(), r.raw.clone()))))
            .collect()
    }

    pub fn replace_rules(&self, req: &Request) -> Vec<&ReplaceRule> {
        self.replace.iter().filter(|r| r.applies(req)).collect()
    }
}

/// `a.b.co.uk` -> itself, every parent, and the `name.*` forms the lists use for "any ending".
pub fn domain_keys(host: &str) -> Vec<String> {
    let labels: Vec<&str> = host.split('.').collect();
    let mut out = vec![];
    for i in 0..labels.len().saturating_sub(1) {
        out.push(labels[i..].join("."));
        for cut in 1..=2 {
            if labels.len() - cut > i { out.push(format!("{}.*", labels[i..labels.len() - cut].join("."))); }
        }
    }
    out
}

/// The page without the elements the rules name, and what to count: one for each ad or tracker taken out.
pub fn strip_html(html: &str, rules: &[&HtmlRule]) -> Option<(String, Vec<Credit>)> {
    let (mut out, mut last, mut pos, mut hit, mut credits) = (String::new(), 0, 0, false, vec![]);
    while let Some(lt) = html[pos..].find('<').map(|p| p + pos) {
        pos = lt + 1;
        let name: String = html[pos..].bytes().take(8).take_while(|b| b.is_ascii_alphanumeric()).map(|b| b.to_ascii_lowercase() as char).collect();
        if name.is_empty() { continue; }
        let is_script = name == "script";
        if !is_script && !rules.iter().any(|r| r.tag == name) { continue; }
        let Some(open_end) = tag_end(html, lt) else { break };
        let (body, end) = if is_script {
            let close = find_ci(html, "</script", open_end).unwrap_or(html.len());
            (&html[open_end..close], tag_end(html, close.min(html.len())).unwrap_or(html.len()))
        } else { ("", open_end) };
        let mut by = rules.iter().filter(|r| r.tag == name && r.matches(&html[lt..open_end], body)).peekable();
        if by.peek().is_some() {
            credits.extend(by.find_map(|r| r.credit.clone()));
            out.push_str(&html[last..lt]);
            last = end;
            hit = true;
        }
        pos = end;
    }
    hit.then(|| { out.push_str(&html[last..]); (out, credits) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(id: &str) -> &'static ListDef { crate::lists::by_id(id).unwrap() }
    fn rule(l: &str) -> Option<ReplaceRule> { ReplaceRule::parse(list("ubo-filters"), l) }

    #[test]
    fn counts_only_what_really_was_an_ad() {
        let r = rule(r#"||www.youtube.com/youtubei/v1/player?$xhr,1p,replace=/"adPlacements"/"no_ads"/"#).unwrap();
        assert_eq!(r.credit.as_ref().unwrap().category, Category::Ad);
        assert!(r.takes(r#"{"adPlacements":[{"a":1}]}"#) && r.takes(r#"{"adPlacements": [ {}]}"#));
        for none in [r#"{"adPlacements":[]}"#, r#"{"adPlacements" : []}"#, r#"{"adPlacements":null}"#, "{}"] { assert!(!r.takes(none), "{none}"); }
        // Repairs and "please switch your ad blocker off" walls are not ads.
        for l in [r#"||bild.de^$doc,replace=/"adBlockWallEnabled":true/"adBlockWallEnabled":false/"#, r"||static.xx.fbcdn.net/rsrc.php/v*.js$script,replace=/return [a-zA-Z]\(JSON\.parse\([a-z]\(?\)?\)\)/return false/"] { assert!(rule(l).unwrap().credit.is_none(), "{l}"); }
        for l in [r"||nytimes.com/games-assets/v2/*.js$script,replace=/shouldRenderAd:\(\)=>[a-z]&&/shouldRenderAd:()=>false&&/", r#"||t.com/g$xhr,replace=/\{"p":1,"isTopads":true\},?//g"#] { assert!(rule(l).unwrap().credit.is_some(), "{l}"); }
        assert!(rule(r"/loader.min.js$xhr,script,domain=a.net,replace=/x/y/").unwrap().run("x").is_some() && rule(r"/^https:\/\/a\.com\/.+\.js$/$script,replace=/x/y/").is_some());
        assert!(ReplaceRule::parse(list("ubo-unbreak"), r#"||a.com^$xhr,replace=/"ads"/"x"/"#).unwrap().credit.is_none());
        let mut w = Rewriter::default();
        w.add_list(list("ubo-filters"), "a.com##^script:has-text(popunder)\na.com##^script:has-text(antiAdBlock)");
        let (out, c) = strip_html("<script>popunder(1)</script><script>popunder(2)</script><script>antiAdBlock()</script><p>", &w.html_rules("a.com")).unwrap();
        assert_eq!((out.as_str(), c.len(), c[0].list), ("<p>", 2, "uBlock filters – Ads"));
    }

    fn req(u: &str, t: &str) -> Request { Request::new(u, "https://www.youtube.com/", t, "GET").unwrap() }

    #[test]
    fn replace_rule_from_the_real_list() {
        let r = rule(r#"||www.youtube.com/youtubei/v1/player?$xhr,1p,replace=/"adPlacements"/"no_ads"/"#).unwrap();
        let q = req("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", "xmlhttprequest");
        assert!(r.applies(&q));
        assert!(!r.applies(&req("https://www.youtube.com/youtubei/v1/next?x", "xmlhttprequest")));
        assert_eq!(r.run(r#"{"adPlacements":[1],"adPlacements":2}"#).unwrap(), r#"{"no_ads":[1],"adPlacements":2}"#);
        assert!(r.run("{}").is_none());
    }

    #[test]
    fn replace_with_groups_commas_and_literal_braces() {
        let r = rule(r#"||a.com/x.js$script,replace=/(;\}\}f[A-Z]).{2\,5}\]/\$1}/"#).unwrap();
        assert_eq!(r.run("a;}}fQxxx]z").unwrap(), "a;}}fQ}z");
        let r = rule(r#"||t.com/g$xhr,replace=/\{"p":(?:(?!"top":false).)+?"top":true\},?//g"#).unwrap();
        assert_eq!(r.run(r#"[{"p":1,"top":true},{"p":2}]"#).unwrap(), r#"[{"p":2}]"#);
    }

    #[test]
    fn html_rules_remove_only_matching_scripts() {
        let mut w = Rewriter::default();
        w.add_list(list("ubo-filters"), "foo.*,bar.com##^script:has-text(adblock)\nbar.com##^script[src*=\"loader.\"]\nbar.com##^meta[http-equiv=\"refresh\"]\nx.bar.com#@#^script:has-text(adblock)");
        let html = r#"<html><script>var adblock=1</script><SCRIPT src="https://loader.x/a.js" a='>'></SCRIPT><meta http-equiv="refresh" content="1"><script>keep()</script>"#;
        assert_eq!(strip_html(html, &w.html_rules("www.bar.com")).unwrap().0, "<html><script>keep()</script>");
        assert_eq!(w.html_rules("a.foo.co.uk").len(), 1);
        assert!(!w.html_rules("x.bar.com").iter().any(|r| r.raw.contains("adblock")));
        assert!(w.html_rules("nobar.com").is_empty());
    }

    #[test]
    fn only_trusted_lists_may_rewrite_a_page() {
        for (id, n) in [("ubo-filters", 1), ("indian", 0), ("easylist", 0)] {
            let mut w = Rewriter::default();
            w.add_list(list(id), "||a.com^$replace=/x/<script src=evil>/");
            assert_eq!(w.counts().0, n, "{id}");
        }
    }

    #[test]
    fn attributes() {
        let t = r#"<script async data-x='1' src = "a?b&amp;c" defer>"#;
        assert_eq!(attr_value(t, "src").unwrap(), "a?b&c");
        assert_eq!(attr_value(t, "data-x").unwrap(), "1");
        assert_eq!(attr_value(t, "defer").unwrap(), "");
        assert!(attr_value(t, "nope").is_none());
    }
}
