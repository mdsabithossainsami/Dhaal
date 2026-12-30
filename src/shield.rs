//! The decision maker: one immutable set of loaded filter lists.

use crate::{lists::{self, Category, Kind, ListDef}, rewrite::Rewriter};
use adblock::{cosmetic_filter_cache::UrlSpecificResources, lists::{FilterSet, ParseOptions}, request::{Request, RequestType}, resources::{PermissionMask, Resource}, Engine};
use std::{collections::{HashMap, HashSet}, hash::{BuildHasher, BuildHasherDefault, DefaultHasher}, net::{IpAddr, Ipv4Addr}};

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub category: Category,
    pub rule: String,
    pub list: &'static str,
    /// `data:` URL of a harmless stand-in for the blocked file.
    pub redirect: Option<String>,
    /// Stopped even on the site whose name it carries.
    pub disguised: bool,
}

#[derive(Debug)]
pub enum Decision {
    Allow { rewritten: Option<String> },
    Block(Verdict),
}

pub struct Shield {
    engine: Engine,
    sources: Vec<&'static ListDef>,
    /// Server name -> place in `domain_lists`.
    domains: Domains,
    domain_lists: Vec<&'static ListDef>,
    /// (first, last, place in `domain_lists`), sorted and apart from each other.
    addresses: Vec<(u32, u32, u8)>,
    networks: Vec<(u32, u32, u8)>,
    pub rewriter: Rewriter,
    pub rules: usize,
    /// What `check_host` found out. Going through all filters takes over a millisecond, and some programs ask for the same
    /// server many times a second. New filters come with a new shield, so nothing in here grows old.
    known: parking_lot::Mutex<HashMap<String, Option<Verdict>>>,
}

type Domains = HashMap<u64, u8, BuildHasherDefault<DefaultHasher>>;

/// Sorts, and joins what overlaps, so that a look-up needs only the nearest entry.
fn joined(mut v: Vec<(u32, u32, u8)>) -> Vec<(u32, u32, u8)> {
    v.sort_unstable();
    v.dedup_by(|b, a| if b.0 <= a.1 { a.1 = a.1.max(b.1); true } else { false });
    v
}
fn within(v: &[(u32, u32, u8)], ip: u32) -> Option<u8> { v[..v.partition_point(|r| r.0 <= ip)].last().filter(|r| r.1 >= ip).map(|r| r.2) }

fn hash(s: &str) -> u64 { BuildHasherDefault::<DefaultHasher>::default().hash_one(s) }

/// Stands in for "some app": never first-party to the host being checked.
const APP_SOURCE: &str = "https://app.dhaal.invalid/";

impl Shield {
    pub fn empty() -> Self { Self::build(&[], "", vec![]) }

    pub fn build(texts: &[(&'static ListDef, String)], custom: &str, resources: Vec<Resource>) -> Self {
        // Side by side, because at the start of the PC all traffic waits for this.
        let ((engine, sources, rewriter, page_rules), (domains, domain_lists, addresses, networks, names)) = std::thread::scope(|s| {
            let rules = s.spawn(|| Self::rules_of(texts, custom, resources));
            let names = Self::names_of(texts);
            (rules.join().unwrap_or_else(|e| std::panic::resume_unwind(e)), names)
        });
        let rules = page_rules + names;
        Self { engine, sources, domains, domain_lists, addresses: joined(addresses), networks: joined(networks), rewriter, rules, known: Default::default() }
    }

    /// The lists of servers.
    #[allow(clippy::type_complexity)]
    fn names_of(texts: &[(&'static ListDef, String)]) -> (Domains, Vec<&'static ListDef>, Vec<(u32, u32, u8)>, Vec<(u32, u32, u8)>, usize) {
        let (mut domain_lists, mut domains, mut addresses, mut networks, mut rules) = (vec![], Domains::default(), vec![], vec![], 0);
        for (def, text) in texts.iter().filter(|t| t.0.kind != Kind::Rules) {
            domain_lists.push(*def);
            let me = domain_lists.len() as u8 - 1;
            if matches!(def.kind, Kind::Addresses | Kind::Networks) {
                let into = if def.kind == Kind::Networks { &mut networks } else { &mut addresses };
                let before = into.len();
                into.extend(text.lines().filter_map(lists::network).map(|(a, b)| (a, b, me)));
                rules += into.len() - before;
                continue;
            }
            for d in text.lines().filter_map(lists::server) {
                rules += 1;
                // On two lists, the warning about danger is the one that counts, and then the one that is stopped in more places.
                let at = domains.entry(hash(d)).or_insert(me);
                if def.category == Category::Malware || def.kind == Kind::Disguised && domain_lists[*at as usize].category != Category::Malware { *at = me; }
            }
        }
        (domains, domain_lists, addresses, networks, rules)
    }

    /// The lists of full rules, and the user's own.
    fn rules_of(texts: &[(&'static ListDef, String)], custom: &str, resources: Vec<Resource>) -> (Engine, Vec<&'static ListDef>, Rewriter, usize) {
        // Debug info keeps each rule's text and list, which is what lets the app say what a request was.
        let (mut set, mut sources, mut rewriter, mut rules) = (FilterSet::new(true), vec![], Rewriter::default(), 0);
        for (def, text) in texts.iter().filter(|t| t.0.kind == Kind::Rules) {
            let text = lists::preprocess(text);
            rules += text.lines().filter(|l| !l.starts_with('!') && !l.trim().is_empty()).count();
            rewriter.add_list(def, &text);
            // The engine would take `$replace` for a plain block rule if it ever learned to skip the option.
            let text: String = text.lines().filter(|l| !l.contains("replace=/")).flat_map(|l| [l, "\n"]).collect();
            let permissions = PermissionMask::from_bits(def.trusted as u8);
            set.add_filter_list(text, ParseOptions { permissions, ..Default::default() });
            sources.push(*def);
        }
        if !custom.trim().is_empty() {
            set.add_filter_list(custom.into(), ParseOptions { permissions: PermissionMask::from_bits(1), ..Default::default() });
        }
        // Rules must stay unfused, otherwise a match cannot be traced back to its list.
        let mut engine = Engine::new_with_filter_set_no_optimize(set);
        engine.use_resources(resources);
        (engine, sources, rewriter, rules)
    }

    pub fn request(url: &str, source: &str, kind: &str, method: &str) -> Option<Request> {
        Request::new(url, source, kind, method).or_else(|_| Request::new(url, "", kind, method)).ok()
    }

    pub fn check(&self, req: &Request) -> Decision {
        // Danger first: another rule about the same server must not hide it. Dangerous servers are stopped as whole pages too.
        if let Some(v) = self.dangerous(&req.hostname) {
            if self.engine.check_network_request_subset(req, true, true).exception.is_none() { return Decision::Block(v); }
        }
        let r = self.engine.check_network_request(req);
        if !r.should_block() {
            // Second line of defence: known ad and tracker servers, unless a list makes an exception for this very request.
            if r.exception.is_none() {
                let v = self.listed_domain(&req.hostname).filter(|v| v.category != Category::Malware && (req.is_third_party || v.disguised) && !matches!(req.request_type, RequestType::Document));
                if let Some(v) = v {
                    if self.engine.check_network_request_subset(req, true, true).exception.is_none() { return Decision::Block(v); }
                }
            }
            return Decision::Allow { rewritten: r.rewritten_url };
        }
        let info = r.filter.unwrap_or_default();
        let list = info.source_location.and_then(|l| self.sources.get(l.source_index as usize).copied());
        Decision::Block(Verdict {
            category: list.map_or(Category::Ad, |l| l.category),
            rule: info.raw_line.unwrap_or_default(),
            list: list.map_or("My rules", |l| l.name),
            redirect: r.redirect,
            disguised: false,
        })
    }

    /// For traffic Dhaal does not open: only the server's name is known.
    pub fn check_host(&self, host: &str) -> Option<Verdict> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(v) = self.known.lock().get(&host) { return v.clone(); }
        let found = self.look_up(&host);
        let mut known = self.known.lock();
        if known.len() >= 4000 { known.clear(); }
        known.insert(host, found.clone());
        found
    }

    fn look_up(&self, host: &str) -> Option<Verdict> {
        if let Some(v) = self.dangerous(host) { return Some(v); }
        let url = format!("https://{host}/");
        let by_rule = ["script", "xmlhttprequest", "image"].iter().find_map(|t| {
            match self.check(&Self::request(&url, APP_SOURCE, t, "GET")?) { Decision::Block(v) => Some(v), _ => None }
        });
        by_rule.or_else(|| self.listed_domain(host))
    }

    /// Is this server known for malware, phishing or fraud?
    fn dangerous(&self, host: &str) -> Option<Verdict> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            let list = within(&self.addresses, ip.into()).or_else(|| within(&self.networks, ip.into())).map(|i| self.domain_lists[i as usize]);
            if let Some(l) = list { return Some(Verdict { category: l.category, rule: host.into(), list: l.name, redirect: None, disguised: false }); }
        }
        self.listed_domain(host).filter(|v| v.category == Category::Malware)
    }

    /// The list that says this address belongs to criminals.
    pub fn bad_network(&self, ip: IpAddr) -> Option<&'static str> {
        let ip = crate::net::old_kind(ip)?;
        within(&self.networks, ip.into()).map(|i| self.domain_lists[i as usize].name)
    }

    fn listed_domain(&self, host: &str) -> Option<Verdict> {
        let mut rest = host;
        loop {
            if let Some(l) = self.domains.get(&hash(rest)).map(|i| self.domain_lists[*i as usize]) {
                let category = if l.category == Category::Tracker { guess_category(host) } else { l.category };
                return Some(Verdict { category, rule: format!("||{rest}^"), list: l.name, redirect: None, disguised: l.kind == Kind::Disguised });
            }
            match rest.split_once('.') { Some((_, r)) if r.contains('.') => rest = r, _ => return None }
        }
    }

    pub fn page(&self, url: &str) -> UrlSpecificResources { self.engine.url_cosmetic_resources(url) }

    pub fn generic_selectors(&self, classes: &[String], ids: &[String], except: &HashSet<String>) -> Vec<String> {
        self.engine.hidden_class_id_selectors(classes, ids, except)
    }

    pub fn csp(&self, req: &Request) -> Option<String> { self.engine.get_csp_directives(req) }
}

/// The domain list does not say what a host does; its name usually does.
fn guess_category(host: &str) -> Category {
    let ad = host.split(['.', '-', '_']).any(|p| matches!(p, "ad" | "ads" | "adserver" | "adservice" | "adx" | "banner" | "doubleclick" | "googlesyndication" | "adsystem" | "admob" | "applovin" | "unityads" | "taboola" | "outbrain" | "criteo"));
    if ad { Category::Ad } else { Category::Tracker }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample() -> Shield {
        let l = |id| lists::by_id(id).unwrap();
        Shield::build(&[
            (l("easylist"), "||adnet.example^$third-party\n/banner-ad.\n##.ad-box\nnews.example##.sponsor\nnews.example##.post:has-text(Sponsored)\n@@||good.example^$script".into()),
            (l("easyprivacy"), "||track.example^\n||news.example/collect?".into()),
            (l("adguard-url"), "$removeparam=utm_source".into()),
            (l("hagezi"), "||telemetry.vendor.example^\n||own.other.example^\n||evil.example^\n".into()),
            (l("threats"), "||evil.example^\n||adnet.example^\n".into()),
            (l("disguised"), "||metrics.shop.example^\n||telemetry.vendor.example^\n||evil.example^\n".into()),
            (l("threat-ips"), "5.6.7.8\n".into()),
            (l("drop"), "9.9.0.0/16 ; SBL1\n9.9.4.0/24 ; SBL2\n".into()),
        ], "", vec![])
    }
    fn check(s: &Shield, u: &str, src: &str, t: &str) -> Decision { s.check(&Shield::request(u, src, t, "GET").unwrap()) }

    #[test]
    fn tells_trackers_from_ads() {
        let s = sample();
        let Decision::Block(v) = check(&s, "https://track.example/p.gif", "https://news.example/", "image") else { panic!() };
        assert_eq!((v.category, v.list, v.rule.as_str()), (Category::Tracker, "EasyPrivacy", "||track.example^"));
        let Decision::Block(v) = check(&s, "https://news.example/banner-ad.js", "https://news.example/", "script") else { panic!() };
        assert_eq!(v.category, Category::Ad);
        assert!(matches!(check(&s, "https://news.example/app.js", "https://news.example/", "script"), Decision::Allow { rewritten: None }));
    }

    #[test]
    fn danger_comes_before_everything_else() {
        let s = sample();
        // On an ad list too, but what counts is that it is dangerous: the page itself is stopped.
        let Decision::Block(v) = check(&s, "https://x.adnet.example/", "https://x.adnet.example/", "document") else { panic!() };
        assert_eq!(v.category, Category::Malware);
        assert_eq!(s.check_host("x.adnet.example").unwrap().category, Category::Malware);
        for (ip, list) in [("5.6.7.8", Some("HaGeZi Threat addresses")), ("9.9.4.7", Some("Spamhaus DROP (criminal networks)")), ("9.9.255.255", Some("Spamhaus DROP (criminal networks)")), ("9.10.0.0", None), ("5.6.7.9", None)] {
            assert_eq!(s.check_host(ip).map(|v| v.list), list, "{ip}");
        }
        // A name that leads to a single listed address may share it with others; a criminal network is always one.
        assert!(s.bad_network("5.6.7.8".parse().unwrap()).is_none() && s.bad_network("9.9.1.1".parse().unwrap()).is_some() && s.bad_network("::ffff:9.9.1.1".parse().unwrap()).is_some());
    }

    #[test]
    fn strips_tracking_parameters() {
        let Decision::Allow { rewritten: Some(u) } = check(&sample(), "https://news.example/a?utm_source=x&id=4", "https://news.example/", "document") else { panic!() };
        assert_eq!(u, "https://news.example/a?id=4");
    }

    #[test]
    fn hosts_without_opening_traffic() {
        let s = sample();
        assert_eq!(s.check_host("eu.telemetry.vendor.example").unwrap().rule, "||telemetry.vendor.example^");
        assert_eq!(s.check_host("track.example").unwrap().list, "EasyPrivacy");
        assert!(matches!(check(&s, "https://telemetry.vendor.example/x", "https://news.example/", "script"), Decision::Block(_)));
        // On the company's own site it is first-party and works.
        assert!(matches!(check(&s, "https://own.other.example/x", "https://www.other.example/", "script"), Decision::Allow { .. }));
        // Unless the name is known to be a stranger's mask. Its danger, if there is any, still comes first.
        for h in ["metrics.shop.example", "telemetry.vendor.example"] { assert!(matches!(check(&s, &format!("https://{h}/x"), &format!("https://www.{}/", h.split_once('.').unwrap().1), "script"), Decision::Block(v) if v.category == Category::Tracker), "{h}"); }
        assert!(s.check_host("vendor.example").is_none());
        // A dangerous site is stopped even when it is opened directly.
        let Decision::Block(v) = check(&s, "https://evil.example/", "https://evil.example/", "document") else { panic!() };
        assert_eq!((v.category, v.list), (Category::Malware, "HaGeZi Threat Intelligence"));
        assert!(matches!(check(&s, "https://telemetry.vendor.example/", "https://telemetry.vendor.example/", "document"), Decision::Allow { .. }));
        assert!(s.check_host("news.example").is_none());
        // The second answer comes from memory and is the same; so is the one for another way to write the name.
        for h in ["track.example", "TRACK.example.", "news.example"] { assert_eq!(s.check_host(h), s.look_up(&h.trim_end_matches('.').to_ascii_lowercase()), "{h}"); }
        for i in 0..5000 { s.check_host(&format!("n{i}.example")); }
        assert!(s.known.lock().len() <= 4000 && s.check_host("track.example").is_some());
    }

    /// With the real lists, from the folder in `DHAAL_LISTS`: what a computer needs every day must stay reachable.
    #[test]
    #[ignore]
    fn important_servers_stay_open() {
        let dir = std::path::PathBuf::from(std::env::var("DHAAL_LISTS").unwrap());
        let texts: Vec<_> = lists::LISTS.iter().filter_map(|l| Some((l, match l.own() { Some(t) => t.into(), None => std::fs::read_to_string(dir.join(format!("{}.txt", l.id))).ok()? }))).collect();
        assert!(texts.len() >= 25, "only {} lists in {dir:?}", texts.len());
        let s = Shield::build(&texts, "", vec![]);
        println!("{} lists, {} rules", texts.len(), s.rules);
        let stopped: Vec<_> = include_str!("important.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(|h| s.check_host(h).map(|v| format!("{h}: {} ({})", v.rule, v.list))).collect();
        assert!(stopped.is_empty(), "{stopped:#?}");
    }

    #[test]
    fn microsofts_own_counters() {
        let l = lists::by_id("microsoft").unwrap();
        let s = Shield::build(&[(l, l.own().unwrap().into())], "", vec![]);
        assert_eq!(s.rules, 5);
        // On MSN's own pages too, and for programs whose traffic stays sealed.
        assert!(matches!(check(&s, "https://c.msn.com/c.gif", "https://www.msn.com/", "image"), Decision::Block(v) if v.category == Category::Tracker));
        for h in ["pipe.skype.com", "fd.api.iris.microsoft.com", "ris.api.iris.microsoft.com", "otf.msn.com"] { assert!(s.check_host(h).is_some(), "{h}"); }
        for h in ["www.msn.com", "api.msn.com", "login.live.com", "www.skype.com", "update.microsoft.com", "settings-win.data.microsoft.com"] { assert!(s.check_host(h).is_none(), "{h}"); }
    }

    #[test]
    fn page_rules() {
        let s = sample();
        let p = s.page("https://news.example/x");
        assert!(p.hide_selectors.contains(".sponsor"));
        assert_eq!(p.procedural_actions.len(), 1);
        assert_eq!(s.generic_selectors(&["ad-box".into()], &[], &p.exceptions), vec![".ad-box"]);
    }
}
