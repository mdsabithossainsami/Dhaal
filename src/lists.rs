//! The filter lists Dhaal uses, and the `!#if` preprocessor adblock-rust does not have.

use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Ad,
    Tracker,
    Malware,
    Annoyance,
}

impl Category {
    pub fn named(s: &str) -> Option<Self> { [Self::Ad, Self::Tracker, Self::Malware, Self::Annoyance].into_iter().find(|c| c.as_str() == s) }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ad => "ad",
            Self::Tracker => "tracker",
            Self::Malware => "malware",
            Self::Annoyance => "annoyance",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Full rule syntax, used on pages Dhaal can read.
    Rules,
    /// `||domain^` only. All there is for sealed traffic, and a second check for third-party requests in pages.
    Domains,
    /// Addresses of dangerous servers. They count when a server is called by its bare address, as malware likes to do.
    Addresses,
    /// Trackers that hide behind a name of the very site they watch (`metrics.shop.example`). Stopped there too, where they
    /// do not look like strangers.
    Disguised,
    /// Whole networks run by criminals. Every connection is checked against them.
    Networks,
}

pub struct ListDef {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub category: Category,
    pub kind: Kind,
    /// May use uBlock's `trusted-*` scriptlets and rewrite pages with `$replace`.
    pub trusted: bool,
    pub default_on: bool,
    /// The shield does not work properly without it, so it cannot be switched off.
    pub core: bool,
}

impl ListDef {
    /// The text of a list that is part of Dhaal and is never downloaded.
    pub fn own(&self) -> Option<&'static str> { (self.id == "microsoft").then_some(MICROSOFT) }
}

const fn rules(id: &'static str, name: &'static str, url: &'static str, category: Category, trusted: bool, default_on: bool, core: bool) -> ListDef {
    ListDef { id, name, url, category, kind: Kind::Rules, trusted, default_on, core }
}

const fn domains(id: &'static str, name: &'static str, url: &'static str, category: Category) -> ListDef {
    ListDef { id, name, url, category, kind: Kind::Domains, trusted: false, default_on: true, core: false }
}

/// Addresses instead of names.
const fn addresses(id: &'static str, name: &'static str, url: &'static str, kind: Kind) -> ListDef {
    ListDef { id, name, url, category: Category::Malware, kind, trusted: false, default_on: true, core: false }
}

/// Dhaal's own short list: servers of Microsoft that only count and advertise, and that the other lists leave out.
/// The last two bring the "suggestions" of Windows, and with them the changing pictures of the lock screen.
const MICROSOFT: &str = "||c.msn.com^\n||otf.msn.com^\n||pipe.skype.com^\n||fd.api.iris.microsoft.com^\n||ris.api.iris.microsoft.com^\n";

pub const LISTS: &[ListDef] = &[
    // Full rules, so that MSN's own pages do not get past them either.
    rules("microsoft", "Dhaal: more Microsoft trackers", "", Category::Tracker, false, true, false),
    rules("easylist", "EasyList", "https://easylist.to/easylist/easylist.txt", Category::Ad, false, true, true),
    rules("ubo-filters", "uBlock filters – Ads", "https://ublockorigin.github.io/uAssets/filters/filters.min.txt", Category::Ad, true, true, true),
    rules("ubo-quick", "uBlock filters – Quick fixes", "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt", Category::Ad, true, true, true),
    rules("ubo-unbreak", "uBlock filters – Unbreak", "https://ublockorigin.github.io/uAssets/filters/unbreak.txt", Category::Ad, true, true, true),
    rules("mobile", "AdGuard Mobile & app ads", "https://filters.adtidy.org/extension/ublock/filters/11.txt", Category::Ad, false, true, false),
    rules("adguard-base", "AdGuard Base", "https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt", Category::Ad, false, false, false),
    rules("brave", "Brave specific", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-specific.txt", Category::Ad, true, true, false),
    rules("easyprivacy", "EasyPrivacy", "https://easylist.to/easylist/easyprivacy.txt", Category::Tracker, false, true, true),
    rules("ubo-privacy", "uBlock filters – Privacy", "https://ublockorigin.github.io/uAssets/filters/privacy.txt", Category::Tracker, true, true, true),
    rules("adguard-url", "AdGuard URL Tracking", "https://filters.adtidy.org/extension/ublock/filters/17.txt", Category::Tracker, false, true, false),
    rules("ubo-badware", "uBlock filters – Badware", "https://ublockorigin.github.io/uAssets/filters/badware.txt", Category::Malware, true, true, true),
    rules("ubo-resource", "uBlock filters – Resource abuse", "https://ublockorigin.github.io/uAssets/filters/resource-abuse.txt", Category::Malware, true, true, false),
    rules("urlhaus", "URLhaus malicious sites", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt", Category::Malware, false, true, false),
    rules("indian", "IndianList (Bangla + India)", "https://easylist-downloads.adblockplus.org/indianlist.txt", Category::Ad, false, true, false),
    rules("cookies", "Cookie notices", "https://secure.fanboy.co.nz/fanboy-cookiemonster_ubo.txt", Category::Annoyance, false, true, false),
    rules("ubo-cookies", "uBlock filters – Cookie notices", "https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt", Category::Annoyance, true, true, false),
    rules("ubo-annoy", "uBlock filters – Annoyances", "https://ublockorigin.github.io/uAssets/filters/annoyances-others.txt", Category::Annoyance, true, false, false),
    rules("nocoin", "NoCoin (crypto miners)", "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/nocoin.txt", Category::Malware, false, true, false),
    rules("popups", "AdGuard Popups", "https://filters.adtidy.org/extension/ublock/filters/19.txt", Category::Annoyance, false, false, false),
    rules("social", "Fanboy Social buttons", "https://secure.fanboy.co.nz/fanboy-social_ubo.txt", Category::Annoyance, false, false, false),
    domains("lowe", "Peter Lowe's ad servers", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext", Category::Ad),
    ListDef { id: "disguised", name: "AdGuard Disguised trackers", url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers.txt", category: Category::Tracker, kind: Kind::Disguised, trusted: false, default_on: true, core: false },
    domains("popupads", "HaGeZi Pop-up ads", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt", Category::Ad),
    domains("office", "HaGeZi Windows & Office trackers", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.winoffice.txt", Category::Tracker),
    domains("threats", "HaGeZi Threat Intelligence", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt", Category::Malware),
    // Three times the names, and three times the download and memory. For those who want it.
    ListDef { default_on: false, ..domains("threats-full", "HaGeZi Threat Intelligence, the whole list", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt", Category::Malware) },
    domains("fake", "HaGeZi Fake shops & traps", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/fake.txt", Category::Malware),
    addresses("threat-ips", "HaGeZi Threat addresses", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/tif.txt", Kind::Addresses),
    addresses("drop", "Spamhaus DROP (criminal networks)", "https://www.spamhaus.org/drop/drop.txt", Kind::Networks),
    domains("phishing", "Phishing sites", "https://malware-filter.gitlab.io/malware-filter/phishing-filter-agh.txt", Category::Malware),
    domains("certpl", "CERT Polska warnings", "https://hole.cert.pl/domains/v2/domains_adblock.txt", Category::Malware),
    domains("scam", "Scam sites", "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/adguard.txt", Category::Malware),
    ListDef { id: "hagezi", name: "HaGeZi Pro", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", category: Category::Tracker, kind: Kind::Domains, trusted: false, default_on: true, core: false },
];

pub fn by_id(id: &str) -> Option<&'static ListDef> {
    LISTS.iter().find(|l| l.id == id)
}

/// What Dhaal can do, in the words of the lists' `!#if` conditions. Being a proxy it can rewrite
/// responses, so it takes the stronger `cap_html_filtering` branch that only Firefox has.
fn token(name: &str) -> bool {
    matches!(name, "ext_ublock" | "env_chromium" | "cap_html_filtering" | "cap_user_stylesheet" | "true")
}

fn eval(cond: &str) -> bool {
    cond.split("||").any(|any| {
        any.split("&&").all(|t| {
            let t = t.trim().trim_matches(['(', ')']).trim();
            match t.strip_prefix('!') {
                Some(n) => !token(n.trim().trim_matches(['(', ')'])),
                None => token(t),
            }
        })
    })
}

/// Keeps the lines whose `!#if` conditions hold.
pub fn preprocess(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut stack: Vec<bool> = vec![];
    for line in text.lines() {
        let t = line.trim();
        if let Some(cond) = t.strip_prefix("!#if ") {
            stack.push(eval(cond));
        } else if t.starts_with("!#else") {
            if let Some(last) = stack.last_mut() { *last = !*last; }
        } else if t.starts_with("!#endif") {
            stack.pop();
        } else if stack.iter().all(|b| *b) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The server that a line such as `||ads.example^` or `||scam.example^$all` names. Anything more special is not for whole servers.
pub fn server(line: &str) -> Option<&str> { line.trim().strip_prefix("||")?.trim_end_matches("$all").strip_suffix('^') }

/// First and last address of a line such as `1.2.3.0/24 ; note` or `1.2.3.4`.
pub fn network(line: &str) -> Option<(u32, u32)> {
    let what = line.split([';', '#', ' ', '\t']).next()?;
    let (ip, bits) = match what.split_once('/') { Some((ip, b)) => (ip, b.parse::<u32>().ok().filter(|b| (8..=32).contains(b))?), None => (what, 32) };
    let ip = u32::from(ip.parse::<std::net::Ipv4Addr>().ok()?);
    let rest = u32::MAX.checked_shr(bits).unwrap_or(0);
    Some((ip & !rest, ip | rest))
}

/// Rejects error pages and truncated downloads before they replace a working list.
pub fn looks_valid(kind: Kind, text: &str) -> bool {
    if matches!(kind, Kind::Addresses | Kind::Networks) { return text.lines().filter(|l| network(l).is_some()).count() >= 100; }
    let head = text.trim_start().get(..200.min(text.trim_start().len())).unwrap_or("").to_ascii_lowercase();
    !head.starts_with("<!doctype") && !head.starts_with("<html")
        && text.lines().filter(|l| l.contains("##") || l.contains("||") || l.contains("#@#")).count() >= 10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions() {
        let t = "a\n!#if env_firefox\nb\n!#else\nc\n!#endif\n!#if cap_html_filtering && !env_mobile\nd\n!#if ext_ubol\ne\n!#endif\nf\n!#endif\ng";
        assert_eq!(preprocess(t), "a\nc\nd\nf\ng\n");
        assert!(eval("env_mobile || env_chromium"));
        assert!(!eval("!cap_html_filtering"));
    }

    #[test]
    fn reads_server_names() {
        assert_eq!((server(" ||a.example^ "), server("||b.example^$all")), (Some("a.example"), Some("b.example")));
        for other in ["||c.example^$script", "@@||d.example^", "! note", "e.example", "||f.example/x"] { assert_eq!(server(other), None, "{other}"); }
    }

    #[test]
    fn rejects_error_pages() {
        assert!(!looks_valid(Kind::Rules, "<!DOCTYPE html><html>||a^ ||b^</html>"));
        assert!(looks_valid(Kind::Rules, &"||ads.example^\n".repeat(12)));
        assert!(looks_valid(Kind::Networks, &"1.2.3.0/24 ; SBL1\n".repeat(100)) && !looks_valid(Kind::Addresses, &"||ads.example^\n".repeat(200)));
    }

    #[test]
    fn reads_addresses() {
        let ip = |s: &str| u32::from(s.parse::<std::net::Ipv4Addr>().unwrap());
        assert_eq!(network("1.2.3.77/24 ; SBL1"), Some((ip("1.2.3.0"), ip("1.2.3.255"))));
        assert_eq!(network("1.2.3.4"), Some((ip("1.2.3.4"), ip("1.2.3.4"))));
        // Never a large part of the internet, whatever a list says.
        for bad in ["0.0.0.0/0", "1.0.0.0/7", "; note", "", "1.2.3", "::1", "1.2.3.4/40"] { assert_eq!(network(bad), None, "{bad}"); }
    }
}
