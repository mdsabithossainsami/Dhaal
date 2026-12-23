//! Websites that are never named: the ones the user hid, and (unless switched off) adult sites.
//! They are protected and counted like any other; only their names are left out everywhere.

use crate::settings::Settings;
use std::collections::BTreeSet;

#[derive(Default)]
pub struct Hidden { pub sites: BTreeSet<String>, pub adult: bool }

impl Hidden {
    pub fn covers(&self, host: &str) -> bool { !host.is_empty() && (Settings::covers(&self.sites, host) || self.adult && is_adult(host)) }
}

/// Names that do not say what they are, and the ad networks that serve only adult sites.
const SITES: &[&str] = &[
    "xhaccess.com", "xhcdn.com", "xhopen.com", "xhwide.com", "xhofficial.com", "xhtotal.com", "phncdn.com", "phprcdn.com", "rdtcdn.com", "ypncdn.com", "spankbang.com", "sb-cd.com",
    "eporner.com", "tnaflix.com", "beeg.com", "motherless.com", "4tube.com", "drtuber.com", "txxx.com", "hclips.com", "upornia.com", "hqporner.com", "tube8.com", "thumbzilla.com",
    "stripchat.com", "strpst.com", "chaturbate.com", "highwebmedia.com", "bongacams.com", "bongacams.org", "livejasmin.com", "cam4.com", "camsoda.com", "myfreecams.com", "flirt4free.com", "streamate.com", "jerkmate.com",
    "onlyfans.com", "fansly.com", "manyvids.com", "fapello.com", "coomer.su", "kemono.su", "nhentai.net", "e-hentai.org", "exhentai.org", "hanime.tv", "gelbooru.com", "danbooru.donmai.us", "literotica.com", "lushstories.com",
    "adultfriendfinder.com", "ashleymadison.com", "fetlife.com", "brazzers.com", "bangbros.com", "realitykings.com", "naughtyamerica.com", "vixen.com", "erome.com", "imagefap.com", "sxyprn.com", "missav.com", "missav.ws", "javhd.com", "desitales2.com", "antarvasna3.com", "masahub.com",
    "exoclick.com", "exosrv.com", "exdynsrv.com", "trafficjunky.com", "trafficjunky.net", "juicyads.com", "trafficstars.com", "tsyndicate.com", "tsyndicate.net", "adultforce.com", "crakrevenue.com", "ero-advertising.com", "plugrush.com", "trafficfactory.biz", "trafficfactory.com",
];
/// Endings made for such sites.
const ENDINGS: &[&str] = &["xxx", "porn", "sex", "adult", "sexy"];
/// Never part of an ordinary name.
const PARTS: &[&str] = &["porn", "xvideo", "xnxx", "xhamster", "redtube", "hentai", "sexcam", "camsex", "sextube", "sexvideo", "camgirl", "rule34", "livesex", "freesex", "javhd", "xxxvid"];
/// Only as a word of their own: "essex" and "sussex" are ordinary places.
const WORDS: &[&str] = &["sex", "sexy", "xxx", "milf", "bdsm", "nsfw", "nude", "nudes", "erotic", "erotica"];

pub fn is_adult(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    SITES.iter().any(|s| h == *s || h.strip_suffix(s).is_some_and(|p| p.ends_with('.')))
        || h.rsplit('.').next().is_some_and(|t| ENDINGS.contains(&t))
        || PARTS.iter().any(|p| h.contains(p))
        || h.split(['.', '-', '_']).any(|w| WORDS.contains(&w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_adult_sites_and_leaves_ordinary_ones_alone() {
        for h in ["www.pornhub.com", "xhamster19.com", "xhamsterlive.com", "xhaccess.com", "cdn77.xvideos-cdn.com", "a.exoclick.com", "free-sex.example", "some.xxx", "ONLYFANS.com."] { assert!(is_adult(h), "{h}"); }
        for h in ["essex.ac.uk", "visitsussex.org", "middlesex.edu", "youtube.com", "prothomalo.com", "notonlyfans.com.bd", "sexton.com", "google.com", "adultlearning.org", "beeg.example", "popcorn.app", "1.2.3.4"] { assert!(!is_adult(h), "{h}"); }
    }

    #[test]
    fn covers_the_whole_site() {
        let h = Hidden { sites: ["news.example".into()].into(), adult: false };
        assert!(h.covers("news.example") && h.covers("img.news.example"));
        assert!(!h.covers("othernews.example") && !h.covers("pornhub.com") && !h.covers(""));
    }
}
