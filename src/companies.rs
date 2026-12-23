//! Who runs a tracker's server.
const OWNERS: &[(&str, &[&str])] = &[
    ("Google", &["google.com", "googleapis.com", "google-analytics.com", "googletagmanager.com", "googletagservices.com", "googlesyndication.com", "googleadservices.com", "doubleclick.net", "admob.com", "crashlytics.com", "app-measurement.com", "2mdn.net", "gvt1.com", "gvt2.com", "youtube.com", "ytimg.com", "googlevideo.com", "gstatic.com", "firebaseio.com", "adtrafficquality.google", "google"]),
    ("Meta (Facebook)", &["facebook.com", "facebook.net", "fbcdn.net", "instagram.com", "atdmt.com", "whatsapp.net"]),
    ("Microsoft", &["microsoft.com", "bing.com", "clarity.ms", "msn.com", "live.com", "visualstudio.com", "applicationinsights.io", "azure.com", "msftncsi.com", "windows.com", "adnxs.com", "xandr.com", "office.com", "office.net", "skype.com", "linkedin.com", "licdn.com", "github.com"]),
    ("Amazon", &["amazon-adsystem.com", "amazon.com", "assoc-amazon.com", "adsystem.amazon.com", "amazonaws.com", "media-amazon.com", "twitch.tv"]),
    ("Adobe", &["omtrdc.net", "demdex.net", "everesttech.net", "adobe.com", "adobedtm.com", "2o7.net", "typekit.net"]),
    ("TikTok (ByteDance)", &["tiktok.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com", "pangle.io", "bytedance.com", "ttwstatic.com"]),
    ("X (Twitter)", &["twitter.com", "ads-twitter.com", "t.co", "x.com", "twimg.com"]),
    ("Yandex", &["yandex.ru", "yandex.net", "yandex.com", "yastatic.net", "mc.yandex.ru"]),
    ("Criteo", &["criteo.com", "criteo.net"]), ("Taboola", &["taboola.com", "taboolasyndication.com"]), ("Outbrain", &["outbrain.com", "zemanta.com"]),
    ("Hotjar", &["hotjar.com", "hotjar.io"]), ("Segment (Twilio)", &["segment.com", "segment.io"]), ("Mixpanel", &["mixpanel.com", "mxpnl.com"]),
    ("Amplitude", &["amplitude.com"]), ("Sentry", &["sentry.io", "sentry-cdn.com"]), ("New Relic", &["nr-data.net", "newrelic.com"]),
    ("Datadog", &["datadoghq.com", "datadoghq.eu", "datadoghq-browser-agent.com"]), ("Comscore", &["scorecardresearch.com", "comscore.com"]),
    ("Quantcast", &["quantserve.com", "quantcount.com", "quantcast.com"]), ("Oracle", &["bluekai.com", "addthis.com", "moatads.com", "eloqua.com"]),
    ("Pubmatic", &["pubmatic.com"]), ("Magnite", &["rubiconproject.com", "telaria.com", "spotxchange.com"]), ("OpenX", &["openx.net", "openx.com"]),
    ("Index Exchange", &["casalemedia.com", "indexww.com"]), ("The Trade Desk", &["adsrvr.org"]), ("AppsFlyer", &["appsflyer.com", "appsflyersdk.com", "onelink.me"]),
    ("Adjust", &["adjust.com", "adjust.io", "adjust.world"]), ("Branch", &["branch.io", "app.link"]), ("Unity Ads", &["unityads.unity3d.com", "unity3d.com", "unity.com"]),
    ("AppLovin", &["applovin.com", "applvn.com"]), ("ironSource", &["ironsrc.com", "supersonicads.com", "is.com"]), ("Chartbeat", &["chartbeat.com", "chartbeat.net"]),
    ("Cloudflare", &["cloudflareinsights.com"]), ("Snap", &["snapchat.com", "sc-static.net"]), ("Pinterest", &["pinterest.com", "pinimg.com"]), ("Reddit", &["redditstatic.com", "reddit.com", "redditmedia.com"]),
    ("Spotify", &["spotify.com", "scdn.co"]), ("Apple", &["apple.com", "mzstatic.com"]), ("Samsung", &["samsungads.com", "samsungcloudsolution.com", "samsung.com"]),
    ("Discord", &["discord.com", "discordapp.com"]), ("NVIDIA", &["nvidia.com", "gfe.nvidia.com"]), ("Intercom", &["intercom.io", "intercomcdn.com"]), ("HubSpot", &["hubspot.com", "hs-analytics.net", "hsforms.com", "hs-scripts.com"]),
    ("PropellerAds", &["propellerads.com", "propu.sh", "onclickads.net"]), ("Adsterra", &["adsterra.com", "highperformanceformat.com", "effectivegatecpm.com"]), ("OneSignal", &["onesignal.com"]),
    ("Alibaba (Daraz)", &["mmstat.com", "alibaba.com", "aliyun.com", "alicdn.com", "daraz.com", "daraz.com.bd", "lazada.com", "aliexpress.com"]), ("Mouseflow", &["mouseflow.com"]), ("Statsig", &["statsig.com", "statsigapi.net"]), ("PushEngage", &["pushengage.com"]),
    ("Xiaomi", &["xiaomi.com", "miui.com", "xiaomi.net"]), ("Huawei", &["hicloud.com", "huawei.com"]), ("Lucky Orange", &["luckyorange.com", "luckyorange.net"]), ("Brave", &["brave.com"]),
    ("Statcounter", &["statcounter.com"]), ("Optimizely", &["optimizely.com"]), ("FullStory", &["fullstory.com"]), ("LiveRamp", &["rlcdn.com", "liveramp.com"]), ("Lotame", &["crwdcntrl.net"]), ("Teads", &["teads.tv"]), ("Smart AdServer", &["smartadserver.com", "equativ.com"]),
];

pub fn owner(host: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &str)> = None;
    for (name, domains) in OWNERS {
        for d in *domains {
            if (host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.'))) && best.is_none_or(|b| d.len() > b.0) { best = Some((d.len(), name)); }
        }
    }
    best.map(|b| b.1)
}

#[test]
fn owners() {
    assert_eq!(owner("stats.g.doubleclick.net"), Some("Google"));
    assert_eq!(owner("ib.adnxs.com"), Some("Microsoft"));
    assert_eq!(owner("notgoogle.com"), None);
}
