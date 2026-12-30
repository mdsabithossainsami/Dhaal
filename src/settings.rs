use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, path::{Path, PathBuf}};

/// How closely one program is filtered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppMode {
    /// Open its pages and filter inside them.
    Deep,
    /// Block by server name only; its traffic stays sealed.
    Light,
    /// Leave it alone.
    Off,
}

/// How the blocks of one program are counted when it tries the same server again and again. What is blocked stays the same.
/// A program without an entry has every try counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Counting {
    /// Tries at the same server count once in this many seconds.
    Once(u32),
    /// Of so many tries at the same server, one counts.
    OneIn(u32),
    /// Kept for the program's own page only, in no total and no list.
    Quiet,
}

impl Counting {
    /// Keeps numbers that somebody typed within reason.
    pub fn sane(self) -> Self {
        match self { Self::Once(s) => Self::Once(s.clamp(1, 86_400)), Self::OneIn(n) => Self::OneIn(n.clamp(2, 1_000_000)), Self::Quiet => Self::Quiet }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    /// Filter inside HTTPS pages. Needs the local certificate.
    pub https: bool,
    /// Open every program's traffic, not only browsers'.
    pub deep_all: bool,
    pub gpc: bool,
    pub autostart: bool,
    pub lang: String,
    pub onboarded: bool,
    pub lists: BTreeMap<String, bool>,
    /// Sites where the shield is down.
    pub sites_off: BTreeSet<String>,
    /// Sites the user never wants opened, on top of the built-in ones.
    pub sealed: BTreeSet<String>,
    pub apps: BTreeMap<String, AppMode>,
    pub counting: BTreeMap<String, Counting>,
    /// The wheel in the window also turns for programs that keep asking the same server. Off, those are only counted.
    pub wheel_repeats: bool,
    /// `app|host` pairs that refused the local certificate, so they stay sealed.
    pub refused: BTreeSet<String>,
    pub custom_rules: String,
    pub port: u16,
    pub theme: String,
    /// Fetch and install new versions of Dhaal by itself.
    pub auto_update: bool,
    /// Keep the names of websites that had ads or trackers, for the history and the summary.
    pub sites_history: bool,
    /// Sites that are never named, in the lists or on disk.
    pub hidden: BTreeSet<String>,
    /// The same for every adult site Dhaal knows.
    pub hide_adult: bool,
    /// Servers whose own certificate says that they belong to a bank. Never opened again.
    pub banks: BTreeSet<String>,
}

/// Replaces a file as a whole: after a power cut there is either the old one or the new one, never half of one.
pub fn write_safely(file: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let tmp = file.with_extension("tmp");
    let mut how = std::fs::OpenOptions::new();
    how.write(true).create(true).truncate(true);
    // Keys, settings and history are nobody else's business.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    let mut f = how.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    Ok(std::fs::rename(tmp, file)?)
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true, https: false, deep_all: false, gpc: true, autostart: false, lang: "en".into(), onboarded: false,
            lists: Default::default(), sites_off: Default::default(), sealed: Default::default(), apps: Default::default(), counting: Default::default(), wheel_repeats: true,
            refused: Default::default(), custom_rules: String::new(), port: 47_821, theme: "aurora".into(), auto_update: true, sites_history: true,
            hidden: Default::default(), hide_adult: true, banks: Default::default(),
        }
    }
}

impl Settings {
    fn file(dir: &Path) -> PathBuf { dir.join("settings.json") }

    pub fn load(dir: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(Self::file(dir)) else { return Self::default() };
        serde_json::from_str(&text).unwrap_or_else(|_| {
            // Keep the unreadable file for a look instead of silently losing the user's choices.
            let _ = std::fs::rename(Self::file(dir), dir.join("settings.broken.json"));
            Self::default()
        })
    }

    pub fn save(&self, dir: &Path) -> anyhow::Result<()> {
        write_safely(&Self::file(dir), serde_json::to_string_pretty(self)?.as_bytes())
    }

    pub fn list_on(&self, l: &crate::lists::ListDef) -> bool { l.core || *self.lists.get(l.id).unwrap_or(&l.default_on) }

    /// `host` or a parent of it is in the set.
    pub fn covers(set: &BTreeSet<String>, host: &str) -> bool {
        let mut rest = host;
        loop {
            if set.contains(rest) { return true; }
            match rest.split_once('.') { Some((_, r)) => rest = r, None => return false }
        }
    }
}
