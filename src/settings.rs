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
    /// `app|host` pairs that refused the local certificate, so they stay sealed.
    pub refused: BTreeSet<String>,
    pub custom_rules: String,
    pub port: u16,
    pub theme: String,
    /// Fetch and install new versions of Dhaal by itself.
    pub auto_update: bool,
    /// Keep the names of websites that had ads or trackers, for the history and the summary.
    pub sites_history: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true, https: false, deep_all: false, gpc: true, autostart: false, lang: "en".into(), onboarded: false,
            lists: Default::default(), sites_off: Default::default(), sealed: Default::default(), apps: Default::default(),
            refused: Default::default(), custom_rules: String::new(), port: 47_821, theme: "aurora".into(), auto_update: true, sites_history: true,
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
        let tmp = dir.join("settings.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(tmp, Self::file(dir))?;
        Ok(())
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
