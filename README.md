<p align="center">
  <img src="images/banner.svg" alt="Dhaal: no ads and no trackers on your whole PC" width="100%">
</p>

<h3 align="center">No ads. No trackers. On your whole PC.</h3>

<p align="center">
  <b>Windows 10 / 11</b> &nbsp;·&nbsp; free &nbsp;·&nbsp; no account &nbsp;·&nbsp; runs entirely on your PC
</p>

<p align="center">
  <a href="../../releases/latest/download/Dhaal-Setup.exe"><img src="https://img.shields.io/badge/Download%20for%20Windows-0F6B4A?style=for-the-badge" alt="Download for Windows" height="42"></a>
</p>

<p align="center">
  <a href="#-install-in-one-minute">How to install</a>
  &nbsp;·&nbsp; <a href="#-a-look-inside">Pictures</a>
  &nbsp;·&nbsp; <a href="#-is-it-safe">Is it safe?</a>
  &nbsp;·&nbsp; <a href="PRIVACY.md">Privacy</a>
  &nbsp;·&nbsp; <a href="CHANGELOG.md">What changed</a>
</p>

<p align="center">
  <a href="../../releases/latest"><img src="https://img.shields.io/github/v/release/mdsabithossainsami/Dhaal?label=Version&color=2EA44F" alt="Newest version"></a>
  <img src="https://img.shields.io/badge/Made%20with-Rust-B7410E?logo=rust&logoColor=white" alt="Made with Rust">
  <img src="https://img.shields.io/badge/Window-Tauri-24C8DB?logo=tauri&logoColor=white" alt="Window made with Tauri">
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/Licence-PolyForm%20Noncommercial-2EA44F" alt="Licence: PolyForm Noncommercial"></a>
</p>

---

**Dhaal** (ঢাল, Bangla for *shield*) is one small app that blocks ads and trackers in **every browser and app** on your PC, YouTube included. Install it once and forget about it.

<p align="center">
  <img src="images/hero.jpg" alt="Dhaal: the overview with the turning flower, and the history of every day in a light theme" width="100%">
</p>
<p align="center"><sub>Real pictures of the app, filled with example data.</sub></p>

## 💭 Why I made this

I made Dhaal just for myself. The Brave browser has a shield that blocks everything, and I wanted that shield for my **whole PC**: not one extension per browser, but one app, and no ads anywhere.

It worked. So I thought: why keep it to myself? Now it is for everyone, free.

> 🤖 **Yes, I made it with AI.** The idea, the choices and the testing are mine; the code was written with the help of AI, on top of good open-source projects. All of them are named, with thanks, in [CREDITS](CREDITS.md).

## ✨ What is inside

| | What it does for you |
|:--|:--|
| 🛡️ **One shield for everything** | Blocks ads and trackers in all your browsers, and in apps too |
| ▶️ **YouTube without ads** | Takes ads out of videos and pages, not only the ones beside them |
| 🔎 **Who is watching you?** | See which app, which website and which company tries to track you, and how often |
| 📅 **History** | Every day of the last 30 days, or all of it. Open a day to see everything from it |
| 🏆 **The short version** | Who sends the most ads, and who tries hardest to track you |
| 📡 **Live** | Watch it happen: which app is talking to whom, right now |
| ☣️ **Bad sites** | Warns before known phishing, scam and malware pages |
| 🎛️ **You decide** | Turn the shield off for one site, one app, 15 minutes or completely, with one click |
| 🎨 **Seven looks** | Four glass themes, a deep black one, a clean white one, or the same as Windows |
| 🔄 **Updates by itself** | New versions and fresh filters arrive without you doing anything |
| 🌐 **Two languages** | English and বাংলা |

## 📸 A look inside

<table>
  <tr>
    <td width="50%"><img src="images/live.jpg" alt="The Live page: every blocked request with its time, app, server and company"></td>
    <td width="50%"><img src="images/websites.jpg" alt="The Websites page in the Dusk glass theme, with a switch for each site"></td>
  </tr>
  <tr>
    <td align="center"><b>Live</b><br><sub>Which app is talking to whom, this second</sub></td>
    <td align="center"><b>Websites</b><br><sub>What each site brought along, and a switch for each one</sub></td>
  </tr>
  <tr>
    <td><img src="images/history.jpg" alt="The History page in the Frost glass theme: one line for each day"></td>
    <td><img src="images/summary.jpg" alt="The short version: which app, website and company sends the most"></td>
  </tr>
  <tr>
    <td align="center"><b>History</b><br><sub>Every day, one click away</sub></td>
    <td align="center"><b>The short version</b><br><sub>Who sends the most ads, and who tracks the most</sub></td>
  </tr>
</table>

### 🎨 Choose your look

<p align="center">
  <img src="images/themes.jpg" alt="Six themes: Aurora, Frost, Dusk and Ember glass, Midnight and Daylight" width="100%">
</p>
<p align="center"><sub>The seventh one follows Windows: light by day, dark by night, if yours does.</sub></p>

### 🌐 বাংলাতেও আছে

<p align="center">
  <img src="images/bangla.jpg" alt="The overview in Bangla" width="80%">
</p>
<p align="center"><sub><b>Settings → Language → বাংলা</b>. Even the numbers change.</sub></p>

## ⚙️ How it works

```mermaid
flowchart LR
  A["🌐 Browsers<br>and apps"] --> B{"🛡️ Dhaal<br>on your PC"}
  B -- "ad or tracker" --> C["❌ stopped<br>and counted"]
  B -- "everything else" --> D["✅ the internet"]
  D -- "page or video" --> E["✂️ ads inside<br>are cut out"]
  E --> A
```

The web traffic of your browsers and of most apps passes through Dhaal first. It compares the request with about 600,000 filter rules, right on your PC, and stops the bad ones before they leave. With your permission, it also cuts out the ads that hide *inside* pages and videos.

**The counter is honest.** Each block is counted once, at the moment it happens. Ads that are only hidden from view are not counted.

## 📥 Install in one minute

1. Open [**Releases**](../../releases/latest) and download **`Dhaal-Setup.exe`**.
2. Run it. Windows will probably show a blue **"Windows protected your PC"** box, because I have not bought a certificate to sign the file. If you trust this page, press **More info → Run anyway**. If you are not sure, don't install it. Each release shows the SHA-256 of the file, so you can check your download.
3. Press **Next** a few times. You can choose the folder, and there is one question:

**"To block YouTube ads, a CA certificate needs your permission."**

| Your answer | What happens |
|:--|:--|
| ✅ **Accept** (already chosen) | Full power: ads inside pages and on YouTube are blocked too. Windows asks for your OK once |
| ❌ **Don't accept** | Dhaal still works, at low power: it blocks ad and tracker servers, but **YouTube ads stay**. You can say yes later, inside the app |

<p align="center">
  <img src="images/permission.jpg" alt="The one permission, explained inside the app" width="80%">
</p>
<p align="center"><sub>Said no during setup? The app explains it again, and you can change your mind any time.</sub></p>

To remove Dhaal, use **Windows Settings → Apps**. It puts the network setting back and takes the certificate away.

## 🔒 Is it safe?

A fair question, because an ad blocker for the whole PC sits in a sensitive place. So here is exactly how it works:

- **Everything happens on your PC.** There is no account and no Dhaal server. Nothing about you is sent anywhere.
- **The certificate is made on your own PC**, is different on every PC, and its key is locked with Windows encryption. It lets Dhaal open encrypted pages in memory, take out the ads and close them again.
- **Known sites for banks, bKash, Nagad, payment, passwords, government and health are never opened.** You can add your own sites to that list.
- **An update is installed only if it carries the signature of Dhaal's own key.**
- **You don't have to take my word for it.** The whole source code is here. Start with [sensitive.rs](src/sensitive.rs) (what is never opened), [ca.rs](src/ca.rs) (the certificate) and [proxy.rs](src/proxy.rs) (what happens to your traffic).

What is saved, for how long, and when Dhaal goes online: [PRIVACY](PRIVACY.md).

## 🧪 What it cannot do

- **No blocker catches 100%.** Websites change every day, and an ad may slip through until the filters catch up.
- Apps that ignore the Windows proxy setting, and some Microsoft Store apps, are outside the shield.
- On sites that check for robots (Cloudflare and similar), some ads inside the page may stay.
- It does not replace an antivirus.
- It was tested on **one Windows 11 PC with the Brave browser**. Windows 10, Chrome, Edge and Firefox are not tested yet. If something does not work, [tell me](../../issues/new).

Dhaal is given as it is, without any guarantee.

## 🧰 What it is built with

- **Languages:** [Rust](https://www.rust-lang.org) (about 66%: the shield itself), JavaScript (24%), CSS (6%) and HTML (the window), and a little [Inno Setup](https://jrsoftware.org/isinfo.php) script (the installer)
- **The filter engine:** [adblock-rust](https://github.com/brave/adblock-rust), the one Brave uses
- **The window:** [Tauri](https://tauri.app)
- **The filters:** EasyList, uBlock Origin, Brave, AdGuard, HaGeZi, IndianList, URLhaus and others. They are not inside Dhaal; it downloads them from their makers

Dhaal is not connected to any of these projects. A big thank you to everyone who makes them! 🙏 Everyone is named in [CREDITS](CREDITS.md).

<details>
<summary><b>Build it yourself</b></summary>

You need Windows, [Rust](https://rustup.rs) with the Visual Studio C++ build tools, and Inno Setup 6.6 or newer for the installer.

```powershell
cargo test --features app --lib --bin dhaal
cargo build --release --features app --bin dhaal
ISCC.exe installer\dhaal.iss
```

To try it without touching any Windows setting: `dhaal.exe --sandbox C:\some\folder`

</details>

## 📜 Licence: free to use, not for sale

| ✅ You may | ❌ You may not |
|:--|:--|
| Use Dhaal for yourself, at school, in a charity or in a public office | Sell Dhaal, or a version of it that you changed |
| Read the code and learn from it | Put Dhaal, or a part of it, into something you sell |
| Change it and make your own version | Use it to make money or to run a business |
| Share it for free, together with [the licence](LICENSE.md) and my name | Take my name off it |

These are the main points. The exact rules are in the [PolyForm Noncommercial License 1.0.0](LICENSE.md), and those are the ones that count. The code is open for everyone to read, change and share. But because selling is not allowed, Dhaal is not "open source" in the strict sense of the word.

## 📬 Contact

An idea, a problem, a question about an update? Write to **mr.sabit.hosen.sami@proton.me** or [open an issue](../../issues/new). For security problems, please see [SECURITY](SECURITY.md).

## 📂 What is in this repository

| | |
|:--|:--|
| [src](src) | **The shield**: network, filters, certificate, history, updates |
| [ui](ui) | **The window**: pages, themes, the turning flower |
| [inject](inject) | The small script that hides ads inside pages |
| [installer](installer) | The setup program |
| [release.ps1](release.ps1) | Builds, signs and publishes a new version |
| [PRIVACY.md](PRIVACY.md) | What is saved, and when Dhaal goes online |
| [CREDITS.md](CREDITS.md) | The projects behind it |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |
