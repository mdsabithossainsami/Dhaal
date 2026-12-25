# Thank you

Dhaal stands on the work of other people. It is not connected to any of these projects.

## Filter lists and helper scripts

None of these are inside Dhaal. The app downloads them from their makers' own pages when it runs, and keeps them up to date from there.

| Project | What it gives | Licence |
|:--|:--|:--|
| [EasyList, EasyPrivacy](https://easylist.to) and [Fanboy's lists](https://secure.fanboy.co.nz) | ads, trackers, cookie notices, social buttons | GPL-3.0 or CC BY-SA 3.0 |
| [uBlock Origin](https://github.com/gorhill/uBlock) and [uAssets](https://github.com/uBlockOrigin/uAssets) | filters, and the small scripts that take ads out of pages such as YouTube | GPL-3.0 |
| [Brave's lists](https://github.com/brave/adblock-lists) and [resources](https://github.com/brave/adblock-resources) | filters and scripts for single sites | MPL-2.0 |
| [AdGuard filters](https://github.com/AdguardTeam/AdguardFilters) | tracking parts of links, pop-ups, ads in apps and on pages | GPL-3.0 |
| [AdGuard's list of disguised trackers](https://github.com/AdguardTeam/cname-trackers) | trackers that hide behind a website's own name | MIT |
| [HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists) | tracker, pop-up, Windows, Office, fake shop and threat domains and addresses | GPL-3.0 |
| [IndianList](https://github.com/mediumkreation/IndianList) | Bangla and Indian websites | see its page |
| [Peter Lowe's list](https://pgl.yoyo.org/adservers/) | ad servers | see its page |
| [malware-filter](https://gitlab.com/malware-filter) with data from [URLhaus](https://urlhaus.abuse.ch) and [PhishTank](https://phishtank.org) | malicious and phishing sites | see its page |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | networks run by criminals | © The Spamhaus Project, free to use |
| [NoCoin](https://github.com/hoshsadiq/adblock-nocoin-list) | crypto miners | MIT |
| [CERT Polska's warning list](https://cert.pl/en/warning-list/) | sites that steal data and money | see its page |
| [Scam Blocklist](https://github.com/durablenapkin/scamblocklist) | scam sites | MIT |

## Built into the program

| Project | What it does | Licence |
|:--|:--|:--|
| [adblock-rust](https://github.com/brave/adblock-rust) by Brave | understands the filter lists | MPL-2.0 |
| [Tauri](https://tauri.app) | the window and the icon by the clock | MIT or Apache-2.0 |
| [hyper](https://hyper.rs), [Tokio](https://tokio.rs) | the network part | MIT |
| [rustls](https://github.com/rustls/rustls), [aws-lc-rs](https://github.com/aws/aws-lc-rs), [ring](https://github.com/briansmith/ring) | encryption | Apache-2.0, ISC, MIT |
| [rcgen](https://github.com/rustls/rcgen) | makes the certificate | MIT or Apache-2.0 |
| [x509-parser](https://github.com/rusticata/x509-parser) | reads who a website's certificate belongs to | MIT or Apache-2.0 |
| [rustls-platform-verifier](https://github.com/rustls/rustls-platform-verifier) | lets Windows check certificates | MIT or Apache-2.0 |
| [idna](https://github.com/servo/rust-url) | reads addresses in other alphabets | MIT or Apache-2.0 |
| [SQLite](https://sqlite.org), [rusqlite](https://github.com/rusqlite/rusqlite) | keeps the history | public domain, MIT |
| [Servo's CSS parser and selectors](https://github.com/servo) | reads the hiding rules | MPL-2.0 |
| [Anek](https://github.com/EkType/Anek) by Ek Type | the Bangla letters | OFL-1.1 |

The full list of libraries, with exact versions, is in [Cargo.lock](Cargo.lock). The MPL-2.0 libraries are used unchanged; their source code is at the links above and on [crates.io](https://crates.io).

The installer is made with [Inno Setup](https://jrsoftware.org/isinfo.php).

The idea of a shield with a counter comes from the [Brave](https://brave.com) browser.
