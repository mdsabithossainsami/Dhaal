# Privacy

**Dhaal runs entirely on your PC. There is no account, no Dhaal server and no usage report.**

## What Dhaal sees

To block ads, the web traffic of your browsers and apps passes through Dhaal **on your own PC**.

- **Without the certificate**, Dhaal sees only the *name* of the server an app talks to, such as `example.com`. It blocks ad and tracker servers by name.
- **With the certificate**, Dhaal also opens encrypted pages, takes the ads out and closes them again. This happens in memory. Pages, messages and passwords are never saved and never sent anywhere.
- **Sites of banks, mobile money (bKash, Nagad), payment, passwords and government stay sealed**, certificate or not. Dhaal knows them by a built-in list ([sensitive.rs](src/sensitive.rs)), by their name, and by the owner in their own certificate. In that last case Dhaal hangs up before it asks the site for anything; the address your browser wanted was seen in memory once. Nothing about these sites is written into the history. A small bank that slips through would be opened like any other site, so add yours in Settings to be completely sure.

## What is saved, only on your PC

In `%LOCALAPPDATA%\Dhaal`, or `~/.local/share/dhaal` on Linux:

| | How long |
|:--|:--|
| Your settings | until you uninstall |
| How many ads and trackers each app sent, and to which server | 90 days |
| The names of websites that had ads or trackers | 90 days, or not at all: **Settings → Keep website names in the history** |
| The names of websites you hid, and of adult websites | not written down from then on. The sites you hid yourself are listed in your settings |
| Sums without any name: how much was blocked, and about how much data and time that saved | until you clear the history |
| Servers recognised as banks by their certificate, so that they are sealed from the start next time | until you uninstall |
| The certificate and its key, locked with Windows encryption (DPAPI); on Linux a file that only your user account can read | until you uninstall |
| Filter lists | replaced when they are updated |

Dhaal cannot tell a private (incognito) window from a normal one, so websites from private windows are counted too. If you do not want that, turn website names off. The names kept so far are then deleted.

**Hidden websites.** Dhaal recognises well-known adult websites and their ad servers and hides them from the start; you can hide any other site too. Requests from a hidden site are blocked and counted, but no name is kept: not the site's, and not that of the servers it called. What was saved *before* you hid a site stays on your PC, unseen, until you press **Settings → Hidden websites → Erase** or 90 days pass. Dhaal cannot know every adult website, so hide the ones it misses yourself. It only hides them inside Dhaal, not in your browser's own history.

**Reset**, on the Websites page, erases what was saved about that one site. **Settings → Clear history** deletes all counts. The Live page is never written to disk.

**Sums for other programs.** A program on this PC, such as a menu bar, can ask Dhaal whether the shield is on and how much was blocked today and in all (`http://127.0.0.1:47821/dhaal.now`). The answer holds numbers only: no app, no website, no server. Web pages and other devices get no answer.

## When Dhaal goes online by itself

- for filter lists and helper scripts, from the makers named in [CREDITS.md](CREDITS.md), every 6 hours
- for new versions of Dhaal, from this GitHub page
- on Windows, during setup and only if your PC does not have it: for WebView2, which draws Dhaal's window, from Microsoft

Those servers see your IP address, as every website does. Dhaal sends them nothing about you.

On Linux with `dhaal dns on`, the names your programs ask for go on to the same name server as before. With `dhaal lan on`, Dhaal also counts what was blocked for each device at home, by its address.

## The certificate

It is made on your PC during setup and is different on every PC. Its key never leaves your PC. It is valid for websites only, and not for the banks, payment and government sites on the built-in list: Windows turns it down there. For sign-in, password and health sites it has no such limit; Dhaal does not open the ones on its list. (Certificates made by versions before 26.12.24.4 do not have these limits. Dhaal offers to replace them.) A program that already runs with your Windows account could misuse it for other sites, as it could misuse your browser. You can remove the certificate in Settings at any time; uninstalling Dhaal removes it too, and Windows asks you to confirm.
