# Privacy

**Dhaal runs entirely on your PC. There is no account, no Dhaal server and no usage report.**

## What Dhaal sees

To block ads, the web traffic of your browsers and apps passes through Dhaal **on your own PC**.

- **Without the certificate**, Dhaal sees only the *name* of the server an app talks to, such as `example.com`. It blocks ad and tracker servers by name.
- **With the certificate**, Dhaal also opens encrypted pages, takes the ads out and closes them again. This happens in memory. Pages, messages and passwords are never saved and never sent anywhere.
- **Known sites for banks, mobile money (bKash, Nagad), payment, passwords, government and health are never opened**, certificate or not. The list is in [sensitive.rs](src/sensitive.rs), and you can add your own sites to it in Settings. A small bank that is missing from the list would be opened like any other site, so add yours if you do not find it there.

## What is saved, only on your PC

In `%LOCALAPPDATA%\Dhaal`:

| | How long |
|:--|:--|
| Your settings | until you uninstall |
| How many ads and trackers each app sent, and to which server | 90 days |
| The names of websites that had ads or trackers | 90 days, or not at all: **Settings → Keep website names in the history** |
| The certificate and its key, locked with Windows encryption (DPAPI) | until you uninstall |
| Filter lists | replaced when they are updated |

Dhaal cannot tell a private (incognito) window from a normal one, so websites from private windows are counted too. If you do not want that, turn website names off. The names kept so far are then deleted.

**Settings → Clear history** deletes all counts. The Live page is never written to disk.

## When Dhaal goes online by itself

- for filter lists and helper scripts, from the makers named in [CREDITS.md](CREDITS.md), every 6 hours
- for new versions of Dhaal, from this GitHub page

Those servers see your IP address, as every website does. Dhaal sends them nothing about you.

## The certificate

It is made on your PC during setup and is different on every PC. Its key never leaves your PC. A program that already runs with your Windows account could misuse it, as it could misuse your browser. You can remove the certificate in Settings at any time; uninstalling Dhaal removes it too, and Windows asks you to confirm.
