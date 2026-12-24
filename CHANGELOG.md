# What changed

Version numbers now tell the date: `26.12.24.4` is the 4th edition, of 24 December 2026.

## Linux, first edition (26.12.24.4)

Dhaal now runs on Linux: Ubuntu, Kali, Debian, Mint, Fedora, openSUSE, Arch and others, on ordinary PCs and on ARM. It has the same shield and window as on Windows, and on top of that:

- **Covers programs that ignore the proxy**, through DNS: terminal tools, games, Snap and Flatpak apps
- **Covers the home network**: phones and TVs can use the computer as their DNS server
- **Puts the certificate into every browser by itself**, Snap and Flatpak ones included, after asking once
- **Runs without a window**, on servers and small computers
- **Commands for the terminal**, such as `dhaal status`, `dhaal pause 15m`, `dhaal allow example.com` and `dhaal doctor`
- **Puts everything back** when it stops, crashes or is removed

**On Windows:** Firefox could miss the shield, because Dhaal refused to hand it the proxy script. And after a blocked request it tried again several times and then went around the shield. Both are fixed, and every block in Firefox counts once.

## 26.12.24.4

**Safer**

- **Banks are left alone, much more surely.** The list grew to more than 300 names. Dhaal also recognises a bank by the owner in its certificate and hangs up before it asks for anything. Plain `http://` pages of a bank, and what a bank's page loads from elsewhere, are no longer touched either
- **A stronger certificate**: valid for websites only, and not valid for bKash, Nagad, government sites and the banks on the built-in list, so it cannot be misused there. If you already use Dhaal, it offers to replace the old one
- **More protection against viruses**: more than twice as many dangerous servers are known, criminal networks are blocked by their address, and Windows' script tools (a favourite of malware) stay offline
- **New warnings**: addresses that pretend to be another site (`bkash.com.win-prize.xyz`), downloads with a deceiving name (`bill.pdf.exe`), and programs sent as a picture
- **Programs from a server without a name** (`http://203.0.113.7/update.exe`), a favourite of malware, are stopped. In a browser you can still say yes
- A web page can no longer reach your router, this PC or anything else at home through a name of its own, and cannot find out that Dhaal is here
- An app that asks for a server by its number only, to get past the lists, is checked by the name it shows a moment later
- Windows loads no foreign files into Dhaal from the network, the current folder or a sandboxed program, and an update cannot be swapped between the check and the start
- Only uBlock's and Brave's own lists may rewrite pages

**New**

- **Stats on top of the overview**: how many trackers and ads were blocked, how much bandwidth and how much time that saved. The last two are estimates and say so, because a blocked ad never arrives and cannot be weighed
- **A smoother shield**: the flower and the trackers now move with every picture your screen can show
- **Hide a website**: its name no longer shows up in any list or in the live feed, and is no longer written down. Ads are still blocked there and counted in the totals
- **Adult websites are hidden from the start**, together with their ad servers. A switch in Settings shows them again
- **Reset a website**: erase what was saved about one site and start it from zero
- **More filters**: ads in mobile-style apps, pop-up ads and fake shops
- **Move Dhaal**: run the setup again and choose another folder. The old copy is removed and your settings stay
- **About** says why Dhaal exists: we pay for content, not for ads

**Fixed**

- A dangerous site that was also on an ad list could still be opened
- "Open it anyway" opened the page, but its pictures and scripts stayed blocked
- A power cut at the wrong moment could reset the settings
- A damaged history or certificate file kept Dhaal from starting. Now it starts afresh and tells you if something is wrong
- After months without a restart, history older than 90 days was still there
- A download of an update that went bad was tried again every minute
- When a filter list moved to a new address, its old copy stayed in use for hours
- Names that were deleted could stay readable inside the history file on disk

## 0.2.0

The first public version.

- **New look**: glass design, seven themes, and a shield whose flower turns and knocks trackers away while it works
- **History** for 30 days or all of it, day by day, with every app, website, company and server
- **Websites** page: which site brings the most ads and trackers, with a switch for each
- **The short version**: who sends the most ads, and who tracks the most
- **Updates by itself**: new versions are downloaded from GitHub, checked and installed
- **Simpler setup**: choose the folder, one short question about the certificate, done
- **English first**, Bangla one click away
- **More filters**: phishing, scam and threat lists, crypto miners, Windows and Office trackers
- **A counter you can trust**: every block is counted once and shown the moment it happens. Ads cut out of YouTube videos are counted now too, and a browser's own second try no longer counts twice
- Fixed: the title bar, taskbar, shortcuts and installer still had the old icon
- Fixed: some Windows apps could not connect when "Look inside every app" was on
- Fixed: Firefox could refuse pages opened by Dhaal
