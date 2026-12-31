# What changed

## 27.1.0

- **You choose whether repeated tries turn the wheel.** Some programs, Windows itself among them, ask the same blocked server many times a second without end. Switch off *Repeated tries turn the wheel* under Settings, and they are still blocked and counted, but the wheel rests until something new is caught and the window needs less of the processor
- **The balls around the wheel are a little larger and look like real ones**, with light and shade, and they give way when they strike
- The window draws less when nothing is happening
- **A program that asks for the same server many times a second costs far less of the processor.** Dhaal went through all filters for every try; now it remembers the answer. If the program opens a new connection every time, it no longer costs more and more either

**Fixed**

- After the window had been out of sight, old catches could come flying all at once
- Under Apps, the search box went empty when you chose another period, while the list stayed filtered
- Where the clock is changed twice a year, the days in the chart and the history could carry the date of the day before
- After Dhaal was switched off under *Startup apps* in Windows, *Start with Windows* in Dhaal could not switch it on again
- On very large pages some leftover ad boxes stayed
- The first catch after a start did not appear at the wheel
- What was blocked in the last seconds before midnight could be listed under the next day

## 26.12.7

- **The shield is up right after you sign in.** Windows holds start-up programs back for up to a minute, and trackers used that time. With *Start with Windows* on, Dhaal now starts at once, and what programs ask for waits the few seconds until the filters are read
- **The big shield shows what really happens.** Every catch is one small ball that strikes the wheel and drives it on. Many at once make a storm, and when nothing comes the wheel turns slowly
- **More Microsoft trackers are stopped**: five servers of MSN, Skype and Windows that only count and advertise. If the picture on your lock screen no longer changes by itself, switch off *Dhaal: more Microsoft trackers* under Filters
- **Quicker with a long history**: the numbers and the list of apps add up several times faster, and the window asks less often when there is much to add up
- **Connections no longer wait for a dead address.** If one address of a server does not answer, Dhaal tries the next one right away

**Fixed**

- What you typed under *Your own rules* could disappear before it was saved
- Searching under Apps and Websites sometimes showed its result late
- An empty answer from some servers was shown as an error
- Where the clock is half an hour off, as in India, the first minutes after midnight counted for the day before
- If the history could not be cleared, Dhaal did not say so

## 26.12.6

- **You choose how repeated tries are counted.** Some programs ask the same server dozens of times a second. Click an app in the Overview: count every try, count once in a while, count one in 10, 100 or 1000, or keep the app off the Overview. It stays blocked all the same
- **Start one app's count from zero**
- **Hidden trackers are found out.** Some trackers put on the name of the very website you visit (`metrics.shop.example`), so that no blocker sees a stranger. Dhaal now knows almost 300,000 of these names, and stops them everywhere
- **More protection against fraud**: over 70,000 more scam sites are known, and one more list against pages that misuse your computer. A much larger list of dangerous servers can be switched on under Filters
- **Less work for the processor** when a program keeps asking
- **AdGuard's ad filter** can be switched on under Filters, for those who still see an ad somewhere
- **Other programs can show what Dhaal does.** A menu bar or widget on this PC can ask for today's count: only the sums, never a name, and never for a web page
- If WebView2 is missing or was removed, a click on Dhaal's icon says so and shows where to get it, instead of doing nothing
- **Windows: the setup adds WebView2 by itself** if the PC does not have it. Without it Dhaal could not show its window

## 26.12.5

**Dhaal now runs on Linux too:** Ubuntu, Kali, Debian, Mint, Fedora, openSUSE, Arch and others. It has the same shield and window as on Windows, and more:

- **Covers programs that ignore the proxy**, through DNS: terminal tools, games, Snap and Flatpak apps
- **Covers the home network**: phones and TVs can use the computer as their DNS server
- **Puts the certificate into every browser by itself**, Snap and Flatpak ones included, after asking once
- **Runs without a window** too, if you like
- **Commands for the terminal**, such as `dhaal status`, `dhaal pause 15m`, `dhaal allow example.com` and `dhaal doctor`
- **Puts everything back** when it stops, crashes or is removed

**Fixed, on Windows as well**

- **Firefox** could miss the shield, or go around it after something was blocked. Now it is covered like every other browser, and each block counts once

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
