#!/bin/bash
# Tries an installed Dhaal for real: window, proxy, certificate, names, and whether everything comes back afterwards.
# Only for throw-away machines and containers: it changes the settings of the user it runs as.
#   linux/test.sh            as an ordinary user who may use sudo without a password
set -u
bad=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1"; bad=$((bad + 1)); }
is() { if eval "$2" > /tmp/dhaal-out 2>&1; then ok "$1"; else no "$1"; sed 's/^/       /' /tmp/dhaal-out | head -12; fi; }
soon() { local i; for i in $(seq 1 "${3:-40}"); do eval "$2" > /tmp/dhaal-out 2>&1 && { ok "$1"; return; }; sleep 0.5; done; no "$1"; sed 's/^/       /' /tmp/dhaal-out | head -12; }
data=${XDG_DATA_HOME:-$HOME/.local/share}/dhaal
tracker=www.google-analytics.com
code() { curl -s -o /dev/null -m 20 -w '%{http_code}/%{http_connect}' "$@"; }
port() { dhaal status | sed -n 's/.*127\.0\.0\.1:\([0-9]*\).*/\1/p' | head -1; }

if [ "${1:-}" != inside ]; then
  is "the command works" "dhaal version | grep -q '^Dhaal [0-9]' && dhaal help | grep -q 'dhaal pause'"
  is "without a shield it says so" "dhaal status | grep -q 'not running' && ! dhaal pause"
  # A Chrome that has run before, and a Firefox profile.
  if command -v certutil > /dev/null; then for d in "$HOME/.pki/nssdb" "$HOME/.mozilla/firefox/test.default"; do mkdir -p "$d"; [ -f "$d/cert9.db" ] || certutil -N -d "sql:$d" --empty-password; done; fi
  mkdir -p "$data"; [ -f "$data/settings.json" ] || echo '{"onboarded":true}' > "$data/settings.json"
  if [ -x /usr/lib/dhaal/dhaal-app ]; then
    export XDG_CURRENT_DESKTOP=${XDG_CURRENT_DESKTOP:-GNOME} NO_AT_BRIDGE=1 GDK_BACKEND=x11; unset WAYLAND_DISPLAY
    dbus-run-session -- xvfb-run -a -s '-screen 0 1280x900x24' bash "$0" inside
  else bash "$0" inside; fi
  exit $?
fi

if [ -x /usr/lib/dhaal/dhaal-app ]; then start() { /usr/lib/dhaal/dhaal-app "$@" > /tmp/dhaal-app.log 2>&1 & pid=$!; }; else start() { dhaal run > /tmp/dhaal-app.log 2>&1 & pid=$!; }; fi
[ -x /usr/lib/dhaal/dhaal-app ] && is "what Firefox looks at is there" "gsettings get org.gnome.system.proxy mode"
settings=; if command -v gsettings > /dev/null && gsettings get org.gnome.system.proxy mode > /dev/null 2>&1; then settings=1; gsettings set org.gnome.system.proxy autoconfig-url 'http://my.company/x.pac'; gsettings set org.gnome.system.proxy mode manual; fi
back() { [ -z "$settings" ] || { [ "$(gsettings get org.gnome.system.proxy mode)" = "'manual'" ] && [ "$(gsettings get org.gnome.system.proxy autoconfig-url)" = "'http://my.company/x.pac'" ]; }; }

start
soon "it starts" "dhaal status | grep -q 127.0.0.1:"
soon "its lists come" "dhaal status | grep -q 'on, [0-9,]* rules'" 240
p=$(port)
is "the desktop leads to it" "dhaal status | grep -q 'leads to Dhaal'"
is "the proxy script has a way around" "curl -s http://127.0.0.1:$p/dhaal.pac | grep -q DIRECT"
is "an ordinary page comes through" "[ \$(code -x http://127.0.0.1:$p https://github.com/) = 200/200 ]"
is "a tracker does not" "[[ \$(code -x http://127.0.0.1:$p https://$tracker/analytics.js) != 200/200 ]]"
is "that is counted" "sleep 1; dhaal stats | grep -q $tracker"
is "the program behind it is known" "dhaal stats | grep -qw curl"
is "allow lets it through" "dhaal allow google-analytics.com && [ \$(code -x http://127.0.0.1:$p https://$tracker/analytics.js) = 200/200 ]"
is "and unallow stops it again" "dhaal unallow google-analytics.com && [[ \$(code -x http://127.0.0.1:$p https://$tracker/analytics.js) != 200/200 ]]"
is "block works" "dhaal block example.org && [[ \$(code -x http://127.0.0.1:$p https://example.org/) != 200/200 ]] && dhaal unblock example.org"
is "pause and resume" "dhaal pause 10m && dhaal status | grep -q 'paused for' && [ \$(code -x http://127.0.0.1:$p https://$tracker/analytics.js) = 200/200 ] && dhaal resume && dhaal status | grep -q 'on, '"
is "off puts the setting back, resume takes it" "dhaal off && back && dhaal resume && sleep 5 && dhaal status | grep -q 'leads to Dhaal'"
if command -v certutil > /dev/null; then
  is "the certificate goes into the browsers" "dhaal cert install && for d in $HOME/.pki/nssdb $HOME/.mozilla/firefox/test.default; do certutil -L -d sql:\$d | grep -q 'Dhaal.* C,,' || exit 1; done"
  is "pages can be opened with it" "echo quit | openssl s_client -proxy 127.0.0.1:$p -connect github.com:443 2>&1 | grep -q CONNECTED"
  is "for all programs too" "sudo -n true && dhaal cert install --system && curl -sS --max-time 20 -o /dev/null https://github.com && dhaal cert status | grep -q 'Other programs *trust'"
  is "and it goes away again" "dhaal cert remove && for d in $HOME/.pki/nssdb $HOME/.mozilla/firefox/test.default; do ! certutil -L -d sql:\$d | grep -q Dhaal || exit 1; done; dhaal cert status | grep -q 'Other programs *do not'"
fi
if [ -x /usr/lib/dhaal/dhaal-app ]; then
  timeout 30 /usr/lib/dhaal/dhaal-app > /dev/null 2>&1; is "a second start does not make a second copy" "[ \$(pgrep -xc dhaal-app) = 1 ]"
  if command -v import > /dev/null; then sleep 3; import -window root "${SHOT:-/tmp/dhaal.png}"; fi
fi
kill -9 $pid; soon "killed: the setting comes back by itself" "back && ! dhaal status | grep -q 'leads to'" 30
start; soon "it starts again after that" "dhaal status | grep -q 'leads to Dhaal'"
kill $pid; soon "ended by the system: the setting comes back" "back && ! kill -0 $pid"
is "nothing is left in the start-up folder" "[ ! -e $HOME/.config/autostart/dhaal-restore.desktop ] && [ ! -e $HOME/.config/environment.d/60-dhaal.conf ]"

if [ -d /run/systemd/system ]; then
  export before=$(cat /etc/resolv.conf)
  is "names: on" "dhaal dns on"
  soon "the name service has its lists" "dhaal status | grep -q 'covered through DNS, [0-9]'" 240
  soon "a tracker has no address" "getent ahostsv4 $tracker | grep -q '^0\.0\.0\.0'" 60
  is "an ordinary name has one" "getent ahostsv4 github.com | grep -qv '^0\.0\.0\.0'"
  is "it is counted" "dhaal stats | grep -q $tracker"
  start; soon "with the proxy at the same time" "dhaal status | grep -q 'leads to Dhaal'"
  is "allowed in the proxy means allowed there" "dhaal allow google-analytics.com && sleep 14 && [ \$(code -x http://127.0.0.1:$p https://$tracker/analytics.js) = 200/200 ] && ! getent ahostsv4 $tracker | grep -q '^0\.0\.0\.0'"
  is "and back" "dhaal unallow google-analytics.com && sleep 6 && getent ahostsv4 $tracker | grep -q '^0\.0\.0\.0'"
  is "the doctor is happy" "dhaal doctor"
  kill $pid
  sudo systemctl kill -s KILL dhaal-dns; soon "killed: names work all the same" "getent ahostsv4 github.com" 10
  soon "and it comes back" "dhaal status | grep -q 'covered through DNS, [0-9]'" 60
  is "home network: on" "dhaal lan on && dhaal status | grep -q 'enter [0-9.]* as DNS'"
  me=$(dhaal status | sed -n 's/.*enter \([0-9.]*\) as DNS.*/\1/p')
  if command -v dig > /dev/null; then soon "it answers there" "[ \$(dig +short +time=3 @$me $tracker | head -1) = 0.0.0.0 ] && dig +short +time=5 @$me github.com | grep -q '^[1-9]'"; fi
  is "home network: off" "dhaal lan off && dhaal status | grep -q 'Home network *not'"
  is "names: off" "dhaal dns off && ! systemctl is-active -q dhaal-dns && ! getent ahostsv4 $tracker | grep -q '^0\.0\.0\.0'"
  is "the file with the name servers is the same" "[ \"\$(cat /etc/resolv.conf)\" = \"\$before\" ] && ! grep -q dhaal /proc/self/mountinfo && [ ! -e /run/dhaal-net ]"
fi
[ $bad = 0 ] && echo "Everything works." || echo "$bad failed."
exit $((bad > 0))
