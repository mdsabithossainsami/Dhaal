#!/bin/bash
# Tries the AppImage on this computer (a throw-away one, please): does the window open, and does everything come back?
set -u
a=$(realpath "$1")
if [ "${2:-}" != inside ]; then
  "$a" version || exit 1
  mkdir -p ~/.local/share/dhaal; echo '{"onboarded":true}' > ~/.local/share/dhaal/settings.json
  export XDG_CURRENT_DESKTOP=GNOME NO_AT_BRIDGE=1 GDK_BACKEND=x11; unset WAYLAND_DISPLAY
  exec dbus-run-session -- xvfb-run -a -s '-screen 0 1280x900x24' bash "$0" "$a" inside
fi
gsettings set org.gnome.system.proxy mode none
"$a" > /tmp/appimage.log 2>&1 & pid=$!
for i in $(seq 1 60); do "$a" status | grep -q 'leads to Dhaal' && break; sleep 0.5; done
"$a" status; sleep 6
command -v import > /dev/null && import -window root "${SHOT:-appimage.png}"
pgrep -f WebKitWebProcess > /dev/null && echo "ok   the window is there" || { echo "FAIL no window"; cat /tmp/appimage.log; exit 1; }
"$a" log > /dev/null 2>&1 & l=$!; sleep 1; kill $l
pkill -9 -x dhaal-app; sleep 8
[ "$(gsettings get org.gnome.system.proxy mode)" = "'none'" ] && echo "ok   the setting came back" || { echo "FAIL the setting did not come back"; exit 1; }
