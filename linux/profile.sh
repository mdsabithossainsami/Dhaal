# Dhaal: on desktops without a proxy setting of their own (Xfce, for example), Chrome and its relatives read this variable.
# The file is there only while the shield is on. Without the shield they connect directly.
dhaal_f="${XDG_CONFIG_HOME:-$HOME/.config}/environment.d/60-dhaal.conf"
if [ -r "$dhaal_f" ]; then
  dhaal_u=$(sed -n 's|^auto_proxy=\(http://127\.0\.0\.1:[0-9]*/dhaal\.pac\)$|\1|p' "$dhaal_f" 2>/dev/null)
  if [ -n "$dhaal_u" ]; then auto_proxy="$dhaal_u"; export auto_proxy; fi
  unset dhaal_u
fi
unset dhaal_f
