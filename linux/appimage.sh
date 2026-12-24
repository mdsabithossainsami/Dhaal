#!/bin/bash
# Makes the AppImage: one file with the window's libraries inside, for distributions without a package of ours.
#   linux/appimage.sh <x86_64|aarch64> <out folder> <command line program> <window program>
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$1 out=$(mkdir -p "$2" && realpath "$2") cli=$(realpath "$3") app=$(realpath "$4")
# The small program at the front of the file that unpacks the rest (github.com/AppImage/type2-runtime).
case $arch in
  x86_64) sum=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d ;;
  aarch64) sum=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444 ;;
esac
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
runtime=${RUNTIME:-$tmp/runtime}
[ -f "$runtime" ] || curl -fsSL -o "$runtime" "https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-$arch"
echo "$sum  $runtime" | sha256sum -c --quiet

d=$tmp/AppDir libs=/usr/lib/$arch-linux-gnu
install -Dm755 "$app" "$d/usr/lib/dhaal/dhaal-app"
install -Dm755 "$cli" "$d/usr/lib/dhaal/dhaal-cli"
install -Dm644 LICENSE.md "$d/usr/share/doc/dhaal/copyright"
sed 's|^Exec=.*|Exec=AppRun|' linux/dhaal.desktop > "$d/dhaal.desktop"
cp icons/icon.png "$d/dhaal.png"; ln -s dhaal.png "$d/.DirIcon"

# WebKit runs programs of its own, from a folder that is written into its library.
mkdir -p "$d$libs"; cp -a "$libs/webkit2gtk-4.1" "$d$libs/"; rm -f "$d$libs/webkit2gtk-4.1/MiniBrowser"
# These belong to the computer it runs on: the C library, the graphics driver, and what must fit to them.
# (The list of the AppImage project, github.com/AppImageCommunity/pkg2appimage/blob/master/excludelist)
stay='^(ld-linux.*|linux-vdso|lib(anl|BrokenLocale|cidn|c|dl|m|mvec|nss_[a-z]*|pthread|resolv|rt|thread_db|util|stdc\+\+|gcc_s|GL|EGL|GLdispatch|GLX|OpenGL|drm|glapi|gbm|xcb|X11|X11-xcb|wayland-client|asound|fontconfig|freetype|harfbuzz|fribidi|com_err|expat|gpg-error|ICE|SM|p11-kit|usb-1\.0|uuid|z|gmp|jack|pipewire-0\.3))\.so'
{ ldd "$app"; ldd "$libs"/libayatana-appindicator3.so.1; find "$libs/webkit2gtk-4.1" -type f \( -perm -u+x -o -name '*.so' \) -exec ldd {} \; 2>/dev/null; } | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' | sort -u > "$tmp/libs"
echo "$libs/libayatana-appindicator3.so.1" >> "$tmp/libs"
while read -r f; do n=$(basename "$f"); [[ $n =~ $stay ]] || cp -Lu "$f" "$d$libs/$n"; done < "$tmp/libs"
# `/usr` and `././` are equally long: the paths then start from the folder that AppRun goes to.
sed -i 's|/usr|././|g' "$d$libs"/libwebkit2gtk-4.1.so.0 "$d$libs"/libjavascriptcoregtk-4.1.so.0
find "$d$libs" -name '*.so*' -type f -exec strip --strip-unneeded {} + 2>/dev/null || true
mkdir -p "$d/usr/lib/none"; echo > "$d/usr/lib/none/loaders.cache"

cat > "$d/AppRun" <<'RUN'
#!/bin/sh
APPDIR=${APPDIR:-$(dirname "$(readlink -f "$0")")}
# Words are for the command line: ./Dhaal.AppImage status
case ${1:-} in
  --watchdog | --restore) exec "$APPDIR/usr/lib/dhaal/dhaal-cli" "$@" ;;
  '' | --*) [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || exec "$APPDIR/usr/lib/dhaal/dhaal-cli" status ;;
  open) shift ;;
  *) exec "$APPDIR/usr/lib/dhaal/dhaal-cli" "$@" ;;
esac
export LD_LIBRARY_PATH="$APPDIR@LIBS@${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# Extensions of the computer's own libraries do not fit to the ones in here.
export GIO_MODULE_DIR="$APPDIR/usr/lib/none" GDK_PIXBUF_MODULE_FILE="$APPDIR/usr/lib/none/loaders.cache" GTK_PATH="$APPDIR/usr/lib/none"
cd "$APPDIR/usr" && exec "$APPDIR/usr/lib/dhaal/dhaal-app" "$@"
RUN
sed -i "s|@LIBS@|$libs|" "$d/AppRun"; chmod 755 "$d/AppRun"

mksquashfs "$d" "$tmp/fs" -root-owned -noappend -comp zstd -Xcompression-level 19 -b 1M -no-progress -quiet > /dev/null
cat "$runtime" "$tmp/fs" > "$out/Dhaal-linux-$arch.AppImage"
chmod 755 "$out/Dhaal-linux-$arch.AppImage"
ls -la "$out/Dhaal-linux-$arch.AppImage"
