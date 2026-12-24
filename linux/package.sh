#!/bin/bash
# Makes the Linux packages out of programs that are built already.
#   linux/package.sh <x86_64|aarch64> <out folder> <command line program> [<window program>]
# With a window program it makes the desktop packages, without one those for servers.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$1 out=$(mkdir -p "$2" && realpath "$2") cli=$(realpath "$3") app=${4:+$(realpath "$4")}
# "26.12.25+5" is shown as 26.12.5.
version=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\)\.[0-9]*+\([0-9]*\)"/\1.\2/p' Cargo.toml | head -1); [ -n "$version" ]
case $arch in x86_64) deb=amd64 ;; aarch64) deb=arm64 ;; *) echo "unknown: $arch" >&2; exit 1 ;; esac
if [ -n "$app" ]; then name=dhaal other=dhaal-server base=Dhaal-linux-$arch; else name=dhaal-server other=dhaal base=Dhaal-server-linux-$arch; fi
about="Blocks ads, trackers and malware in every browser and app"
url=https://github.com/mdsabithossainsami/Dhaal
mail="Sabit <mr.sabit.hosen.sami@proton.me>"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(date +%s)}

root=$tmp/root
install -Dm755 "$cli" "$root/usr/bin/dhaal"
install -Dm644 LICENSE.md "$root/usr/share/doc/$name/copyright"
install -d "$root/usr/lib/dhaal"
if [ -n "$app" ]; then
  install -Dm755 "$app" "$root/usr/lib/dhaal/dhaal-app"
  install -Dm644 linux/dhaal.desktop "$root/usr/share/applications/dhaal.desktop"
  install -Dm644 icons/icon.png "$root/usr/share/icons/hicolor/256x256/apps/dhaal.png"
  install -Dm644 linux/profile.sh "$root/etc/profile.d/dhaal.sh"
fi
# Each package knows its own file name, because that is what an update is looked for by.
is() { echo "$1" > "$root/usr/lib/dhaal/package"; chmod 644 "$root/usr/lib/dhaal/package"; }
size=$(du -sk "$root" | cut -f1)

# --- Debian, Ubuntu, Mint, Kali
is "$base.deb"
d=$tmp/deb; cp -a "$root" "$d"; mkdir "$d/DEBIAN"
if [ -n "$app" ]; then need="libc6 (>= 2.35), libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, libglib2.0-bin, gsettings-desktop-schemas, libnss3-tools, pkexec | policykit-1"; more="libayatana-appindicator3-1, zenity"; else need="" more="libnss3-tools"; fi
{ echo "Package: $name"; echo "Version: $version"; echo "Architecture: $deb"; echo "Maintainer: $mail"; echo "Installed-Size: $size"
  [ -z "$need" ] || echo "Depends: $need"
  [ -n "$app" ] && echo "Recommends: $more" || echo "Suggests: $more"
  echo "Conflicts: $other"; echo "Replaces: $other"; echo "Section: net"; echo "Priority: optional"; echo "Homepage: $url"; echo "Description: $about"
  echo " Runs on this computer only. The \`dhaal\` command can also cover programs that"; echo " ignore the proxy, and a whole home network, through DNS."; } > "$d/DEBIAN/control"
printf '#!/bin/sh\nset -e\nif [ "$1" = configure ]; then /usr/bin/dhaal refresh || true; fi\n' > "$d/DEBIAN/postinst"
printf '#!/bin/sh\nset -e\nif [ "$1" = remove ]; then /usr/bin/dhaal purge || true; fi\n' > "$d/DEBIAN/prerm"
chmod 755 "$d/DEBIAN/postinst" "$d/DEBIAN/prerm"
dpkg-deb --root-owner-group -Zxz -b "$d" "$out/$base.deb" > /dev/null

# --- Fedora, openSUSE, RHEL and its relatives
is "$base.rpm"
if [ -n "$app" ]; then need="Requires: libwebkit2gtk-4.1.so.0()(64bit), libgtk-3.so.0()(64bit), libc.so.6(GLIBC_2.35)(64bit), /usr/bin/gsettings, gsettings-desktop-schemas, /usr/bin/certutil, /usr/bin/pkexec
Recommends: libayatana-appindicator3.so.1()(64bit), zenity"; else need="Suggests: /usr/bin/certutil"; fi
cat > "$tmp/spec" <<SPEC
Name: $name
Version: $version
Release: 1
Summary: $about
License: PolyForm-Noncommercial-1.0.0
URL: $url
Packager: $mail
AutoReqProv: no
$need
Conflicts: $other
%define _build_id_links none
%define __os_install_post %{nil}
%define _binary_payload w19.zstdio
%description
Runs on this computer only. The \`dhaal\` command can also cover programs that
ignore the proxy, and a whole home network, through DNS.
%install
cp -a $root/. %{buildroot}/
%post
/usr/bin/dhaal refresh || :
%preun
if [ \$1 = 0 ]; then /usr/bin/dhaal purge || :; fi
%files
%defattr(-,root,root)
%attr(755,root,root) /usr/bin/dhaal
/usr/lib/dhaal
/usr/share/doc/$name
$([ -z "$app" ] || printf '%s\n' /usr/share/applications/dhaal.desktop /usr/share/icons/hicolor/256x256/apps/dhaal.png /etc/profile.d/dhaal.sh)
SPEC
rpmbuild --quiet --target "$arch" --define "_topdir $tmp/rpm" -bb "$tmp/spec" 2>&1 | grep -v '^$' || true
cp "$tmp"/rpm/RPMS/"$arch"/*.rpm "$out/$base.rpm"

# --- Arch, Manjaro, EndeavourOS
is "$base.pkg.tar.zst"
{ echo "pkgname = $name"; echo "pkgbase = $name"; echo "pkgver = $version-1"; echo "pkgdesc = $about"; echo "url = $url"; echo "builddate = $SOURCE_DATE_EPOCH"; echo "packager = $mail"; echo "size = $((size * 1024))"; echo "arch = $arch"; echo "license = custom:PolyForm-Noncommercial-1.0.0"; echo "conflict = $other"
  if [ -n "$app" ]; then printf 'depend = %s\n' webkit2gtk-4.1 gtk3 glib2 gsettings-desktop-schemas nss polkit; echo "optdepend = libayatana-appindicator: the icon by the clock"; else echo "optdepend = nss: to give browsers the certificate"; fi; } > "$root/.PKGINFO"
printf 'post_install() { /usr/bin/dhaal refresh || true; }\npost_upgrade() { /usr/bin/dhaal refresh || true; }\npre_remove() { /usr/bin/dhaal purge || true; }\n' > "$root/.INSTALL"
(cd "$root" && tar --owner=0 --group=0 --numeric-owner -cf - .PKGINFO .INSTALL $([ -z "$app" ] || echo etc) usr | zstd -q -19 -f -o "$out/$base.pkg.tar.zst")
rm "$root/.PKGINFO" "$root/.INSTALL"

# --- everything else: the program alone. It needs nothing but a kernel.
if [ -z "$app" ]; then
  mkdir "$tmp/dhaal"; install -m755 "$cli" "$tmp/dhaal/dhaal"; cp LICENSE.md "$tmp/dhaal/"
  tar -C "$tmp" --owner=0 --group=0 -czf "$out/$base.tar.gz" dhaal
fi
ls -la "$out" | grep "$base"
