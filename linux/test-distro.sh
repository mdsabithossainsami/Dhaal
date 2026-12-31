#!/bin/sh
# Inside a fresh container of a distribution: installs the package the way a user would, and tries it.
#   KIND=deb|rpm|arch|deb-server|rpm-server|tar   with this folder's parent at /src
set -e
d=/src/dist a=$(uname -m)
. /etc/os-release; echo "== $PRETTY_NAME, $KIND"
# A distribution's own servers turn a download down now and then, which says nothing about Dhaal. So there are three tries.
quiet() { for i in 1 2 3; do "$@" > /tmp/install.log 2>&1 && return 0; [ $i = 3 ] || sleep $((i * 25)); done; tail -40 /tmp/install.log; exit 1; }
case $KIND in
  deb) export DEBIAN_FRONTEND=noninteractive; quiet apt-get update; quiet apt-get install -y --no-install-recommends $d/Dhaal-linux-$a.deb sudo curl openssl procps xvfb xauth dbus dbus-x11 ca-certificates ;;
  deb-server) export DEBIAN_FRONTEND=noninteractive; quiet apt-get update; quiet apt-get install -y --no-install-recommends $d/Dhaal-server-linux-$a.deb sudo curl openssl procps ca-certificates libnss3-tools ;;
  rpm) if command -v zypper > /dev/null; then quiet zypper --non-interactive install --allow-unsigned-rpm $d/Dhaal-linux-$a.rpm sudo curl openssl procps util-linux xvfb-run dbus-1-daemon ca-certificates shadow
       else quiet dnf install -y $d/Dhaal-linux-$a.rpm sudo curl openssl procps-ng util-linux xorg-x11-server-Xvfb dbus-daemon ca-certificates; fi ;;
  rpm-server) quiet dnf install -y --allowerasing $d/Dhaal-server-linux-$a.rpm sudo curl openssl procps-ng nss-tools ca-certificates ;;
  arch) quiet pacman -Syu --noconfirm; quiet pacman -U --noconfirm $d/Dhaal-linux-$a.pkg.tar.zst; quiet pacman -S --noconfirm --needed sudo curl openssl procps-ng xorg-server-xvfb xorg-xauth dbus ca-certificates which ;;
  tar) quiet apk add bash sudo curl openssl procps nss-tools ca-certificates shadow; tar -xzf $d/Dhaal-server-linux-$a.tar.gz -C /tmp; install -m755 /tmp/dhaal/dhaal /usr/bin/dhaal ;;
esac
useradd -m tester; echo 'tester ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/tester; chmod 440 /etc/sudoers.d/tester
cp -r /src/linux /tmp/linux; chmod -R a+rX /tmp/linux
su - tester -c 'bash /tmp/linux/test.sh'
# Removing it takes the certificate out of the user's browsers again.
[ "$KIND" = tar ] && exit 0
su - tester -c 'dhaal cert install' > /dev/null
case $KIND in deb) quiet apt-get remove -y dhaal ;; deb-server) quiet apt-get remove -y dhaal-server ;; rpm*) quiet rpm -e "$(rpm -qa 'dhaal*' --qf '%{NAME}')" ;; arch) quiet pacman -R --noconfirm dhaal ;; esac
su - tester -c 'certutil -L -d sql:$HOME/.pki/nssdb' | grep Dhaal && { echo "FAIL the certificate is still there"; exit 1; }
[ ! -e /usr/bin/dhaal ] && [ ! -e /usr/lib/dhaal ] && echo "ok   removed without a trace"
