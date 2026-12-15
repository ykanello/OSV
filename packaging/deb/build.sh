#!/bin/sh
# Build ocspy-server_<ver>-1_all.deb and ocspy-agent_<ver>-1_all.deb into ./dist (needs only dpkg-deb, gzip, python3).
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
ver=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$root/ocspy/__init__.py"); rev=1
out="$root/dist"; work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
umask 022; mkdir -p "$out"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct 2>/dev/null || date +%s)}
maint='ocspy <noreply@users.noreply.github.com>'
rfc_date=$(date -u -d "@$SOURCE_DATE_EPOCH" '+%a, %d %b %Y %H:%M:%S +0000')

docs() {  # $1=pkg dir name  $2=tree
  d="$2/usr/share/doc/$1"; mkdir -p "$d"
  printf 'ocspy (%s-%s) unstable; urgency=medium\n\n  * Packaged release %s.\n\n -- %s  %s\n' "$ver" "$rev" "$ver" "$maint" "$rfc_date" | gzip -9n > "$d/changelog.Debian.gz"
  cat > "$d/copyright" <<EOC
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ocspy
Source: https://github.com/ykanello/OSV

Files: *
Copyright: 2026 the ocspy authors
License: unspecified
 The upstream author has not yet published a license for this software.
EOC
}
finish() {  # $1=pkg  $2=tree
  size=$(du -sk --exclude=DEBIAN "$2" | cut -f1)
  sed -i "s/^Version: .*/Version: $ver-$rev/; /^Version:/a Installed-Size: $size" "$2/DEBIAN/control"
  find "$2" -type d -exec chmod 755 {} +
  find "$2" -type f ! -perm -u+x -exec chmod 644 {} +
  [ ! -e "$2/etc/ocspy/agent.env" ] || chmod 600 "$2/etc/ocspy/agent.env"
  chmod 755 "$2"/DEBIAN/config "$2"/DEBIAN/postinst "$2"/DEBIAN/prerm "$2"/DEBIAN/postrm 2>/dev/null || true
  dpkg-deb --root-owner-group -Zxz --build "$2" "$out/$1_${ver}-${rev}_all.deb" >/dev/null
  echo "built $out/$1_${ver}-${rev}_all.deb"
}

# ---------------------------------------------------------------- agent
t="$work/agent"; mkdir -p "$t/DEBIAN" "$t/usr/bin" "$t/usr/sbin" "$t/lib/systemd/system" "$t/etc/ocspy"
sed '1s|.*|#!/usr/bin/python3|' "$root/agent.py" > "$t/usr/bin/ocspy-agent"; chmod 755 "$t/usr/bin/ocspy-agent"
install -m 755 "$here/ocspy-agent-configure" "$t/usr/sbin/ocspy-agent-configure"
install -m 644 "$here/ocspy-agent.service" "$here/ocspy-agent.timer" "$t/lib/systemd/system/"
printf '# written by ocspy-agent-configure\nOCSPY_SERVER=""\nOCSPY_TOKEN=""\nOCSPY_EXTRA_ARGS=""\n' > "$t/etc/ocspy/agent.env"; chmod 600 "$t/etc/ocspy/agent.env"
echo /etc/ocspy/agent.env > "$t/DEBIAN/conffiles"
cat > "$t/DEBIAN/control" <<EOC
Package: ocspy-agent
Version: 0
Architecture: all
Maintainer: $maint
Depends: python3, debconf (>= 0.5) | debconf-2.0
Section: admin
Priority: optional
Homepage: https://github.com/ykanello/OSV
Description: ocspy inventory agent
 Reports installed software (dpkg, rpm, apk, pip, npm, bundled libraries) to an
 ocspy server, which matches it against a live vulnerability feed.
 Run "sudo ocspy-agent-configure SERVER_URL TOKEN" to enable the hourly report.
EOC
install -m 755 "$here/agent/config" "$here/agent/postinst" "$here/agent/prerm" "$here/agent/postrm" "$t/DEBIAN/"
install -m 644 "$here/agent/templates" "$t/DEBIAN/templates"
docs ocspy-agent "$t"; finish ocspy-agent "$t"

# ---------------------------------------------------------------- server
t="$work/server"; mkdir -p "$t/DEBIAN" "$t/usr/bin" "$t/usr/lib/python3/dist-packages" "$t/lib/systemd/system" "$t/usr/share/ocspy/windows"
cp -r "$root/ocspy" "$t/usr/lib/python3/dist-packages/ocspy"; find "$t" -name __pycache__ -prune -exec rm -rf {} +
printf '#!/bin/sh\nexec /usr/bin/python3 -m ocspy "$@"\n' > "$t/usr/bin/ocspy"; chmod 755 "$t/usr/bin/ocspy"
install -m 644 "$here/ocspy-server.service" "$t/lib/systemd/system/"
install -m 644 "$root/ocspy.example.toml" "$t/usr/share/ocspy/"
install -m 644 "$root/windows/ocspy-agent.ps1" "$t/usr/share/ocspy/windows/"
docs ocspy-server "$t"; install -m 644 "$root/README.md" "$t/usr/share/doc/ocspy-server/README.md"
cat > "$t/DEBIAN/control" <<EOC
Package: ocspy-server
Version: 0
Architecture: all
Maintainer: $maint
Depends: python3, python3 (>= 3.11) | python3-tomli, openssl, debconf (>= 0.5) | debconf-2.0
Recommends: ocspy-agent
Section: admin
Priority: optional
Homepage: https://github.com/ykanello/OSV
Description: software inventory server with live vulnerability alerts
 Collects software inventories from ocspy agents, follows the OSV.dev (and NVD
 for Windows programs) vulnerability streams and raises alerts - web UI, Atom
 feed, webhook/SMTP notifications. Python standard library + SQLite only.
EOC
install -m 755 "$here/server/config" "$here/server/postinst" "$here/server/prerm" "$here/server/postrm" "$t/DEBIAN/"
install -m 644 "$here/server/templates" "$t/DEBIAN/templates"
finish ocspy-server "$t"
( cd "$out" && sha256sum *.deb > SHA256SUMS )
