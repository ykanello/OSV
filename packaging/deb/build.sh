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
  chmod 755 "$2"/DEBIAN/postinst "$2"/DEBIAN/prerm "$2"/DEBIAN/postrm 2>/dev/null || true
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
Depends: python3
Section: admin
Priority: optional
Homepage: https://github.com/ykanello/OSV
Description: ocspy inventory agent
 Reports installed software (dpkg, rpm, apk, pip, npm, bundled libraries) to an
 ocspy server, which matches it against a live vulnerability feed.
 Run "sudo ocspy-agent-configure SERVER_URL TOKEN" to enable the hourly report.
EOC
cat > "$t/DEBIAN/postinst" <<'EOC'
#!/bin/sh
set -e
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  echo "ocspy-agent installed. Next: sudo ocspy-agent-configure https://SERVER:8443 TOKEN --pin-sha256 FINGERPRINT"
fi
exit 0
EOC
cat > "$t/DEBIAN/prerm" <<'EOC'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl disable --now ocspy-agent.timer >/dev/null 2>&1 || true
fi
exit 0
EOC
cat > "$t/DEBIAN/postrm" <<'EOC'
#!/bin/sh
set -e
[ "$1" = purge ] && rm -f /etc/ocspy/agent.env && rmdir --ignore-fail-on-non-empty /etc/ocspy 2>/dev/null
[ -d /run/systemd/system ] && systemctl daemon-reload || true
exit 0
EOC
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
Depends: python3, python3 (>= 3.11) | python3-tomli, openssl
Recommends: ocspy-agent
Section: admin
Priority: optional
Homepage: https://github.com/ykanello/OSV
Description: software inventory server with live vulnerability alerts
 Collects software inventories from ocspy agents, follows the OSV.dev (and NVD
 for Windows programs) vulnerability streams and raises alerts - web UI, Atom
 feed, webhook/SMTP notifications. Python standard library + SQLite only.
EOC
cat > "$t/DEBIAN/postinst" <<'EOC'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  if [ ! -e /etc/ocspy/ocspy.toml ]; then
    umask 077
    mkdir -p /etc/ocspy
    tok=$(python3 -m ocspy token); pw=$(python3 -m ocspy token | cut -c1-24)
    sed -e "s|CHANGE-ME|$tok|" -e "s|^admin_password = \"\"|admin_password = \"$pw\"|" \
        -e 's|^db = .*|db = "/var/lib/ocspy/ocspy.db"|' \
        -e 's|^# tls_cert = .*|tls_cert = "$CREDENTIALS_DIRECTORY/tls.crt"|' -e 's|^# tls_key = .*|tls_key = "$CREDENTIALS_DIRECTORY/tls.key"|' \
        -e 's|^listen = .*|listen = "0.0.0.0:8443"|' \
        /usr/share/ocspy/ocspy.example.toml > /etc/ocspy/ocspy.toml
    chmod 600 /etc/ocspy/ocspy.toml
    fp=
    if [ ! -e /etc/ocspy/tls.crt ]; then
      python3 -m ocspy gencert --dir /etc/ocspy --cn "$(hostname -f 2>/dev/null || hostname)" >/dev/null && fp=$(python3 -m ocspy fingerprint --cert /etc/ocspy/tls.crt)
    fi
    echo "ocspy-server: generated /etc/ocspy/ocspy.toml (agent token + web admin password, root-only)"
    echo "  and a self-signed TLS certificate /etc/ocspy/tls.crt (TLS 1.3 only). Listening on https://0.0.0.0:8443"
    echo "  Web UI: user 'admin', password in /etc/ocspy/ocspy.toml (browsers will warn about the self-signed certificate;"
    echo "  put your own certificate in /etc/ocspy/tls.crt + tls.key and restart to avoid that)."
    echo "  Enroll a machine (pins this server's certificate):"
    echo "    sudo ocspy-agent-configure https://$(hostname -f 2>/dev/null || hostname):8443 TOKEN --pin-sha256 $fp"
    echo "  TOKEN: sudo grep agent_token /etc/ocspy/ocspy.toml"
  fi
  command -v py3compile >/dev/null 2>&1 && py3compile -p ocspy-server || true
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    systemctl enable ocspy-server >/dev/null 2>&1 || true
    systemctl restart ocspy-server || echo "ocspy-server failed to start: journalctl -u ocspy-server" >&2
  fi
fi
exit 0
EOC
cat > "$t/DEBIAN/prerm" <<'EOC'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then systemctl disable --now ocspy-server >/dev/null 2>&1 || true; fi
command -v py3clean >/dev/null 2>&1 && py3clean -p ocspy-server || true
exit 0
EOC
cat > "$t/DEBIAN/postrm" <<'EOC'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  rm -f /etc/ocspy/ocspy.toml; rmdir --ignore-fail-on-non-empty /etc/ocspy 2>/dev/null || true
  rm -rf /var/lib/private/ocspy /var/lib/ocspy
fi
[ -d /run/systemd/system ] && systemctl daemon-reload || true
exit 0
EOC
finish ocspy-server "$t"
( cd "$out" && sha256sum *.deb > SHA256SUMS )
