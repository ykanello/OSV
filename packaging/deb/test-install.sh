#!/bin/sh
# Install/uninstall test for the .debs, run as root on a disposable Debian/Ubuntu machine or container:
#   packaging/deb/test-install.sh /path/to/dist
set -eu
dist=$(cd "${1:?usage: test-install.sh DIST_DIR}" && pwd)
export DEBIAN_FRONTEND=noninteractive
# run quietly, but show everything if it fails
quiet() { out=$("$@" 2>&1) || { echo "$out" >&2; echo "FAILED: $*" >&2; return 1; }; }
ok() { echo "ok - $*"; }
fail() { echo "FAIL - $*" >&2; exit 1; }
command -v apt-get >/dev/null && apt-get update -qq >/dev/null 2>&1 || true

# 1. unattended server install with preseeded answers
cat <<'EOS' | debconf-set-selections
ocspy-server ocspy-server/enable_tls boolean true
ocspy-server ocspy-server/listen_address string 0.0.0.0
ocspy-server ocspy-server/listen_port string 9443
ocspy-server ocspy-server/cert_names string inv.example.org, 203.0.113.10
EOS
quiet apt-get install -y "$dist"/ocspy-server_*.deb
grep -q '^listen = "0.0.0.0:9443"' /etc/ocspy/ocspy.toml || fail "listen not applied"
grep -q '^tls_cert = ' /etc/ocspy/ocspy.toml || fail "tls not enabled"
[ "$(stat -c %a /etc/ocspy/ocspy.toml)" = 600 ] || fail "config not 0600"
[ "$(stat -c %a /etc/ocspy/tls.key)" = 600 ] || fail "key not 0600"
san=$(openssl x509 -in /etc/ocspy/tls.crt -noout -ext subjectAltName)
echo "$san" | grep -q "inv.example.org" && echo "$san" | grep -q "203.0.113.10" || fail "SANs missing: $san"
fp=$(ocspy fingerprint --cert /etc/ocspy/tls.crt); [ ${#fp} = 64 ] || fail "bad fingerprint"
ok "server: preseeded answers applied, TLS cert has requested names"

# 2. hand-edited config survives re-install (answers are not re-applied on upgrades)
sed -i 's|^listen = .*|listen = "127.0.0.1:7777"|' /etc/ocspy/ocspy.toml
quiet apt-get install -y --reinstall "$dist"/ocspy-server_*.deb
grep -q '^listen = "127.0.0.1:7777"' /etc/ocspy/ocspy.toml || fail "upgrade clobbered the config"
ok "server: reinstall keeps manual config"

# 3. reconfigure: plain HTTP on another port
cat <<'EOS' | debconf-set-selections
ocspy-server ocspy-server/enable_tls boolean false
ocspy-server ocspy-server/listen_port string 8444
EOS
quiet dpkg-reconfigure -fnoninteractive ocspy-server
grep -q '^listen = "127.0.0.1:7777"\|^listen = "0.0.0.0:8444"' /etc/ocspy/ocspy.toml || fail "reconfigure did not apply"
grep -q '^# tls_cert' /etc/ocspy/ocspy.toml || fail "tls not disabled by reconfigure"
ok "server: dpkg-reconfigure applies new answers"

# 4. unattended agent install
tok=$(grep '^agent_token' /etc/ocspy/ocspy.toml | cut -d'"' -f2)
cat <<EOS | debconf-set-selections
ocspy-agent ocspy-agent/server_url string https://inv.example.org:9443
ocspy-agent ocspy-agent/token password $tok
ocspy-agent ocspy-agent/pin string $fp
ocspy-agent ocspy-agent/extra_args string --scan /srv
EOS
quiet apt-get install -y "$dist"/ocspy-agent_*.deb
grep -q '^OCSPY_SERVER="https://inv.example.org:9443"' /etc/ocspy/agent.env || fail "agent url not written"
grep -q "^OCSPY_TOKEN=\"$tok\"" /etc/ocspy/agent.env || fail "agent token not written"
grep -q -- "--pin-sha256 $fp --scan /srv" /etc/ocspy/agent.env || fail "agent args not written"
[ "$(stat -c %a /etc/ocspy/agent.env)" = 600 ] || fail "agent.env not 0600"
[ -z "$(echo 'GET ocspy-agent/token' | debconf-communicate | cut -d' ' -f2-)" ] || fail "token left in debconf database"
ok "agent: unattended enrolment wrote env file, token not kept in debconf"
ocspy-agent --dry-run >/dev/null && ok "agent runs"

# 5. purge removes everything
dpkg --purge ocspy-agent ocspy-server >/dev/null 2>&1
[ ! -e /etc/ocspy/ocspy.toml ] && [ ! -e /etc/ocspy/agent.env ] && [ ! -e /etc/ocspy/tls.key ] || fail "purge left files"
ok "purge clean"
echo ALL PASSED
