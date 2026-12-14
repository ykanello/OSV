#!/bin/sh
# usage: sudo packaging/install.sh server|agent
set -eu
cd "$(dirname "$0")/.."
install -d /opt/ocspy /etc/ocspy
case "${1:-}" in
server)
  cp -r ocspy /opt/ocspy/
  [ -e /etc/ocspy/ocspy.toml ] || { install -m 600 ocspy.example.toml /etc/ocspy/ocspy.toml
    sed -i "s|CHANGE-ME|$(python3 -m ocspy token)|" /etc/ocspy/ocspy.toml
    echo "edit /etc/ocspy/ocspy.toml (admin_password, notify)"; }
  install -m 644 packaging/ocspy-server.service /etc/systemd/system/
  systemctl daemon-reload && systemctl enable --now ocspy-server ;;
agent)
  install -m 755 agent.py /opt/ocspy/agent.py
  [ -e /etc/ocspy/agent.env ] || { printf 'OCSPY_SERVER=http://CHANGE-ME:8080\nOCSPY_TOKEN=CHANGE-ME\nOCSPY_EXTRA_ARGS=\n' > /etc/ocspy/agent.env
    chmod 600 /etc/ocspy/agent.env; echo "edit /etc/ocspy/agent.env, then: systemctl enable --now ocspy-agent.timer"; }
  install -m 644 packaging/ocspy-agent.service packaging/ocspy-agent.timer /etc/systemd/system/
  systemctl daemon-reload ;;
*) echo "usage: $0 server|agent" >&2; exit 1 ;;
esac
