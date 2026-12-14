"""Notifications for new open alerts: webhook(s), SMTP, external command. The web UI/Atom feed always work."""
import json
import smtplib
import subprocess
import urllib.request
from email.message import EmailMessage

from . import store


def pending(conn, min_sev="LOW", only_fixable=False):
    rank = store.SEV_RANK.get(min_sev.upper(), 1)
    rows = conn.execute(
        """SELECT a.id,a.pkg,a.version,a.source,a.fixed,h.hostname,v.id AS vuln,v.summary,v.severity,v.cvss,v.url
           FROM alerts a JOIN hosts h ON h.id=a.host_id JOIN vulns v ON v.id=a.vuln_id
           WHERE a.status='open' AND a.notified_at IS NULL AND (? = 0 OR a.fixed IS NOT NULL)
           ORDER BY COALESCE(v.cvss,0) DESC, a.id""", (int(only_fixable),)).fetchall()
    # UNKNOWN severity always passes: better a noisy alert than a silent miss
    return [dict(r) for r in rows if r["severity"] == "UNKNOWN" or store.SEV_RANK.get(r["severity"], 0) >= rank]


def render(alerts, limit=40):
    lines = [f"{len(alerts)} new vulnerable software installation(s):", ""]
    for a in alerts[:limit]:
        fix = f" -> fixed in {a['fixed']}" if a["fixed"] else " (no fix known)"
        lines.append(f"[{a['severity']}{' ' + str(a['cvss']) if a['cvss'] else ''}] {a['hostname']}: "
                     f"{a['pkg']} {a['version']}  {a['vuln']}{fix}")
    if len(alerts) > limit:
        lines.append(f"... and {len(alerts) - limit} more")
    return "\n".join(lines)


def _webhook(url, text, alerts):
    body = json.dumps({"text": text, "content": text, "alerts": alerts}).encode()   # Slack/Mattermost/Discord-friendly
    urllib.request.urlopen(urllib.request.Request(url, body, {"Content-Type": "application/json"}), timeout=15).read()


def _smtp(cfg, text, n):
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = f"[ocspy] {n} new vulnerable installation(s)", cfg["from"], ", ".join(cfg["to"])
    msg.set_content(text)
    with smtplib.SMTP(cfg["host"], cfg.get("port", 25), timeout=20) as s:
        if cfg.get("starttls"):
            s.starttls()
        if cfg.get("user"):
            s.login(cfg["user"], cfg.get("password", ""))
        s.send_message(msg)


def run(conn, cfg, log=print):
    """Send one digest of all un-notified open alerts. Returns number of alerts notified."""
    n = cfg.get("notify", {})
    alerts = pending(conn, n.get("min_severity", "LOW"), n.get("only_fixable", False))
    if not alerts:
        return 0
    text, ok = render(alerts), False
    for url in n.get("webhooks", []):
        try:
            _webhook(url, text, alerts)
            ok = True
        except Exception as e:
            log(f"webhook failed: {e}")
    if n.get("smtp"):
        try:
            _smtp(n["smtp"], text, len(alerts))
            ok = True
        except Exception as e:
            log(f"smtp failed: {e}")
    if n.get("command"):
        try:
            subprocess.run(n["command"], shell=True, input=json.dumps({"text": text, "alerts": alerts}).encode(),
                           check=True, timeout=60)
            ok = True
        except Exception as e:
            log(f"command failed: {e}")
    if not ok:
        return 0
    with conn:
        conn.executemany("UPDATE alerts SET notified_at=? WHERE id=?", [(store.now(), a["id"]) for a in alerts])
    log(f"notified {len(alerts)} alert(s)")
    return len(alerts)
