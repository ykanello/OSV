"""Management report: one self-contained HTML file (inline CSS and SVG, no scripts, no external requests), printable to PDF.

Everything is counted the way the dashboard counts: one finding per (host, source package, version, install location,
advisory), so a kernel advisory is one finding, not one per linux-headers/-modules/-tools package."""
from datetime import datetime, timedelta, timezone
from html import escape as e

from . import __version__, store
from .charts import SEV_COLOR, SEV_TINT, SEVERITIES, sev_chart

GK, SJ = store.GROUP_KEY, store.SRC_JOIN
SEV_RANK_SQL = "CASE v.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END"
STALE_DAYS = 7
TOP = 10

CSS = ("""body{font:14px/1.45 system-ui,-apple-system,'Segoe UI',sans-serif;color:#202226;max-width:980px;margin:0 auto;padding:24px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:28px 0 8px;border-bottom:2px solid #202226;padding-bottom:3px}
.sub{color:#555;margin:4px 0 0}table{border-collapse:collapse;width:100%;margin:6px 0}
td,th{border-bottom:1px solid #ddd;padding:4px 7px;text-align:left;vertical-align:top}th{background:#f4f5f5;font-size:13px}
.n{text-align:right;white-space:nowrap}.tiles{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}
.tile{flex:1 1 150px;border:1px solid #ddd;border-radius:6px;padding:10px 12px}.tile b{display:block;font-size:26px}
.tile span{color:#555;font-size:13px}small,.note{color:#555;font-size:12.5px}svg.chart{width:100%;max-width:640px;height:auto;display:block}
svg.chart text{font:13px system-ui,sans-serif;fill:#202226}svg.chart .v{font-weight:600}svg.chart .ax{stroke:#c7c9cc;stroke-width:1}
.pill{display:inline-block;padding:0 .5em;border-radius:3px}.warn{background:#fff4e0;border-left:4px solid #FF9830;padding:6px 10px;margin:6px 0}
"""
       + "".join(f".{k}{{background:rgba({v},.30)}}" for k, v in SEV_TINT.items())
       + "@media print{body{padding:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}")


def _table(headers, rows, empty="Nothing to report."):
    if not rows:
        return f'<p class="note">{e(empty)}</p>'
    head = "".join(f"<th{' class=n' if h.startswith('#') else ''}>{e(h.lstrip('#'))}</th>" for h in headers)
    return f"<table><tr>{head}</tr>{''.join(rows)}</table>"


def _age_days(ts, now):
    try:
        return (now - datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).days
    except (TypeError, ValueError):
        return None


def collect(conn, now):
    """All numbers of the report, as plain data (also what the tests check)."""
    q = lambda sql, *a: conn.execute(sql, a).fetchall()
    d = {"hosts": q("SELECT COUNT(*) FROM hosts")[0][0], "components": q("SELECT COUNT(*) FROM software")[0][0]}
    d["by_sev"], d["fixable_by_sev"] = {}, {}
    for r in q(f"""SELECT v.severity,COUNT(DISTINCT {GK}),COUNT(DISTINCT CASE WHEN a.fixed IS NOT NULL THEN {GK} END)
                   FROM alerts a JOIN vulns v ON v.id=a.vuln_id {SJ} WHERE a.status='open' GROUP BY 1"""):
        d["by_sev"][r[0]], d["fixable_by_sev"][r[0]] = r[1], r[2]
    d["open"] = sum(d["by_sev"].values())
    d["fixable"] = sum(d["fixable_by_sev"].values())
    per = {}
    for r in q(f"""SELECT a.host_id,v.severity,COUNT(DISTINCT {GK}) FROM alerts a JOIN vulns v ON v.id=a.vuln_id {SJ}
                   WHERE a.status='open' GROUP BY 1,2"""):
        per.setdefault(r[0], {})[r[1]] = r[2]
    d["host_rows"] = []
    for h in q("""SELECT h.id,h.hostname,h.os_pretty,h.ecosystem,h.last_seen,(SELECT COUNT(*) FROM software WHERE host_id=h.id) pkgs FROM hosts h"""):
        sev = per.get(h["id"], {})
        d["host_rows"].append({**dict(h), "sev": sev, "total": sum(sev.values()), "age": _age_days(h["last_seen"], now)})
    d["host_rows"].sort(key=lambda h: (-h["sev"].get("CRITICAL", 0), -h["sev"].get("HIGH", 0), -h["total"], h["hostname"].lower()))
    d["top_vulns"] = q(f"""SELECT v.id,v.severity,v.cvss,v.summary,COUNT(DISTINCT a.host_id) hosts,COUNT(DISTINCT {GK}) installs,
                                  MAX(a.fixed IS NOT NULL) fixable
                           FROM alerts a JOIN vulns v ON v.id=a.vuln_id {SJ}
                           WHERE a.status='open' AND v.severity IN ('CRITICAL','HIGH') GROUP BY v.id
                           ORDER BY {SEV_RANK_SQL} DESC, COALESCE(v.cvss,0) DESC, hosts DESC, v.id LIMIT {TOP}""")
    d["actions"] = q(f"""SELECT COALESCE(s.match_name,a.pkg) src,COUNT(DISTINCT a.host_id) hosts,COUNT(DISTINCT a.vuln_id) vulns,
                                COUNT(DISTINCT CASE WHEN v.severity IN ('CRITICAL','HIGH') THEN a.vuln_id END) serious
                         FROM alerts a JOIN vulns v ON v.id=a.vuln_id {SJ}
                         WHERE a.status='open' AND a.fixed IS NOT NULL GROUP BY src
                         ORDER BY serious DESC, vulns DESC, src LIMIT {TOP}""")
    d["unchecked_hosts"] = [h for h in d["host_rows"] if not h["ecosystem"] and not _is_windows(conn, h["id"])]
    d["windows_unmapped"] = q("SELECT COUNT(DISTINCT name) FROM software WHERE source='win' AND eco IS NULL")[0][0]
    d["stale_hosts"] = [h for h in d["host_rows"] if h["age"] is not None and h["age"] >= STALE_DAYS]
    cover = dict(q("SELECT eco,COUNT(*) FROM affected GROUP BY eco"))
    used = [cover.get(h["ecosystem"], 0) for h in d["host_rows"] if h["ecosystem"]]
    # an OS whose feed holds under 5% of the records of the best-covered OS in use: "no findings" there proves little
    d["thin_hosts"] = [{**h, "records": cover.get(h["ecosystem"], 0), "best": max(used)} for h in d["host_rows"]
                       if h["ecosystem"] and used and cover.get(h["ecosystem"], 0) < 0.05 * max(used)]
    d["feeds"] = q("SELECT base,last_run,last_error FROM feed_state ORDER BY base")
    return d


def _is_windows(conn, host_id):
    return conn.execute("SELECT 1 FROM software WHERE host_id=? AND source='win' LIMIT 1", (host_id,)).fetchone() is not None


def build(conn, now=None):
    now = now or datetime.now(timezone.utc)
    d = collect(conn, now)
    by, serious = d["by_sev"], d["by_sev"].get("CRITICAL", 0) + d["by_sev"].get("HIGH", 0)
    serious_fix = d["fixable_by_sev"].get("CRITICAL", 0) + d["fixable_by_sev"].get("HIGH", 0)
    when = now.strftime("%Y-%m-%d %H:%M UTC")
    tiles = "".join(f'<div class="tile"><b>{v}</b><span>{e(t)}</span></div>' for v, t in (
        (d["hosts"], "hosts monitored"), (d["components"], "installed components"), (d["open"], "open findings"),
        (serious, "critical or high"), (d["fixable"], "with a fix available")))

    points = []
    if serious:
        hosts_serious = sum(1 for h in d["host_rows"] if h["sev"].get("CRITICAL", 0) + h["sev"].get("HIGH", 0))
        points.append(f"{serious} open findings are critical or high severity, on {hosts_serious} of {d['hosts']} hosts; "
                      f"{serious_fix} of them have a fixed version available.")
    elif d["open"]:
        points.append("No critical or high severity findings are open.")
    if d["open"]:
        points.append(f"{d['fixable']} of {d['open']} open findings ({round(100 * d['fixable'] / d['open'])}%) have a fixed version available: "
                      "updating the packages listed below resolves them.")
        if by.get("UNKNOWN"):
            points.append(f"{by['UNKNOWN']} findings have no severity rating in the advisory feeds (typically older CVE records); "
                          "they are counted but not ranked.")
    else:
        points.append("There are no open findings." if d["hosts"] else "No hosts have reported yet.")
    summary = "<ul>" + "".join(f"<li>{e(p)}</li>" for p in points) + "</ul>"

    hrows = []
    for h in d["host_rows"]:
        cells = "".join(f'<td class="n{" " + k if h["sev"].get(k) else ""}">{h["sev"].get(k, 0)}</td>' for k in SEVERITIES[:4])
        flag = ""
        if not h["ecosystem"] and h in d["unchecked_hosts"]:
            flag = " <small>(OS not supported for matching)</small>"
        elif h["age"] is not None and h["age"] >= STALE_DAYS:
            flag = f" <small>(last report {h['age']} days ago)</small>"
        hrows.append(f'<tr><td>{e(h["hostname"])}{flag}</td><td>{e(h["os_pretty"] or "")}</td><td class="n">{h["pkgs"]}</td>{cells}'
                     f'<td class="n">{h["sev"].get("UNKNOWN", 0)}</td><td class="n"><b>{h["total"]}</b></td></tr>')
    vrows = [f'<tr><td class="{e(v["severity"])}">{e(v["severity"])}{" " + str(v["cvss"]) if v["cvss"] else ""}</td><td>{e(v["id"])}</td>'
             f'<td>{e((v["summary"] or "")[:150])}</td><td class="n">{v["hosts"]}</td><td>{"yes" if v["fixable"] else "no"}</td></tr>'
             for v in d["top_vulns"]]
    arows = [f'<tr><td>{e(a["src"])}</td><td class="n">{a["hosts"]}</td><td class="n">{a["serious"]}</td><td class="n">{a["vulns"]}</td></tr>'
             for a in d["actions"]]

    notes = []
    if d["unchecked_hosts"]:
        notes.append("Not checked for vulnerabilities (the operating system has no advisory feed here, for example an end-of-life release): "
                     + ", ".join(e(h["hostname"]) for h in d["unchecked_hosts"]) + ". A clean result for these hosts means \"unknown\", not \"secure\".")
    for h in d["thin_hosts"]:
        notes.append(f"{e(h['hostname'])} ({e(h['os_pretty'] or h['ecosystem'])}): the advisory feed holds only {h['records']} records for this OS "
                     f"(against {h['best']} for the best-covered one), so {h['total']} findings may reflect missing data rather than a secure host.")
    if d["stale_hosts"]:
        notes.append(f"Not reported for {STALE_DAYS} days or more: " + ", ".join(f'{e(h["hostname"])} ({h["age"]} d)' for h in d["stale_hosts"])
                     + ". Their numbers may be out of date.")
    if d["windows_unmapped"]:
        notes.append(f"{d['windows_unmapped']} Windows programs are inventoried but not mapped to a vendor/product, so they cannot raise findings.")
    errs = [f for f in d["feeds"] if f["last_error"]]
    if errs:
        notes.append("Vulnerability feed errors on the last run: " + "; ".join(f'{e(f["base"])}: {e(f["last_error"])}' for f in errs) + ".")
    last = max((f["last_run"] for f in d["feeds"] if f["last_run"]), default=None)
    synced = " (feeds last synced " + e(last.replace("T", " ").replace("Z", " UTC")) + ")" if last else ""
    cov = "".join(f'<div class="warn">{n}</div>' for n in notes) or '<p class="note">No coverage gaps detected.</p>'

    body = f"""<h1>Vulnerability management report</h1>
<p class="sub">Generated {when} &middot; software inventory checked against vulnerability advisories{synced}</p>
<div class="tiles">{tiles}</div>
<h2>Summary</h2>{summary}
<h2>Open findings by severity</h2>{sev_chart(by)}
<h2>Hosts, most exposed first</h2>
{_table(["Host", "Operating system", "#Components", "#Critical", "#High", "#Medium", "#Low", "#Unknown", "#Open"], hrows, "No hosts.")}
<h2>Most serious vulnerabilities</h2>
<p class="note">Critical and high severity, worst first (CVSS, then number of hosts affected).</p>
{_table(["Severity", "Advisory", "Summary", "#Hosts", "Fix available"], vrows, "No critical or high severity findings are open.")}
<h2>Where to act first</h2>
<p class="note">Software with a fixed version available, ranked by the critical/high advisories that updating it resolves.</p>
{_table(["Software (source package)", "#Hosts", "#Critical/high advisories", "#All advisories"], arows, "No open finding has a fix available.")}
<h2>Coverage and data quality</h2>{cov}
<h2>How to read this report</h2>
<p class="note">A finding is one advisory affecting one software package on one host. Packages built from the same source (for example the
several packages of a Linux kernel) count once. Severity is the CVSS rating from the advisory; "unknown" means none was published.
Data comes from the agent inventories and the OSV, Debian/Ubuntu and NVD advisory feeds. Generated by ocspy {e(__version__)}.</p>"""
    return (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
            f'<title>Vulnerability management report {now.strftime("%Y-%m-%d")}</title><style>{CSS}</style><body>{body}</body></html>')


def filename(now=None):
    return f"ocspy-report-{(now or datetime.now(timezone.utc)).strftime('%Y-%m-%d')}.html"
