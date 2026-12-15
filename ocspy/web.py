"""Minimal server-rendered web UI + agent/JSON/Atom endpoints. No JavaScript."""
import base64
import hmac
import json
import re
import urllib.parse
from html import escape as e
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import cpe as C
from . import store, tlsutil

# Grafana palette: red / orange / yellow / blue, neutral gray for unknown, Grafana primary blue for links.
SEV_COLOR = {"CRITICAL": "#F2495C", "HIGH": "#FF9830", "MEDIUM": "#FADE2A", "LOW": "#5794F2", "UNKNOWN": "#9FA7B3"}
SEV_TINT = {"CRITICAL": "242,73,92", "HIGH": "255,152,48", "MEDIUM": "250,222,42", "LOW": "87,148,242", "UNKNOWN": "159,167,179"}

CSS = ("""body{font:14px/1.4 system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:0 1em;color:#202226}
a{color:#3871DC}nav a{margin-right:1em}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:3px 6px;text-align:left;vertical-align:top}
th{background:#f4f5f5}"""
       + "".join(f".{k}{{background:rgba({v},.28)}}" for k, v in SEV_TINT.items())
       + """.resolved{color:#888}.n{text-align:right}form{display:inline}input,button{font:inherit}small{color:#666}
.sev{display:inline-block;padding:0 .5em;border-radius:3px}svg.chart{width:100%;max-width:640px;height:auto;display:block;margin:.5em 0}
svg.chart text{font:13px system-ui,sans-serif;fill:#202226}svg.chart .v{font-weight:600}svg.chart .ax{stroke:#c7c9cc;stroke-width:1}""")

SEV_SQL = "CASE v.severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END"


def page(title, body):
    nav = " ".join(f'<a href="{u}">{t}</a>' for u, t in
                   [("/", "Dashboard"), ("/alerts", "Alerts"), ("/hosts", "Hosts"), ("/software", "Software"),
                    ("/vulns", "Vulnerabilities"), ("/cpe", "Windows mapping"), ("/feeds", "Feed status")])
    return (f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>{e(title)} - ocspy</title><style>{CSS}</style><nav><h2>ocspy</h2>{nav}</nav><h3>{e(title)}</h3>{body}").encode()


def table(headers, rows):
    h = "".join(f"<th>{e(x)}</th>" for x in headers)
    return f"<table><tr>{h}</tr>{''.join(rows)}</table>" if rows else "<p><i>nothing here</i></p>"


def alert_rows(rs, ack=True):
    out = []
    for r in rs:
        form = (f'<form method=post action="/alerts/ack"><input type=hidden name=id value={r["id"]}>'
                f'<button>ack</button></form>') if ack and r["status"] == "open" else ""
        cv = f' {r["cvss"]}' if r["cvss"] else ""
        more = f" &middot; +{r['members'] - 1} more from {e(r['srcpkg'])}" if r["members"] > 1 else ""
        out.append(
            f'<tr class="{e(r["status"])}"><td class="{e(r["severity"])}">{e(r["severity"])}{cv}</td>'
            f'<td><a href="/host?id={r["host_id"]}">{e(r["hostname"])}</a></td>'
            f'<td><a href="/software?name={urllib.parse.quote(r["pkg"])}">{e(r["pkg"])}</a> {e(r["version"])} <small>{e(r["source"])}{more}</small></td>'
            f'<td><a href="/vuln?id={urllib.parse.quote(r["vuln_id"])}">{e(r["vuln_id"])}</a><br><small>{e(r["summary"] or "")[:140]}</small></td>'
            f'<td>{e(r["fixed"] or "no fix known")}</td><td><small>{e(r["first_seen"])}</small></td>'
            f'<td>{e(r["status"])} {form}</td></tr>')
    return out


def like_pat(text):
    """LIKE pattern for a case-insensitive substring match; % _ and \\ in the input are literal."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def intval(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def host_select(db, selected, name="host"):
    opts = "".join(f'<option value="{r["id"]}"{" selected" if r["id"] == selected else ""}>{e(r["hostname"])}</option>'
                   for r in db.execute("SELECT id,hostname FROM hosts ORDER BY hostname"))
    return f'<select name={name}><option value="">all hosts</option>{opts}</select>'


def sev_select(selected):
    opts = "".join(f'<option{" selected" if x == selected else ""}>{x}</option>' for x in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"))
    return f'<select name=severity><option value="">all severities</option>{opts}</select>'


def qurl(path, **kw):
    kw = {k: v for k, v in kw.items() if v not in (None, "")}
    return path + ("?" + urllib.parse.urlencode(kw) if kw else "")


def sev_chart(by):
    """Open alerts per severity as horizontal bars (inline SVG, no JavaScript). Each bar links to the filtered alert list."""
    order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    if not any(by.get(k, 0) for k in order):
        return "<p><i>No open alerts.</i></p>"
    top, row, thick, x0, span = max(by.get(k, 0) for k in order), 32, 20, 96, 440
    out = [f'<svg class=chart viewBox="0 0 640 {row * len(order) + 4}" role=img aria-label="Open alerts by severity">']
    for i, k in enumerate(order):
        n, y = by.get(k, 0), 4 + i * row
        w = round(n / top * span)
        out.append(f'<a href="{e(qurl("/alerts", status="open", severity=k))}"><title>{k}: {n} open alerts</title>'
                   f'<rect x=0 y={y} width=640 height={row} fill=transparent />'
                   f'<text x=0 y={y + 15}>{k.capitalize()}</text>')
        if w:
            r = min(4, w)
            out.append(f'<path fill="{SEV_COLOR[k]}" d="M{x0},{y + 2}h{w - r}a{r},{r} 0 0 1 {r},{r}v{thick - 2 * r}a{r},{r} 0 0 1 -{r},{r}h-{w - r}z" />')
        out.append(f'<text class=v x={x0 + w + 8} y={y + 15}>{n}</text></a>')
    out.append(f'<line class=ax x1={x0} y1=2 x2={x0} y2={row * len(order) + 2} /></svg>')
    return "".join(out)


ALERT_SQL = f"""SELECT a.*,h.hostname,v.summary,v.severity,v.cvss FROM alerts a JOIN hosts h ON h.id=a.host_id
                JOIN vulns v ON v.id=a.vuln_id"""      # raw, one row per binary package: JSON API and Atom feed
# UI lists: one row per source package (see store.GROUP_EXPR); id is the lowest alert id of the group, members its size.
# Append WHERE ... GROUP BY {store.GROUP_EXPR}, a.status ORDER BY ...
GROUPED_SQL = f"""SELECT MIN(a.id) id,a.host_id,a.pkg,a.version,a.source,a.location,a.vuln_id,a.fixed,a.status,a.first_seen,
                  h.hostname,v.summary,v.severity,v.cvss,COUNT(*) members,COALESCE(s.match_name,a.pkg) srcpkg
                  FROM alerts a JOIN hosts h ON h.id=a.host_id JOIN vulns v ON v.id=a.vuln_id {store.SRC_JOIN}"""
GROUP_BY = f"GROUP BY {store.GROUP_EXPR}, a.status"
NOTE = "<p><small>Counted once per source package: a kernel's headers, modules and tools are one entry.</small></p>"
ALERT_HDR = ["Severity", "Host", "Installed", "Vulnerability", "Fixed in", "First seen", "Status"]


def make_handler(cfg, dbfactory, sync_event):
    s = cfg.get("server", {})
    token, user, pw = s.get("agent_token", ""), s.get("admin_user", "admin"), s.get("admin_password", "")

    class H(BaseHTTPRequestHandler):
        server_version = "ocspy"
        timeout = 60        # per socket operation; also bounds a stalled TLS handshake (done lazily, in the worker thread)

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _auth(self):
            if not pw:
                return True
            h = self.headers.get("Authorization", "")
            if h.startswith("Basic "):
                try:
                    u, _, p = base64.b64decode(h[6:]).decode().partition(":")
                    if hmac.compare_digest(u, user) and hmac.compare_digest(p, pw):
                        return True
                except Exception:
                    pass
            self._send(401, b"auth required", "text/plain", [("WWW-Authenticate", 'Basic realm="ocspy"')])
            return False

        # ------------------------------------------------------------ GET
        def do_GET(self):
            if not self._auth():
                return
            u = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            db = dbfactory()
            try:
                fn = {"/": self.dashboard, "/alerts": self.alerts, "/hosts": self.hosts, "/host": self.host, "/host/delete": self.host_delete,
                      "/software": self.software, "/vulns": self.vulns, "/vuln": self.vuln, "/feeds": self.feeds, "/cpe": self.cpe,
                      "/api/alerts": self.api_alerts, "/alerts.atom": self.atom}.get(u.path)
                if not fn:
                    return self._send(404, page("Not found", "<p>no such page</p>"))
                fn(db, q)
            finally:
                db.close()

        def dashboard(self, db, q):
            c = lambda sql: db.execute(sql).fetchone()[0]
            by = {r[0]: r[1] for r in db.execute(
                f"SELECT v.severity,COUNT(DISTINCT {store.GROUP_KEY}) FROM alerts a JOIN vulns v ON v.id=a.vuln_id {store.SRC_JOIN} "
                "WHERE a.status='open' GROUP BY 1")}
            sev = " &middot; ".join(f'<span class="sev {k}">{k}: {by.get(k, 0)}</span>'
                                    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"))
            top = db.execute(f"{GROUPED_SQL} WHERE a.status='open' {GROUP_BY} ORDER BY {SEV_SQL} DESC, COALESCE(v.cvss,0) DESC, a.id DESC LIMIT 25").fetchall()
            body = (f"<p>{c('SELECT COUNT(*) FROM hosts')} hosts &middot; {c('SELECT COUNT(*) FROM software')} installed components "
                    f"&middot; {c('SELECT COUNT(DISTINCT name) FROM software')} distinct &middot; {c('SELECT COUNT(*) FROM vulns')} relevant advisories</p>"
                    f"<p>Open alerts: {sev}</p>" + sev_chart(by) + NOTE + table(ALERT_HDR, alert_rows(top)) + '<p><a href="/alerts">all alerts</a></p>')
            self._send(200, page("Dashboard", body))

        def alerts(self, db, q):
            st = q.get("status", "open")
            host, pkg, sev = intval(q.get("host")), q.get("pkg", "").strip(), q.get("severity", "")
            where, args = ["a.status=?"], [st]
            if host is not None:
                where.append("a.host_id=?")
                args.append(host)
            if pkg:
                where.append("a.pkg LIKE ? ESCAPE '\\'")
                args.append(like_pat(pkg))
            if sev:
                where.append("v.severity=?")
                args.append(sev)
            rows = db.execute(f"{GROUPED_SQL} WHERE {' AND '.join(where)} {GROUP_BY} ORDER BY {SEV_SQL} DESC, a.id DESC LIMIT 1000", args).fetchall()
            keep = {"host": host, "pkg": pkg, "severity": sev}
            tabs = " | ".join(f'<a href="{e(qurl("/alerts", status=x, **keep))}">{x}</a>' for x in ("open", "acked", "resolved"))
            clear = f' <a href="{e(qurl("/alerts", status=st))}">clear</a>' if (host is not None or pkg or sev) else ""
            form = (f'<form method=get action=/alerts><input type=hidden name=status value="{e(st)}">{host_select(db, host)} '
                    f'<input name=pkg value="{e(pkg)}" placeholder="package contains"> {sev_select(sev)} <button>filter</button>{clear}</form>')
            shown = f"<p><small>{len(rows)} shown{' (limit 1000)' if len(rows) == 1000 else ''}</small></p>"
            self._send(200, page(f"Alerts ({st})", f"<p>{tabs} &middot; <a href='/alerts.atom'>atom</a> &middot; <a href='/api/alerts'>json</a></p>"
                                 + form + shown + NOTE + table(ALERT_HDR, alert_rows(rows))))

        def hosts(self, db, q):
            rows = [f'<tr><td><a href="/host?id={r["id"]}">{e(r["hostname"])}</a></td><td>{e(r["os_pretty"] or "")}</td>'
                    f'<td>{e(r["ip"] or "")}</td><td class=n>{r["pkgs"]}</td><td class=n><a href="/alerts?host={r["id"]}">{r["open_alerts"]}</a></td><td>{e(r["last_seen"])}</td>'
                    f'<td><a href="/host/delete?id={r["id"]}">delete</a></td></tr>'
                    for r in db.execute(f"""SELECT h.*,(SELECT COUNT(*) FROM software WHERE host_id=h.id) pkgs,
                         (SELECT COUNT(DISTINCT {store.GROUP_KEY}) FROM alerts a {store.SRC_JOIN} WHERE a.host_id=h.id AND a.status='open') open_alerts
                         FROM hosts h ORDER BY open_alerts DESC, hostname""")]
            self._send(200, page("Hosts", table(["Host", "OS", "IP", "Components", "Open alerts", "Last seen", ""], rows)))

        def host(self, db, q):
            h = db.execute("SELECT * FROM hosts WHERE id=?", (q.get("id", 0),)).fetchone()
            if not h:
                return self._send(404, page("Not found", ""))
            al = db.execute(f"{GROUPED_SQL} WHERE a.host_id=? AND a.status!='resolved' {GROUP_BY} ORDER BY {SEV_SQL} DESC", (h["id"],)).fetchall()
            flt = q.get("q", "").strip()
            sw = [f'<tr><td><a href="/software?name={urllib.parse.quote(r["name"])}">{e(r["name"])}</a></td><td>{e(r["version"])}</td><td>{e(r["source"])}</td><td><small>{e(r["location"])}</small></td>'
                  f'<td>{"" if r["eco"] else ("<small>unmapped - <a href=/cpe>map it</a></small>" if r["source"] == "win" else "<small>not matchable</small>")}</td></tr>'
                  for r in db.execute("SELECT * FROM software WHERE host_id=? AND name LIKE ? ESCAPE '\\' ORDER BY source,name",
                                      (h["id"], like_pat(flt)))]
            hid = h["id"]
            clear = f" <a href=/host?id={hid}>clear</a>" if flt else ""
            swform = (f'<form method=get action=/host><input type=hidden name=id value="{hid}">'
                      f'<input name=q value="{e(flt)}" placeholder="package contains"> <button>filter</button>{clear}</form>')
            info = (f"<p>{e(h['os_pretty'] or '')} &middot; kernel {e(h['kernel'] or '')} &middot; {e(h['arch'] or '')} &middot; {h['cpus']} cpu &middot; "
                    f"{h['mem_mb']} MB &middot; {e(h['ip'] or '')}<br><small>advisory ecosystem: {e(h['ecosystem'] or 'unknown - OS not supported for matching')}"
                    f" &middot; last seen {e(h['last_seen'])}</small></p>")
            info += f'<p><a href="/host/delete?id={h["id"]}">Delete this host</a></p>'
            self._send(200, page(h["hostname"], info + "<h4>Vulnerable components</h4>" + table(ALERT_HDR, alert_rows(al))
                                 + f"<h4>Installed software ({len(sw)})</h4>" + swform + table(["Name", "Version", "Source", "Location", ""], sw)))

        def host_delete(self, db, q):
            h = db.execute("SELECT * FROM hosts WHERE id=?", (q.get("id", 0),)).fetchone()
            if not h:
                return self._send(404, page("Not found", ""))
            n = db.execute("SELECT COUNT(*) FROM software WHERE host_id=?", (h["id"],)).fetchone()[0]
            self._send(200, page("Delete " + h["hostname"], (
                f"<p>Delete host <b>{e(h['hostname'])}</b> ({e(h['ip'] or '')}) with its {n} components and all its alerts? "
                f"This cannot be undone. If its agent is still running, the host reappears at its next report.</p>"
                f'<form method=post action=/hosts/delete><input type=hidden name=id value="{h["id"]}">'
                f'<button>Yes, delete</button></form> <a href="/host?id={h["id"]}">Cancel</a>')))

        def software(self, db, q):
            name, flt = q.get("name"), q.get("q", "").strip()
            host, vuln_only = intval(q.get("host")), q.get("vuln") == "1"
            if name:
                rows = [f'<tr><td><a href="/host?id={r["host_id"]}">{e(r["hostname"])}</a></td><td>{e(r["version"])}</td><td>{e(r["source"])}</td>'
                        f'<td><small>{e(r["location"])}</small></td><td>{r["open_alerts"]}</td></tr>'
                        for r in db.execute("""SELECT s.*,h.hostname,(SELECT COUNT(*) FROM alerts a WHERE a.host_id=s.host_id AND a.pkg=s.name
                             AND a.version=s.version AND a.source=s.source AND a.location=s.location AND a.status='open') open_alerts
                             FROM software s JOIN hosts h ON h.id=s.host_id WHERE s.name=? ORDER BY s.version, h.hostname""", (name,))]
                nav = f'<p><a href="{e(qurl("/alerts", pkg=name))}">alerts for this package</a> &middot; <a href="/software">all software</a></p>'
                return self._send(200, page(f"Software: {name}", nav + table(["Host", "Version", "Source", "Location", "Open alerts"], rows)))
            where, args = ["s.name LIKE ? ESCAPE '\\'"], [like_pat(flt)]
            if host is not None:
                where.append("s.host_id=?")
                args.append(host)
            scope = " AND a.host_id=s.host_id" if host is not None else ""
            having = " HAVING vulnerable>0" if vuln_only else ""
            rows = [f'<tr><td><a href="/software?name={urllib.parse.quote(r["name"])}">{e(r["name"])}</a></td><td>{e(r["version"])}</td>'
                    f'<td>{e(r["source"])}</td><td class=n>{r["hosts"]}</td><td class=n>{r["vulnerable"] or ""}</td></tr>'
                    for r in db.execute(f"""SELECT name,version,source,COUNT(DISTINCT host_id) hosts,
                         (SELECT COUNT(DISTINCT a.vuln_id) FROM alerts a WHERE a.pkg=s.name AND a.version=s.version AND a.source=s.source
                            AND a.status='open'{scope}) vulnerable
                         FROM software s WHERE {' AND '.join(where)} GROUP BY name,version,source{having}
                         ORDER BY vulnerable DESC, name LIMIT 2000""", args)]
            clear = ' <a href="/software">clear</a>' if (flt or host is not None or vuln_only) else ""
            form = (f'<form method=get action=/software><input name=q value="{e(flt)}" placeholder="package contains"> {host_select(db, host)} '
                    f'<label><input type=checkbox name=vuln value=1{" checked" if vuln_only else ""}> vulnerable only</label> '
                    f'<button>search</button>{clear}</form>')
            self._send(200, page("Software", form + table(["Name", "Version", "Source", "Hosts", "Open vulns"], rows)))

        def vulns(self, db, q):
            rows = [f'<tr><td class="{e(r["severity"])}">{e(r["severity"])} {r["cvss"] or ""}</td><td><a href="/vuln?id={urllib.parse.quote(r["id"])}">{e(r["id"])}</a></td>'
                    f'<td>{e(r["summary"] or "")[:160]}</td><td class=n>{r["n"]}</td><td><small>{e(r["modified"] or "")[:19]}</small></td></tr>'
                    for r in db.execute(f"""SELECT v.*,(SELECT COUNT(DISTINCT {store.GROUP_KEY}) FROM alerts a {store.SRC_JOIN} WHERE a.vuln_id=v.id AND a.status='open') n FROM vulns v
                         ORDER BY modified DESC LIMIT 300""")]
            self._send(200, page("Latest relevant advisories", table(["Severity", "ID", "Summary", "Affected installs", "Modified"], rows)))

        def vuln(self, db, q):
            v = db.execute("SELECT * FROM vulns WHERE id=?", (q.get("id", ""),)).fetchone()
            if not v:
                return self._send(404, page("Not found", ""))
            al = db.execute(f"{GROUPED_SQL} WHERE a.vuln_id=? {GROUP_BY} ORDER BY a.status, h.hostname", (v["id"],)).fetchall()
            link = f'<a href="{e(v["url"])}" rel="noreferrer">{e(v["url"])}</a>' if (v["url"] or "").startswith("http") else ""
            self._send(200, page(v["id"], f'<p class="{e(v["severity"])}">{e(v["severity"])} {v["cvss"] or ""}</p><p>{e(v["summary"] or "")}</p>'
                                 f'<p><small>aliases: {e(v["aliases"] or "-")} &middot; published {e(v["published"] or "")} &middot; modified {e(v["modified"] or "")}'
                                 f' {"&middot; WITHDRAWN" if v["withdrawn"] else ""}</small><br>{link}</p>' + table(ALERT_HDR, alert_rows(al))))

        def feeds(self, db, q):
            rows = [f'<tr><td>{e(r["base"])}</td><td>{e(r["cursor"] or "")}</td><td>{e(r["last_run"] or "")}</td><td>{r["last_count"]}</td>'
                    f'<td>{e(r["last_error"] or "ok")}</td></tr>' for r in db.execute("SELECT * FROM feed_state ORDER BY base")]
            self._send(200, page("Vulnerability feed", '<form method=post action="/feeds/sync"><button>sync now</button></form>'
                                 + table(["Ecosystem", "Stream cursor", "Last run", "Advisories", "Status"], rows)))

        def cpe(self, db, q):
            un = db.execute("""SELECT name,publisher,COUNT(DISTINCT host_id) hosts FROM software
                               WHERE source='win' AND eco IS NULL GROUP BY name,publisher ORDER BY hosts DESC, name LIMIT 300""").fetchall()
            rows = [f'<tr><td>{e(r["name"])}</td><td>{e(r["publisher"] or "")}</td><td class=n>{r["hosts"]}</td><td>'
                    f'<form method=post action="/cpe/map"><input type=hidden name=name value="{e(r["name"])}">'
                    f'<input type=hidden name=publisher value="{e(r["publisher"] or "")}">'
                    f'<input name=vendor size=14 placeholder=vendor required> : <input name=product size=18 placeholder=product required> '
                    f'<button>map</button></form></td></tr>' for r in un]
            mp = [f'<tr><td>{e(r["pattern"])}</td><td>{e(r["vendor"])}:{e(r["product"])}</td><td>{e(r["source"])}</td></tr>'
                  for r in db.execute("SELECT * FROM cpe_map ORDER BY source DESC, vendor")]
            self._send(200, page("Windows program -> CPE mapping",
                "<p>Windows programs can only be checked against NVD once they are mapped to a CPE <code>vendor:product</code> "
                "(look it up at <code>nvd.nist.gov/products/cpe/search</code>). Unmapped programs are inventoried but never alert.</p>"
                "<h4>Unmapped programs</h4>" + table(["Program", "Publisher", "Hosts", "CPE vendor : product"], rows)
                + "<h4>Mappings</h4>" + table(["Name pattern (normalised)", "CPE", "Source"], mp)))

        def api_alerts(self, db, q):
            rows = db.execute(f"{ALERT_SQL} WHERE a.id>? ORDER BY a.id LIMIT 1000", (int(q.get("after", 0) or 0),)).fetchall()
            self._send(200, json.dumps([dict(r) for r in rows]).encode(), "application/json")

        def atom(self, db, q):
            rows = db.execute(f"{ALERT_SQL} WHERE a.status='open' ORDER BY a.id DESC LIMIT 100").fetchall()
            ent = "".join(
                f"<entry><id>urn:ocspy:alert:{r['id']}</id><title>{e(r['severity'])}: {e(r['pkg'])} {e(r['version'])} on {e(r['hostname'])} - {e(r['vuln_id'])}</title>"
                f"<updated>{e(r['first_seen'])}</updated><summary>{e(r['summary'] or '')} Fixed in: {e(r['fixed'] or 'n/a')}</summary></entry>" for r in rows)
            xml = (f'<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom"><id>urn:ocspy:alerts</id>'
                   f'<title>ocspy open alerts</title><updated>{store.now()}</updated>{ent}</feed>')
            self._send(200, xml.encode(), "application/atom+xml")

        # ------------------------------------------------------------ POST
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n > 64 << 20:
                return self._send(413, b"too large", "text/plain")
            body = self.rfile.read(n)
            if self.path == "/api/inventory":
                got = self.headers.get("Authorization", "")
                if not token or not hmac.compare_digest(got, "Bearer " + token):
                    return self._send(403, b"bad token", "text/plain")
                try:
                    rep = json.loads(body)
                    if not rep["host"]["hostname"]:
                        raise ValueError("hostname")
                except (ValueError, KeyError, TypeError):
                    return self._send(400, b"bad report", "text/plain")
                db = dbfactory()
                try:
                    hid, new = store.ingest_inventory(db, rep)
                    openn = db.execute("SELECT COUNT(*) FROM alerts WHERE host_id=? AND status='open'", (hid,)).fetchone()[0]
                finally:
                    db.close()
                return self._send(200, json.dumps({"host_id": hid, "new_components": new, "open_alerts": openn}).encode(), "application/json")
            if not self._auth():
                return
            origin = self.headers.get("Origin")           # CSRF: browsers always send Origin on cross-site POSTs
            if origin and urllib.parse.urlparse(origin).netloc != self.headers.get("Host"):
                return self._send(403, b"cross-origin", "text/plain")
            form = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
            if self.path == "/alerts/ack":
                db = dbfactory()
                try:
                    with db:
                        db.executemany("UPDATE alerts SET status='acked' WHERE id=? AND status='open'",
                                       [(i,) for i in store.alert_group(db, intval(form.get("id")))])
                finally:
                    db.close()
                return self._send(303, b"", "text/plain", [("Location", self.headers.get("Referer") or "/")])
            if self.path == "/hosts/delete":
                db = dbfactory()
                try:
                    try:
                        store.delete_host(db, int(form.get("id", "")))
                    except ValueError:
                        pass
                finally:
                    db.close()
                return self._send(303, b"", "text/plain", [("Location", "/hosts")])
            if self.path == "/cpe/map":
                v, p, n = (form.get(k, "").strip().lower() for k in ("vendor", "product", "name"))
                norm = C.normalise(form.get("name", ""))
                if v and p and norm and ":" not in v + p:
                    db = dbfactory()
                    try:
                        with db:
                            db.execute("INSERT OR IGNORE INTO cpe_map(pattern,publisher,vendor,product,source) VALUES(?,NULL,?,?, 'user')",
                                       ("^" + re.escape(norm) + "$", v, p))
                        store.reresolve_windows(db)
                    finally:
                        db.close()
                    sync_event.set()      # fetch that product's CVEs now
                return self._send(303, b"", "text/plain", [("Location", "/cpe")])
            if self.path == "/feeds/sync":
                sync_event.set()
                return self._send(303, b"", "text/plain", [("Location", "/feeds")])
            self._send(404, b"not found", "text/plain")

    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True
    ctx = None

    def get_request(self):
        sock, addr = self.socket.accept()
        if self.ctx:   # handshake happens on first read inside the handler thread, so a slow client cannot stall accept()
            sock = self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def handle_error(self, request, client_address):
        pass            # failed handshakes / resets by scanners are noise, not errors


def serve(cfg, dbfactory, sync_event):
    s = cfg.get("server", {})
    host, _, port = s.get("listen", "127.0.0.1:8080").rpartition(":")
    srv = Server((host or "127.0.0.1", int(port)), make_handler(cfg, dbfactory, sync_event))
    srv.ctx = tlsutil.server_context(s)
    return srv
