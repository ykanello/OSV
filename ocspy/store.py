"""SQLite schema, inventory ingestion, vulnerability ingestion and matching."""
import hashlib
import json
import math
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from . import cpe as C
from . import versions as V

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts(
  id INTEGER PRIMARY KEY, hostname TEXT UNIQUE NOT NULL, os_id TEXT, os_version TEXT, os_pretty TEXT,
  kernel TEXT, arch TEXT, ip TEXT, cpus INTEGER, mem_mb INTEGER, ecosystem TEXT,
  first_seen TEXT, last_seen TEXT, machine_id TEXT);
CREATE TABLE IF NOT EXISTS software(
  id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  name TEXT NOT NULL, version TEXT NOT NULL, source TEXT NOT NULL, location TEXT NOT NULL DEFAULT '',
  src_name TEXT, src_version TEXT, eco TEXT, match_name TEXT, first_seen TEXT, publisher TEXT,
  UNIQUE(host_id,name,version,source,location));
CREATE INDEX IF NOT EXISTS software_match ON software(eco, match_name);
CREATE INDEX IF NOT EXISTS software_name ON software(name);
CREATE TABLE IF NOT EXISTS vulns(
  id TEXT PRIMARY KEY, summary TEXT, severity TEXT, cvss REAL, published TEXT, modified TEXT,
  aliases TEXT, url TEXT, withdrawn TEXT, ingested TEXT);
CREATE TABLE IF NOT EXISTS affected(
  id INTEGER PRIMARY KEY, vuln_id TEXT NOT NULL REFERENCES vulns(id) ON DELETE CASCADE,
  eco TEXT, package TEXT, ranges TEXT, versions TEXT);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected(eco, package);
CREATE INDEX IF NOT EXISTS affected_vuln ON affected(vuln_id);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  pkg TEXT, version TEXT, source TEXT, location TEXT NOT NULL DEFAULT '',
  vuln_id TEXT NOT NULL REFERENCES vulns(id) ON DELETE CASCADE, fixed TEXT,
  status TEXT NOT NULL DEFAULT 'open', first_seen TEXT, resolved_at TEXT, resolved_why TEXT, notified_at TEXT,
  UNIQUE(host_id,pkg,version,source,location,vuln_id));
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, id);
CREATE INDEX IF NOT EXISTS alerts_pkg ON alerts(pkg, version, source, status);   -- Software page: open alerts per installed package
CREATE INDEX IF NOT EXISTS alerts_vuln ON alerts(vuln_id, status);                -- Vulnerabilities page: open installs per advisory
CREATE TABLE IF NOT EXISTS feed_state(
  base TEXT PRIMARY KEY, cursor TEXT, wanted TEXT, last_run TEXT, last_error TEXT, last_count INTEGER);
CREATE TABLE IF NOT EXISTS cpe_map(
  id INTEGER PRIMARY KEY, pattern TEXT NOT NULL, publisher TEXT, vendor TEXT NOT NULL, product TEXT NOT NULL,
  source TEXT NOT NULL, UNIQUE(pattern,vendor,product));
CREATE TABLE IF NOT EXISTS cpe_tried(norm TEXT PRIMARY KEY, tried TEXT);
CREATE TABLE IF NOT EXISTS tracked(eco TEXT, package TEXT, synced TEXT, PRIMARY KEY(eco, package));
CREATE TABLE IF NOT EXISTS agent_tokens(
  id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT UNIQUE NOT NULL,
  host_id INTEGER REFERENCES hosts(id) ON DELETE CASCADE,   -- NULL: for a new host, bound by its first report
  created TEXT NOT NULL, expires TEXT NOT NULL,             -- expires only applies until the first use
  used TEXT);
CREATE INDEX IF NOT EXISTS agent_tokens_host ON agent_tokens(host_id);
"""

OS_SOURCES = ("dpkg", "rpm", "apk")
LANG_ECO = {"pip": "PyPI", "npm": "npm", "maven": "Maven"}
SEV_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path):
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    if "publisher" not in {r[1] for r in conn.execute("PRAGMA table_info(software)")}:   # upgrade older DBs
        conn.execute("ALTER TABLE software ADD COLUMN publisher TEXT")
    if "machine_id" not in {r[1] for r in conn.execute("PRAGMA table_info(hosts)")}:      # upgrade older DBs
        conn.execute("ALTER TABLE hosts ADD COLUMN machine_id TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS hosts_machine_id ON hosts(machine_id)")
    C.seed(conn)
    return conn


# ------------------------------------------------------------ normalisation
def host_ecosystem(h):
    """Map os-release data to the OSV ecosystem string used by advisories."""
    osid, ver = (h.get("os_id") or "").lower(), h.get("os_version") or ""
    major = ver.split(".")[0]
    if not ver:
        return None
    if osid == "debian":
        return f"Debian:{major}"
    if osid == "ubuntu":
        return f"Ubuntu:{ver}"
    if osid == "alpine":
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if osid == "rocky":
        return f"Rocky Linux:{major}"
    if osid == "almalinux":
        return f"AlmaLinux:{major}"
    return None


def norm_eco(eco):
    eco = re.sub(r":LTS$", "", eco or "")
    return eco


def norm_name(eco, name):
    if (eco or "").startswith("PyPI"):
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def derive(p, host_eco, rules):
    """(eco, match_name) for one reported package. Windows programs resolve through the CPE map."""
    if p["source"] == "win":
        hit = C.resolve(rules, p["name"], p.get("publisher"))
        return ("cpe", f"{hit[0]}:{hit[1]}") if hit else (None, p["name"])
    eco = sw_eco(p["source"], host_eco)
    return eco, norm_name(eco, p.get("src_name") or p["name"])


def sw_eco(source, host_eco):
    if source in OS_SOURCES:
        return host_eco
    return LANG_ECO.get(source)


# ------------------------------------------------------------ severity
def cvss3_score(vec):
    try:
        m = dict(p.split(":") for p in vec.split("/")[1:])
        S = m["S"] == "C"
        AV = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        AC = {"L": .77, "H": .44}[m["AC"]]
        PR = ({"N": .85, "L": .68, "H": .5} if S else {"N": .85, "L": .62, "H": .27})[m["PR"]]
        UI = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = (({"H": .56, "L": .22, "N": 0})[m[k]] for k in "CIA")
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if S else 6.42 * iss
    if imp <= 0:
        return 0.0
    base = min((1.08 if S else 1) * (imp + 8.22 * AV * AC * PR * UI), 10)
    return math.ceil(base * 10 - 1e-9) / 10


def label(score):
    if score is None:
        return "UNKNOWN"
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else "UNKNOWN"


def severity_of(obj):
    score = None
    for s in obj.get("severity", []):
        if s.get("type", "").startswith("CVSS_V3"):
            score = cvss3_score(s.get("score", ""))
    if score is not None:
        return label(score), score
    ds = str(obj.get("database_specific", {}).get("severity", "")).upper()
    ds = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}.get(ds, ds)
    return (ds if ds in SEV_RANK else "UNKNOWN"), None


# ------------------------------------------------------------ inventory
def _ins_alert(conn, host_id, sw, vuln_id, fixed):
    conn.execute(
        """INSERT INTO alerts(host_id,pkg,version,source,location,vuln_id,fixed,status,first_seen)
           VALUES(?,?,?,?,?,?,?, 'open', ?)
           ON CONFLICT(host_id,pkg,version,source,location,vuln_id) DO UPDATE SET
             fixed=excluded.fixed,
             notified_at=CASE WHEN status='resolved' THEN NULL ELSE notified_at END,
             resolved_at=CASE WHEN status='resolved' THEN NULL ELSE resolved_at END,
             status=CASE WHEN status='resolved' THEN 'open' ELSE status END""",
        (host_id, sw["name"], sw["version"], sw["source"], sw["location"], vuln_id, fixed, now()))


def match_software(conn, rows):
    """Evaluate software rows against stored advisories. Returns number of alerts touched."""
    n = 0
    for r in rows:
        if not r["eco"]:
            continue
        ver = r["src_version"] or r["version"]
        for a in conn.execute(
                """SELECT a.vuln_id,a.ranges,a.versions FROM affected a JOIN vulns v ON v.id=a.vuln_id
                   WHERE a.eco=? AND a.package=? AND v.withdrawn IS NULL""", (r["eco"], r["match_name"])):
            hit, fixed = V.is_affected(r["eco"], ver, json.loads(a["ranges"]), json.loads(a["versions"]))
            if hit:
                _ins_alert(conn, r["host_id"], r, a["vuln_id"], fixed)
                n += 1
    return n


# ------------------------------------------------------------ per-host agent tokens
TOKEN_PREFIX = "oct_"
TOKEN_TTL_HOURS = 24
# hosts that have reported with their own token: nothing but that token may change or delete them through the agent API
LOCKED = "(SELECT host_id FROM agent_tokens WHERE used IS NOT NULL AND host_id IS NOT NULL)"


class ReportRefused(Exception):
    """An inventory report that its token is not allowed to make."""


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def is_locked(conn, host_id):
    return conn.execute(f"SELECT ? IN {LOCKED}", (host_id,)).fetchone()[0] == 1


def issue_token(conn, host_id=None):
    """Create a token for an existing host, or (host_id=None) for a host that does not exist yet.
    Returns the token; only its hash is stored. A token already in use keeps working until the new one is first used."""
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    t = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    with conn:
        conn.execute("DELETE FROM agent_tokens WHERE used IS NULL AND expires<=?", (t.strftime(fmt),))
        if host_id is not None:      # at most one pending token per host
            conn.execute("DELETE FROM agent_tokens WHERE used IS NULL AND host_id=?", (host_id,))
        conn.execute("INSERT INTO agent_tokens(hash,host_id,created,expires) VALUES(?,?,?,?)",
                     (_hash(token), host_id, t.strftime(fmt), (t + timedelta(hours=TOKEN_TTL_HOURS)).strftime(fmt)))
    return token


def revoke_tokens(conn, host_id):
    with conn:
        conn.execute("DELETE FROM agent_tokens WHERE host_id=?", (host_id,))


def resolve_token_host(conn, token, h, host_eco, ts):
    """The host row a per-host token writes to. Unlike resolve_host, nothing the report claims (hostname, machine_id, ip)
    can select, merge or delete another row."""
    t = conn.execute("SELECT * FROM agent_tokens WHERE hash=?", (_hash(token),)).fetchone()
    if not t or (not t["used"] and t["expires"] <= ts):
        raise ReportRefused("bad token (unknown, revoked or expired)")
    vals = {**{k: h.get(k) for k in HOST_FIELDS}, "eco": host_eco, "ts": ts, "mid": h.get("machine_id") or None}
    host_id = t["host_id"]
    if vals["mid"] and conn.execute("SELECT 1 FROM hosts WHERE machine_id=? AND id IS NOT ?", (vals["mid"], host_id)).fetchone():
        vals["mid"] = None
    holder = conn.execute("SELECT id FROM hosts WHERE hostname=?", (vals["hostname"],)).fetchone()
    if host_id is None:
        if holder:
            raise ReportRefused("a host with this name already exists; issue the token from that host's page")
        host_id = conn.execute(
            """INSERT INTO hosts(hostname,os_id,os_version,os_pretty,kernel,arch,ip,cpus,mem_mb,ecosystem,first_seen,last_seen,machine_id)
               VALUES(:hostname,:os_id,:os_version,:os_pretty,:kernel,:arch,:ip,:cpus,:mem_mb,:eco,:ts,:ts,:mid)""", vals).lastrowid
    else:
        if holder and holder["id"] != host_id:      # renamed to a name that is taken: keep the old name
            vals["hostname"] = conn.execute("SELECT hostname FROM hosts WHERE id=?", (host_id,)).fetchone()[0]
        conn.execute(
            """UPDATE hosts SET hostname=:hostname,os_id=:os_id,os_version=:os_version,os_pretty=:os_pretty,kernel=:kernel,
                 arch=:arch,ip=:ip,cpus=:cpus,mem_mb=:mem_mb,ecosystem=:eco,last_seen=:ts,
                 machine_id=COALESCE(:mid,machine_id) WHERE id=:id""", {**vals, "id": host_id})
    if not t["used"]:
        conn.execute("UPDATE agent_tokens SET used=?, host_id=? WHERE id=?", (ts, host_id, t["id"]))
        conn.execute("DELETE FROM agent_tokens WHERE host_id=? AND id<?", (host_id, t["id"]))   # rotation: retire the old one
    return host_id


HOST_FIELDS = ("hostname", "os_id", "os_version", "os_pretty", "kernel", "arch", "ip", "cpus", "mem_mb")


def resolve_host(conn, h, host_eco, ts):
    """Find or create the row for the reporting machine and delete stale duplicates of it.

    Identity, in order: the agent's machine_id (a hash, survives renames); else the hostname.
    A machine that reports under a new name is the same row, renamed. Rows from older agents
    (no machine_id) that describe the same machine (same ip, arch, OS, kernel, cpus, memory) under
    another name are deleted, with their software and alerts: that is the renamed host's old entry."""
    vals = {**{k: h.get(k) for k in HOST_FIELDS}, "eco": host_eco, "ts": ts, "mid": h.get("machine_id") or None}
    row = None
    if vals["mid"]:
        row = conn.execute("SELECT id FROM hosts WHERE machine_id=? ORDER BY last_seen DESC", (vals["mid"],)).fetchone()
    if not row:
        row = conn.execute("SELECT id FROM hosts WHERE hostname=?", (vals["hostname"],)).fetchone()
    named = conn.execute("SELECT id FROM hosts WHERE hostname=?", (vals["hostname"],)).fetchone()
    if any(r and is_locked(conn, r["id"]) for r in (row, named)):
        raise ReportRefused("this host has its own token; the shared agent_token cannot report for it")
    if row:
        # free the name if another row holds it (it is a duplicate of this machine)
        conn.execute("DELETE FROM hosts WHERE hostname=? AND id!=?", (vals["hostname"], row["id"]))
        conn.execute(
            """UPDATE hosts SET hostname=:hostname,os_id=:os_id,os_version=:os_version,os_pretty=:os_pretty,kernel=:kernel,
                 arch=:arch,ip=:ip,cpus=:cpus,mem_mb=:mem_mb,ecosystem=:eco,last_seen=:ts,
                 machine_id=COALESCE(:mid,machine_id) WHERE id=:id""", {**vals, "id": row["id"]})
        host_id = row["id"]
    else:
        host_id = conn.execute(
            """INSERT INTO hosts(hostname,os_id,os_version,os_pretty,kernel,arch,ip,cpus,mem_mb,ecosystem,first_seen,last_seen,machine_id)
               VALUES(:hostname,:os_id,:os_version,:os_pretty,:kernel,:arch,:ip,:cpus,:mem_mb,:eco,:ts,:ts,:mid)""", vals).lastrowid
    if vals["mid"]:
        conn.execute(f"DELETE FROM hosts WHERE machine_id=? AND id!=? AND id NOT IN {LOCKED}", (vals["mid"], host_id))
    if vals["ip"]:
        conn.execute(
            f"""DELETE FROM hosts WHERE id!=? AND id NOT IN {LOCKED} AND machine_id IS NULL AND hostname!=? AND ip=? AND IFNULL(arch,'')=IFNULL(?,'')
                 AND IFNULL(os_id,'')=IFNULL(?,'') AND IFNULL(os_version,'')=IFNULL(?,'') AND IFNULL(kernel,'')=IFNULL(?,'')
                 AND IFNULL(cpus,-1)=IFNULL(?,-1) AND IFNULL(mem_mb,-1)=IFNULL(?,-1)""",
            (host_id, vals["hostname"], vals["ip"], vals["arch"], vals["os_id"], vals["os_version"], vals["kernel"], vals["cpus"],
             vals["mem_mb"]))
    return host_id


# One alert exists per installed binary package, so an advisory against the kernel repeats for linux-headers, linux-modules,
# linux-tools, ... (about ten packages built from one source). The UI and notifications collapse them: one entry per
# (host, source package, source version, install location, advisory). These fragments are shared by those queries.
SRC_JOIN = ("LEFT JOIN software s ON s.host_id=a.host_id AND s.name=a.pkg AND s.version=a.version "
            "AND s.source=a.source AND s.location=a.location")
GROUP_EXPR = ("a.host_id, COALESCE(s.match_name,a.pkg), COALESCE(s.src_version,s.version,a.version), "
              "a.source, a.location, a.vuln_id")
GROUP_KEY = ("a.host_id||'|'||COALESCE(s.match_name,a.pkg)||'|'||COALESCE(s.src_version,s.version,a.version)"
             "||'|'||a.source||'|'||a.location||'|'||a.vuln_id")


def alert_group(conn, alert_id):
    """Ids of all alerts collapsed together with `alert_id` (same group, same status)."""
    return [r[0] for r in conn.execute(
        f"""SELECT b.id FROM alerts a {SRC_JOIN}
            JOIN alerts b ON b.host_id=a.host_id AND b.vuln_id=a.vuln_id AND b.source=a.source AND b.location=a.location
                         AND b.status=a.status
            LEFT JOIN software t ON t.host_id=b.host_id AND t.name=b.pkg AND t.version=b.version AND t.source=b.source
                         AND t.location=b.location
            WHERE a.id=? AND COALESCE(t.match_name,b.pkg)=COALESCE(s.match_name,a.pkg)
              AND COALESCE(t.src_version,t.version,b.version)=COALESCE(s.src_version,s.version,a.version)""", (alert_id,))]


def delete_host(conn, host_id):
    """Delete a host with its software and alerts (foreign keys cascade). Returns True if it existed."""
    with conn:
        return conn.execute("DELETE FROM hosts WHERE id=?", (host_id,)).rowcount > 0


def ingest_inventory(conn, rep, token=None):
    """Store one report. token: the per-host token it was sent with; None = the shared agent_token.
    Raises ReportRefused (and changes nothing) if that token may not report for this host."""
    h = rep["host"]
    host_eco = host_ecosystem(h)
    ts = now()
    with conn:
        conn.execute("BEGIN IMMEDIATE")      # the token/lock checks and the writes they allow are one transaction
        host_id = resolve_token_host(conn, token, h, host_eco, ts) if token else resolve_host(conn, h, host_eco, ts)
        rules = C.load_rules(conn)
        incoming = {}
        for p in rep.get("packages", []):
            if not p.get("name") or not p.get("version"):
                continue
            incoming[(p["name"], p["version"], p["source"], p.get("location") or "")] = p
        have = {(r["name"], r["version"], r["source"], r["location"]): r["id"]
                for r in conn.execute("SELECT id,name,version,source,location FROM software WHERE host_id=?", (host_id,))}
        for k, sid in have.items():
            if k not in incoming:
                conn.execute("DELETE FROM software WHERE id=?", (sid,))
        new_ids = []
        for k, p in incoming.items():
            eco, mname = derive(p, host_eco, rules)
            if k in have:   # refresh derived columns (e.g. host OS upgraded, new CPE mapping)
                conn.execute("UPDATE software SET eco=?,match_name=?,src_name=?,src_version=?,publisher=? WHERE id=?",
                             (eco, mname, p.get("src_name"), p.get("src_version"), p.get("publisher"), have[k]))
            else:
                cur = conn.execute(
                    """INSERT INTO software(host_id,name,version,source,location,src_name,src_version,eco,match_name,first_seen,publisher)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (host_id, p["name"], p["version"], p["source"], k[3], p.get("src_name"), p.get("src_version"), eco, mname, ts,
                     p.get("publisher")))
                new_ids.append(cur.lastrowid)
            if eco in ("PyPI", "npm", "Maven", "cpe"):
                conn.execute("INSERT OR IGNORE INTO tracked(eco,package) VALUES(?,?)", (eco, mname))
        # alerts whose software vanished (upgraded/removed) are resolved
        conn.execute(
            """UPDATE alerts SET status='resolved', resolved_at=?, resolved_why='package updated or removed'
               WHERE host_id=? AND status!='resolved' AND NOT EXISTS(
                 SELECT 1 FROM software s WHERE s.host_id=alerts.host_id AND s.name=alerts.pkg AND s.version=alerts.version
                   AND s.source=alerts.source AND s.location=alerts.location)""", (ts, host_id))
        # (re)match everything new + everything on this host whose eco may have changed
        rows = conn.execute("SELECT * FROM software WHERE host_id=?", (host_id,)).fetchall()
        match_software(conn, rows)
    return host_id, len(new_ids)


# ------------------------------------------------------------ vulnerabilities
def make_filter(conn):
    os_eco = {r[0] for r in conn.execute(
        "SELECT DISTINCT eco FROM software WHERE eco IS NOT NULL AND source IN ('dpkg','rpm','apk')")}
    tracked = {(r[0], r[1]) for r in conn.execute("SELECT eco,package FROM tracked")}
    return lambda eco, name: eco in os_eco or (eco, name) in tracked


def upsert_vuln(conn, obj, relevant):
    """Store an OSV record (only the parts relevant to our inventory) and re-match. Returns True if stored."""
    vid = obj["id"]
    aff = []
    for a in obj.get("affected", []):
        pkg = a.get("package") or {}
        eco = norm_eco(pkg.get("ecosystem"))
        name = norm_name(eco, pkg.get("name", ""))
        if eco and name and relevant(eco, name):
            aff.append((eco, name, json.dumps(a.get("ranges", [])), json.dumps(a.get("versions", []))))
    if not aff:
        conn.execute("DELETE FROM vulns WHERE id=?", (vid,))   # no longer relevant (cascade)
        return False
    sev, score = severity_of(obj)
    summary = obj.get("summary") or (obj.get("details") or "").strip().split("\n")[0][:300]
    aliases = ",".join(obj.get("aliases", []) + obj.get("upstream", []))
    url = next((r["url"] for r in obj.get("references", []) if r.get("type") == "ADVISORY"),
               (obj.get("references") or [{}])[0].get("url"))
    conn.execute(
        """INSERT INTO vulns(id,summary,severity,cvss,published,modified,aliases,url,withdrawn,ingested)
           VALUES(?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET summary=excluded.summary,severity=excluded.severity,cvss=excluded.cvss,
             published=excluded.published,modified=excluded.modified,aliases=excluded.aliases,url=excluded.url,
             withdrawn=excluded.withdrawn,ingested=excluded.ingested""",
        (vid, summary, sev, score, obj.get("published"), obj.get("modified"), aliases, url,
         obj.get("withdrawn"), now()))
    conn.execute("DELETE FROM affected WHERE vuln_id=?", (vid,))
    conn.executemany("INSERT INTO affected(vuln_id,eco,package,ranges,versions) VALUES(?,?,?,?,?)",
                     [(vid, *a) for a in aff])
    refresh_vuln_alerts(conn, vid, withdrawn=bool(obj.get("withdrawn")))
    return True


def refresh_vuln_alerts(conn, vid, withdrawn=False):
    hits = set()
    if not withdrawn:
        for a in conn.execute("SELECT * FROM affected WHERE vuln_id=?", (vid,)).fetchall():
            for r in conn.execute("SELECT * FROM software WHERE eco=? AND match_name=?", (a["eco"], a["package"])).fetchall():
                ok, fixed = V.is_affected(a["eco"], r["src_version"] or r["version"],
                                          json.loads(a["ranges"]), json.loads(a["versions"]))
                if ok:
                    _ins_alert(conn, r["host_id"], r, vid, fixed)
                    hits.add((r["host_id"], r["name"], r["version"], r["source"], r["location"]))
    for al in conn.execute("SELECT id,host_id,pkg,version,source,location FROM alerts WHERE vuln_id=? AND status!='resolved'",
                           (vid,)).fetchall():
        if (al["host_id"], al["pkg"], al["version"], al["source"], al["location"]) not in hits:
            conn.execute("UPDATE alerts SET status='resolved',resolved_at=?,resolved_why=? WHERE id=?",
                         (now(), "advisory withdrawn" if withdrawn else "advisory changed", al["id"]))


def reresolve_windows(conn):
    """Re-apply the CPE map to already-inventoried Windows programs (after a mapping was added)."""
    with conn:
        rules = C.load_rules(conn)
        for r in conn.execute("SELECT id,name,publisher,eco FROM software WHERE source='win'").fetchall():
            eco, m = derive({"source": "win", "name": r["name"], "publisher": r["publisher"]}, None, rules)
            conn.execute("UPDATE software SET eco=?,match_name=? WHERE id=?", (eco, m, r["id"]))
            if eco:
                conn.execute("INSERT OR IGNORE INTO tracked(eco,package) VALUES(?,?)", (eco, m))
        match_software(conn, conn.execute("SELECT * FROM software WHERE source='win' AND eco='cpe'").fetchall())
