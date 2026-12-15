"""NVD (CVE API 2.0) feed for programs that have no OSV ecosystem - i.e. Windows applications.

Windows program -> CPE vendor:product (cpe.py map) -> NVD CVEs whose cpeMatch entries name that product,
evaluated against the installed version. Same shape as the OSV flow: per-product back-fill, then a
lastModified change stream.
"""
import json
import re
import time
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone

from . import cpe as C
from . import feed, store

BASE = "https://services.nvd.nist.gov/rest/json/"
DELAY = 6.5            # NVD allows 5 requests / 30 s without an API key (50 with one)
WINDOW = timedelta(days=119)   # API maximum for lastMod ranges is 120 days
_last = [0.0]


def _call(path, params, key, delay):
    wait = _last[0] + (0.7 if key else delay) - time.time()
    if wait > 0:
        time.sleep(wait)
    _last[0] = time.time()
    # a CPE escape (notepad\+\+) must go out as %5C: NVD answers 400 to a raw backslash
    url = BASE + path + "?" + urllib.parse.urlencode(params, safe=":*")
    return json.loads(feed._get(url, timeout=120, headers={"apiKey": key} if key else None))


def _pages(path, params, key, delay):
    start = 0
    while True:
        res = _call(path, {**params, "startIndex": start, "resultsPerPage": 2000}, key, delay)
        yield res
        start += res.get("resultsPerPage", 0)
        if not res.get("resultsPerPage") or start >= res.get("totalResults", 0):
            return


def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


# ---------------------------------------------------------------- parsing
def matches_by_product(cve):
    """{ 'vendor:product': [ {exact|si|se|ei|ee} ... ] } for application CPEs flagged vulnerable.
    Simplification: for AND-configurations (app running on OS/hardware) the platform half is ignored."""
    out = {}
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parsed = C.parse_criteria(m.get("criteria", ""))
                if not parsed or parsed[0] != "a":
                    continue
                _, vendor, product, ver = parsed
                if ver == "-":
                    continue
                e = {}
                if ver not in ("*", ""):
                    e["exact"] = ver
                for src, dst in (("versionStartIncluding", "si"), ("versionStartExcluding", "se"),
                                 ("versionEndIncluding", "ei"), ("versionEndExcluding", "ee")):
                    if m.get(src):
                        e[dst] = m[src]
                out.setdefault(f"{vendor}:{product}", []).append(e)
    return out


def severity(cve):
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(k, []):
            d = m.get("cvssData", {})
            score = d.get("baseScore")
            if score is not None:
                return store.label(float(score)), float(score)
    return "UNKNOWN", None


def upsert_cve(conn, cve, relevant):
    cid = cve["id"]
    prods = {p: m for p, m in matches_by_product(cve).items() if relevant("cpe", p)}
    other = conn.execute("""SELECT 1 FROM vulns v WHERE v.id=? AND EXISTS(
                            SELECT 1 FROM affected a WHERE a.vuln_id=v.id AND a.eco!='cpe')""", (cid,)).fetchone()
    if other:      # same id already stored from an OSV source: never clobber it
        return False
    if not prods:
        conn.execute("DELETE FROM vulns WHERE id=?", (cid,))
        return False
    sev, score = severity(cve)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    rejected = cve.get("vulnStatus") == "Rejected"
    refs = cve.get("references") or [{}]
    conn.execute(
        """INSERT INTO vulns(id,summary,severity,cvss,published,modified,aliases,url,withdrawn,ingested)
           VALUES(?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET summary=excluded.summary,severity=excluded.severity,cvss=excluded.cvss,
             published=excluded.published,modified=excluded.modified,url=excluded.url,withdrawn=excluded.withdrawn,
             ingested=excluded.ingested""",
        (cid, desc.split("\n")[0][:300], sev, score, cve.get("published"), cve.get("lastModified"), "",
         f"https://nvd.nist.gov/vuln/detail/{cid}", store.now() if rejected else None, store.now()))
    conn.execute("DELETE FROM affected WHERE vuln_id=?", (cid,))
    conn.executemany("INSERT INTO affected(vuln_id,eco,package,ranges,versions) VALUES(?, 'cpe', ?, ?, '[]')",
                     [(cid, p, json.dumps(m)) for p, m in prods.items()])
    store.refresh_vuln_alerts(conn, cid, withdrawn=rejected)
    return True


# ---------------------------------------------------------------- CPE auto-suggestion
def _alnum(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def suggest(conn, key, delay, log, limit=5):
    """Conservative auto-mapping of unmapped programs via the NVD CPE dictionary.
    Accepts only when the product name equals the program name AND the vendor appears in the publisher."""
    rows = conn.execute("""SELECT name,publisher FROM software WHERE source='win' AND eco IS NULL GROUP BY name,publisher""").fetchall()
    seen, n = set(), 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for r in rows:
        norm = C.normalise(r["name"])
        if not norm or norm in seen or n >= limit:
            continue
        seen.add(norm)
        if conn.execute("SELECT 1 FROM cpe_tried WHERE norm=? AND tried>?", (norm, cutoff)).fetchone():
            continue
        try:
            res = _call("cpes/2.0", {"keywordSearch": norm, "resultsPerPage": 50}, key, delay)
        except Exception as e:
            log(f"nvd cpe lookup '{norm}': {e}")
            return n
        n += 1
        found = set()
        for p in res.get("products", []):
            c = p.get("cpe", {})
            parsed = C.parse_criteria(c.get("cpeName", ""))
            if not parsed or parsed[0] != "a" or c.get("deprecated"):
                continue
            _, vendor, product, _v = parsed
            titles = [t["title"] for t in c.get("titles", []) if t.get("lang") == "en"]
            same_name = _alnum(product) == _alnum(norm) or any(_alnum(C.normalise(t)) == _alnum(norm) for t in titles)
            if same_name and _alnum(vendor) and _alnum(vendor) in _alnum(r["publisher"]):
                found.add((vendor, product))
        with conn:
            conn.execute("INSERT OR REPLACE INTO cpe_tried(norm,tried) VALUES(?,?)", (norm, store.now()))
            if len(found) == 1:
                v, p = next(iter(found))
                conn.execute("INSERT OR IGNORE INTO cpe_map(pattern,publisher,vendor,product,source) VALUES(?,NULL,?,?, 'auto')",
                             ("^" + re.escape(norm) + "$", v, p))
                log(f"nvd: auto-mapped '{norm}' -> {v}:{p}")
    if n:
        store.reresolve_windows(conn)
    return n


# ---------------------------------------------------------------- sync
def sync(conn, cfg, log=print):
    key, delay = cfg.get("api_key", ""), cfg.get("delay", DELAY)
    count, err = 0, None
    st = conn.execute("SELECT cursor FROM feed_state WHERE base='NVD'").fetchone()
    now = datetime.now(timezone.utc)     # taken BEFORE the back-fill so nothing modified meanwhile is missed
    new_cursor = st["cursor"] if st else None
    try:
        suggest(conn, key, delay, log)
        # 1. back-fill products we have not looked up yet
        for r in conn.execute("SELECT package FROM tracked WHERE eco='cpe' AND synced IS NULL LIMIT 15").fetchall():
            vendor, _, product = r["package"].partition(":")
            try:
                for res in _pages("cves/2.0", {"virtualMatchString": f"cpe:2.3:a:{C.escape(vendor)}:{C.escape(product)}"}, key, delay):
                    rel = store.make_filter(conn)
                    for v in res.get("vulnerabilities", []):
                        with conn:
                            count += upsert_cve(conn, v["cve"], rel)
            except urllib.error.HTTPError as e:
                if e.code in (403, 408, 429) or e.code >= 500:
                    raise              # rate limit / outage: stop here, the whole cycle is retried later
                log(f"NVD: back-fill of {r['package']} failed ({e}); continuing with the others")
                continue               # rejected for this product only: it stays unsynced, but must not block the rest
            with conn:
                conn.execute("UPDATE tracked SET synced=? WHERE eco='cpe' AND package=?", (store.now(), r["package"]))
        # 2. change stream
        start = datetime.fromisoformat(st["cursor"]) if st and st["cursor"] else now
        cursor = start
        for _ in range(3):      # bounded catch-up per run
            end = min(now, cursor + WINDOW)
            if end <= cursor:
                break
            for res in _pages("cves/2.0", {"lastModStartDate": _ts(cursor), "lastModEndDate": _ts(end)}, key, delay):
                rel = store.make_filter(conn)
                for v in res.get("vulnerabilities", []):
                    with conn:
                        count += upsert_cve(conn, v["cve"], rel)
            cursor = end
        new_cursor = cursor.isoformat()
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        log(f"NVD: sync failed: {err}")
    with conn:
        conn.execute(
            """INSERT INTO feed_state(base,cursor,wanted,last_run,last_error,last_count) VALUES('NVD',?,NULL,?,?,?)
               ON CONFLICT(base) DO UPDATE SET cursor=excluded.cursor,last_run=excluded.last_run,
                 last_error=excluded.last_error,last_count=excluded.last_count""",
            (new_cursor, store.now(), err, count))
    log(f"NVD: {count} relevant CVEs processed")
    return count
