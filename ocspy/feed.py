"""Vulnerability stream: follows the OSV.dev per-ecosystem change feed.

OS ecosystems (Debian, Ubuntu, Alpine, Rocky, Alma): bootstrap from <eco>/all.zip once, then poll
<eco>/modified_id.csv and fetch every advisory modified since the cursor.
Language ecosystems (PyPI, npm, Maven): too large to mirror, so only advisories for packages we actually
inventory are kept: new packages are back-filled through api.osv.dev, then the same change stream is followed.
"""
import csv
import io
import json
import os
import tempfile
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

from . import store

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com/"
API = "https://api.osv.dev/v1/query"
OS_BASES = {"Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux"}
MAX_STREAM = 3000          # advisories fetched per ecosystem per run (rest is picked up next run)
UA = {"User-Agent": "ocspy/0.1"}


def _get(url, data=None, timeout=60, headers=None):
    req = urllib.request.Request(url, data=data, headers={**UA, **(headers or {}), **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def tskey(ts):   # normalise fractional seconds so string comparison is safe
    base, _, frac = ts.rstrip("Z").partition(".")
    return base + "." + frac.ljust(9, "0")


def _enc(s):
    return urllib.parse.quote(s, safe="")


def read_changes(base):
    rows = []
    for ts, vid in csv.reader(io.StringIO(_get(f"{BUCKET}{_enc(base)}/modified_id.csv", timeout=120).decode())):
        rows.append((tskey(ts), vid))
    return rows   # newest first


def bootstrap(conn, base, wanted, log):
    changes = read_changes(base)
    cursor = changes[0][0] if changes else tskey("1970-01-01T00:00:00Z")
    rel = store.make_filter(conn)
    n = 0
    with tempfile.NamedTemporaryFile(suffix=".zip") as tmp:
        log(f"{base}: downloading all.zip …")
        req = urllib.request.Request(f"{BUCKET}{_enc(base)}/all.zip", headers=UA)
        with urllib.request.urlopen(req, timeout=300) as r:
            while chunk := r.read(1 << 20):
                tmp.write(chunk)
        tmp.flush()
        with zipfile.ZipFile(tmp.name) as z:
            names = z.namelist()
            for i, nm in enumerate(names):
                if not nm.endswith(".json"):
                    continue
                with conn:
                    n += store.upsert_vuln(conn, json.loads(z.read(nm)), rel)
    return cursor, n


def stream(conn, base, cursor, log):
    changes = read_changes(base)
    todo = []
    for ts, vid in changes:
        if ts <= cursor:
            break
        todo.append((ts, vid))
    todo = todo[-MAX_STREAM:]            # oldest of the unseen first, bounded
    if not todo:
        return cursor, 0
    rel = store.make_filter(conn)

    def fetch(item):
        try:
            return item[0], json.loads(_get(f"{BUCKET}{_enc(base)}/{_enc(item[1])}.json"))
        except Exception as e:   # one bad record must not stall the stream
            log(f"{base}: {item[1]}: {e}")
            return item[0], None
    n, newest = 0, cursor
    with ThreadPoolExecutor(8) as ex:
        for ts, obj in ex.map(fetch, todo):
            if obj:
                with conn:
                    n += store.upsert_vuln(conn, obj, rel)
            newest = max(newest, ts)
    return newest, n


def backfill_tracked(conn, log, limit=200):
    """Pull current advisories for newly seen language packages via api.osv.dev (cpe products are back-filled by nvd.sync)."""
    rows = conn.execute("SELECT eco,package FROM tracked WHERE synced IS NULL AND eco!='cpe' LIMIT ?", (limit,)).fetchall()
    n = 0
    for r in rows:
        try:
            body = json.dumps({"package": {"name": r["package"], "ecosystem": r["eco"]}}).encode()
            res = json.loads(_get(API, body))
            while True:
                for v in res.get("vulns", []):
                    full = json.loads(_get(f"https://api.osv.dev/v1/vulns/{_enc(v['id'])}")) if "affected" not in v else v
                    with conn:
                        n += store.upsert_vuln(conn, full, store.make_filter(conn))
                tok = res.get("next_page_token")
                if not tok:
                    break
                res = json.loads(_get(API, json.dumps({"package": {"name": r["package"], "ecosystem": r["eco"]},
                                                       "page_token": tok}).encode()))
            with conn:
                conn.execute("UPDATE tracked SET synced=? WHERE eco=? AND package=?", (store.now(), r["eco"], r["package"]))
        except Exception as e:
            log(f"backfill {r['eco']}/{r['package']}: {e}")
            break          # probably offline; retry next cycle
    return n


def needs_sync(conn):
    """True when inventory contains an ecosystem the stream has not been bootstrapped for yet."""
    known = {}
    for r in conn.execute("SELECT base,wanted FROM feed_state"):
        known[r["base"]] = set(json.loads(r["wanted"] or "[]"))
    return any(r[0] not in known.get(r[0].split(":")[0], ()) for r in
               conn.execute("SELECT DISTINCT eco FROM software WHERE eco IS NOT NULL AND eco!='cpe'"))


def sync(conn, log=print, cfg=None):
    """One full cycle over every ecosystem in use. Safe to call repeatedly."""
    groups = {}
    for r in conn.execute("SELECT DISTINCT eco FROM software WHERE eco IS NOT NULL AND eco!='cpe'"):
        groups.setdefault(r[0].split(":")[0], set()).add(r[0])
    total = 0
    for base, ecos in sorted(groups.items()):
        st = conn.execute("SELECT * FROM feed_state WHERE base=?", (base,)).fetchone()
        err, count = None, 0
        known = set(json.loads(st["wanted"])) if st and st["wanted"] else set()
        try:
            if base in OS_BASES and (not st or not st["cursor"] or not ecos <= known):
                cursor, count = bootstrap(conn, base, ecos, log)
            elif not st or not st["cursor"]:      # language ecosystem: start following from "now"
                ch = read_changes(base)
                cursor = ch[0][0] if ch else tskey("1970-01-01T00:00:00Z")
                backfill_tracked(conn, log)
            else:
                cursor, count = stream(conn, base, st["cursor"], log)
                if base not in OS_BASES:
                    count += backfill_tracked(conn, log)
        except Exception as e:
            cursor, err = (st["cursor"] if st else None), f"{type(e).__name__}: {e}"
            log(f"{base}: sync failed: {err}")
        with conn:
            conn.execute(
                """INSERT INTO feed_state(base,cursor,wanted,last_run,last_error,last_count) VALUES(?,?,?,?,?,?)
                   ON CONFLICT(base) DO UPDATE SET cursor=excluded.cursor,wanted=excluded.wanted,
                     last_run=excluded.last_run,last_error=excluded.last_error,last_count=excluded.last_count""",
                (base, cursor, json.dumps(sorted(ecos | known)) if not err else (st["wanted"] if st else None),
                 store.now(), err, count))
        log(f"{base}: {count} relevant advisories processed" + (f" (error: {err})" if err else ""))
        total += count
    nvd_cfg = (cfg or {}).get("nvd", {})
    if nvd_cfg.get("enabled", True) and conn.execute("SELECT 1 FROM software WHERE source='win' LIMIT 1").fetchone():
        from . import nvd
        total += nvd.sync(conn, nvd_cfg, log)
    return total
