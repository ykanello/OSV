import base64
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import report, store, web  # noqa: E402
from test_core import VULN, rep  # noqa: E402

VER = "3.0.11-1~deb12u2"
PK = [{"name": n, "version": VER, "source": "dpkg", "src_name": "openssl", "src_version": VER} for n in ("libssl3", "libssl-dev", "openssl")]
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def host(name, **kw):
    r = rep(name, PK)
    r["host"] = {**r["host"], **kw}
    return r


class Report(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = tempfile.mktemp(suffix=".db")
        db = store.connect(cls.path)
        store.ingest_inventory(db, host("web1"))
        store.ingest_inventory(db, host("<script>alert(1)</script>"))
        store.ingest_inventory(db, host("old-box", os_id="debian", os_version="10", os_pretty="Debian 10"))     # EOL: no feed
        with db:
            store.upsert_vuln(db, VULN, store.make_filter(db))
            db.execute("UPDATE hosts SET last_seen='2026-11-01T00:00:00Z' WHERE hostname='web1'")
            db.execute("UPDATE hosts SET ecosystem=NULL WHERE hostname='old-box'")
            db.execute("INSERT INTO feed_state(base,last_run,last_error,last_count) VALUES('NVD','2026-12-15T11:00:00Z','HTTPError: 400',0)")
        cls.db = db
        cls.html = report.build(db, NOW)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()

    def test_numbers_match_the_dashboard_counting(self):
        d = report.collect(self.db, NOW)
        self.assertEqual((d["hosts"], d["components"]), (3, 9))
        self.assertEqual((d["open"], d["by_sev"]["CRITICAL"], d["fixable"]), (2, 2, 2))   # 6 raw alerts, 2 findings
        self.assertEqual(d["top_vulns"][0]["id"], "DEBIAN-CVE-2099-1")
        self.assertEqual(d["top_vulns"][0]["hosts"], 2)
        self.assertEqual((d["actions"][0]["src"], d["actions"][0]["hosts"], d["actions"][0]["serious"]), ("openssl", 2, 1))

    def test_content(self):
        h = self.html
        for needle in ("Vulnerability management report", "Generated 2026-12-15 12:00 UTC", "web1", "DEBIAN-CVE-2099-1",
                       "Where to act first", "Coverage and data quality", "count once"):
            self.assertIn(needle, h)
        self.assertIn("OS not supported for matching", h)          # old-box: "clean" would mean "unknown"
        self.assertIn("(last report 44 days ago)", h)              # web1
        self.assertIn("NVD: HTTPError: 400", h)

    def test_thin_advisory_coverage_is_called_out(self):
        db = store.connect(tempfile.mktemp(suffix=".db"))
        store.ingest_inventory(db, host("big"))                                           # Debian:12
        store.ingest_inventory(db, host("tiny", os_version="10", os_pretty="Debian 10"))  # Debian:10
        with db:
            db.execute("INSERT INTO vulns(id,summary,severity) VALUES('X','x','HIGH')")
            db.executemany("INSERT INTO affected(vuln_id,eco,package,ranges,versions) VALUES('X',?,'p','[]','[]')",
                           [("Debian:12",)] * 100 + [("Debian:10",)] * 2)
        h = report.build(db, NOW)
        self.assertIn("holds only 2 records", h)
        self.assertNotIn("big (", h.split("Coverage and data quality")[1])
        db.close()

    def test_self_contained_and_escaped(self):
        h = self.html
        self.assertNotRegex(h, r"<script|<link|<img|src=|@import|url\(|https?://")
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", h)   # hostile hostname is escaped
        self.assertNotIn("<a ", h)                                  # no dead links in a downloaded file

    def test_empty_database(self):
        db = store.connect(tempfile.mktemp(suffix=".db"))
        h = report.build(db, NOW)
        self.assertIn("No hosts have reported yet.", h)
        self.assertIn("No hosts.", h)
        db.close()

    def test_download_button_and_headers(self):
        cfg = {"server": {"listen": "127.0.0.1:0", "admin_password": "pw"}}
        srv = web.serve(cfg, lambda: store.connect(self.path), threading.Event())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_port}"
            auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}
            get = lambda p: urllib.request.urlopen(urllib.request.Request(base + p, headers=auth))
            self.assertIn('href="/report?download=1"', get("/").read().decode())
            r = get("/report?download=1")
            self.assertRegex(r.headers["Content-Disposition"], r'^attachment; filename="ocspy-report-\d{4}-\d\d-\d\d\.html"$')
            self.assertTrue(r.headers["Content-Type"].startswith("text/html"))
            self.assertIn("Vulnerability management report", r.read().decode())
            self.assertIsNone(get("/report").headers["Content-Disposition"])          # preview shows it in the browser
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + "/report")
            self.assertEqual(ctx.exception.code, 401)                                 # same login as the rest of the UI
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
