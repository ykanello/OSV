import base64
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import store, web  # noqa: E402
from test_core import VULN, rep  # noqa: E402


class Chart(unittest.TestCase):
    def test_bars_scale_and_link_to_filtered_alerts(self):
        svg = web.sev_chart({"CRITICAL": 40, "HIGH": 10, "MEDIUM": 0, "LOW": 1})
        self.assertIn("/alerts?status=open&amp;severity=CRITICAL", svg)
        self.assertIn(web.SEV_COLOR["CRITICAL"], svg)
        self.assertIn("<title>HIGH: 10 open alerts</title>", svg)
        self.assertNotIn(web.SEV_COLOR["MEDIUM"], svg)               # zero -> no bar, but the row and its 0 label remain
        self.assertIn(">Medium<", svg)
        widths = {c: int(m.group(1)) for c in ("CRITICAL", "HIGH", "LOW")
                  for m in [re.search(rf'fill="{web.SEV_COLOR[c]}" d="M\d+,\d+h(\d+)', svg)]}
        self.assertEqual(widths["CRITICAL"], 436)                       # the largest value fills the plot width (440px)
        self.assertEqual(widths["HIGH"], 440 // 4 - 4)

    def test_empty(self):
        self.assertIn("No open alerts", web.sev_chart({}))

    def test_dashboard_renders_chart_and_grafana_colours(self):
        path = tempfile.mktemp(suffix=".db")
        db = store.connect(path)
        store.ingest_inventory(db, rep("web1", [{"name": "libssl3", "version": "3.0.11-1~deb12u2", "source": "dpkg",
                                                  "src_name": "openssl", "src_version": "3.0.11-1~deb12u2"}]))
        with db:
            store.upsert_vuln(db, VULN, store.make_filter(db))
        db.close()
        srv = web.serve({"server": {"listen": "127.0.0.1:0", "admin_password": "pw"}}, lambda: store.connect(path), threading.Event())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/",
                                         headers={"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()})
            html = urllib.request.urlopen(req).read().decode()
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertIn("<svg class=chart", html)
        self.assertIn("CRITICAL: 1 open alerts", html)
        self.assertIn(".CRITICAL{background:rgba(242,73,92", html)
        self.assertNotIn("#f5b7b1", html)                              # old pastel colours are gone

class FixFilter(unittest.TestCase):
    def test_alert_list_filters_with_and_without_fix(self):
        path = tempfile.mktemp(suffix=".db")
        db = store.connect(path)
        store.ingest_inventory(db, rep("web1", [{"name": "libssl3", "version": "3.0.11-1~deb12u2", "source": "dpkg",
                                                  "src_name": "openssl", "src_version": "3.0.11-1~deb12u2"}]))
        with db:
            store.upsert_vuln(db, VULN, store.make_filter(db))
        self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts WHERE COALESCE(fixed,'')<>''").fetchone()[0], 1)
        db.close()
        srv = web.serve({"server": {"listen": "127.0.0.1:0", "admin_password": "pw"}}, lambda: store.connect(path), threading.Event())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}

        def page(query):
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/alerts{query}", headers=auth)
            return urllib.request.urlopen(req).read().decode()
        try:
            self.assertIn("libssl3", page("?fix=yes"))
            self.assertNotIn("libssl3", page("?fix=no"))
            self.assertIn("libssl3", page(""))
            self.assertIn("libssl3", page("?fix=bogus"))                 # unknown value = no filter
            self.assertIn('<option value="yes" selected>', page("?fix=yes"))
            self.assertIn("fix=yes", page("?fix=yes&status=open"))       # kept by the status tabs
            with store.connect(path) as c:
                c.execute("UPDATE alerts SET fixed=NULL")
            self.assertNotIn("libssl3", page("?fix=yes"))
            self.assertIn("libssl3", page("?fix=no"))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
