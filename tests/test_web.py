import base64
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import store, web  # noqa: E402
from test_core import VULN, rep  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Ui(unittest.TestCase):
    """GUI filters (alerts / software / host) and host deletion, against a real server on a temp DB."""

    @classmethod
    def setUpClass(cls):
        cls.path = tempfile.mktemp(suffix=".db")
        db = store.connect(cls.path)
        pk = lambda lib, ver: [{"name": lib, "version": ver, "source": "dpkg", "src_name": "openssl", "src_version": ver},
                               {"name": "bash", "version": "5.2", "source": "dpkg", "src_name": "bash", "src_version": "5.2"}]
        cls.ids = {n: store.ingest_inventory(db, rep(n, pk("libssl3", v)))[0]
                   for n, v in (("storage", "3.0.11-1~deb12u2"), ("web1", "3.0.11-1~deb12u2"), ("patched", "3.0.15-1~deb12u1"))}
        with db:
            store.upsert_vuln(db, VULN, store.make_filter(db))
        db.close()
        cfg = {"server": {"listen": "127.0.0.1:0", "admin_password": "pw", "agent_token": "t"}}
        cls.srv = web.serve(cfg, lambda: store.connect(cls.path), threading.Event())
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        cls.auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, path):
        with urllib.request.urlopen(urllib.request.Request(self.base + path, headers=self.auth)) as r:
            return r.read().decode()

    def post(self, path, **form):
        req = urllib.request.Request(self.base + path, urllib.parse.urlencode(form).encode(), self.auth)
        try:
            urllib.request.build_opener(NoRedirect).open(req)
        except urllib.error.HTTPError as ex:
            return ex.code, ex.headers.get("Location")

    def test_alert_host_filter(self):
        self.assertIn("storage", self.get("/alerts"))
        self.assertIn("web1", self.get("/alerts"))
        only = self.get(f"/alerts?host={self.ids['web1']}")
        self.assertIn("libssl3", only)
        self.assertNotIn(">storage</a></td>", only)
        self.assertIn(">web1</a></td>", only)
        self.assertIn("nothing here", self.get(f"/alerts?host={self.ids['patched']}"))

    def test_alert_package_and_severity_filter(self):
        self.assertIn("libssl3", self.get("/alerts?pkg=SSL"))
        self.assertIn("nothing here", self.get("/alerts?pkg=bash"))
        self.assertIn("nothing here", self.get("/alerts?pkg=%25"))           # % is literal, not a wildcard
        self.assertIn("libssl3", self.get("/alerts?severity=CRITICAL"))
        self.assertIn("nothing here", self.get("/alerts?severity=LOW"))
        self.assertIn("libssl3", self.get("/alerts?host=notanumber"))          # junk is ignored, not an error

    def test_filter_links_keep_state(self):
        html = self.get(f"/alerts?host={self.ids['web1']}&pkg=ssl")
        self.assertIn(f"/alerts?status=acked&amp;host={self.ids['web1']}&amp;pkg=ssl", html)

    def test_software_shows_which_hosts_have_a_package(self):
        page = self.get("/software?name=libssl3")
        for h in ("storage", "web1", "patched"):
            self.assertIn(h, page)

    def test_software_filters(self):
        self.assertIn("libssl3", self.get("/software?q=ssl"))
        both = self.get("/software?vuln=1")
        self.assertIn("libssl3", both)
        self.assertNotIn(">bash<", both)
        self.assertNotIn("3.0.15-1~deb12u1", self.get("/software?vuln=1&q=ssl"))
        self.assertNotIn("libssl3", self.get(f"/software?host={self.ids['patched']}&vuln=1"))
        self.assertIn("bash", self.get(f"/software?host={self.ids['patched']}"))

    def test_host_page_package_filter(self):
        page = self.get(f"/host?id={self.ids['web1']}&q=bash")
        self.assertIn("Installed software (1)", page)

    def test_hosts_list_has_delete_and_alert_links(self):
        page = self.get("/hosts")
        self.assertIn(f"/host/delete?id={self.ids['web1']}", page)
        self.assertIn(f"/alerts?host={self.ids['web1']}", page)

    def test_software_page_query_uses_the_alerts_index(self):      # without it the unfiltered list took minutes on 100k+ alerts
        db = store.connect(self.path)
        plan = " ".join(r[3] for r in db.execute(
            "EXPLAIN QUERY PLAN SELECT COUNT(DISTINCT a.vuln_id) FROM alerts a WHERE a.pkg=? AND a.version=? AND a.source=? AND a.status='open'",
            ("x", "1", "dpkg")))
        db.close()
        self.assertIn("alerts_pkg", plan)

    def test_zz_delete_host_from_gui(self):                # runs last: it removes a host
        hid = self.ids["patched"]
        self.assertIn("Yes, delete", self.get(f"/host/delete?id={hid}"))
        self.assertEqual(self.post("/hosts/delete", id=hid), (303, "/hosts"))
        self.assertNotIn(f"/host?id={hid}", self.get("/hosts"))
        db = store.connect(self.path)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM software WHERE host_id=?", (hid,)).fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], 2)
        db.close()


if __name__ == "__main__":
    unittest.main()
