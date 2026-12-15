import base64
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import notify, store, web  # noqa: E402
from test_core import VULN, rep  # noqa: E402

VER = "3.0.11-1~deb12u2"


def pkgs(ver=VER):          # three binary packages built from the one source package "openssl", plus an unrelated one
    return [{"name": n, "version": ver, "source": "dpkg", "src_name": "openssl", "src_version": ver}
            for n in ("libssl3", "libssl-dev", "openssl")] + [
        {"name": "bash", "version": "5.2", "source": "dpkg", "src_name": "bash", "src_version": "5.2"}]


class Grouping(unittest.TestCase):
    """One advisory against one source package is one entry, however many binary packages it was built into."""

    @classmethod
    def setUpClass(cls):
        cls.path = tempfile.mktemp(suffix=".db")
        db = store.connect(cls.path)
        cls.h1 = store.ingest_inventory(db, rep("web1", pkgs()))[0]
        cls.h2 = store.ingest_inventory(db, rep("web2", pkgs()))[0]
        with db:
            store.upsert_vuln(db, VULN, store.make_filter(db))
        cls.db = db
        cfg = {"server": {"listen": "127.0.0.1:0", "admin_password": "pw"}}
        cls.srv = web.serve(cfg, lambda: store.connect(cls.path), threading.Event())
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        cls.auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.db.close()

    def get(self, path):
        with urllib.request.urlopen(urllib.request.Request(self.base + path, headers=self.auth)) as r:
            return r.read().decode()

    def test_raw_alerts_stay_per_binary_package(self):
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0], 6)

    def test_alert_list_has_one_row_per_host_and_source(self):
        html = self.get("/alerts")
        self.assertEqual(html.count("DEBIAN-CVE-2099-1</a>"), 2)                   # web1 + web2, not 6
        self.assertIn("+2 more from openssl", html)
        self.assertEqual(self.get(f"/alerts?host={self.h1}").count("DEBIAN-CVE-2099-1</a>"), 1)

    def test_counts(self):
        self.assertIn("CRITICAL: 2<", self.get("/"))
        hosts = self.get("/hosts")
        self.assertEqual(re.findall(rf'/alerts\?host={self.h1}">(\d+)<', hosts), ["1"])
        self.assertIn("<td class=n>2</td>", self.get("/vulns"))                    # affected installs: two hosts

    def test_notification_digest_collapses_and_marks_all(self):
        db = store.connect(self.path)
        got = notify.pending(db, "LOW")
        self.assertEqual(len(got), 2)
        self.assertEqual(sorted(len(a["ids"]) for a in got), [3, 3])
        self.assertIn("(+2 more from openssl)", notify.render(got))
        db.close()

    def test_vulns_page_count_uses_the_vuln_index(self):          # 31 s on 130k alerts without it
        db = store.connect(self.path)
        plan = " ".join(r[3] for r in db.execute(
            f"EXPLAIN QUERY PLAN SELECT COUNT(DISTINCT {store.GROUP_KEY}) FROM alerts a {store.SRC_JOIN} "
            "WHERE a.vuln_id=? AND a.status='open'", ("x",)))
        db.close()
        self.assertIn("alerts_vuln", plan)

    def test_zz_ack_acks_the_whole_group_only(self):
        db = store.connect(self.path)
        rep_id = db.execute("SELECT MIN(id) FROM alerts WHERE host_id=?", (self.h1,)).fetchone()[0]
        self.assertEqual(len(store.alert_group(db, rep_id)), 3)
        data = urllib.parse.urlencode({"id": rep_id}).encode()
        try:
            urllib.request.build_opener(type("NR", (urllib.request.HTTPRedirectHandler,), {
                "redirect_request": lambda *a, **k: None})).open(urllib.request.Request(self.base + "/alerts/ack", data, self.auth))
        except urllib.error.HTTPError as ex:
            self.assertEqual(ex.code, 303)
        st = lambda h: [r[0] for r in db.execute("SELECT status FROM alerts WHERE host_id=?", (h,))]
        self.assertEqual(st(self.h1), ["acked"] * 3)
        self.assertEqual(st(self.h2), ["open"] * 3)
        self.assertIn("CRITICAL: 1<", self.get("/"))
        db.close()


if __name__ == "__main__":
    unittest.main()
