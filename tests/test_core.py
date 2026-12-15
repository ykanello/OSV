import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import notify, store, versions as V  # noqa: E402


class Versions(unittest.TestCase):
    def test_dpkg(self):
        c = V.dpkg_cmp
        self.assertEqual(c("1.0-1", "1.0-1"), 0)
        self.assertLess(c("1.0~rc1-1", "1.0-1"), 0)
        self.assertLess(c("1.0-1", "1:0.5-1"), 0)          # epoch wins
        self.assertLess(c("2.36-9+deb12u3", "2.36-9+deb12u10"), 0)
        self.assertGreater(c("1.0+dfsg-1", "1.0-1"), 0)
        self.assertLess(c("1.2.3", "1.2.3a"), 0)

    def test_rpm(self):
        c = V.rpm_cmp
        self.assertLess(c("0:1.2.3-4.el9", "0:1.2.3-10.el9"), 0)
        self.assertLess(c("1.0~rc1-1", "1.0-1"), 0)
        self.assertLess(c("0:9.9-1", "1:1.0-1"), 0)

    def test_semver_pep440_apk(self):
        self.assertLess(V.semver_cmp("1.2.3-rc.1", "1.2.3"), 0)
        self.assertLess(V.semver_cmp("1.2.9", "1.10.0"), 0)
        self.assertLess(V.pep440_cmp("2.0.0rc1", "2.0.0"), 0)
        self.assertLess(V.pep440_cmp("1.0.dev1", "1.0a1"), 0)
        self.assertLess(V.pep440_cmp("1.0", "1.0.post1"), 0)
        self.assertEqual(V.pep440_cmp("1.0", "1.0.0"), 0)
        self.assertLess(V.apk_cmp("1.2.3-r1", "1.2.3-r10"), 0)
        self.assertLess(V.apk_cmp("1.2.3_rc1-r0", "1.2.3-r0"), 0)
        self.assertLess(V.apk_cmp("1.2.3-r0", "1.2.3_p1-r0"), 0)

    def test_ranges(self):
        r = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0-1"}]}]
        self.assertEqual(V.is_affected("Debian:12", "1.9-3", r, []), (True, "2.0-1"))
        self.assertEqual(V.is_affected("Debian:12", "2.0-1", r, []), (False, None))
        r2 = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.4.2"}, {"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]}]
        self.assertEqual(V.is_affected("npm", "0.9.0", r2, [])[0], False)
        self.assertEqual(V.is_affected("npm", "1.3.0", r2, []), (True, "1.4.2"))
        self.assertEqual(V.is_affected("npm", "1.5.0", r2, [])[0], False)
        self.assertEqual(V.is_affected("npm", "2.1.0", r2, [])[0], True)
        self.assertEqual(V.is_affected("npm", "2.1.1", r2, [])[0], False)
        self.assertTrue(V.is_affected("Debian:12", "1:0.8-3", [], ["1:0.8-3"])[0])   # explicit list only


def rep(host, pkgs):
    return {"host": {"hostname": host, "os_id": "debian", "os_version": "12", "os_pretty": "Debian 12"},
            "packages": pkgs}


VULN = {"id": "DEBIAN-CVE-2099-1", "summary": "openssl bad", "published": "2099-01-01T00:00:00Z", "modified": "2099-01-02T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "upstream": ["CVE-2099-1"],
        "affected": [{"package": {"name": "openssl", "ecosystem": "Debian:12"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.15-1~deb12u1"}]}]}]}


class Flow(unittest.TestCase):
    def setUp(self):
        self.db = store.connect(tempfile.mktemp(suffix=".db"))

    def pkgs(self, ver):
        return [{"name": "libssl3", "version": ver, "source": "dpkg", "src_name": "openssl", "src_version": ver},
                {"name": "bash", "version": "5.2", "source": "dpkg", "src_name": "bash", "src_version": "5.2"}]

    def alerts(self, status="open"):
        return self.db.execute("SELECT * FROM alerts WHERE status=?", (status,)).fetchall()

    def test_cvss(self):
        self.assertEqual(store.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(store.cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)
        self.assertEqual(store.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)

    def hosts(self):
        return [r["hostname"] for r in self.db.execute("SELECT hostname FROM hosts ORDER BY hostname")]

    def with_host(self, name, **extra):
        r = rep(name, self.pkgs("3.0.11-1~deb12u2"))
        r["host"] = {**r["host"], "ip": "192.168.1.64", "arch": "aarch64", "kernel": "4.4", "cpus": 4, "mem_mb": 3924, **extra}
        return r

    def test_renamed_machine_keeps_one_entry_by_machine_id(self):
        a, _ = store.ingest_inventory(self.db, self.with_host("localhost", machine_id="abc"))
        b, _ = store.ingest_inventory(self.db, self.with_host("renegade", machine_id="abc"))
        self.assertEqual(a, b)
        self.assertEqual(self.hosts(), ["renegade"])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM software").fetchone()[0], 2)

    def test_old_agent_rows_of_a_renamed_machine_are_removed(self):
        store.ingest_inventory(self.db, self.with_host("localhost"))
        store.ingest_inventory(self.db, self.with_host("renegade"))        # no machine_id: same ip/hardware/kernel -> old entry deleted
        self.assertEqual(self.hosts(), ["renegade"])
        store.ingest_inventory(self.db, self.with_host("renegade", machine_id="abc"))     # agent upgraded: id attached, still one row
        self.assertEqual(self.hosts(), ["renegade"])
        self.assertEqual(self.db.execute("SELECT machine_id FROM hosts").fetchone()[0], "abc")

    def test_different_machines_are_not_merged(self):
        store.ingest_inventory(self.db, self.with_host("a", machine_id="1"))
        store.ingest_inventory(self.db, self.with_host("b", machine_id="2"))
        store.ingest_inventory(self.db, {**self.with_host("c"), "host": {**self.with_host("c")["host"], "ip": "192.168.1.9"}})
        store.ingest_inventory(self.db, self.with_host("d", mem_mb=1000, ip="192.168.1.64"))
        self.assertEqual(self.hosts(), ["a", "b", "c", "d"])

    def test_delete_host_removes_software_and_alerts(self):
        hid, _ = store.ingest_inventory(self.db, self.with_host("web1"))
        with self.db:
            store.upsert_vuln(self.db, VULN, store.make_filter(self.db))
        self.assertEqual(len(self.alerts()), 1)
        self.assertTrue(store.delete_host(self.db, hid))
        self.assertFalse(store.delete_host(self.db, hid))
        for t in ("hosts", "software", "alerts"):
            self.assertEqual(self.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0], 0, t)

    def test_inventory_then_vuln_then_fix(self):
        store.ingest_inventory(self.db, rep("web1", self.pkgs("3.0.11-1~deb12u2")))
        self.assertEqual(len(self.alerts()), 0)
        # advisory arrives AFTER the inventory: stream-driven notification path
        with self.db:
            self.assertTrue(store.upsert_vuln(self.db, VULN, store.make_filter(self.db)))
        a = self.alerts()
        self.assertEqual(len(a), 1)
        self.assertEqual((a[0]["pkg"], a[0]["fixed"]), ("libssl3", "3.0.15-1~deb12u1"))
        # other Debian release is not affected
        store.ingest_inventory(self.db, {**rep("web2", self.pkgs("3.0.11-1~deb12u2")), "host": {**rep("x", [])["host"], "hostname": "web2", "os_version": "11"}})
        self.assertEqual(len(self.alerts()), 1)
        # notifications
        got = []

        class Hook(BaseHTTPRequestHandler):
            def do_POST(s):
                got.append(json.loads(s.rfile.read(int(s.headers["Content-Length"]))))
                s.send_response(200); s.end_headers()
            def log_message(s, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cfg = {"notify": {"webhooks": [f"http://127.0.0.1:{srv.server_port}/"], "min_severity": "HIGH"}}
        self.assertEqual(notify.run(self.db, cfg, lambda m: None), 1)
        self.assertIn("web1", got[0]["text"])
        self.assertEqual(notify.run(self.db, cfg, lambda m: None), 0)   # not re-sent
        srv.shutdown()
        # host upgrades -> alert resolves
        store.ingest_inventory(self.db, rep("web1", self.pkgs("3.0.15-1~deb12u1")))
        self.assertEqual(len(self.alerts()), 0)
        self.assertEqual(len(self.alerts("resolved")), 1)

    def test_vuln_first_then_inventory_and_withdraw(self):
        store.ingest_inventory(self.db, rep("seed", self.pkgs("3.0.15-1~deb12u1")))   # makes Debian:12 "wanted"
        with self.db:
            store.upsert_vuln(self.db, VULN, store.make_filter(self.db))
        store.ingest_inventory(self.db, rep("web1", self.pkgs("3.0.11-1~deb12u2")))
        self.assertEqual(len(self.alerts()), 1)
        with self.db:
            store.upsert_vuln(self.db, {**VULN, "withdrawn": "2099-02-01T00:00:00Z"}, store.make_filter(self.db))
        self.assertEqual(len(self.alerts()), 0)

    def test_python_package_normalised(self):
        store.ingest_inventory(self.db, rep("a", [{"name": "Django", "version": "3.2.0", "source": "pip"}]))
        v = {"id": "GHSA-x", "summary": "django", "affected": [{"package": {"name": "django", "ecosystem": "PyPI"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "3.2"}, {"fixed": "3.2.5"}]}]}]}
        with self.db:
            store.upsert_vuln(self.db, v, store.make_filter(self.db))
        self.assertEqual(len(self.alerts()), 1)


if __name__ == "__main__":
    unittest.main()
