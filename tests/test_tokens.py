"""Per-host agent tokens: enrolment, rotation, revocation, and what a stolen token must not be able to do."""
import base64
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import store, web  # noqa: E402


def report(name, mid=None, pkgs=("bash",), **kw):
    h = {"hostname": name, "os_id": "debian", "os_version": "12", "kernel": "6.1", "arch": "x86_64",
         "ip": "10.0.0.1", "cpus": 2, "mem_mb": 2048, "machine_id": mid, **kw}
    return {"host": h, "packages": [{"name": p, "version": "1", "source": "dpkg"} for p in pkgs]}


class Base(unittest.TestCase):
    shared = "sharedtoken"

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, "t.db")
        self.db = store.connect(path)
        self.addCleanup(self.db.close)
        cfg = {"server": {"listen": "127.0.0.1:0", "admin_password": "pw", "agent_token": self.shared}}
        srv = web.serve(cfg, lambda: store.connect(path), threading.Event())
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"

    def http(self, path, data=None, auth=None):
        auth = auth or "Basic " + base64.b64encode(b"admin:pw").decode()
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        req = urllib.request.Request(self.base + path, data, {"Authorization": auth})
        try:
            with urllib.request.build_opener(NoRedirect).open(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as ex:
            with ex:
                return ex.code, ex.read().decode()

    def send(self, token, rep):
        return self.http("/api/inventory", json.dumps(rep).encode(), "Bearer " + token)[0]

    def issue(self, host_id=None):
        form = {} if host_id is None else {"id": host_id}
        code, html = self.http("/tokens/issue", urllib.parse.urlencode(form).encode())
        self.assertEqual(code, 200)
        return re.search(r"oct_[\w-]+", html).group(0)

    def host(self, name):
        return self.db.execute("SELECT * FROM hosts WHERE hostname=?", (name,)).fetchone()

    def pkgs(self, name):
        return {r[0] for r in self.db.execute("SELECT name FROM software WHERE host_id=?", (self.host(name)["id"],))}

    def enrolled(self, name, mid=None):
        t = self.issue()
        self.assertEqual(self.send(t, report(name, mid)), 200)
        return t


class Lifecycle(Base):
    def test_new_host(self):
        t = self.enrolled("web1")
        self.assertEqual(self.send(t, report("web1", pkgs=("bash", "curl"))), 200)
        self.assertEqual(self.pkgs("web1"), {"bash", "curl"})

    def test_only_the_hash_is_stored(self):
        t = self.issue()
        self.assertNotIn(t, [str(v) for r in self.db.execute("SELECT * FROM agent_tokens") for v in r])

    def test_made_up_token(self):
        self.assertEqual(self.send("oct_nope", report("web1")), 403)
        self.assertIsNone(self.host("web1"))

    def test_unused_token_expires(self):
        t = self.issue()
        with self.db:
            self.db.execute("UPDATE agent_tokens SET expires='2000-01-01T00:00:00Z'")
        self.assertEqual(self.send(t, report("web1")), 403)

    def test_used_token_does_not_expire(self):
        t = self.enrolled("web1")
        with self.db:
            self.db.execute("UPDATE agent_tokens SET expires='2000-01-01T00:00:00Z'")
        self.assertEqual(self.send(t, report("web1")), 200)

    def test_migration_has_no_gap(self):
        self.assertEqual(self.send(self.shared, report("old")), 200)
        t = self.issue(self.host("old")["id"])
        self.assertEqual(self.send(self.shared, report("old")), 200)   # issued, not installed yet
        self.assertEqual(self.send(t, report("old")), 200)
        self.assertEqual(self.send(self.shared, report("old")), 403)

    def test_migration_keeps_the_row(self):
        self.send(self.shared, report("old"))
        hid = self.host("old")["id"]
        self.send(self.issue(hid), report("old"))
        self.assertEqual(self.host("old")["id"], hid)

    def test_rotation(self):
        first = self.enrolled("web1")
        second = self.issue(self.host("web1")["id"])
        self.assertEqual(self.send(first, report("web1")), 200)
        self.assertEqual(self.send(second, report("web1")), 200)
        self.assertEqual(self.send(first, report("web1")), 403)

    def test_revoke(self):
        t = self.enrolled("web1")
        self.http("/tokens/revoke", f"id={self.host('web1')['id']}".encode())
        self.assertEqual(self.send(t, report("web1")), 403)

    def test_deleting_the_host_deletes_its_token(self):
        t = self.enrolled("web1")
        store.delete_host(self.db, self.host("web1")["id"])
        self.assertEqual(self.send(t, report("web1")), 403)

    def test_refused_report_changes_nothing(self):
        self.enrolled("web1")
        before = [tuple(r) for r in self.db.execute("SELECT * FROM hosts")]
        self.assertEqual(self.send(self.shared, report("web1", ip="6.6.6.6", pkgs=())), 403)
        self.assertEqual([tuple(r) for r in self.db.execute("SELECT * FROM hosts")], before)


class Isolation(Base):
    def setUp(self):
        super().setUp()
        self.victim = self.enrolled("victim", "victim-mid")
        self.evil = self.enrolled("evil", "evil-mid")

    def assertVictimIntact(self):
        self.assertIsNotNone(self.host("victim"))
        self.assertEqual(self.host("victim")["machine_id"], "victim-mid")
        self.assertEqual(self.pkgs("victim"), {"bash"})

    def test_claiming_the_victims_name(self):
        self.send(self.evil, report("victim", pkgs=("fake",)))
        self.assertVictimIntact()
        self.assertEqual(self.pkgs("evil"), {"fake"})      # landed on its own row, under its old name

    def test_claiming_the_victims_machine_id(self):
        self.send(self.evil, report("evil", "victim-mid", pkgs=("fake",)))
        self.assertVictimIntact()
        self.assertEqual(self.host("evil")["machine_id"], "evil-mid")

    def test_new_host_token_cannot_take_an_existing_name(self):
        self.assertEqual(self.send(self.issue(), report("victim", pkgs=("fake",))), 403)
        self.assertVictimIntact()

    def test_shared_token_with_the_victims_name(self):
        self.assertEqual(self.send(self.shared, report("victim", pkgs=("fake",))), 403)
        self.assertVictimIntact()

    def test_shared_token_with_the_victims_machine_id(self):
        self.assertEqual(self.send(self.shared, report("other", "victim-mid", pkgs=("fake",))), 403)
        self.assertVictimIntact()

    def test_shared_token_lookalike_cleanup_spares_the_victim(self):
        with self.db:
            self.db.execute("UPDATE hosts SET machine_id=NULL WHERE hostname='victim'")
        self.assertEqual(self.send(self.shared, report("lookalike")), 200)
        self.assertIsNotNone(self.host("victim"))

    def test_shared_token_duplicate_cleanup_spares_the_victim(self):
        self.send(self.shared, report("other", "dup"))
        with self.db:      # same machine id on both; the unlocked row is the newer one, so the lookup picks it
            self.db.execute("UPDATE hosts SET machine_id='dup', last_seen='2000' WHERE hostname='victim'")
            self.db.execute("UPDATE hosts SET last_seen='2999' WHERE hostname='other'")
        self.assertEqual(self.send(self.shared, report("other", "dup")), 200)
        self.assertIsNotNone(self.host("victim"))


class SharedDisabled(Base):
    shared = ""

    def test_empty_shared_token_is_off(self):
        self.assertEqual(self.send("", report("x")), 403)
        self.enrolled("web1")


if __name__ == "__main__":
    unittest.main()
