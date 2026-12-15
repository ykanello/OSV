import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import cpe, feed, nvd, store, versions as V  # noqa: E402

nvd.DELAY = 0


def cve(cid, matches, status="Analyzed", score=7.5):
    return {"id": cid, "vulnStatus": status, "published": "2026-01-01T00:00:00.000", "lastModified": "2026-01-02T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "bad thing"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}]}


def m(criteria, **kw):
    return {"vulnerable": True, "criteria": criteria, **kw}


SEVENZIP = "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"


def win(host, name, ver, pub=""):
    return {"host": {"hostname": host, "os_id": "windows", "os_version": "10.0.22631", "os_pretty": "Windows"},
            "packages": [{"name": name, "version": ver, "source": "win", "publisher": pub}]}


class Cpe(unittest.TestCase):
    def test_anydesk_builtin(self):
        import re
        rules = [(re.compile(p), None, v, pr) for p, _, v, pr in cpe.BUILTIN]
        self.assertEqual(cpe.resolve(rules, "AnyDesk", "philandro Software GmbH"), ("anydesk", "anydesk"))

    def test_normalise_and_parse(self):
        self.assertEqual(cpe.normalise("7-Zip 23.01 (x64)"), "7-zip")
        self.assertEqual(cpe.normalise("Mozilla Firefox (x64 en-US)"), "mozilla firefox")
        self.assertEqual(cpe.normalise("Python 3.12.1 (64-bit)"), "python")
        self.assertEqual(cpe.parse_criteria(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.1:*:*:*:*:*:*:*")[1:],
                         ("notepad-plus-plus", "notepad++", "8.1"))
        self.assertEqual(cpe.escape("notepad++"), r"notepad\+\+")

    def test_ranges(self):
        r = [{"si": "1.0", "ee": "2.0"}, {"exact": "3.1"}, {"ei": "0.5"}]
        self.assertEqual(V.cpe_affected("1.5", r), (True, "2.0"))
        self.assertFalse(V.cpe_affected("2.0", r)[0])
        self.assertTrue(V.cpe_affected("3.1", r)[0])
        self.assertTrue(V.cpe_affected("0.5", r)[0])
        self.assertFalse(V.cpe_affected("3.2", r)[0])
        r2 = [{"si": "9.0.0", "ee": "9.0.18"}]
        self.assertTrue(V.cpe_affected("ad 9.0.17", r2)[0])    # registry text prefix
        self.assertFalse(V.cpe_affected("ad 9.0.18", r2)[0])
        self.assertTrue(V.cpe_affected("23.01", [{}])[0])     # '*' with no bounds: every version


class Flow(unittest.TestCase):
    def setUp(self):
        self.db = store.connect(tempfile.mktemp(suffix=".db"))
        self.sync_calls = []

    def alerts(self, st="open"):
        return self.db.execute("SELECT * FROM alerts WHERE status=?", (st,)).fetchall()

    def fake_nvd(self, responder):
        def _get(url, data=None, timeout=60, headers=None):
            self.sync_calls.append(url)
            return json.dumps(responder(url)).encode()
        feed._get = _get

    def test_builtin_map_backfill_alert_and_fix(self):
        store.ingest_inventory(self.db, win("pc1", "7-Zip 23.01 (x64)", "23.01", "Igor Pavlov"))
        sw = self.db.execute("SELECT eco,match_name FROM software").fetchone()
        self.assertEqual(tuple(sw), ("cpe", "7-zip:7-zip"))

        def resp(url):
            if "cpes/2.0" in url:
                return {"products": []}
            if "virtualMatchString" in url:
                return {"resultsPerPage": 2, "totalResults": 2, "startIndex": 0, "vulnerabilities": [
                    {"cve": cve("CVE-2025-1", [m(SEVENZIP, versionEndExcluding="24.07")])},
                    {"cve": cve("CVE-2025-2", [m("cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*")])}]}
            return {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}
        self.fake_nvd(resp)
        self.assertEqual(nvd.sync(self.db, {}, lambda s: None), 1)
        a = self.alerts()
        self.assertEqual((len(a), a[0]["vuln_id"], a[0]["fixed"]), (1, "CVE-2025-1", "24.07"))
        v = self.db.execute("SELECT severity,cvss,url FROM vulns").fetchone()
        self.assertEqual((v[0], v[1]), ("HIGH", 7.5))
        # upgrade resolves
        store.ingest_inventory(self.db, win("pc1", "7-Zip 24.08 (x64)", "24.08", "Igor Pavlov"))
        self.assertEqual(len(self.alerts()), 0)
        self.assertEqual(len(self.alerts("resolved")), 1)

    def test_stream_new_cve_and_rejected(self):
        store.ingest_inventory(self.db, win("pc1", "7-Zip 23.01 (x64)", "23.01"))
        self.db.execute("UPDATE tracked SET synced='x'"); self.db.commit()   # skip back-fill
        self.db.execute("INSERT INTO feed_state(base,cursor) VALUES('NVD','2026-12-01T00:00:00+00:00')"); self.db.commit()
        pages = {"n": 0}

        def resp(url):
            if "cpes/2.0" in url:
                return {"products": []}
            self.assertIn("lastModStartDate=2026-12-01", url)
            pages["n"] += 1
            return {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [
                {"cve": cve("CVE-2026-9", [m(SEVENZIP, versionStartIncluding="20.0", versionEndIncluding="23.01")])}]}
        self.fake_nvd(resp)
        nvd.sync(self.db, {}, lambda s: None)
        self.assertEqual(len(self.alerts()), 1)
        self.assertGreaterEqual(pages["n"], 1)
        self.assertNotEqual(self.db.execute("SELECT cursor FROM feed_state WHERE base='NVD'").fetchone()[0], "2026-12-01T00:00:00+00:00")
        # NVD later rejects it -> alert resolves
        self.fake_nvd(lambda url: {"products": []} if "cpes" in url else {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [
            {"cve": cve("CVE-2026-9", [m(SEVENZIP)], status="Rejected")}]})
        nvd.sync(self.db, {}, lambda s: None)
        self.assertEqual(len(self.alerts()), 0)

    def test_manual_mapping_and_auto_suggest(self):
        store.ingest_inventory(self.db, win("pc1", "Acme Tool 1.2.3", "1.2.3", "Acme Corp"))
        self.assertIsNone(self.db.execute("SELECT eco FROM software").fetchone()[0])
        # auto-suggest accepts only name-equal + vendor-in-publisher
        def resp(url):
            if "cpes/2.0" in url:
                mk = lambda c: {"cpe": {"cpeName": c, "titles": [{"lang": "en", "title": "Acme Tool"}]}}
                return {"products": [mk("cpe:2.3:a:acme:acme_tool:1.0:*:*:*:*:*:*:*"), mk("cpe:2.3:a:evil:acme_tool:1.0:*:*:*:*:*:*:*")]}
            return {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [
                {"cve": cve("CVE-2026-5", [m("cpe:2.3:a:acme:acme_tool:*:*:*:*:*:*:*:*", versionEndExcluding="2.0")])}]}
        self.fake_nvd(resp)
        nvd.sync(self.db, {}, lambda s: None)
        # two vendors matched on name, only 'acme' is in the publisher -> unique, mapped
        self.assertEqual(self.db.execute("SELECT eco,match_name FROM software").fetchone()[1], "acme:acme_tool")
        self.assertEqual(len(self.alerts()), 1)

    def test_ambiguous_not_mapped_and_user_override(self):
        store.ingest_inventory(self.db, win("pc1", "Foo", "1.0", "Someone"))
        self.fake_nvd(lambda url: {"products": [{"cpe": {"cpeName": "cpe:2.3:a:other:foo:1:*:*:*:*:*:*:*", "titles": []}}]})
        nvd.sync(self.db, {}, lambda s: None)
        self.assertIsNone(self.db.execute("SELECT eco FROM software").fetchone()[0])   # publisher mismatch: stays unmapped
        with self.db:
            self.db.execute("INSERT INTO cpe_map(pattern,vendor,product,source) VALUES('^foo$','me','foo','user')")
        store.reresolve_windows(self.db)
        self.assertEqual(self.db.execute("SELECT match_name FROM software").fetchone()[0], "me:foo")


if __name__ == "__main__":
    unittest.main()
