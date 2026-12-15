import json
import os
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ocspy import feed, nvd, store  # noqa: E402

nvd.DELAY = 0
_orig_get = feed._get


class NvdErrors(unittest.TestCase):
    def setUp(self):
        self.db = store.connect(tempfile.mktemp(suffix=".db"))
        self.urls = []

    def tearDown(self):
        feed._get = _orig_get

    def track(self, *pkgs):
        with self.db:
            for p in pkgs:
                self.db.execute("INSERT INTO tracked(eco,package) VALUES('cpe',?)", (p,))
        # a Windows program makes feed.sync run the NVD part; nvd.sync itself needs none

    def fake(self, responder):
        def _get(url, data=None, timeout=60, headers=None):
            self.urls.append(url)
            return json.dumps(responder(url)).encode()
        feed._get = _get

    def synced(self):
        return dict(self.db.execute("SELECT package,synced FROM tracked").fetchall())

    def test_cpe_escapes_are_percent_encoded(self):         # NVD answers 400 to a raw backslash (notepad++ -> notepad\+\+)
        self.track("notepad-plus-plus:notepad++")
        self.fake(lambda url: {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []})
        nvd.sync(self.db, {}, lambda s: None)
        q = [u for u in self.urls if "virtualMatchString" in u]
        self.assertEqual(len(q), 1)
        self.assertNotIn("\\", q[0])
        self.assertIn("notepad%5C%2B%5C%2B", q[0])
        self.assertIsNotNone(self.synced()["notepad-plus-plus:notepad++"])

    def test_osv_backfill_leaves_cpe_products_to_nvd(self):  # it used to ask api.osv.dev for ecosystem "cpe": 400, and break
        self.track("putty:putty")

        asked = []
        feed._get = lambda *a, **k: asked.append(a) or b"{}"
        self.assertEqual(feed.backfill_tracked(self.db, lambda s: None), 0)
        self.assertEqual(asked, [])                          # api.osv.dev was never asked about the cpe product
        self.assertIsNone(self.synced()["putty:putty"])

    def test_one_rejected_product_does_not_block_the_others_or_the_stream(self):
        self.track("bad:product", "7-zip:7-zip")
        log = []

        def resp(url):
            if "bad" in url:
                raise urllib.error.HTTPError(url, 400, "Bad Request", {}, None)
            return {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}
        self.fake(resp)
        nvd.sync(self.db, {}, log.append)
        s = self.synced()
        self.assertIsNotNone(s["7-zip:7-zip"])
        self.assertIsNone(s["bad:product"])                  # stays unsynced: retried next cycle, visible in the log
        self.assertTrue(any("bad:product" in m for m in log))
        st = self.db.execute("SELECT cursor,last_error FROM feed_state WHERE base='NVD'").fetchone()
        self.assertIsNotNone(st["cursor"])
        self.assertIsNone(st["last_error"])

    def test_rate_limit_still_stops_the_cycle(self):
        self.track("7-zip:7-zip")

        def resp(url):
            raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
        self.fake(resp)
        nvd.sync(self.db, {}, lambda s: None)
        self.assertIsNone(self.synced()["7-zip:7-zip"])
        self.assertIn("429", self.db.execute("SELECT last_error FROM feed_state WHERE base='NVD'").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
