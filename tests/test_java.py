import io
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent  # noqa: E402
from ocspy import store, versions as V  # noqa: E402
from test_core import rep  # noqa: E402


def make_jar(path_or_buf, g, a, v, extra=None):
    with zipfile.ZipFile(path_or_buf, "w") as z:
        z.writestr(f"META-INF/maven/{g}/{a}/pom.properties", f"#Generated\nversion={v}\ngroupId={g}\nartifactId={a}\n")
        for n, data in (extra or {}).items():
            z.writestr(n, data)


class MavenVersions(unittest.TestCase):
    def test_order(self):
        c = V.maven_cmp
        self.assertLess(c("2.14.1", "2.15.0"), 0)
        self.assertLess(c("2.0-beta9", "2.0-beta10"), 0)
        self.assertLess(c("2.0-beta9", "2.0-rc1"), 0)
        self.assertLess(c("2.0-rc1", "2.0"), 0)
        self.assertLess(c("1.0-SNAPSHOT", "1.0"), 0)
        self.assertLess(c("2.0", "2.0-sp1"), 0)
        self.assertGreater(c("2.17.0", "2.3"), 0)
        self.assertEqual(c("1.0", "1.0.0"), 0)
        self.assertEqual(c("1.0-final", "1.0"), 0)


class JavaScan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_jar_war_nested_and_filename_fallback(self):
        lib = os.path.join(self.root, "app", "lib")
        os.makedirs(lib)
        make_jar(os.path.join(lib, "log4j-core-2.14.1.jar"), "org.apache.logging.log4j", "log4j-core", "2.14.1")
        # stripped jar: no pom.properties, known name
        with zipfile.ZipFile(os.path.join(lib, "log4j-api-2.14.1.jar"), "w") as z:
            z.writestr("x.class", b"")
        # unknown stripped jar: ignored
        with zipfile.ZipFile(os.path.join(lib, "mystery-1.0.jar"), "w") as z:
            z.writestr("x.class", b"")
        inner = io.BytesIO()
        make_jar(inner, "com.fasterxml.jackson.core", "jackson-databind", "2.9.8")
        make_jar(os.path.join(self.root, "app", "site.war"), "com.example", "site", "1.0",
                 {"WEB-INF/lib/jackson-databind-2.9.8.jar": inner.getvalue()})
        open(os.path.join(lib, "broken.jar"), "wb").write(b"not a zip")
        got = {(p["name"], p["version"], p["source"]) for p in agent.scan(self.root)}
        self.assertEqual(got, {
            ("org.apache.logging.log4j:log4j-core", "2.14.1", "maven"),
            ("org.apache.logging.log4j:log4j-api", "2.14.1", "maven"),
            ("com.example:site", "1.0", "maven"),
            ("com.fasterxml.jackson.core:jackson-databind", "2.9.8", "maven"),
        })
        nested = [p for p in agent.scan(self.root) if p["name"].endswith("jackson-databind")][0]
        self.assertIn("site.war!WEB-INF/lib/jackson-databind-2.9.8.jar", nested["location"])
        self.assertEqual(agent.scan(self.root, java=False), [])

    def test_jvm_release_file(self):
        home = os.path.join(self.root, "opt", "jdk-17")
        os.makedirs(os.path.join(home, "bin"))
        open(os.path.join(home, "bin", "java"), "w").close()
        open(os.path.join(home, "release"), "w").write('JAVA_VERSION="17.0.2"\nIMPLEMENTOR="Eclipse Adoptium"\n')
        self.assertEqual(agent.scan(self.root), [
            {"name": "jvm-eclipse-adoptium", "version": "17.0.2", "source": "java", "location": home}])

    def test_scan_wildcards(self):
        for layer in ("aaa", "bbb"):
            os.makedirs(os.path.join(self.root, "ov", layer, "merged", "app"))
        os.makedirs(os.path.join(self.root, "ov", "ccc", "diff", "app"))   # not a merged dir: must not match
        make_jar(os.path.join(self.root, "ov", "aaa", "merged", "app", "x-1.0.jar"), "g", "x", "1.0")
        make_jar(os.path.join(self.root, "ov", "ccc", "diff", "app", "y-1.0.jar"), "g", "y", "1.0")
        pat = os.path.join(self.root, "ov", "*", "merged", "app")
        got = {p["name"] for p in agent.collect([pat])["packages"] if p["source"] == "maven"}
        self.assertEqual(got, {"g:x"})
        self.assertEqual(agent.expand_scan([os.path.join(self.root, "nothing*")]), [])
        lit = os.path.join(self.root, "we[ird")                            # literal path that exists wins over globbing
        os.makedirs(lit)
        self.assertEqual(agent.expand_scan([lit]), [lit])

    def test_log4shell_alert_end_to_end(self):
        db = store.connect(os.path.join(self.root, "t.db"))
        store.ingest_inventory(db, rep("app1", [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1",
                                                 "source": "maven", "location": "/srv/app.jar"},
                                                {"name": "jvm-eclipse-adoptium", "version": "17.0.2", "source": "java"}]))
        v = {"id": "GHSA-jfh8-c2jp-5v3q", "summary": "Log4Shell", "affected": [{
            "package": {"name": "org.apache.logging.log4j:log4j-core", "ecosystem": "Maven"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}]}]}]}
        with db:
            store.upsert_vuln(db, v, store.make_filter(db))
        rows = db.execute("SELECT pkg,fixed,status FROM alerts").fetchall()
        self.assertEqual([tuple(r) for r in rows], [("org.apache.logging.log4j:log4j-core", "2.15.0", "open")])
        store.ingest_inventory(db, rep("app1", [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.17.1",
                                                 "source": "maven", "location": "/srv/app.jar"}]))
        self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
