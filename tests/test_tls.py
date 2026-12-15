import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
import agent  # noqa: E402
from ocspy import store, tlsutil, web  # noqa: E402

REPORT = b'{"host":{"hostname":"tls-host","os_id":"debian","os_version":"12"},"packages":[{"name":"bash","version":"5.2","source":"dpkg"}]}'


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed")
class TLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.crt, cls.key = tlsutil.gencert(cls.dir, "localhost", ["127.0.0.1"])
        cls.fp = tlsutil.fingerprint(cls.crt)
        cls.db = os.path.join(cls.dir, "t.db")
        cfg = {"server": {"listen": "127.0.0.1:0", "agent_token": "tok", "tls_cert": cls.crt, "tls_key": cls.key}}
        cls.srv = web.serve(cfg, lambda: store.connect(cls.db), threading.Event())
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close(); shutil.rmtree(cls.dir)

    def hosts(self):
        return store.connect(self.db).execute("SELECT COUNT(*) FROM hosts").fetchone()[0]

    def url(self, host="127.0.0.1"):
        return f"https://{host}:{self.port}"

    def test_hex_looking_hostnames_are_dns_names(self):
        for cn in ("a1b2c3d4e5f6", "deadbeef", "cafe"):      # container ids / hostnames made only of hex digits
            d = tempfile.mkdtemp()
            crt, _ = tlsutil.gencert(d, cn, ["10.1.2.3", "::1", "host.example.org"])
            out = subprocess.run(["openssl", "x509", "-in", crt, "-noout", "-ext", "subjectAltName"], capture_output=True, text=True).stdout
            self.assertIn(f"DNS:{cn}", out)
            self.assertIn("IP Address:10.1.2.3", out)
            shutil.rmtree(d)

    def test_key_is_private_and_cert_is_pinnable(self):
        self.assertEqual(oct(os.stat(self.key).st_mode & 0o777), "0o600")
        self.assertEqual(len(self.fp), 64)

    def test_verified_with_ca_file_and_tls13(self):
        out = agent.post(self.url(), "tok", REPORT, ca_file=self.crt)
        self.assertIn("host_id", out)
        ctx = ssl.create_default_context(cafile=self.crt)
        with socket.create_connection(("127.0.0.1", self.port)) as raw, ctx.wrap_socket(raw, server_hostname="localhost") as s:
            self.assertEqual(s.version(), "TLSv1.3")

    def test_pin_ok_and_colon_format(self):
        pin = ":".join(self.fp[i:i + 2] for i in range(0, 64, 2))
        self.assertIn("host_id", agent.post(self.url(), "tok", REPORT, pin="sha256:" + pin))

    def test_wrong_pin_sends_nothing(self):
        before = self.hosts()
        with self.assertRaises(SystemExit) as e:
            agent.post(self.url(), "tok", REPORT.replace(b"tls-host", b"evil"), pin="00" * 32)
        self.assertIn("does not match", str(e.exception))
        self.assertEqual(self.hosts(), before)

    def test_self_signed_rejected_without_trust(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            agent.post(self.url("localhost"), "tok", REPORT)

    def test_tls12_client_rejected(self):
        ctx = ssl.create_default_context(cafile=self.crt)
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with self.assertRaises(ssl.SSLError), socket.create_connection(("127.0.0.1", self.port)) as raw:
            ctx.wrap_socket(raw, server_hostname="localhost")

    def test_plain_http_to_tls_port_fails_and_server_survives(self):
        with socket.create_connection(("127.0.0.1", self.port)) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            s.settimeout(5)
            try:
                s.recv(100)
            except OSError:
                pass
        self.assertIn("host_id", agent.post(self.url(), "tok", REPORT, ca_file=self.crt))

    def test_bad_token_403(self):
        with self.assertRaises(SystemExit) as e:
            agent.post(self.url(), "nope", REPORT, ca_file=self.crt)
        self.assertIn("403", str(e.exception))

    def test_tls12_allowed_by_config(self):
        ctx = tlsutil.server_context({"tls_cert": self.crt, "tls_key": self.key, "tls_min_version": "1.2"})
        self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        with self.assertRaises(ValueError):
            tlsutil.server_context({"tls_cert": self.crt, "tls_key": self.key, "tls_min_version": "1.1"})


if __name__ == "__main__":
    unittest.main()
