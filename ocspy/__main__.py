"""ocspy CLI:  python -m ocspy serve|sync|notify|token  [-c config.toml]"""
import argparse
import secrets
import sys
import threading
import time
try:
    import tomllib
except ImportError:          # Python < 3.11 (Ubuntu 22.04): python3-tomli
    import tomli as tomllib

from . import feed, notify, store, tlsutil, web


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, file=sys.stderr, flush=True)


def load(path):
    cfg = {}
    if path:
        with open(path, "rb") as f:
            cfg = tomllib.load(f)
    return cfg


def main():
    ap = argparse.ArgumentParser(prog="ocspy")
    ap.add_argument("cmd", choices=["serve", "sync", "notify", "token", "gencert", "fingerprint"])
    ap.add_argument("-c", "--config")
    ap.add_argument("--dir", default="/etc/ocspy", help="gencert: output directory (tls.crt, tls.key)")
    ap.add_argument("--cn", help="gencert: server name agents will use (default: this host's FQDN)")
    ap.add_argument("--san", action="append", default=[], help="gencert: extra DNS name or IP (repeatable)")
    ap.add_argument("--days", type=int, default=3650)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--cert", help="fingerprint: certificate file (default: tls_cert from the config)")
    a = ap.parse_args()
    if a.cmd == "gencert":
        import socket
        cn = a.cn or socket.getfqdn()
        crt, key = tlsutil.gencert(a.dir, cn, a.san, a.days, a.force)
        print(f"wrote {crt} and {key}\nsha256 fingerprint (for agents: --pin-sha256): {tlsutil.fingerprint(crt)}")
        return
    if a.cmd == "fingerprint":
        path = a.cert or load(a.config).get("server", {}).get("tls_cert", "")
        return print(tlsutil.fingerprint(__import__("os").path.expandvars(path)))
    if a.cmd == "token":
        return print(secrets.token_urlsafe(32))
    cfg = load(a.config)
    dbpath = cfg.get("server", {}).get("db", "ocspy.db")
    conn = store.connect(dbpath)
    if a.cmd == "sync":
        feed.sync(conn, log, cfg)
        notify.run(conn, cfg, log)
        return
    if a.cmd == "notify":
        notify.run(conn, cfg, log)
        return
    # serve: HTTP + background feed poller + notifier
    ev = threading.Event()
    interval = cfg.get("feed", {}).get("interval_minutes", 30) * 60

    def worker():
        c = store.connect(dbpath)
        last = 0
        while True:
            if ev.is_set() or time.time() - last >= interval or feed.needs_sync(c):
                ev.clear()
                try:
                    feed.sync(c, log, cfg)
                except Exception as e:
                    log(f"sync error: {e}")
                last = time.time()
            try:
                notify.run(c, cfg, log)
            except Exception as e:
                log(f"notify error: {e}")
            ev.wait(30)
    threading.Thread(target=worker, daemon=True).start()
    srv = web.serve(cfg, lambda: store.connect(dbpath), ev)
    if not cfg.get("server", {}).get("agent_token"):
        log("no shared agent_token configured - only agents with a per-host token can report")
    log(f"listening on {'https' if srv.ctx else 'http'}://{srv.server_address[0]}:{srv.server_address[1]}  db={dbpath}"
        + (f"  (TLS >= {cfg['server'].get('tls_min_version', '1.3')})" if srv.ctx else "  (NO TLS)"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


main()
