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

from . import feed, notify, store, web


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
    ap.add_argument("cmd", choices=["serve", "sync", "notify", "token"])
    ap.add_argument("-c", "--config")
    a = ap.parse_args()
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
        log("WARNING: no agent_token configured - agents cannot report")
    log(f"listening on {srv.server_address[0]}:{srv.server_address[1]}  db={dbpath}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


main()
