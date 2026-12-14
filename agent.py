#!/usr/bin/env python3
"""ocspy agent: collect installed software and push it to the server. Python stdlib only.

  agent.py --server http://inv.example:8080 --token SECRET [--scan /srv --scan /opt] [--dry-run]
Run from cron/systemd timer, e.g.  17 * * * *  /usr/local/bin/ocspy-agent --server ... --token ...
"""
import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import urllib.request


def run(cmd, timeout=180):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def os_release():
    d = {}
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        if os.path.exists(path):
            for line in open(path, errors="replace"):
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    d[k] = v.strip('"')
            break
    return d


def host_info():
    osr = os_release()
    if platform.system() == "Windows":
        osr = {"ID": "windows", "VERSION_ID": platform.version(), "PRETTY_NAME": f"Windows {platform.release()} ({platform.version()})"}
    mem = 0
    try:
        mem = int(re.search(r"MemTotal:\s+(\d+)", open("/proc/meminfo").read()).group(1)) // 1024
    except (OSError, AttributeError):
        pass
    ip = run(["hostname", "-I"]).split()
    return {"hostname": socket.getfqdn() or platform.node(), "os_id": osr.get("ID", platform.system().lower()),
            "os_version": osr.get("VERSION_ID", ""), "os_pretty": osr.get("PRETTY_NAME", platform.platform()),
            "kernel": platform.release(), "arch": platform.machine(), "ip": ip[0] if ip else "",
            "cpus": os.cpu_count(), "mem_mb": mem}


def pk_dpkg():
    out = []
    if not shutil.which("dpkg-query"):
        return out
    fmt = "${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n"
    for line in run(["dpkg-query", "-W", "-f", fmt]).splitlines():
        f = line.split("\t")
        if len(f) == 5 and f[0].startswith("ii"):
            out.append({"name": f[1], "version": f[2], "source": "dpkg", "src_name": f[3] or f[1], "src_version": f[4] or f[2]})
    return out


def pk_rpm():
    out = []
    if not shutil.which("rpm"):
        return out
    for line in run(["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"]).splitlines():
        f = line.split("\t")
        if len(f) == 2:
            out.append({"name": f[0], "version": f[1], "source": "rpm"})
    return out


def pk_apk():
    out = []
    if not shutil.which("apk"):
        return out
    for line in run(["apk", "list", "--installed"]).splitlines():
        m = re.match(r"^(\S+?)-(\d[^-\s]*-r\d+)\s+\S+\s+\{([^}]*)\}", line)
        if m:
            out.append({"name": m.group(1), "version": m.group(2), "source": "apk", "src_name": m.group(3) or m.group(1)})
    return out


def pk_pip():
    out = []
    try:
        data = json.loads(run([sys.executable, "-m", "pip", "list", "--format=json", "-v", "--disable-pip-version-check"]) or "[]")
    except ValueError:
        return out
    for p in data:
        loc = p.get("location", "")
        if loc.startswith("/usr/lib/python3/dist-packages"):   # owned by the OS package manager, already inventoried
            continue
        out.append({"name": p["name"], "version": p["version"], "source": "pip", "location": loc})
    return out


def pk_npm():
    out = []
    if not shutil.which("npm"):
        return out
    try:
        data = json.loads(run(["npm", "ls", "-g", "--json", "--depth=0"]) or "{}")
    except ValueError:
        return out
    root = run(["npm", "root", "-g"]).strip()
    for n, d in (data.get("dependencies") or {}).items():
        if d.get("version"):
            out.append({"name": n, "version": d["version"], "source": "npm", "location": root})
    return out


_DIST = re.compile(r"^(?P<n>.+?)-(?P<v>\d[^-]*)\.(?:dist-info|egg-info)$")


def scan(path):
    """Find application-bundled libraries: python venvs (*.dist-info) and node_modules trees."""
    out = []
    for root, dirs, _ in os.walk(path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in (".git", "proc", "sys", "__pycache__")]
        for d in list(dirs):
            m = _DIST.match(d)
            if m:
                out.append({"name": m["n"], "version": m["v"], "source": "pip", "location": root})
        if os.path.basename(root) == "node_modules":
            for d in dirs:
                subs = [d] if not d.startswith("@") else [f"{d}/{s}" for s in os.listdir(os.path.join(root, d))]
                for s in subs:
                    try:
                        j = json.load(open(os.path.join(root, s, "package.json")))
                        if j.get("name") and j.get("version"):
                            out.append({"name": j["name"], "version": j["version"], "source": "npm", "location": root})
                    except (OSError, ValueError):
                        pass
    return out


def pk_windows():
    """Installed programs from the registry Uninstall keys (stdlib winreg)."""
    out = []
    try:
        import winreg
    except ImportError:
        return out
    keys = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_32KEY),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0)]
    for hive, path, flag in keys:
        try:
            k = winreg.OpenKey(hive, path, 0, winreg.KEY_READ | flag)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(k)[0]):
            try:
                sub = winreg.OpenKey(k, winreg.EnumKey(k, i))
                name = winreg.QueryValueEx(sub, "DisplayName")[0]
                ver = winreg.QueryValueEx(sub, "DisplayVersion")[0]
            except OSError:
                continue
            try:
                pub = str(winreg.QueryValueEx(sub, "Publisher")[0])
            except OSError:
                pub = ""
            if name and ver:
                out.append({"name": str(name), "version": str(ver), "source": "win", "publisher": pub})
    return out


def collect(scan_paths):
    pk = pk_dpkg() + pk_rpm() + pk_apk() + pk_windows() + pk_pip() + pk_npm()
    for p in scan_paths:
        pk += scan(p)
    seen, uniq = set(), []
    for p in pk:
        k = (p["name"], p["version"], p["source"], p.get("location", ""))
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return {"host": host_info(), "packages": uniq}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", help="e.g. http://inventory:8080")
    ap.add_argument("--token", default=os.environ.get("OCSPY_TOKEN", ""))
    ap.add_argument("--scan", action="append", default=[], help="extra directory to scan for venvs/node_modules")
    ap.add_argument("--dry-run", action="store_true", help="print the report instead of sending it")
    a = ap.parse_args()
    rep = collect(a.scan)
    if a.dry_run or not a.server:
        json.dump(rep, sys.stdout, indent=1)
        return
    req = urllib.request.Request(a.server.rstrip("/") + "/api/inventory", json.dumps(rep).encode(),
                                 {"Content-Type": "application/json", "Authorization": "Bearer " + a.token})
    with urllib.request.urlopen(req, timeout=120) as r:
        print(r.read().decode())


if __name__ == "__main__":
    main()
