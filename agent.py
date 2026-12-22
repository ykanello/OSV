#!/usr/bin/env python3
"""ocspy agent: collect installed software and push it to the server. Python stdlib only.

  agent.py --server https://inv.example:8443 --token SECRET [--pin-sha256 HEX | --ca-file crt] [--scan /srv] [--no-java] [--dry-run]
Run from cron/systemd timer, e.g.  17 * * * *  /usr/local/bin/ocspy-agent --server ... --token ...
"""
import argparse
import hashlib
import hmac
import glob
import http.client
import io
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
import zipfile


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


def machine_id():
    """Stable id of this machine, hashed so the raw /etc/machine-id (which systemd asks to keep private) is never sent.
    The server uses it to keep one entry per machine when the hostname changes."""
    raw = ""
    if platform.system() == "Windows":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                raw = winreg.QueryValueEx(k, "MachineGuid")[0]
        except (ImportError, OSError):
            pass
    else:
        for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
            try:
                raw = open(path).read().strip()
            except OSError:
                continue
            if raw:
                break
    return hashlib.sha256(("ocspy:" + raw).encode()).hexdigest() if raw else ""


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
            "cpus": os.cpu_count(), "mem_mb": mem, "machine_id": machine_id()}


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
JAR_EXT = (".jar", ".war", ".ear")
MAX_JAR = 512 * 1024 * 1024      # do not open archives bigger than this
MAX_NESTED = 128 * 1024 * 1024   # ... or nested archives (fat jars, WARs) bigger than this
# Jars without META-INF/maven metadata (stripped or repackaged) are only recognised by file name, and only for these:
_JAR_NAMES = {"log4j-core": "org.apache.logging.log4j", "log4j-api": "org.apache.logging.log4j",
              "log4j-slf4j-impl": "org.apache.logging.log4j", "log4j": "log4j", "slf4j-log4j12": "org.slf4j"}
_JAR_FILE = re.compile(r"^(?P<n>.+?)-(?P<v>\d[^/]*?)(?:-SNAPSHOT)?\.(?:jar|war|ear)$")


def _props(text):
    d = {}
    for line in text.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            d[k.strip()] = v.strip()
    return d


def jar_components(fileobj, label, depth=0):
    """Maven coordinates inside one archive: META-INF/maven/*/*/pom.properties, also in nested jars (fat jars, WARs)."""
    out = []
    try:
        z = zipfile.ZipFile(fileobj)
    except (zipfile.BadZipFile, OSError):
        return out
    with z:
        for info in z.infolist()[:50000]:
            n = info.filename
            try:
                if n.startswith("META-INF/maven/") and n.endswith("/pom.properties") and info.file_size < 65536:
                    d = _props(z.read(n).decode("utf-8", "replace"))
                    if d.get("groupId") and d.get("artifactId") and d.get("version"):
                        out.append({"name": f"{d['groupId']}:{d['artifactId']}", "version": d["version"],
                                    "source": "maven", "location": label})
                elif depth < 2 and n.lower().endswith(JAR_EXT) and info.file_size <= MAX_NESTED:
                    out += jar_components(io.BytesIO(z.read(n)), f"{label}!{n}", depth + 1)
            except (OSError, zipfile.BadZipFile, RuntimeError, ValueError, NotImplementedError):
                continue
    return out


def scan_jar(path):
    try:
        if os.path.getsize(path) > MAX_JAR:
            return []
        with open(path, "rb") as f:
            found = jar_components(f, path)
    except OSError:
        return []
    if not found:      # no Maven metadata: fall back to the file name for a few well-known libraries
        m = _JAR_FILE.match(os.path.basename(path))
        if m and m["n"] in _JAR_NAMES:
            found = [{"name": f"{_JAR_NAMES[m['n']]}:{m['n']}", "version": m["v"], "source": "maven", "location": path}]
    return found


def jvm_at(home):
    """A JDK/JRE that is not a distro package: <home>/release holds JAVA_VERSION (and IMPLEMENTOR)."""
    if not (os.path.isfile(os.path.join(home, "bin", "java")) or os.path.isfile(os.path.join(home, "bin", "java.exe"))):
        return None
    try:
        d = {k: v.strip('"') for k, v in _props(open(os.path.join(home, "release"), errors="replace").read()).items()}
    except OSError:
        return None
    if not d.get("JAVA_VERSION"):
        return None
    vendor = re.sub(r"\s+", "-", d.get("IMPLEMENTOR", "unknown").strip()).lower()
    return {"name": f"jvm-{vendor}", "version": d["JAVA_VERSION"], "source": "java", "location": home}


def pk_java():
    """The JVM named by JAVA_HOME, unless it is under /usr/lib/jvm (the distro package already reports it)."""
    home = os.environ.get("JAVA_HOME", "")
    if home and not os.path.realpath(home).startswith("/usr/lib/jvm"):
        j = jvm_at(home)
        return [j] if j else []
    return []


def scan(path, java=True):
    """Find application-bundled libraries: python venvs (*.dist-info), node_modules trees, and (java=True)
    Maven jars/wars/ears plus JVM installs."""
    out = []
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in (".git", "proc", "sys", "__pycache__")]
        for d in list(dirs):
            m = _DIST.match(d)
            if m:
                out.append({"name": m["n"], "version": m["v"], "source": "pip", "location": root})
        if java:
            if "release" in files:
                j = jvm_at(root)
                if j:
                    out.append(j)
            for f in files:
                if f.lower().endswith(JAR_EXT):
                    out += scan_jar(os.path.join(root, f))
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


def expand_scan(paths):
    """--scan values may contain shell-style wildcards (e.g. /var/lib/docker/overlay2/*/merged/usr/lib/unifi: only running
    containers have a merged dir, so the pattern keeps working when a container is recreated). A literal path is used as is."""
    out = []
    for p in paths:
        if os.path.exists(p) or not any(c in p for c in "*?["):
            out.append(p)
            continue
        hits = sorted(glob.glob(p))
        if not hits:
            print(f"warning: --scan pattern matches nothing: {p}", file=sys.stderr)
        out += hits
    return out


def collect(scan_paths, java=True):
    pk = pk_dpkg() + pk_rpm() + pk_apk() + pk_windows() + pk_pip() + pk_npm() + (pk_java() if java else [])
    for p in expand_scan(scan_paths):
        pk += scan(p, java)
    seen, uniq = set(), []
    for p in pk:
        k = (p["name"], p["version"], p["source"], p.get("location", ""))
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return {"host": host_info(), "packages": uniq}


def post(server, token, body, ca_file=None, pin=None, min_tls="1.3", timeout=120):
    """POST the report. https: certificate verified (system CAs, or --ca-file, or pinned fingerprint), TLS >= min_tls.
    With a pin, the token is only sent after the server certificate's SHA-256 matches."""
    u = urllib.parse.urlsplit(server)
    path = u.path.rstrip("/") + "/api/inventory"
    if u.scheme == "https":
        ctx = ssl.create_default_context(cafile=ca_file)
        ctx.minimum_version = {"1.3": ssl.TLSVersion.TLSv1_3, "1.2": ssl.TLSVersion.TLSv1_2}[min_tls]
        if pin:                      # trust is the fingerprint, not a CA / hostname
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
    elif u.scheme == "http":
        if pin or ca_file:
            raise SystemExit("error: --pin-sha256/--ca-file need an https:// server URL")
        print("warning: plain http - the token and inventory are sent unencrypted", file=sys.stderr)
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    else:
        raise SystemExit("error: --server must start with http:// or https://")
    try:
        conn.connect()
        if pin:
            got = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            want = pin.lower().replace(":", "").replace("sha256", "").strip()
            if not hmac.compare_digest(got, want):
                raise SystemExit(f"error: server certificate fingerprint {got} does not match the pin - nothing sent")
        conn.request("POST", path, body, {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        r = conn.getresponse()
        data = r.read().decode(errors="replace")
        if r.status >= 400:
            raise SystemExit(f"error: server answered {r.status}: {data[:200]}")
        return data
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", help="e.g. https://inventory:8443")
    ap.add_argument("--token", default=os.environ.get("OCSPY_TOKEN", ""))
    ap.add_argument("--pin-sha256", default=os.environ.get("OCSPY_PIN", ""),
                    help="trust only a server certificate with this SHA-256 fingerprint (for self-signed servers)")
    ap.add_argument("--ca-file", help="PEM file with the CA / self-signed certificate to trust instead of the system store")
    ap.add_argument("--min-tls", choices=["1.2", "1.3"], default="1.3", help="minimum TLS version (default 1.3)")
    ap.add_argument("--scan", action="append", default=[], help="extra directory (wildcards allowed) to scan for venvs, node_modules and Java jars/JVMs")
    ap.add_argument("--no-java", action="store_true", help="with --scan: skip jar/war/ear files and JVM installs")
    ap.add_argument("--dry-run", action="store_true", help="print the report instead of sending it")
    a = ap.parse_args()
    rep = collect(a.scan, not a.no_java)
    if a.dry_run or not a.server:
        json.dump(rep, sys.stdout, indent=1)
        return
    try:
        print(post(a.server, a.token, json.dumps(rep).encode(), a.ca_file, a.pin_sha256 or None, a.min_tls))
    except ssl.SSLCertVerificationError as e:
        raise SystemExit(f"error: server certificate not trusted ({e.verify_message}). For a self-signed server use "
                         "--pin-sha256 <fingerprint> (see `ocspy fingerprint`) or --ca-file <tls.crt>")
    except ssl.SSLError as e:
        raise SystemExit(f"error: TLS failure ({e.reason}); the agent needs TLS >= {a.min_tls} (--min-tls 1.2 to relax)")
    except OSError as e:
        raise SystemExit(f"error: cannot reach {a.server}: {e}")


if __name__ == "__main__":
    main()
