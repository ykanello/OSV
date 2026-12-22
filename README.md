# ocspy

ocspy is a software inventory and vulnerability tracking tool inspired by [OCS Inventory](https://ocsinventory-ng.org),
rebuilt around **software components and their vulnerabilities**.

## Why

Vulnerability scans are useful, but they depend on knowing what software is present. Across cloud VMs and small,
short-lived servers, that picture is hard to maintain. Applications can also bundle libraries and modules that a
network scan will never see. If a vulnerable component is hidden inside an application, teams may miss the affected
hosts when deciding what to patch or whether an emergency change is needed.

## What it does

ocspy collects installed software locally, including packages and libraries found in selected application
directories. It matches that inventory against continuously updated vulnerability advisories and tracks which hosts
are affected as software is added, upgraded, or removed. The aim is to turn "Are we affected?" into a question teams
can answer in minutes, quickly enough to prioritize remediation.

It is an inventory-driven tool, not a network scanner: it only knows about what its agents report, and a match is as
good as the advisory data and package names behind it (see the limits below).

**In short**

* Python 3.11+ standard library only - no pip install, no Perl, no MySQL, no JavaScript.
* SQLite (WAL) in one file.
* Agent = one Python file. Server = `python -m ocspy serve`.
* Vulnerability **stream**: follows the [OSV.dev](https://osv.dev) per-ecosystem change feed, matches every new or
  modified advisory against what is installed, and raises an alert per (host, component, advisory).
  Alerts auto-resolve when the package is upgraded/removed or the advisory is withdrawn.

## Screenshots
The web UI is plain server-rendered HTML (no JavaScript). The data shown is from a real run against an Ubuntu 24.04
host with live OSV advisories, plus a made-up Windows host (`WS-ACCOUNTING-07`) and a demo 7-Zip CVE for the Windows pages.

**Dashboard** - open alerts by severity, worst first, with the fixed-in version and an `ack` button:

![Dashboard](docs/screenshots/dashboard.png)

**Host page** - a Windows host with an NVD/CPE match (7-Zip 23.01, fixed in 24.07) and its installed software:

![Windows host](docs/screenshots/host-windows.png)

**Advisory detail** - one vulnerability and every installation it affects:

![Advisory](docs/screenshots/vuln.png)

**Windows mapping** - unmapped programs get a CPE vendor:product once, then are matched against NVD on every host:

![Windows to CPE mapping](docs/screenshots/cpe-mapping.png)

**Feed status** - stream cursor, last run and errors per ecosystem, plus a "sync now" button:

![Feed status](docs/screenshots/feeds.png)

## Quick start
    python -m ocspy token                      # -> agent token
    cp ocspy.example.toml ocspy.toml           # set agent_token, admin_password, webhooks...
    python -m ocspy serve -c ocspy.toml        # UI on :8080, feed poller + notifier in background
    # on each machine (cron / systemd timer):
    python agent.py --server http://HOST:8080 --token TOKEN [--scan /srv --scan /opt]

`python -m ocspy sync -c ocspy.toml` and `... notify ...` run one cycle by hand.

## What is collected
dpkg, rpm and apk packages (Debian/Ubuntu, Rocky/Alma/RHEL-family, Alpine), global pip and npm packages, plus
`--scan DIR` for libraries bundled with applications (venv `*.dist-info`, `node_modules/**/package.json`, and Java
`*.jar`/`*.war`/`*.ear`, see below).
Basic host data: OS, kernel, arch, IP, CPU count, RAM. Debian/Ubuntu packages are matched by *source* package
and source version, which is how those distros publish advisories.

## Java
`--scan DIR` also opens every `.jar`, `.war` and `.ear` under DIR (and jars nested inside them, two levels deep, so fat jars and
WARs are covered) and reads the Maven coordinates from `META-INF/maven/*/*/pom.properties`. They are reported as
`groupId:artifactId` and matched against the OSV **Maven** ecosystem, e.g. `org.apache.logging.log4j:log4j-core` 2.14.1 raises
the Log4Shell advisories with fixed-in version. Jars without that metadata are only recognised by file name, and only for the
log4j family. A JVM that is not a distro package (a tarball JDK under DIR, or the one in `JAVA_HOME`) is inventoried from its
`release` file as `jvm-<vendor>`; OSV has no advisories for the JDK itself, so it is listed but never alerts (distro-packaged
JDKs are matched as usual through dpkg/rpm/apk). `--scan` takes wildcards (`--scan '/var/lib/docker/overlay2/*/merged/usr/lib/unifi'` reaches into a running container's filesystem; only running containers have a `merged` directory, so the pattern survives the container being recreated, which a fixed layer path would not). A pattern that matches nothing prints a warning, and what it used to report then counts as removed. `--no-java` switches all of this off. Archives over 512 MiB (nested: 128 MiB) are skipped.
Limit: the version is what the jar says; a library repackaged ("shaded") into another jar without its `pom.properties` is not seen.

## How matching works
1. Host OS -> advisory ecosystem (`Debian:12`, `Ubuntu:24.04`, `Alpine:v3.20`, `Rocky Linux:9`, ...).
2. OS ecosystems: first run downloads `<eco>/all.zip`, then polls `<eco>/modified_id.csv` for anything newer than the
   cursor. Only advisories for ecosystems you actually run are kept.
3. PyPI/npm/Maven are too large to mirror: advisories are kept only for packages in your inventory. New packages are
   back-filled through `api.osv.dev`; the change stream keeps them current.
4. Ranges are evaluated with native comparators (dpkg, rpm, apk, PEP 440, semver) per the OSV range spec.
5. New open alerts are pushed as one digest per cycle to webhook / SMTP / command. UI also has
   `/alerts.atom` and `/api/alerts?after=<id>` (JSON) for pulling.

## Hosts: renames and deleting
Agents send a hashed machine id (`/etc/machine-id`, or the Windows `MachineGuid`; the raw value never leaves the host), so a machine
that changes its hostname stays one entry: the row is renamed and any duplicate with the same id is deleted. Entries from older agents
(no id) that match the reporting host's IP, arch, OS, kernel, CPU count and memory under another name are deleted too.
A host can also be removed by hand: **Hosts -> host -> Delete this host** (deletes its components and alerts; it reappears at the
next report if its agent still runs).

## Limits (be aware)
* Distro advisories only exist for *supported* releases; an EOL OS shows inventory but no alerts (host page says so).
* Vendor-patched backports are handled correctly only because distro advisories use distro versions.
  Software installed from tarballs/containers is only seen via `--scan` for pip/npm/Java.
* Severity is computed from CVSS v3 vectors when present, else from the source's label; otherwise `UNKNOWN`
  (which always notifies). CVSS v4/v2 vectors are not scored.
* No Windows/macOS collectors, no hardware depth, no network discovery, no remote deploy - by design.
* Put the UI behind TLS (reverse proxy) when exposing it; agent token and basic-auth password travel in clear otherwise.

## Per-host tokens
Each machine can have its own token, so a compromised one cannot report as, overwrite or delete another.

* **New machine:** UI -> **Add host** -> *Create enrolment command*, then run the command it shows on the machine. The first report
  creates the host and ties the token to it. It cannot claim the name of a host that already exists.
* **Existing machine:** UI -> **Hosts** -> the host -> *Issue token*, then run the command on that machine. The shared token keeps
  working for it until the new token is first used. The command rewrites the agent's settings: add back any `--scan` options.
* **Rotate:** *Issue token* again; the old token stops working at the new one's first report.
* **Revoke:** *Revoke* on the host page. While a shared `agent_token` is configured, the host accepts that again.
* **Finish:** when every host has its own token, set `agent_token = ""` and restart the server to turn the shared token off.

Tokens are stored as SHA-256, shown once, and expire after 24 hours if never used. Deleting a host deletes its token.
No agent upgrade is needed. Issuing tokens requires `admin_password` to be set.

## Tests
    python -m unittest discover -s tests

## TLS (1.3)
The server can terminate TLS itself: set `tls_cert`, `tls_key` (and optionally `tls_min_version`, default `"1.3"`, `"1.2"` allowed)
under `[server]`. `python -m ocspy gencert --cn inventory.example.org [--san 10.0.0.5]` makes a self-signed ECDSA pair
(10-year, SAN-aware); `python -m ocspy fingerprint --cert tls.crt` prints its SHA-256. The Debian package does all of
this on install and listens on `https://0.0.0.0:8443`.

The agent requires TLS 1.3 and verifies the server. Trust a private server one of two ways:
`--pin-sha256 <fingerprint>` (token is only sent if the certificate matches; also works with the PowerShell agent as
`-PinSha256`) or `--ca-file tls.crt` (normal chain + hostname verification against that file). A server with a real CA
certificate needs neither. `--min-tls 1.2` relaxes the agent. Plain `http://` still works but prints a warning.
Not implemented: client certificates (mTLS) - the UI shares the port, so requiring them would lock browsers out - and
pinning by public key, so renewing a pinned certificate means re-enrolling agents with the new fingerprint.

## Windows
* `windows/ocspy-agent.ps1` (PowerShell 5.1+, no Python needed) or `agent.py` on Windows (reads the registry via `winreg`).
  Both report installed programs (HKLM 64/32-bit + HKCU), global pip/npm, and `-Scan`/`--scan` directories. Java jar scanning is only in `agent.py`, not in the PowerShell agent.
* **Matching (NVD/CPE):** OSV has no Windows-application ecosystem, so Windows programs are matched against the
  NVD CVE API 2.0 through a CPE map: program name + publisher -> `vendor:product`.
  1. A small built-in map (7-Zip, Chrome, Firefox, VLC, PuTTY, Notepad++, ...) and conservative auto-mapping via the
     NVD CPE dictionary (accepted only if product name equals the program name *and* the vendor appears in the publisher).
  2. Everything else shows under **Windows mapping** (`/cpe`) - type the CPE vendor/product once; it applies to all hosts
     and triggers a fetch of that product's CVEs. Unmapped programs are inventoried but never alert.
  3. Per mapped product: back-fill via `virtualMatchString`, then follow the `lastModified` change stream.
  NVD allows 5 requests/30 s without a key; set `[nvd] api_key` for 10x. Disable with `[nvd] enabled = false`.
  Limitations: CPE data is coarse (version ranges only, AND-configurations' OS half is ignored -> possible false
  positives), vendor/product naming is irregular (hence the manual map), and Windows itself/OS patches (KBs) are not covered.
* **MSI installer** (`ocspy-agent-VERSION.msi`, from the release page or `packaging/msi/build.sh` on Linux with `wixl`):
  copies the agent to `C:\Program Files\ocspy`, writes the settings to `C:\ProgramData\ocspy\agent.json` (SYSTEM and
  Administrators only), registers an hourly scheduled task running as SYSTEM, and sends the first report. Unattended:

      msiexec /i ocspy-agent-0.6.7.msi /qn SERVER=https://inv:8443 TOKEN=SECRET PIN=SHA256HEX SCAN="C:\apps;D:\srv"

  The token is hidden from the MSI log and is not left in the registry. Without `SERVER` it only installs the files; enrol later with
  `powershell -File "C:\Program Files\ocspy\ocspy-configure.ps1" -Server ... -Token ... -PinSha256 ...`. Upgrading keeps the
  enrolment; uninstalling removes the task and the settings. Logs: `msiexec /i ... /l*v install.log`.
* The Windows collectors and the MSI have **not been run on a real Windows machine** (none available when written) - try `-DryRun` first.

## Debian / Ubuntu packages
Two architecture-independent `.deb`s (Debian 12/13, Ubuntu 22.04/24.04; Python 3.11+, or 3.10 with `python3-tomli`):

    # server (generates /etc/ocspy/ocspy.toml with a random agent token + admin password, enables the service)
    sudo apt install ./ocspy-server_0.6.7-1_all.deb
    # every machine to inventory
    sudo apt install ./ocspy-agent_0.6.7-1_all.deb
    sudo ocspy-agent-configure https://SERVER:8443 TOKEN --pin-sha256 FINGERPRINT [--scan /srv]   # hourly timer + first report

The server generates a self-signed certificate and listens on `https://0.0.0.0:8443` (TLS 1.3 only); the postinst prints the
enroll command including the certificate pin. Replace `/etc/ocspy/tls.crt` + `tls.key` with your own certificate if you prefer. `dpkg --purge` removes config and database. Build them yourself with `packaging/deb/build.sh`
(needs only `dpkg-deb`); CI builds them on every push, installs them in Debian/Ubuntu containers, and attaches them to
a GitHub release when you push a `v*` tag.

### Agent troubleshooting
The agent's settings live in `/etc/ocspy/agent.env`; `ocspy-agent-configure` rewrites it. Errors go to the journal:
`sudo journalctl -u ocspy-agent -n 20`. Check the server first: `curl -k https://SERVER:8443/` should answer `401`.

| Message | Cause and fix |
|---|---|
| `--server must start with http:// or https://` | The URL needs a scheme **and** port: `https://192.168.1.24:8443`, not `192.168.1.24`. |
| `Connection refused` | Wrong port, or the server only listens on `127.0.0.1` (`listen` in `/etc/ocspy/ocspy.toml`). The package default is `https://0.0.0.0:8443`; plain `python -m ocspy serve` uses `8080` without TLS. |
| `server certificate not trusted (self signed ...)` | Add the pin: on the server run `python -m ocspy fingerprint --cert /etc/ocspy/tls.crt`, compare it with what the agent sees, then `sudo ocspy-agent-configure https://SERVER:8443 TOKEN --pin-sha256 FINGERPRINT`. |
| `fingerprint ... does not match the pin` | The server certificate was regenerated; enrol the agent again with the new fingerprint. |
| `HTTP 401` or `403` from the server | Wrong token; it is `agent_token` in the server's `/etc/ocspy/ocspy.toml`. |

### Install prompts and unattended installs
Both packages ask their questions through debconf, so the same answers can be given interactively, preseeded for
unattended installs, or changed later with `dpkg-reconfigure`:

| Package | Question | Default |
|---|---|---|
| `ocspy-server` | `ocspy-server/enable_tls` (boolean) | `true` |
| | `ocspy-server/listen_address` | `0.0.0.0` |
| | `ocspy-server/listen_port` | `8443` |
| | `ocspy-server/cert_names` extra DNS names/IPs for the certificate (comma/space separated; host name, current IPs, `localhost` are always included) | empty |
| `ocspy-agent` | `ocspy-agent/server_url` (empty = enrol later) | empty |
| | `ocspy-agent/token` (password) | - |
| | `ocspy-agent/pin` server certificate SHA-256 (asked for `https://` URLs) | empty |
| | `ocspy-agent/extra_args` e.g. `--scan /srv` | empty |

    # server, fully unattended
    cat <<EOF | sudo debconf-set-selections
    ocspy-server ocspy-server/listen_port string 9443
    ocspy-server ocspy-server/cert_names string inventory.example.org, 203.0.113.10
    EOF
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./ocspy-server_0.6.7-1_all.deb

    # every client (token + fingerprint come from the server install output / /etc/ocspy/ocspy.toml)
    cat <<EOF | sudo debconf-set-selections
    ocspy-agent ocspy-agent/server_url string https://inventory.example.org:9443
    ocspy-agent ocspy-agent/token password TOKEN
    ocspy-agent ocspy-agent/pin string FINGERPRINT
    EOF
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./ocspy-agent_0.6.7-1_all.deb

Notes: answers are applied on first install and on `dpkg-reconfigure`, never on a plain upgrade (so manual edits to
`/etc/ocspy/ocspy.toml` survive). Changing the certificate names regenerates the certificate, so pinned agents need
the new fingerprint. The agent token is erased from the debconf database after enrolment, but your preseed file/script
contains it - treat it as a secret (config-management secrets, not a world-readable cloud-init). `packaging/deb/test-install.sh`
exercises all of this and runs in CI on Debian 12/13 and Ubuntu 22.04/24.04.

## systemd (Linux, without packages)
    sudo packaging/install.sh server    # copies to /opt/ocspy, config in /etc/ocspy/ocspy.toml, enables ocspy-server
    sudo packaging/install.sh agent     # then edit /etc/ocspy/agent.env and: systemctl enable --now ocspy-agent.timer
The server runs as a `DynamicUser` with a hardened sandbox, state in `/var/lib/ocspy`; the agent is a oneshot
service fired by `ocspy-agent.timer` (`OnCalendar=hourly`, `Persistent=true`, up to 10 min random delay): a run missed
because the machine was off or asleep is made up at the first opportunity (right after boot / resume) - the systemd
equivalent of anacron, so no anacron/cron entry is installed.
