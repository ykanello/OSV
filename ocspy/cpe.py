"""Map Windows program names to CPE vendor:product, so NVD CVEs can be matched against them."""
import re

# (normalised-name regex, publisher regex or None, vendor, product). Best-effort seeds; the web UI
# (/cpe) lets you add your own, which always win. Only entries whose NVD vendor/product are well known.
BUILTIN = [
    (r"^7-zip", None, "7-zip", "7-zip"),
    (r"^google chrome$", None, "google", "chrome"),
    (r"^mozilla firefox", None, "mozilla", "firefox"),
    (r"^mozilla thunderbird", None, "mozilla", "thunderbird"),
    (r"^vlc media player", None, "videolan", "vlc_media_player"),
    (r"^winrar", None, "rarlab", "winrar"),
    (r"^putty", None, "putty", "putty"),
    (r"^filezilla", None, "filezilla-project", "filezilla"),
    (r"^notepad\+\+", None, "notepad-plus-plus", "notepad++"),
    (r"^wireshark", None, "wireshark", "wireshark"),
    (r"^git$", None, "git-scm", "git"),
    (r"^libreoffice", None, "libreoffice", "libreoffice"),
    (r"^gimp", None, "gimp", "gimp"),
    (r"^inkscape", None, "inkscape", "inkscape"),
    (r"^python$", None, "python", "python"),
    (r"^node\.js$", None, "nodejs", "node.js"),
    (r"^openvpn", None, "openvpn", "openvpn"),
    (r"^winscp", None, "winscp", "winscp"),
    (r"^teamviewer", None, "teamviewer", "teamviewer"),
    (r"^anydesk", None, "anydesk", "anydesk"),
    (r"^(microsoft )?visual studio code$", None, "microsoft", "visual_studio_code"),
    (r"^microsoft edge$", None, "microsoft", "edge_chromium"),
    (r"^adobe (acrobat )?reader", None, "adobe", "acrobat_reader"),
]

_NOISE = re.compile(r"\b(x64|x86|amd64|64-bit|32-bit|64bit|32bit|version|ver)\b")
_VER = re.compile(r"\bv?\d+(\.\d+)+\w*\b")


def normalise(name):
    n = re.sub(r"\([^)]*\)", " ", (name or "").lower())
    n = _NOISE.sub(" ", n)
    n = _VER.sub(" ", n)
    return re.sub(r"\s+", " ", n).strip(" -_,")


def seed(conn):
    with conn:
        conn.executemany("INSERT OR IGNORE INTO cpe_map(pattern,publisher,vendor,product,source) VALUES(?,?,?,?, 'builtin')",
                         BUILTIN)


def load_rules(conn):
    rules = []
    for r in conn.execute("""SELECT * FROM cpe_map ORDER BY CASE source WHEN 'user' THEN 0 WHEN 'auto' THEN 1 ELSE 2 END, id"""):
        try:
            rules.append((re.compile(r["pattern"]), re.compile(r["publisher"], re.I) if r["publisher"] else None,
                          r["vendor"], r["product"]))
        except re.error:
            continue        # a bad user pattern must not break ingestion
    return rules


def resolve(rules, name, publisher):
    n = normalise(name)
    for pat, pub, vendor, product in rules:
        if pat.search(n) and (pub is None or pub.search(publisher or "")):
            return vendor, product
    return None


def escape(s):
    """CPE 2.3 escaping for vendor/product strings used in NVD queries."""
    return re.sub(r"([^a-z0-9_\-.])", r"\\\1", s)


def unescape(s):
    return re.sub(r"\\(.)", r"\1", s)


def parse_criteria(criteria):
    """cpe:2.3:a:vendor:product:version:... -> (part, vendor, product, version) with escapes removed."""
    f = re.split(r"(?<!\\):", criteria)
    if len(f) < 6 or f[0] != "cpe" or f[1] != "2.3":
        return None
    return f[2], unescape(f[3]), unescape(f[4]), unescape(f[5])
