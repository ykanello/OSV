"""Version comparison + OSV range evaluation (no third-party deps)."""
import re

INF = float("inf")


def _sgn(a, b):
    return (a > b) - (a < b)


# ---------------------------------------------------------------- dpkg
def _dorder(c):
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dorder(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dorder(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return _sgn(ac, bc)
            i += 1
            j += 1
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        x, y = int(a[si:i] or 0), int(b[sj:j] or 0)
        if x != y:
            return _sgn(x, y)
    return 0


def _split_deb(v):
    ep = 0
    if ":" in v:
        e, v = v.split(":", 1)
        ep = int(e) if e.isdigit() else 0
    up, rev = v.rsplit("-", 1) if "-" in v else (v, "")
    return ep, up, rev


def dpkg_cmp(a, b):
    ea, ua, ra = _split_deb(a)
    eb, ub, rb = _split_deb(b)
    return _sgn(ea, eb) or _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# ---------------------------------------------------------------- rpm
def rpmvercmp(a, b):
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < lb and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        ta, tb = i < la and a[i] == "~", j < lb and b[j] == "~"
        if ta or tb:
            if not ta:
                return 1
            if not tb:
                return -1
            i += 1
            j += 1
            continue
        ca, cb = i < la and a[i] == "^", j < lb and b[j] == "^"
        if ca or cb:
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if not ca:
                return 1
            if not cb:
                return -1
            i += 1
            j += 1
            continue
        if i >= la or j >= lb:
            break
        isnum = a[i].isdigit()
        si, sj = i, j
        if isnum:
            while i < la and a[i].isdigit():
                i += 1
            while j < lb and b[j].isdigit():
                j += 1
        else:
            while i < la and a[i].isalpha():
                i += 1
            while j < lb and b[j].isalpha():
                j += 1
        sa, sb = a[si:i], b[sj:j]
        if not sb:
            return 1 if isnum else -1
        if isnum:
            x, y = int(sa), int(sb)
            if x != y:
                return _sgn(x, y)
        elif sa != sb:
            return _sgn(sa, sb)
    if i >= la and j >= lb:
        return 0
    return -1 if i >= la else 1


def rpm_cmp(a, b):
    def split(v):
        ep = "0"
        if ":" in v:
            ep, v = v.split(":", 1)
        ver, rel = v.rsplit("-", 1) if "-" in v else (v, "")
        return ep, ver, rel
    ea, va, ra = split(a)
    eb, vb, rb = split(b)
    return (_sgn(int(ea or 0), int(eb or 0)) if ea.isdigit() and eb.isdigit() else 0) \
        or rpmvercmp(va, vb) or rpmvercmp(ra, rb)


# ---------------------------------------------------------------- generic
def generic_cmp(a, b):
    ta = [int(t) if t.isdigit() else t.lower() for t in re.findall(r"\d+|[A-Za-z]+", a)]
    tb = [int(t) if t.isdigit() else t.lower() for t in re.findall(r"\d+|[A-Za-z]+", b)]
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return _sgn(x, y)
        if isinstance(x, str) and isinstance(y, str):
            return _sgn(x, y)
        return 1 if isinstance(x, int) else -1
    if len(ta) == len(tb):
        return 0
    rest, sign = (ta[len(tb):], 1) if len(ta) > len(tb) else (tb[len(ta):], -1)
    return sign * (1 if isinstance(rest[0], int) else -1)


# ---------------------------------------------------------------- maven
_MVN_Q = {"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
          "snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7}


def _mvn_tokens(v):
    out = []
    for t in re.findall(r"\d+|[A-Za-z]+", v.lower()):
        if t.isdigit():
            out.append((1, int(t), ""))
        else:
            q = _MVN_Q.get(t, 8)             # unknown qualifier sorts after sp, by name
            out.append((0, q, t if q == 8 else ""))
    return out


def maven_cmp(a, b):
    """Maven ComparableVersion, simplified: numbers numerically, qualifiers alpha < beta < milestone < rc < snapshot < release < sp."""
    ta, tb = _mvn_tokens(a), _mvn_tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x is None:       # missing part counts as 0 against a number, as "release" against a qualifier
            x = (1, 0, "") if y[0] == 1 else (0, 6, "")
        if y is None:
            y = (1, 0, "") if x[0] == 1 else (0, 6, "")
        if x != y:
            if x[0] != y[0]:
                return 1 if x[0] == 1 else -1
            return _sgn(x[1:], y[1:])
    return 0


# ---------------------------------------------------------------- apk
_APK_SUF = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}


def _apk_parts(v):
    rev = 0
    m = re.search(r"-r(\d+)$", v)
    if m:
        rev, v = int(m.group(1)), v[:m.start()]
    base, *sufs = v.split("_")
    parsed = []
    for s in sufs:
        m = re.match(r"([a-z]+)(\d*)", s)
        parsed.append((_APK_SUF.get(m.group(1), 0), int(m.group(2) or 0)) if m else (0, 0))
    return base, parsed, rev


def apk_cmp(a, b):
    ba, sa, ra = _apk_parts(a)
    bb, sb, rb = _apk_parts(b)
    c = generic_cmp(ba, bb)
    if c:
        return c
    for i in range(max(len(sa), len(sb))):
        x = sa[i] if i < len(sa) else (0, 0)
        y = sb[i] if i < len(sb) else (0, 0)
        if x != y:
            return _sgn(x, y)
    return _sgn(ra, rb)


# ---------------------------------------------------------------- semver
_SEM = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def semver_cmp(a, b):
    ma, mb = _SEM.match(a.strip()), _SEM.match(b.strip())
    if not (ma and mb):
        return generic_cmp(a, b)
    na = tuple(int(x or 0) for x in ma.groups()[:3])
    nb = tuple(int(x or 0) for x in mb.groups()[:3])
    if na != nb:
        return _sgn(na, nb)
    pa, pb = ma.group(4), mb.group(4)
    if pa == pb:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    ia, ib = pa.split("."), pb.split(".")
    for x, y in zip(ia, ib):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return _sgn(int(x), int(y))
        if x.isdigit():
            return -1
        if y.isdigit():
            return 1
        return _sgn(x, y)
    return _sgn(len(ia), len(ib))


# ---------------------------------------------------------------- PEP 440 (pragmatic)
_PEP = re.compile(
    r"^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
    r"(?:-(\d+)|[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+.*)?$", re.I)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def _pep_key(v):
    m = _PEP.match(v.strip())
    if not m:
        return None
    ep, rel, pre, pren, post1, post2, dev = m.groups()
    rel = [int(x) for x in rel.split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    has_post = post1 is not None or post2 is not None or bool(re.search(r"post|rev", v, re.I))
    postn = int(post1 or post2 or 0) if has_post else -INF
    dev_present = bool(re.search(r"dev", v, re.I))
    devn = int(dev or 0) if dev_present else INF
    if pre:
        pk = (_PRE[pre.lower()], int(pren or 0))
    elif dev_present and not has_post:
        pk = (-INF, 0)
    else:
        pk = (INF, 0)
    return (int(ep or 0), tuple(rel), pk, postn, devn)


def pep440_cmp(a, b):
    ka, kb = _pep_key(a), _pep_key(b)
    if ka is None or kb is None:
        return generic_cmp(a, b)
    return _sgn(ka, kb)


# ---------------------------------------------------------------- dispatch
_CMP = {
    "Debian": dpkg_cmp, "Ubuntu": dpkg_cmp, "Alpine": apk_cmp,
    "Rocky Linux": rpm_cmp, "AlmaLinux": rpm_cmp, "Red Hat": rpm_cmp, "SUSE": rpm_cmp, "openSUSE": rpm_cmp,
    "PyPI": pep440_cmp, "npm": semver_cmp, "Go": semver_cmp, "crates.io": semver_cmp,
    "RubyGems": generic_cmp, "Maven": maven_cmp, "NuGet": semver_cmp,
}


def get_cmp(eco):
    return _CMP.get((eco or "").split(":")[0], generic_cmp)


def _eval_events(cmpf, version, events):
    """Return (affected, fixed_version) for one OSV range's events."""
    def key_ver(e):
        return next((e[k] for k in ("introduced", "fixed", "last_affected", "limit") if k in e), "0")

    # sort by version using the ecosystem comparator, "0" introduced first
    import functools
    evs = sorted(events, key=functools.cmp_to_key(
        lambda x, y: (-1 if x.get("introduced") == "0" and y.get("introduced") != "0" else
                      1 if y.get("introduced") == "0" and x.get("introduced") != "0" else
                      cmpf(key_ver(x), key_ver(y)))))
    affected, fixed = False, None
    for e in evs:
        if "introduced" in e:
            if e["introduced"] == "0" or cmpf(version, e["introduced"]) >= 0:
                affected = True
        elif "fixed" in e:
            if cmpf(version, e["fixed"]) >= 0:
                affected = False
        elif "last_affected" in e:
            if cmpf(version, e["last_affected"]) > 0:
                affected = False
    for e in evs:
        if "fixed" in e and cmpf(e["fixed"], version) > 0:
            fixed = e["fixed"]
            break
    return affected, fixed


def is_affected(eco, version, ranges, versions):
    """Is `version` affected? Returns (bool, fixed_version_or_None)."""
    if eco == "cpe":
        return cpe_affected(version, ranges or [])
    cmpf = get_cmp(eco)
    hit = version in (versions or [])
    fixed = None
    for r in ranges or []:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        f = semver_cmp if r["type"] == "SEMVER" else cmpf
        try:
            a, fx = _eval_events(f, version, r.get("events", []))
        except (ValueError, TypeError):
            continue
        if a:
            hit = True
        if fx and (fixed is None or cmpf(fx, fixed) < 0):
            fixed = fx
    return hit, (fixed if hit else None)


def cpe_affected(version, matches):
    """NVD cpeMatch entries stored as dicts: {exact, si, se, ei, ee}. Returns (affected, fixed)."""
    hit, fixed = False, None
    # registry DisplayVersion is free text ("ad 9.0.17", "v2.1"): compare from the first number on,
    # otherwise the letters sort below every release and everything looks affected
    num = re.search(r"\d", version or "")
    version = version[num.start():] if num else version
    for m in matches:
        if m.get("exact") is not None:
            ok = generic_cmp(version, m["exact"]) == 0
        else:
            ok = True
            if m.get("si") and generic_cmp(version, m["si"]) < 0:
                ok = False
            if m.get("se") and generic_cmp(version, m["se"]) <= 0:
                ok = False
            if m.get("ei") and generic_cmp(version, m["ei"]) > 0:
                ok = False
            if m.get("ee") and generic_cmp(version, m["ee"]) >= 0:
                ok = False
        if ok:
            hit = True
            if m.get("ee") and (fixed is None or generic_cmp(m["ee"], fixed) < 0):
                fixed = m["ee"]
    return hit, (fixed if hit else None)
