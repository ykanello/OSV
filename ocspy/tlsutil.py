"""TLS helpers: server context (TLS 1.3 by default), self-signed certificate generation, fingerprints."""
import hashlib
import os
import re
import ssl
import subprocess

_VERSIONS = {"1.3": ssl.TLSVersion.TLSv1_3, "1.2": ssl.TLSVersion.TLSv1_2}


def server_context(srv_cfg):
    """SSLContext from [server] tls_cert / tls_key / tls_min_version, or None for plain HTTP.
    Paths may contain $VARS (the systemd unit hands the files over as $CREDENTIALS_DIRECTORY/...)."""
    cert = os.path.expandvars(srv_cfg.get("tls_cert", ""))
    if not cert:
        return None
    ver = str(srv_cfg.get("tls_min_version", "1.3"))
    if ver not in _VERSIONS:
        raise ValueError(f"tls_min_version must be one of {sorted(_VERSIONS)}, got {ver!r}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = _VERSIONS[ver]
    ctx.load_cert_chain(cert, os.path.expandvars(srv_cfg.get("tls_key", "")) or None)
    return ctx


def fingerprint(cert_path):
    """SHA-256 over the DER encoding of the first certificate in a PEM file (what `--pin-sha256` expects)."""
    pem = open(cert_path).read()
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise ValueError(f"no certificate in {cert_path}")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(m.group(0))).hexdigest()


def gencert(directory, cn, sans=(), days=3650, force=False):
    """Create tls.crt / tls.key (ECDSA P-256, self-signed) in `directory` using the openssl CLI."""
    crt, key = os.path.join(directory, "tls.crt"), os.path.join(directory, "tls.key")
    if (os.path.exists(crt) or os.path.exists(key)) and not force:
        raise FileExistsError(f"{crt} or {key} exists (use --force to replace)")
    names = [f"DNS:{cn}" if not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", cn) else f"IP:{cn}", "DNS:localhost", "IP:127.0.0.1"]
    for s in sans:
        names.append(s if re.match(r"(DNS|IP):", s) else (f"IP:{s}" if re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", s) else f"DNS:{s}"))
    os.makedirs(directory, exist_ok=True)
    old = os.umask(0o077)
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", crt, "-days", str(days), "-subj", f"/CN={cn}/O=ocspy",
                        "-addext", "subjectAltName=" + ",".join(dict.fromkeys(names))],
                       check=True, capture_output=True)
    finally:
        os.umask(old)
    os.chmod(key, 0o600)
    os.chmod(crt, 0o644)
    return crt, key
