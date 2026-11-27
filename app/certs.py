"""Self-signed certificate manager (own root CA + issued certificates).

Layout under DATA_DIR/certs/ (default ./data/certs):
  ca/ca.pem, ca/ca.key          root CA (key optional: without it you can only verify, not issue;
                                the key may be encrypted with a passphrase)
  issued/<name>/cert.pem        imported or generated certificate (chain-checked against the CA)
  issued/<name>/key.pem         private key (mode 0600), optional for imported certs
  issued/<name>/previous/       the certificate/key replaced by the last renewal (one-step rollback)
  audit.log                     JSON lines: who/what was created, imported, renewed, exported, deleted

Expiry status per certificate: ok / expiring (<= warn days) / expired / not_yet_valid / invalid.
"""
import datetime as dt
import ipaddress
import json
import math
import os
import plistlib
import re
import shutil
import socket
import ssl
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

WARN_DAYS = 30
MAX_LEAF_DAYS = 398  # browsers reject longer-lived TLS server certificates
DEFAULT_LEAF_DAYS = 397
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DNS_RE = re.compile(r"^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
RESERVED = {"ca"}  # would collide with /api/certs/ca routes
PUB_FMT = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
EXPORT_FORMATS = ("pem", "fullchain", "key", "p12")


def certs_dir() -> Path:
    return Path(os.environ.get("DATA_DIR", "data")) / "certs"


def _ca_dir() -> Path:
    return certs_dir() / "ca"


def _issued_dir() -> Path:
    return certs_dir() / "issued"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ---------- audit log ----------

def audit(action: str, name: str = "", detail: str = "") -> None:
    certs_dir().mkdir(parents=True, exist_ok=True)
    line = json.dumps({"ts": _now().isoformat(timespec="seconds"), "action": action, "name": name, "detail": detail})
    path = certs_dir() / "audit.log"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_audit(limit: int = 100) -> list[dict]:
    path = certs_dir() / "audit.log"
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out[::-1]  # newest first


# ---------- low level helpers ----------

def _load_cert(pem: bytes) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem)
    except ValueError:
        raise ValueError("Certyfikat nie jest poprawnym plikiem PEM")


def _is_encrypted(pem: bytes) -> bool:
    return b"ENCRYPTED" in pem


def _load_key(pem: bytes, passphrase: str | None = None):
    enc = _is_encrypted(pem)
    try:
        return serialization.load_pem_private_key(pem, password=(passphrase.encode() if enc and passphrase else None))
    except (ValueError, TypeError):
        if enc:
            raise ValueError("Klucz jest zaszyfrowany - podaj hasło" if not passphrase else "Błędne hasło do klucza")
        raise ValueError("Klucz prywatny nie jest poprawnym plikiem PEM")


def _key_pem(key, passphrase: str | None = None) -> bytes:
    enc = serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def _key_matches(key, cert: x509.Certificate) -> bool:
    return key.public_key().public_bytes(*PUB_FMT) == cert.public_key().public_bytes(*PUB_FMT)


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME_RE.match(name) or name.lower() in RESERVED:
        raise ValueError("Nazwa: litery, cyfry, '.', '_', '-' (max 64 znaki), nie 'ca'")
    return name


def _sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _ca_cert() -> x509.Certificate | None:
    p = _ca_dir() / "ca.pem"
    return _load_cert(p.read_bytes()) if p.is_file() else None


def _ca_key(passphrase: str | None = None):
    p = _ca_dir() / "ca.key"
    return _load_key(p.read_bytes(), passphrase) if p.is_file() else None


def _validity(cert: x509.Certificate, warn: int = WARN_DAYS) -> dict:
    now = _now()
    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    days_left = (not_after - now).total_seconds() / 86400
    if now < not_before:
        status = "not_yet_valid"
    elif now >= not_after:
        status = "expired"
    elif days_left <= warn:
        status = "expiring"
    else:
        status = "ok"
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "fingerprint": _sha256(cert),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": math.floor(days_left),
        "status": status,
        "names": _san_names(cert),
    }


def _san_names(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [str(n.value) for n in san]


def _chain_ok(cert: x509.Certificate, ca: x509.Certificate | None) -> bool | None:
    """True/False when a CA is installed, None when there is no CA to check against."""
    if ca is None:
        return None
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


# ---------- root CA ----------

def import_ca(cert_pem: str, key_pem: str | None = None, passphrase: str | None = None) -> dict:
    """Store the root CA (e.g. mkcert's rootCA.pem + rootCA-key.pem). The certificate must be a CA;
    the key, if given, must match it. An encrypted key needs its passphrase to be validated."""
    cert_b = (cert_pem or "").strip().encode()
    if not cert_b:
        raise ValueError("Podaj certyfikat root CA (PEM)")
    cert = _load_cert(cert_b)
    if not _is_ca(cert):
        raise ValueError("To nie jest certyfikat CA (brak BasicConstraints CA=TRUE)")
    key_b = (key_pem or "").strip().encode()
    if key_b and not _key_matches(_load_key(key_b, passphrase), cert):
        raise ValueError("Klucz nie pasuje do certyfikatu CA")
    d = _ca_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / "ca.pem").write_bytes(_pem(cert))
    if key_b:
        _write_private(d / "ca.key", key_b + b"\n")
    else:
        (d / "ca.key").unlink(missing_ok=True)
    audit("ca_import", cert.subject.rfc4514_string(), "z kluczem" if key_b else "bez klucza")
    return ca_status()


def create_ca(common_name: str = "Home Lab Root CA", days: int = 3650, passphrase: str | None = None) -> dict:
    """Create a new root CA in the app (replaces `mkcert -install`; then install ca.pem on your devices)."""
    if (_ca_dir() / "ca.pem").exists():
        raise ValueError("Root CA już istnieje - najpierw ją usuń")
    cn = (common_name or "").strip()
    if not cn or len(cn) > 64:
        raise ValueError("Nazwa CA: 1-64 znaki")
    if not 30 <= int(days) <= 36500:
        raise ValueError("Ważność CA: 30-36500 dni")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "IP Scanner"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = _now()
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=int(days)))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                     content_commitment=False, key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    d = _ca_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / "ca.pem").write_bytes(_pem(cert))
    _write_private(d / "ca.key", _key_pem(key, passphrase or None))
    audit("ca_create", cn, f"{int(days)} dni" + (", klucz zaszyfrowany" if passphrase else ""))
    return ca_status()


def change_ca_passphrase(old: str | None, new: str | None) -> dict:
    """Encrypt the CA key (new set), re-encrypt it, or remove the encryption (new empty)."""
    key = _ca_key(old or None)
    if key is None:
        raise ValueError("Brak klucza CA")
    _write_private(_ca_dir() / "ca.key", _key_pem(key, new or None))
    audit("ca_passphrase", "", "ustawiono hasło" if new else "usunięto hasło")
    return ca_status()


def ca_status(warn: int = WARN_DAYS) -> dict:
    try:
        cert = _ca_cert()
    except ValueError as e:
        return {"installed": True, "error": str(e)}
    if cert is None:
        return {"installed": False}
    kp = _ca_dir() / "ca.key"
    return {"installed": True, "can_issue": kp.is_file(),
            "encrypted": kp.is_file() and _is_encrypted(kp.read_bytes()), **_validity(cert, warn)}


def remove_ca() -> dict:
    shutil.rmtree(_ca_dir(), ignore_errors=True)
    audit("ca_remove")
    return ca_status()


def ca_pem() -> bytes:
    cert = _ca_cert()
    if cert is None:
        raise FileNotFoundError("ca")
    return _pem(cert)


def ca_mobileconfig(display_name: str = "IP Scanner Root CA") -> bytes:
    """Apple configuration profile (iOS/macOS) that installs the root CA; the user still has to
    enable full trust under Settings > General > About > Certificate Trust Settings on iOS."""
    cert = _ca_cert()
    if cert is None:
        raise FileNotFoundError("ca")
    fp = _sha256(cert)
    ns = uuid.UUID("5b1d7a52-0d0e-4a43-9d5e-3f64c2d2a7b1")
    payload = {
        "PayloadType": "com.apple.security.root", "PayloadVersion": 1,
        "PayloadIdentifier": f"pl.ipscanner.ca.{fp[:16]}.cert", "PayloadUUID": str(uuid.uuid5(ns, fp + "cert")).upper(),
        "PayloadDisplayName": display_name, "PayloadContent": cert.public_bytes(serialization.Encoding.DER),
    }
    profile = {
        "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadDisplayName": display_name,
        "PayloadIdentifier": f"pl.ipscanner.ca.{fp[:16]}", "PayloadUUID": str(uuid.uuid5(ns, fp)).upper(),
        "PayloadContent": [payload],
    }
    return plistlib.dumps(profile)


# ---------- certificates ----------

def _cert_dir(name: str) -> Path:
    return _issued_dir() / _check_name(name)


def import_cert(name: str, cert_pem: str, key_pem: str | None = None, passphrase: str | None = None) -> dict:
    """Store an existing certificate (e.g. mkcert's host.pem + host-key.pem); replaces one with the same name."""
    name = _check_name(name)
    cert_b = (cert_pem or "").strip().encode()
    if not cert_b:
        raise ValueError("Podaj certyfikat (PEM)")
    cert = _load_cert(cert_b)
    key_b = (key_pem or "").strip().encode()
    key = _load_key(key_b, passphrase) if key_b else None
    if key is not None and not _key_matches(key, cert):
        raise ValueError("Klucz nie pasuje do certyfikatu")
    d = _cert_dir(name)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cert.pem").write_bytes(_pem(cert))
    if key is not None:  # stored unencrypted so it can be deployed/used for HTTPS
        _write_private(d / "key.pem", _key_pem(key))
    audit("import", name, ", ".join(_san_names(cert)))
    return get_cert(name)


def _build_leaf(ca, ca_key, names, days):
    key = ec.generate_private_key(ec.SECP256R1())
    now = _now()
    dns_first = next((n.value for n in names if isinstance(n, x509.DNSName)), None)
    cn = (dns_first or str(names[0].value))[:64]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=int(days)))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True,
                                     content_commitment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert, key


def _general_names(dns, ips) -> list[x509.GeneralName]:
    names: list[x509.GeneralName] = []
    for d in dns or []:
        d = d.strip()
        if d:
            if not DNS_RE.match(d):
                raise ValueError(f"Niepoprawna nazwa DNS: {d}")
            names.append(x509.DNSName(d))
    for ip in ips or []:
        ip = ip.strip()
        if ip:
            try:
                names.append(x509.IPAddress(ipaddress.ip_address(ip)))
            except ValueError:
                raise ValueError(f"Niepoprawny adres IP: {ip}")
    if not names:
        raise ValueError("Podaj co najmniej jedną nazwę DNS lub adres IP (SAN)")
    return names


def generate(name: str, dns: list[str] | None = None, ips: list[str] | None = None,
             days: int = DEFAULT_LEAF_DAYS, passphrase: str | None = None, overwrite: bool = False,
             _action: str = "generate") -> dict:
    """Issue a server certificate signed by the installed CA (ECDSA P-256 key)."""
    name = _check_name(name)
    ca = _ca_cert()
    if ca is None or not (_ca_dir() / "ca.key").is_file():
        raise ValueError("Brak root CA z kluczem prywatnym - nie można wystawić certyfikatu")
    ca_key = _ca_key(passphrase)
    names = _general_names(dns, ips)
    if not 1 <= int(days) <= MAX_LEAF_DAYS:
        raise ValueError(f"Ważność: 1-{MAX_LEAF_DAYS} dni")
    d = _cert_dir(name)
    if (d / "cert.pem").exists() and not overwrite:
        raise ValueError("Certyfikat o tej nazwie już istnieje")
    cert, key = _build_leaf(ca, ca_key, names, days)
    if (d / "cert.pem").exists():  # keep the replaced pair for a one-step rollback
        prev = d / "previous"
        prev.mkdir(exist_ok=True)
        shutil.copy2(d / "cert.pem", prev / "cert.pem")
        if (d / "key.pem").exists():
            shutil.copy2(d / "key.pem", prev / "key.pem")
            os.chmod(prev / "key.pem", 0o600)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cert.pem").write_bytes(_pem(cert))
    _write_private(d / "key.pem", _key_pem(key))
    audit(_action, name, f"{', '.join(_san_names(cert))}; {int(days)} dni")
    return get_cert(name)


def renew(name: str, days: int | None = None, passphrase: str | None = None, warn: int = WARN_DAYS) -> dict:
    """Re-issue a certificate with the same names and a new key. Only for certificates issued by the installed CA."""
    cur = get_cert(name, warn)
    if not cur.get("chain_ok"):
        raise ValueError("Można odnowić tylko certyfikat wystawiony przez zainstalowaną CA")
    cert = _load_cert((_cert_dir(name) / "cert.pem").read_bytes())
    dns, ips = [], []
    for n in _san_names(cert):
        (ips if _is_ip(n) else dns).append(n)
    if days is None:
        span = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
        days = min(MAX_LEAF_DAYS, max(span, DEFAULT_LEAF_DAYS))  # short-lived certs would otherwise stay 'expiring' forever
    return generate(name, dns, ips, days, passphrase, overwrite=True, _action="renew")


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def get_cert(name: str, warn: int = WARN_DAYS) -> dict:
    name = _check_name(name)
    d = _issued_dir() / name
    cert_p = d / "cert.pem"
    if not cert_p.is_file():
        raise FileNotFoundError(name)
    has_key = (d / "key.pem").is_file()
    try:
        cert = _load_cert(cert_p.read_bytes())
    except ValueError as e:
        return {"name": name, "status": "invalid", "error": str(e), "has_key": has_key}
    try:
        ca = _ca_cert()
    except ValueError:
        ca = None
    chain = _chain_ok(cert, ca)
    return {"name": name, "has_key": has_key, "chain_ok": chain,
            "can_renew": bool(chain and has_key and (_ca_dir() / "ca.key").is_file()),
            "has_previous": (d / "previous" / "cert.pem").is_file(), **_validity(cert, warn)}


def list_certs(warn: int = WARN_DAYS) -> list[dict]:
    base = _issued_dir()
    if not base.is_dir():
        return []
    return [get_cert(p.name, warn) for p in sorted(base.iterdir())
            if p.is_dir() and NAME_RE.match(p.name) and (p / "cert.pem").is_file()]


def delete_cert(name: str) -> None:
    d = _cert_dir(name)
    if not d.is_dir():
        raise FileNotFoundError(name)
    shutil.rmtree(d)
    audit("delete", name)


def rollback(name: str) -> dict:
    d = _cert_dir(name)
    prev = d / "previous"
    if not (prev / "cert.pem").is_file():
        raise ValueError("Brak poprzedniej wersji certyfikatu")
    shutil.copy2(prev / "cert.pem", d / "cert.pem")
    if (prev / "key.pem").is_file():
        _write_private(d / "key.pem", (prev / "key.pem").read_bytes())
    audit("rollback", name)
    return get_cert(name)


def expiring(warn: int = WARN_DAYS) -> list[dict]:
    """Certificates (and the CA) that expire within `warn` days or are already expired."""
    items = [c for c in list_certs(warn) if c.get("status") in ("expiring", "expired")]
    ca = ca_status(warn)
    if ca.get("installed") and ca.get("status") in ("expiring", "expired"):
        items.insert(0, {"name": "root CA", **ca})
    return items


def auto_renew(warn: int = WARN_DAYS, passphrase: str | None = None) -> dict:
    """Renew every renewable certificate that is expiring/expired. Returns {renewed: [...], failed: {name: reason}}."""
    out = {"renewed": [], "failed": {}}
    for c in list_certs(warn):
        if c.get("status") not in ("expiring", "expired") or not c.get("can_renew"):
            continue
        try:
            renew(c["name"], passphrase=passphrase, warn=warn)
            out["renewed"].append(c["name"])
        except ValueError as e:
            out["failed"][c["name"]] = str(e)
    return out


# ---------- export ----------

def export_cert(name: str, fmt: str = "pem", password: str | None = None) -> tuple[bytes, str, str]:
    """-> (data, filename, mimetype). pem=certificate, fullchain=certificate+CA, key=private key, p12=PKCS#12 bundle."""
    name = _check_name(name)
    d = _issued_dir() / name
    if not (d / "cert.pem").is_file():
        raise FileNotFoundError(name)
    if fmt not in EXPORT_FORMATS:
        raise ValueError("Format: " + ", ".join(EXPORT_FORMATS))
    cert = _load_cert((d / "cert.pem").read_bytes())
    ca = _ca_cert()
    if fmt == "pem":
        data, fn, mt = _pem(cert), f"{name}.pem", "application/x-pem-file"
    elif fmt == "fullchain":
        if ca is None:
            raise ValueError("Brak root CA - nie można zbudować łańcucha")
        data, fn, mt = _pem(cert) + _pem(ca), f"{name}-fullchain.pem", "application/x-pem-file"
    else:
        if not (d / "key.pem").is_file():
            raise ValueError("Ten certyfikat nie ma zapisanego klucza prywatnego")
        key = _load_key((d / "key.pem").read_bytes())
        if fmt == "key":
            data, fn, mt = _key_pem(key), f"{name}-key.pem", "application/x-pem-file"
        else:
            enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
            chain = [ca] if ca is not None and _chain_ok(cert, ca) else []
            data = pkcs12.serialize_key_and_certificates(name.encode(), key, cert, chain, enc)
            fn, mt = f"{name}.p12", "application/x-pkcs12"
    audit("export", name, fmt)
    return data, fn, mt


# ---------- live endpoint check ----------

def parse_endpoints(text: str) -> list[tuple[str, int]]:
    """'host', 'host:port', '[v6]:port' separated by commas/newlines/spaces; port defaults to 443."""
    out = []
    for tok in re.split(r"[,\s;]+", text or ""):
        if not tok:
            continue
        host, port = tok, 443
        if tok.startswith("["):
            h, _, rest = tok[1:].partition("]")
            host, port = h, int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 443
        elif tok.count(":") == 1:
            h, _, p = tok.partition(":")
            if p.isdigit():
                host, port = h, int(p)
        if host and 1 <= port <= 65535 and (host, port) not in out:
            out.append((host, port))
    return out


def _host_matches(host: str, names: list[str]) -> bool:
    host = host.lower()
    for n in names:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:]:
            return True
    return False


def probe(host: str, port: int = 443, timeout: float = 5, warn: int = WARN_DAYS) -> dict:
    """Connect and read the certificate the server really presents (no trust decision made by the TLS stack)."""
    ep = f"{host}:{port}"
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
    except (OSError, ValueError, ssl.SSLError) as e:
        return {"endpoint": ep, "ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
    try:
        ca = _ca_cert()
    except ValueError:
        ca = None
    info = {"endpoint": ep, "ok": True, **_validity(cert, warn), "trusted_by_ca": _chain_ok(cert, ca),
            "name_ok": _host_matches(host, _san_names(cert)), "stored_as": None,
            "checked_at": _now().isoformat(timespec="seconds")}
    base = _issued_dir()
    if base.is_dir():
        for p in base.iterdir():
            f = p / "cert.pem"
            try:
                if f.is_file() and _sha256(_load_cert(f.read_bytes())) == info["fingerprint"]:
                    info["stored_as"] = p.name
                    break
            except ValueError:
                continue
    return info


def probe_all(text: str, warn: int = WARN_DAYS) -> list[dict]:
    eps = parse_endpoints(text)
    if not eps:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(eps))) as ex:
        return list(ex.map(lambda e: probe(e[0], e[1], warn=warn), eps))
