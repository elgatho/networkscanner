"""Periodic certificate maintenance: probe configured TLS endpoints, auto-renew, and expiry alerts.

`run()` is scheduled every few hours. `alerts()` is called by the notifier (every minute) and only reads
files and the cached probe results, so it never opens network connections.
"""
import logging
import re
from collections import defaultdict

from sqlalchemy import select

from . import certs, database as db
from .database import SourceRecord

log = logging.getLogger(__name__)
LEVELS = ("expiring", "expired")


def warn_days(st) -> int:
    return max(1, min(365, int(st.get("cert_alert_days") or certs.WARN_DAYS)))


def validity_days(st) -> int:
    return max(1, min(certs.MAX_LEAF_DAYS, int(st.get("cert_validity_days") or certs.DEFAULT_LEAF_DAYS)))


def run() -> dict:
    """Probe endpoints (result cached in meta 'cert_probes'), then renew expiring certificates if enabled."""
    with db.SessionLocal() as s:
        st = db.get_settings(s)
        warn = warn_days(st)
        probes = certs.probe_all(st.get("cert_endpoints", ""), warn)
        db.meta_set(s, "cert_probes", probes)
        renewed = {"renewed": [], "failed": {}}
        if st.get("cert_auto_renew"):
            ca = certs.ca_status(warn)
            if ca.get("can_issue") and not ca.get("encrypted"):
                renewed = certs.auto_renew(warn, days=validity_days(st))
                if renewed["renewed"]:  # the served certificate may have changed: check endpoints again
                    db.meta_set(s, "cert_probes", certs.probe_all(st.get("cert_endpoints", ""), warn))
            else:
                log.info("auto-renew skipped: CA missing, without key, or key protected by a passphrase")
        return {"probes": len(probes), **renewed}


def alerts(s, st) -> tuple[list[dict], dict]:
    """-> (payloads for newly expiring/expired items, new state {key: level}); state lives in meta 'notify_certs'."""
    if not st.get("cert_alerts", True):
        return [], db.meta_get(s, "notify_certs", {})
    warn = warn_days(st)
    items: dict[str, tuple[str, str]] = {}  # key -> (level, human text)
    for c in certs.expiring(warn):
        key = "ca" if c["name"] == "root CA" else f"cert:{c['name']}"
        items[key] = (c["status"], f"{c['name']}: {_when(c)}")
    for p in db.meta_get(s, "cert_probes", []) or []:
        if p.get("ok") and p.get("status") in LEVELS:
            items[f"endpoint:{p['endpoint']}"] = (p["status"], f"{p['endpoint']} (serwowany certyfikat): {_when(p)}")
    prev = db.meta_get(s, "notify_certs", {}) or {}
    out = []
    for key, (level, text) in items.items():
        if prev.get(key) != level:
            title = "Certyfikat wygasł" if level == "expired" else "Certyfikat wkrótce wygaśnie"
            out.append({"event": "cert_expiring", "title": f"{title}: {key.split(':', 1)[-1]}", "message": text,
                        "ip": None, "mac": None, "timestamp": None, "source": "ip-scanner"})
    return out, {k: v[0] for k, v in items.items()}


def _when(c: dict) -> str:
    d = c["days_left"]
    return f"wygasł {(-d)} dni temu" if c["status"] == "expired" else f"zostało {d} dni (do {c['not_after'][:10]})"


def suggestions(s) -> list[dict]:
    """Hosts known from the integrations (Dockhand, Proxmox, AdGuard, ...) with usable DNS names -> SAN suggestions."""
    by_ip: dict[str, dict] = defaultdict(lambda: {"names": set(), "sources": set()})
    for r in s.scalars(select(SourceRecord).where(SourceRecord.ip.is_not(None))):
        e = by_ip[r.ip]
        e["sources"].add(r.source)
        for n in (r.name, r.hostname):
            if n and len(n) <= 253 and re.fullmatch(certs.DNS_RE, n.strip()):
                e["names"].add(n.strip().lower())
    out = [{"ip": ip, "names": sorted(v["names"]), "sources": sorted(v["sources"])} for ip, v in by_ip.items()]
    out.sort(key=lambda x: tuple(int(p) if p.isdigit() else 0 for p in x["ip"].split(".")))
    return out
