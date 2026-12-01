"""Descubrimiento de activos + comprobaciones pasivas para un dominio autorizado.
Produce un "snapshot" (foto del mes) con activos y hallazgos priorizados."""
from __future__ import annotations

from datetime import date

from .kev import DISPLAY, match

# Servicios donde un CNAME que apunta a algo que ya no existe permite tomar el subdominio.
TAKEOVER_SUFFIXES = (".herokuapp.com", ".azurewebsites.net", ".cloudapp.net", ".s3.amazonaws.com", ".github.io",
                     ".trafficmanager.net", ".blob.core.windows.net", ".netlify.app", ".vercel.app", ".myshopify.com")
SEC_HEADERS = {"strict-transport-security": "HSTS", "content-security-policy": "CSP", "x-content-type-options": "nosniff"}
SEVERITY = {"critico": 0, "alto": 1, "medio": 2, "bajo": 3}


def discover(domain: str, src, declared=(), meta: dict | None = None) -> list[dict]:
    """Activos = nombres en CT + inventario declarado por el MSP (sin adivinar nombres: nada de fuerza bruta)."""
    raw = [n.lower() for n in src.ct_names(domain)]
    if meta is not None:
        meta["ct_wildcard"] = any(n.startswith("*.") for n in raw)
    names = {n.lstrip("*.") for n in raw} | {d.lower() for d in declared}
    names = sorted(n for n in names if n == domain or n.endswith("." + domain))
    assets = []
    for n in names:
        cname = src.dns(n, "CNAME")
        a = src.dns(n, "A")
        assets.append({"host": n, "cname": cname[0] if cname else None, "a": a, "resolves": bool(a or cname)})
    return assets


def finding(fid, sev, host, title_key, data=None):
    return {"id": fid, "severity": sev, "host": host, "kind": title_key, "data": data or {}}


def check(domain: str, src, kev: dict, today: date, declared=()) -> dict:
    meta: dict = {}
    assets = discover(domain, src, declared, meta)
    out = []
    # Correo del dominio
    spf = [t for t in src.dns(domain, "TXT") if t.lower().startswith("v=spf1")]
    dmarc = [t for t in src.dns("_dmarc." + domain, "TXT") if t.lower().startswith("v=dmarc1")]
    if not spf:
        out.append(finding(f"{domain}:spf", "medio", domain, "spf_missing"))
    if not dmarc:
        out.append(finding(f"{domain}:dmarc", "alto", domain, "dmarc_missing"))
    elif "p=none" in dmarc[0].replace(" ", "").lower():
        out.append(finding(f"{domain}:dmarc", "medio", domain, "dmarc_none"))

    for a in assets:
        h = a["host"]
        # Registro colgado: CNAME a servicio de terceros que ya no existe
        if a["cname"] and a["cname"].endswith(TAKEOVER_SUFFIXES) and not src.exists(a["cname"]):
            out.append(finding(f"{h}:dangling", "critico", h, "dangling_cname", {"target": a["cname"]}))
            continue
        if not a["resolves"]:
            continue
        web = src.http(h)
        if not web:
            continue
        if web.get("cert_not_after"):
            days = (date.fromisoformat(web["cert_not_after"]) - today).days
            a["cert_days"] = days
            if days < 0:
                out.append(finding(f"{h}:cert", "alto", h, "cert_expired", {"days": days}))
            elif days <= 14:
                out.append(finding(f"{h}:cert", "medio", h, "cert_expiring", {"days": days}))
        hdrs = web.get("headers") or {}
        missing = [label for k, label in SEC_HEADERS.items() if k not in hdrs]
        if missing and web.get("status", 0) < 400:
            out.append(finding(f"{h}:headers", "bajo", h, "headers_missing", {"missing": missing}))
        prod = web.get("product")
        if prod:
            a["product"] = f'{DISPLAY.get(prod["name"].lower(), prod["name"])} {prod["version"]}'
            for m in match(prod["name"], prod["version"], kev):
                out.append(finding(f"{h}:{m['cve']}", "critico", h, "kev_exposed", {**m, "product": a["product"]}))
    out.sort(key=lambda f: (SEVERITY[f["severity"]], f["host"]))
    return {"domain": domain, "date": today.isoformat(), "assets": assets, "findings": out, **meta}


def diff(old: dict, new: dict) -> dict:
    # Los registros CT nunca olvidan un nombre: "activo" = el nombre resuelve en DNS ese mes.
    oh = {a["host"] for a in old["assets"] if a["resolves"]}
    nh = {a["host"] for a in new["assets"] if a["resolves"]}
    of, nf = {f["id"]: f for f in old["findings"]}, {f["id"]: f for f in new["findings"]}
    return {"assets_new": sorted(nh - oh), "assets_gone": sorted(oh - nh),
            "findings_new": [nf[i] for i in sorted(nf.keys() - of.keys())],
            "findings_fixed": [of[i] for i in sorted(of.keys() - nf.keys())],
            "findings_still_open": [nf[i] for i in sorted(nf.keys() & of.keys())]}
