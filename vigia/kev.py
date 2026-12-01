"""Cruce de software expuesto con el catálogo CISA KEV (vulnerabilidades explotadas activamente).
KEV no trae rangos de versión: los rangos afectados vienen de los avisos de cada fabricante (AFFECTED).
Un hallazgo dice "versión visible públicamente; confirmar con el fabricante", nunca "estás hackeado"."""
from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CACHE = Path(__file__).resolve().parent.parent / "data" / "kev.json"


def _v(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s))


def _netscaler_bleed(v: str) -> bool:
    t = _v(v)  # "13.1-48.47" -> (13, 1, 48, 47)
    fixed = {(14, 1): (14, 1, 8, 50), (13, 1): (13, 1, 49, 15), (13, 0): (13, 0, 92, 19)}
    return t[:2] in fixed and t < fixed[t[:2]]


# producto -> [(CVE, función que dice si la versión está afectada, versión corregida)]
AFFECTED = {
    "fortios": [("CVE-2024-21762", lambda v: (7, 4, 0) <= _v(v) <= (7, 4, 2) or (7, 2, 0) <= _v(v) <= (7, 2, 6) or (7, 0, 0) <= _v(v) <= (7, 0, 13)
                 or (6, 4, 0) <= _v(v) <= (6, 4, 14) or (6, 2, 0) <= _v(v) <= (6, 2, 15), "7.4.3 / 7.2.7 / 7.0.14 / 6.4.15 / 6.2.16")],
    "netscaler": [("CVE-2023-4966", _netscaler_bleed, "14.1-8.50 / 13.1-49.15 / 13.0-92.19")],
    "screenconnect": [("CVE-2024-1709", lambda v: _v(v) <= (23, 9, 7), "23.9.8")],
}


DISPLAY = {"fortios": "Fortinet FortiOS", "netscaler": "Citrix NetScaler", "screenconnect": "ConnectWise ScreenConnect"}


def load_kev(online: bool = False) -> dict[str, dict]:
    """Catálogo KEV indexado por CVE. online=True lo descarga de CISA y lo guarda en data/kev.json."""
    if online:
        r = httpx.get(KEV_URL, timeout=60, headers={"User-Agent": "vigia-externo/0.1"})
        r.raise_for_status()
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        CACHE.write_text(r.text, encoding="utf-8")
    src = CACHE if CACHE.exists() else Path(__file__).resolve().parent.parent / "lab" / "kev-subset.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    return {v["cveID"]: v for v in data["vulnerabilities"]}


def match(product: str, version: str, kev: dict[str, dict]) -> list[dict]:
    out = []
    for cve, affected, fixed in AFFECTED.get(product.lower(), []):
        if cve in kev and affected(version):
            k = kev[cve]
            out.append({"cve": cve, "name": k.get("vulnerabilityName", ""), "date_added": k.get("dateAdded", ""),
                        "ransomware": k.get("knownRansomwareCampaignUse", "Unknown"), "fixed_in": fixed})
    return out
