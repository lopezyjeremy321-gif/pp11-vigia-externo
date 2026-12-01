"""Laboratorio sintético del MSP "Caribe IT Partners (demo)": 3 clientes ficticios × 2 meses.
Dominios .test (reservados, no existen). Escribe lab/*.json, lab/esperado.json y lab/kev-subset.json
(este último extraído del catálogo KEV real de CISA si hay red; si no, se conserva el que haya)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
LAB = ROOT / "lab"
GOOD = {"strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff"}


def h(cert, headers=GOOD, product=None, status=200):
    d = {"status": status, "cert_not_after": cert, "headers": dict(headers)}
    if product:
        d["product"] = {"name": product[0], "version": product[1]}
    return d


def without(*keys):
    return {k: v for k, v in GOOD.items() if k not in keys}


SPF = ["v=spf1 include:_spf.google.com ~all"]
CLIENTS = {
    "los-haitises": {"name": "Inmobiliaria Los Haitises (demo)", "domain": "loshaitises-demo.test", "snapshots": {
        "2026-10-15": {
            "ct": ["loshaitises-demo.test", "www.loshaitises-demo.test", "mail.loshaitises-demo.test", "vpn.loshaitises-demo.test",
                   "portal.loshaitises-demo.test", "blog-viejo.loshaitises-demo.test", "crm.loshaitises-demo.test"],
            "dns": {"loshaitises-demo.test": {"A": ["192.0.2.20"], "TXT": SPF}, "www.loshaitises-demo.test": {"A": ["192.0.2.20"]},
                    "mail.loshaitises-demo.test": {"A": ["192.0.2.21"]}, "vpn.loshaitises-demo.test": {"A": ["192.0.2.22"]},
                    "portal.loshaitises-demo.test": {"A": ["192.0.2.23"]}, "blog-viejo.loshaitises-demo.test": {"CNAME": ["loshaitises-blog.herokuapp.com"]},
                    "crm.loshaitises-demo.test": {"A": ["192.0.2.24"]}},
            "http": {"loshaitises-demo.test": h("2027-01-20"), "www.loshaitises-demo.test": h("2027-01-20"),
                     "vpn.loshaitises-demo.test": h("2027-03-02", product=("fortios", "7.2.4")),
                     "portal.loshaitises-demo.test": h("2026-10-24", without("content-security-policy")),
                     "crm.loshaitises-demo.test": h("2027-02-11", without("strict-transport-security", "content-security-policy"))},
            "expected": ["loshaitises-demo.test:dmarc", "blog-viejo.loshaitises-demo.test:dangling", "vpn.loshaitises-demo.test:CVE-2024-21762",
                         "portal.loshaitises-demo.test:cert", "portal.loshaitises-demo.test:headers", "crm.loshaitises-demo.test:headers"]},
        "2026-11-15": {
            "ct": ["loshaitises-demo.test", "www.loshaitises-demo.test", "mail.loshaitises-demo.test", "vpn.loshaitises-demo.test",
                   "portal.loshaitises-demo.test", "blog-viejo.loshaitises-demo.test", "crm.loshaitises-demo.test", "soporte.loshaitises-demo.test"],
            "dns": {"loshaitises-demo.test": {"A": ["192.0.2.20"], "TXT": SPF}, "_dmarc.loshaitises-demo.test": {"TXT": ["v=DMARC1; p=none; rua=mailto:dmarc@loshaitises-demo.test"]},
                    "www.loshaitises-demo.test": {"A": ["192.0.2.20"]}, "mail.loshaitises-demo.test": {"A": ["192.0.2.21"]},
                    "vpn.loshaitises-demo.test": {"A": ["192.0.2.22"]}, "portal.loshaitises-demo.test": {"A": ["192.0.2.23"]},
                    "blog-viejo.loshaitises-demo.test": {"CNAME": ["loshaitises-blog.herokuapp.com"]}, "soporte.loshaitises-demo.test": {"A": ["192.0.2.25"]}},
            "http": {"loshaitises-demo.test": h("2027-01-20"), "www.loshaitises-demo.test": h("2027-01-20"),
                     "vpn.loshaitises-demo.test": h("2027-03-02", product=("fortios", "7.2.8")),
                     "portal.loshaitises-demo.test": h("2027-02-01", without("content-security-policy")),
                     "soporte.loshaitises-demo.test": h("2027-05-30", product=("screenconnect", "23.9.7"))},
            "expected": ["loshaitises-demo.test:dmarc", "blog-viejo.loshaitises-demo.test:dangling", "soporte.loshaitises-demo.test:CVE-2024-1709",
                         "portal.loshaitises-demo.test:headers"]}}},
    "sonrisa-caribe": {"name": "Clínica Dental Sonrisa Caribe (demo)", "domain": "sonrisacaribe-demo.test", "snapshots": {
        "2026-10-15": {
            "ct": ["sonrisacaribe-demo.test", "www.sonrisacaribe-demo.test", "gateway.sonrisacaribe-demo.test", "citas.sonrisacaribe-demo.test"],
            "dns": {"sonrisacaribe-demo.test": {"A": ["198.51.100.10"], "TXT": ["v=spf1 include:spf.protection.outlook.com -all"]},
                    "_dmarc.sonrisacaribe-demo.test": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@sonrisacaribe-demo.test"]},
                    "www.sonrisacaribe-demo.test": {"A": ["198.51.100.10"]}, "gateway.sonrisacaribe-demo.test": {"A": ["198.51.100.11"]},
                    "citas.sonrisacaribe-demo.test": {"A": ["198.51.100.12"]}},
            "http": {"sonrisacaribe-demo.test": h("2027-04-01"), "www.sonrisacaribe-demo.test": h("2027-04-01"),
                     "gateway.sonrisacaribe-demo.test": h("2027-06-15", product=("netscaler", "13.1-48.47")),
                     "citas.sonrisacaribe-demo.test": h("2026-10-12")},
            "expected": ["gateway.sonrisacaribe-demo.test:CVE-2023-4966", "citas.sonrisacaribe-demo.test:cert"]},
        "2026-11-15": {
            "ct": ["sonrisacaribe-demo.test", "www.sonrisacaribe-demo.test", "gateway.sonrisacaribe-demo.test", "citas.sonrisacaribe-demo.test",
                   "staging.sonrisacaribe-demo.test"],
            "dns": {"sonrisacaribe-demo.test": {"A": ["198.51.100.10"], "TXT": ["v=spf1 include:spf.protection.outlook.com -all"]},
                    "_dmarc.sonrisacaribe-demo.test": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@sonrisacaribe-demo.test"]},
                    "www.sonrisacaribe-demo.test": {"A": ["198.51.100.10"]}, "gateway.sonrisacaribe-demo.test": {"A": ["198.51.100.11"]},
                    "citas.sonrisacaribe-demo.test": {"A": ["198.51.100.12"]}, "staging.sonrisacaribe-demo.test": {"CNAME": ["sonrisa-staging.azurewebsites.net"]}},
            "http": {"sonrisacaribe-demo.test": h("2027-04-01"), "www.sonrisacaribe-demo.test": h("2027-04-01"),
                     "gateway.sonrisacaribe-demo.test": h("2027-06-15", product=("netscaler", "13.1-49.15")), "citas.sonrisacaribe-demo.test": h("2027-10-12")},
            "expected": ["staging.sonrisacaribe-demo.test:dangling"]}}},
    "el-cibao": {"name": "Ferretería El Cibao (demo)", "domain": "elcibao-demo.test", "snapshots": {
        "2026-10-15": {
            "ct": ["elcibao-demo.test", "www.elcibao-demo.test", "tienda.elcibao-demo.test"],
            "dns": {"elcibao-demo.test": {"A": ["203.0.113.30"]}, "_dmarc.elcibao-demo.test": {"TXT": ["v=DMARC1; p=quarantine"]},
                    "www.elcibao-demo.test": {"A": ["203.0.113.30"]}, "tienda.elcibao-demo.test": {"A": ["203.0.113.31"]}},
            "http": {"elcibao-demo.test": h("2027-02-02"), "www.elcibao-demo.test": h("2027-02-02"), "tienda.elcibao-demo.test": h("2026-10-27")},
            "expected": ["elcibao-demo.test:spf", "tienda.elcibao-demo.test:cert"]},
        "2026-11-15": {
            "ct": ["elcibao-demo.test", "www.elcibao-demo.test", "tienda.elcibao-demo.test"],
            "dns": {"elcibao-demo.test": {"A": ["203.0.113.30"], "TXT": ["v=spf1 mx -all"]}, "_dmarc.elcibao-demo.test": {"TXT": ["v=DMARC1; p=quarantine"]},
                    "www.elcibao-demo.test": {"A": ["203.0.113.30"]}, "tienda.elcibao-demo.test": {"A": ["203.0.113.31"]}},
            "http": {"elcibao-demo.test": h("2027-02-02"), "www.elcibao-demo.test": h("2027-02-02"), "tienda.elcibao-demo.test": h("2027-01-26")},
            "expected": []}}},
}
MSP = {"name": "Caribe IT Partners (demo)", "short": "CITP", "contact": "soporte@caribeit-demo.test", "color": "#0f6b52"}
KEV_CVES = ["CVE-2024-21762", "CVE-2023-4966", "CVE-2024-1709"]


def main():
    LAB.mkdir(exist_ok=True)
    expected = {}
    for cid, c in CLIENTS.items():
        for d, snap in c["snapshots"].items():
            (LAB / f"{cid}-{d}.json").write_text(json.dumps({"date": d, **{k: v for k, v in snap.items() if k != "expected"}}, indent=1), encoding="utf-8")
            expected[f"{cid}-{d}"] = sorted(snap["expected"])
    (LAB / "esperado.json").write_text(json.dumps(expected, indent=1), encoding="utf-8")
    (LAB / "msp.json").write_text(json.dumps({"msp": MSP, "clients": [{"id": k, "name": v["name"], "domain": v["domain"], "months": sorted(v["snapshots"])}
                                                                          for k, v in CLIENTS.items()]}, ensure_ascii=False, indent=1), encoding="utf-8")
    try:
        from vigia.kev import load_kev
        kev = load_kev(online=True)
        subset = {"source": "CISA KEV (subset extracted from the official catalog)", "vulnerabilities": [kev[c] for c in KEV_CVES]}
        (LAB / "kev-subset.json").write_text(json.dumps(subset, indent=1), encoding="utf-8")
        print(f"KEV real: {len(kev)} entradas; subconjunto del laboratorio verificado:", [kev[c]["dateAdded"] for c in KEV_CVES])
    except Exception as exc:
        print("aviso: no se pudo descargar KEV:", type(exc).__name__)
    print("ok: laboratorio en", LAB)


if __name__ == "__main__":
    main()
