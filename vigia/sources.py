"""Fuentes de datos. Dos implementaciones con la misma interfaz:
- LiveSources: crt.sh (Certificate Transparency), DNS público y UNA petición HTTPS por host (solo con autorización).
- FixtureSources: laboratorio sintético (lab/*.json), sin red.
Nada de escaneo de puertos, fuerza bruta, fuzzing ni explotación."""
from __future__ import annotations

import json
import socket
import ssl
from datetime import datetime, timezone
from pathlib import Path

import httpx

UA = "vigia-externo/0.1 (monitoreo pasivo autorizado)"


class FixtureSources:
    """Laboratorio: un JSON por cliente y mes con CT, DNS y lo que vería una visita HTTPS."""

    def __init__(self, path: Path):
        self.data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.today = datetime.fromisoformat(self.data["date"]).replace(tzinfo=timezone.utc)

    def ct_names(self, domain: str) -> list[str]:
        return self.data["ct"]

    def dns(self, name: str, rtype: str) -> list[str]:
        return self.data["dns"].get(name, {}).get(rtype, [])

    def exists(self, name: str) -> bool:
        return name in self.data["dns"] or name in self.data.get("external_exists", [])

    def http(self, host: str) -> dict | None:
        return self.data["http"].get(host)


class LiveSources:
    """Fuentes reales. Usar SOLO con dominios propios o con autorización escrita del dueño."""

    def __init__(self, authorized: bool):
        if not authorized:
            raise PermissionError("LiveSources requiere autorización escrita del dueño del dominio")
        import dns.resolver  # dnspython

        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = 6
        self.today = datetime.now(timezone.utc)

    def ct_names(self, domain: str) -> list[str]:
        import time
        last = None
        for attempt in range(3):  # crt.sh es inestable: 3 intentos con espera creciente
            try:
                r = httpx.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, headers={"User-Agent": UA}, timeout=90)
                r.raise_for_status()
                break
            except httpx.HTTPError as exc:
                last = exc
                time.sleep(5 * (attempt + 1))
        else:
            raise RuntimeError(f"crt.sh no respondió: {type(last).__name__}")
        names = set()
        for row in r.json():
            for n in row.get("name_value", "").split("\n"):
                names.add(n.strip().lower())
        return sorted(names)

    def dns(self, name: str, rtype: str) -> list[str]:
        import dns.exception
        import dns.resolver
        try:
            return [r.to_text().strip('"').rstrip(".") for r in self.resolver.resolve(name, rtype)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []

    def exists(self, name: str) -> bool:
        return bool(self.dns(name, "A") or self.dns(name, "AAAA") or self.dns(name, "CNAME"))

    def http(self, host: str) -> dict | None:
        """Una sola visita a https://host/ : cabeceras, servidor y vencimiento del certificado."""
        out: dict = {}
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as t:
                cert = t.getpeercert()
                out["cert_not_after"] = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).date().isoformat()
                out["cert_issuer"] = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "")
        except (OSError, ssl.SSLError, ValueError) as exc:
            out["tls_error"] = type(exc).__name__
        try:
            r = httpx.get(f"https://{host}/", headers={"User-Agent": UA}, timeout=10, follow_redirects=False)
            out["status"] = r.status_code
            out["headers"] = {k.lower(): v for k, v in r.headers.items()}
        except httpx.HTTPError as exc:
            out["http_error"] = type(exc).__name__
        return out or None
