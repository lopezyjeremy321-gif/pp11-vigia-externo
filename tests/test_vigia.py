"""Monitor: rangos KEV, laboratorio completo, registro colgado, diff y autorización."""
import json
import unittest
from datetime import date
from pathlib import Path

from vigia.explain import TEXT, explain
from vigia.kev import AFFECTED, load_kev, match
from vigia.scan import check, diff
from vigia.sources import FixtureSources, LiveSources

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "lab"


class Kev(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kev = load_kev()

    def affected(self, prod, v):
        return [m["cve"] for m in match(prod, v, self.kev)]

    def test_fortios(self):
        self.assertEqual(self.affected("fortios", "7.2.4"), ["CVE-2024-21762"])
        self.assertEqual(self.affected("fortios", "7.2.7"), [])
        self.assertEqual(self.affected("fortios", "7.4.3"), [])

    def test_netscaler(self):
        self.assertEqual(self.affected("netscaler", "13.1-48.47"), ["CVE-2023-4966"])
        self.assertEqual(self.affected("netscaler", "13.1-49.15"), [])
        self.assertEqual(self.affected("netscaler", "14.1-8.50"), [])
        self.assertEqual(self.affected("netscaler", "14.1-4.42"), ["CVE-2023-4966"])

    def test_screenconnect(self):
        self.assertEqual(self.affected("screenconnect", "23.9.7"), ["CVE-2024-1709"])
        self.assertEqual(self.affected("screenconnect", "23.9.8"), [])

    def test_cves_del_mapa_existen_en_kev(self):
        for prod, rows in AFFECTED.items():
            for cve, *_ in rows:
                self.assertIn(cve, self.kev, f"{cve} ({prod}) no está en el catálogo KEV")


class Lab(unittest.TestCase):
    def test_detecta_todo_lo_sembrado_sin_falsos_positivos(self):
        expected = json.loads((LAB / "esperado.json").read_text(encoding="utf-8"))
        msp = json.loads((LAB / "msp.json").read_text(encoding="utf-8"))
        kev = load_kev()
        for c in msp["clients"]:
            for m in c["months"]:
                s = check(c["domain"], FixtureSources(LAB / f"{c['id']}-{m}.json"), kev, date.fromisoformat(m))
                self.assertEqual(sorted(f["id"] for f in s["findings"]), expected[f"{c['id']}-{m}"], f"{c['id']} {m}")

    def test_diff_entre_meses(self):
        kev = load_kev()
        a = check("loshaitises-demo.test", FixtureSources(LAB / "los-haitises-2026-10-15.json"), kev, date(2026, 10, 15))
        b = check("loshaitises-demo.test", FixtureSources(LAB / "los-haitises-2026-11-15.json"), kev, date(2026, 11, 15))
        d = diff(a, b)
        self.assertEqual(d["assets_new"], ["soporte.loshaitises-demo.test"])
        self.assertEqual(d["assets_gone"], ["crm.loshaitises-demo.test"])
        self.assertIn("vpn.loshaitises-demo.test:CVE-2024-21762", [f["id"] for f in d["findings_fixed"]])
        self.assertIn("soporte.loshaitises-demo.test:CVE-2024-1709", [f["id"] for f in d["findings_new"]])


class Fake:
    """Fuente mínima en memoria para casos puntuales."""

    def __init__(self, dns, exists=(), http=None, ct=None):
        self._dns, self._exists, self._http, self._ct = dns, set(exists), http or {}, ct

    def ct_names(self, domain):
        return self._ct or list(self._dns)

    def dns(self, name, rtype):
        return self._dns.get(name, {}).get(rtype, [])

    def exists(self, name):
        return name in self._exists

    def http(self, host):
        return self._http.get(host)


class Dangling(unittest.TestCase):
    base = {"x.test": {"A": ["192.0.2.1"], "TXT": ["v=spf1 -all"]}, "_dmarc.x.test": {"TXT": ["v=DMARC1; p=reject"]}}

    def test_cname_a_servicio_inexistente_es_critico(self):
        src = Fake({**self.base, "old.x.test": {"CNAME": ["gone-app.herokuapp.com"]}})
        kinds = [(f["kind"], f["severity"]) for f in check("x.test", src, {}, date(2026, 12, 1))["findings"]]
        self.assertIn(("dangling_cname", "critico"), kinds)

    def test_cname_a_servicio_que_existe_no_alerta(self):
        src = Fake({**self.base, "app.x.test": {"CNAME": ["live-app.herokuapp.com"]}}, exists=["live-app.herokuapp.com"])
        self.assertEqual(check("x.test", src, {}, date(2026, 12, 1))["findings"], [])

    def test_comodin_y_inventario_declarado(self):
        src = Fake(self.base, ct=["*.x.test", "x.test"])
        s = check("x.test", src, {}, date(2026, 12, 1), declared=["studio.x.test"])
        self.assertTrue(s["ct_wildcard"])
        self.assertIn("studio.x.test", [a["host"] for a in s["assets"]])


class Safety(unittest.TestCase):
    def test_modo_real_exige_autorizacion(self):
        with self.assertRaises(PermissionError):
            LiveSources(authorized=False)

    def test_textos_bilingues_para_cada_hallazgo(self):
        f = {"severity": "alto", "host": "h.x.test", "kind": "", "data": {"target": "t", "days": 3, "missing": ["CSP"], "product": "P 1",
                                                                      "cve": "CVE-1", "fixed_in": "2", "ransomware": "Known"}}
        for kind in TEXT:
            for lang in ("es", "en"):
                e = explain({**f, "kind": kind}, lang)
                self.assertTrue(all(e.values()), (kind, lang))


if __name__ == "__main__":
    unittest.main()
