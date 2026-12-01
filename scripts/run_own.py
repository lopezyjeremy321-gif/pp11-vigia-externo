"""Prueba real y pasiva SOLO sobre los dominios propios de Jeremy (dueño = autorización).
crt.sh + DNS + una visita HTTPS por host que resuelve. Los detalles quedan en data/own/ (fuera de git);
a verificacion/resultados.json solo van conteos, para no publicar la superficie de ataque propia."""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vigia.kev import load_kev  # noqa: E402
from vigia.scan import check  # noqa: E402
from vigia.sources import LiveSources  # noqa: E402

# Dominios propios e inventario declarado en un archivo LOCAL (fuera de git): config/own.json
#   {"domains": ["midominio.com"], "declared": {"midominio.com": ["app.midominio.com"]}}
_CFG = json.loads((ROOT / "config" / "own.json").read_text(encoding="utf-8"))
OWN = _CFG["domains"]
DECLARED = _CFG.get("declared", {})


def main():
    src = LiveSources(authorized=True)
    kev = load_kev()
    out = ROOT / "data" / "own"
    out.mkdir(parents=True, exist_ok=True)
    summary = []
    for d in OWN:
        try:
            s = check(d, src, kev, src.today.date(), DECLARED.get(d, ()))
        except Exception as exc:
            summary.append({"domain_label": f"own-{OWN.index(d) + 1}", "error": type(exc).__name__})
            continue
        (out / f"{d}.json").write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
        summary.append({"domain_label": f"own-{OWN.index(d) + 1}", "assets": len(s["assets"]), "resolving": sum(a["resolves"] for a in s["assets"]),
                        "ct_wildcard": s.get("ct_wildcard", False), "declared": len(DECLARED.get(d, ())),
                        "findings_by_severity": dict(Counter(f["severity"] for f in s["findings"])),
                        "findings_by_kind": dict(Counter(f["kind"] for f in s["findings"]))})
        print(d, "->", summary[-1])
    res_path = ROOT / "verificacion" / "resultados.json"
    res = json.loads(res_path.read_text(encoding="utf-8")) if res_path.exists() else {}
    res["live_own_domains"] = {"date": src.today.date().isoformat(), "note": "Passive run on the developer's own domains; details kept private.", "domains": summary}
    res_path.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
