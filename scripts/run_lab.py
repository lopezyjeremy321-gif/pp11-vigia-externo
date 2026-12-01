"""Corre el monitor sobre el laboratorio (3 clientes × 2 meses) y mide:
- detección de cada hallazgo sembrado y ausencia de falsos positivos
- diff mes a mes correcto
Salidas: data/snapshots/*.json, data/portfolio.json, verificacion/resultados.json"""
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vigia.kev import load_kev  # noqa: E402
from vigia.scan import check, diff  # noqa: E402
from vigia.sources import FixtureSources  # noqa: E402

LAB = ROOT / "lab"
OUT = ROOT / "data" / "snapshots"


def main():
    msp = json.loads((LAB / "msp.json").read_text(encoding="utf-8"))
    expected = json.loads((LAB / "esperado.json").read_text(encoding="utf-8"))
    kev = load_kev()
    OUT.mkdir(parents=True, exist_ok=True)
    checks, diffs, portfolio = [], [], []
    for c in msp["clients"]:
        snaps = []
        for m in c["months"]:
            src = FixtureSources(LAB / f"{c['id']}-{m}.json")
            s = check(c["domain"], src, kev, date.fromisoformat(m))
            s.update(client=c["id"], client_name=c["name"])
            (OUT / f"{c['id']}-{m}.json").write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding="utf-8")
            got, exp = sorted(f["id"] for f in s["findings"]), expected[f"{c['id']}-{m}"]
            checks.append({"snapshot": f"{c['id']}-{m}", "expected": len(exp), "found": len(set(got) & set(exp)),
                           "missed": sorted(set(exp) - set(got)), "false_positives": sorted(set(got) - set(exp))})
            snaps.append(s)
        d = diff(snaps[0], snaps[1])
        e0, e1 = set(expected[f"{c['id']}-{c['months'][0]}"]), set(expected[f"{c['id']}-{c['months'][1]}"])
        ok = ({f["id"] for f in d["findings_new"]} == e1 - e0 and {f["id"] for f in d["findings_fixed"]} == e0 - e1
              and {f["id"] for f in d["findings_still_open"]} == e0 & e1)
        diffs.append({"client": c["id"], "correct": ok, "new": [f["id"] for f in d["findings_new"]], "fixed": [f["id"] for f in d["findings_fixed"]],
                      "assets_new": d["assets_new"], "assets_gone": d["assets_gone"]})
        portfolio.append({"id": c["id"], "name": c["name"], "domain": c["domain"], "latest": snaps[-1], "previous": snaps[0], "diff": d})
    (ROOT / "data" / "portfolio.json").write_text(json.dumps({"msp": msp["msp"], "clients": portfolio}, ensure_ascii=False, indent=1), encoding="utf-8")
    total_exp = sum(x["expected"] for x in checks)
    total_found = sum(x["found"] for x in checks)
    fps = sum(len(x["false_positives"]) for x in checks)
    res = {"lab": {"snapshots": len(checks), "seeded_findings": total_exp, "detected": total_found, "false_positives": fps,
                   "dangling_detected": all(not any("dangling" in m for m in x["missed"]) for x in checks), "per_snapshot": checks},
           "diff": {"clients": len(diffs), "correct": sum(d["correct"] for d in diffs), "detail": diffs},
           "kev_catalog_entries": len(kev)}
    (ROOT / "verificacion").mkdir(exist_ok=True)
    prev = ROOT / "verificacion" / "resultados.json"
    if prev.exists():
        old = json.loads(prev.read_text(encoding="utf-8"))
        for k in ("live_own_domains",):
            if k in old:
                res[k] = old[k]
    prev.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"lab": {k: v for k, v in res["lab"].items() if k != "per_snapshot"}, "diff": {k: v for k, v in res["diff"].items() if k != "detail"}}, indent=1))
    for x in checks:
        if x["missed"] or x["false_positives"]:
            print("  ", x)


if __name__ == "__main__":
    main()
