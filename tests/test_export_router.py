#!/usr/bin/env python3
"""Tests de M23 · export_router."""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import export_router as E  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


f1 = {"id": "a1", "source": "breadth", "kind": "rtdb_open", "domain": "x.mx",
      "url": "https://x.firebaseio.com/.json?auth=SECRET&x=1", "tier": "observed",
      "evidence": "{...}", "requests": [{"m": "GET", "u": "https://x.firebaseio.com/.json?auth=SECRET", "st": 200}],
      "expect": {}}
f2 = {"id": "a2", "source": "witness:3", "kind": "graphql_introspection", "domain": "y.mx",
      "url": "https://y.mx/graphql", "tier": "confirmed", "evidence": "", "requests": [{"m": "GET", "u": "https://y.mx/graphql"}],
      "expect": {}, "witness_id": 3}
f3 = {"id": "a3", "source": "postura", "kind": "csp", "domain": "z.mx", "url": "https://z.mx", "tier": "inferred",
      "evidence": "", "requests": [], "expect": {}}
fs = E.fusiona([f1, f2, dict(f1), f3])
chk(len(fs) == 2, "fusiona quita inferred sin requests y dedup")
chk(any(f["tier"] == "confirmed" for f in fs), "confirmed presente")

eps = E.a_endpoints(fs)
chk(len(eps) == 2 and all(e["url"].startswith("http") for e in eps), "endpoints")
chk(any(e["url"].endswith("?auth=SECRET&x=1") for e in eps), "endpoint conserva url original")
chk(all("in_scope" in e and "SECRET" not in e["in_scope"] for e in eps if "SECRET" in e["url"]), "in_scope sanea token")
chk(E.a_burp(fs)[0]["method"] == "GET", "burp metodo")
nuc = E.a_nuclei(fs)
chk(len(nuc) == 2 and all(n["matched-at"].startswith("https") for n in nuc), "nuclei")
z = E.a_zap(fs)
chk(len(z) == 2, "zap")
sar = E.a_sarif(fs)
chk(sar["version"] == "2.1.0" and len(sar["runs"][0]["results"]) == 2, "sarif")
chk(len(sar["runs"][0]["tool"]["driver"]["rules"]) == 2, "sarif reglas")

tmp = Path(tempfile.mkdtemp(prefix="exp_"))
r = E.exporta(fs, tmp, "sarif", prev_ids=["a1", "old"])
chk(r["exportables"] == 2 and r["confirmed"] == 1 and r["observed"] == 1, "exporta cuenta")
chk((tmp / "findings.jsonl").exists() and (tmp / "sarif.json").exists(), "archivos")
chk((tmp / "delta.md").exists() and "nuevos: **1**" in (tmp / "delta.md").read_text(encoding="utf-8"), "delta nuevos")
chk(len((tmp / "endpoints.jsonl").read_text(encoding="utf-8").splitlines()) == 2, "endpoints jsonl")
chk((tmp / "witnesses").exists() and len(list((tmp / "witnesses").glob("*.json"))) >= 1, "witnesses exportados")
d = json.loads((tmp / "delta.md").read_text(encoding="utf-8") and json.dumps(E.delta(["a1", "old"], ["a1", "a2"])))
chk(d["nuevos"] == ["a2"] and d["resueltos"] == ["old"], "delta calculo")

# fila breadth de archivo
lines = tmp / "in.jsonl"
lines.write_text(json.dumps({"dominio": "d.mx", "kind": "sourcemap_public", "url": "https://d.mx/a.map",
                             "status": 200, "evidencia": "x", "reqs": [{"m": "GET", "u": "https://d.mx/a.map", "st": 200}]}) + "\n", encoding="utf-8")
fil = E.carga_filas_breadth([lines])
chk(len(fil) == 1 and fil[0]["tier"] == "observed", "carga_breadth")
chk(fil[0]["expect"].get("status_in") == [200, 201, 202, 203, 204], "expect de breadth")

# witness db
from scanner import witness as W  # noqa: E402
con = W.abre(tmp / "w.db")
W.crea(con, "breadth:d.mx:sourcemap_public:https://d.mx/a.map", "sourcemap_public",
       [{"m": "GET", "u": "https://d.mx/a.map", "st": 200}], {"status": 200})
con.close()
wl = E.carga_witnesses(tmp / "w.db")
chk(len(wl) == 1 and wl[0]["domain"] == "d.mx" and wl[0]["tier"] == "observed", "carga witnesses")

print(f"test_export_router: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
