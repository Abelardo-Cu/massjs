#!/usr/bin/env python3
"""Tests de M24 · feedback."""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import feedback as F  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


tmp = Path(tempfile.mkdtemp(prefix="fb_"))
con = F.abre(tmp / "f.db")
for _ in range(80):
    F.etiqueta(con, "rtdb_open", "TP", "firebase", 4)
for _ in range(20):
    F.etiqueta(con, "rtdb_open", "FP", "firebase", 2)
res = F.puntuacion(con)
chk(len(res) == 1 and res[0]["n"] == 100 and res[0]["tp"] == 80 and res[0]["fp"] == 20, "cuenta")
chk(abs(res[0]["post"] - 81 / 102) < 1e-3, "laplace 81/102")

for _ in range(120):
    F.etiqueta(con, "p2-vercel-token", "FP", "vercel", 0)
res = F.puntuacion(con)
sosp = F.revisa(con, min_pares=100, umbral=0.05)
chk(any(s["rule_id"] == "p2-vercel-token" for s in sosp), "regla <5% con >=100 es sospechosa")
chk(not any(s["rule_id"] == "rtdb_open" for s in sosp), "regla buena no es sospechosa")
_pv = [x for x in res if x["rule_id"] == "p2-vercel-token"][0]
chk(_pv["post"] < 0.05 and _pv["n"] == 120, "posterior baja")

# por proveedor
pp = F.por_proveedor(con)
chk(any(x["provider"] == "firebase" and x["n"] == 100 for x in pp), "por proveedor")

# por flow
pf = F.por_flow(con)
chk("4" in pf and pf["4"]["n"] == 80, "por flow")

# veredicto invalido
try:
    F.etiqueta(con, "x", "NOPE")
    chk(False, "veredicto invalido lanza")
except ValueError:
    chk(True, "veredicto invalido lanza")

# menos de min_pares no alerta
for _ in range(50):
    F.etiqueta(con, "rara", "FP")
chk(not any(s["rule_id"] == "rara" for s in F.revisa(con, min_pares=100)), "n<100 no alerta")
chk(any(s["rule_id"] == "rara" for s in F.revisa(con, min_pares=50)), "con min=50 si alerta")

print(f"test_feedback: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
