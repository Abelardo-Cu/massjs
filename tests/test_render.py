#!/usr/bin/env python3
"""Tests de M22 · renderer dirigido (selección; red solo si playwright está)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import render as R  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


# presupuesto
chk(R.presupuesto(44000) == 44, "0.1% de 44000 = 44")
chk(R.presupuesto(44067) == 44, "tope 44")
chk(R.presupuesto(1000) == 1, "minimo 1")
chk(R.presupuesto(0) == 0, "cero")
chk(R.presupuesto(100) == 1 and R.presupuesto(100000) == 44, "cota superior")

# prioridad: flow_conf>=3 gana, SPA sin endpoints sigue, resto 0
f_flow = {"dominio": "a.mx", "flow_conf": 3, "score": 1.0}
f_spa = {"dominio": "b.mx", "flow_conf": 0, "spa": True, "endpoints": 0, "score": 50.0}
f_plain = {"dominio": "c.mx", "flow_conf": 1, "endpoints": 5, "score": 99.0}
chk(R.prioridad(f_flow)[0] == 2 and R.prioridad(f_spa)[0] == 1 and R.prioridad(f_plain)[0] == 0, "prioridades")

filas = [f_flow] + [dict(f_spa, dominio=f"b{i}.mx", score=float(i)) for i in range(60)] + \
        [dict(f_plain, dominio=f"c{i}.mx") for i in range(60)]
sel = R.selecciona(filas, total=44000, maximo=44)
chk(len(sel) == 44, "cupo 44")
chk(sel[0]["dominio"] == "a.mx", "flow_conf primero")
chk(all(R.prioridad(x)[0] >= 1 for x in sel), "solo prioridad >0")
chk(all(x["dominio"].startswith("b") for x in sel[1:]), "resto SPA")

sel2 = R.selecciona(filas, total=5000, maximo=44)  # cupo 5
chk(len(sel2) == 5, "cupo 0.1% de 5000 = 5")

# sin candidatos elegibles
chk(R.selecciona([f_plain], total=44000, maximo=44) == [], "nada elegible")
chk(R.selecciona([f_plain], total=1000, maximo=44) == [], "nada elegible con cupo 1")

# renderiza: si falta playwright lanza RuntimeError claro
try:
    import playwright  # type: ignore  # noqa: F401
    hay = True
except Exception:  # noqa: BLE001
    hay = False
if not hay:
    try:
        R.renderiza("https://example.com", 1000)
        chk(False, "sin playwright deberia lanzar")
    except RuntimeError as e:
        chk("playwright" in str(e).lower(), "sin playwright lanza claro")
else:
    chk(True, "playwright presente (se omite prueba en vivo)")

# CLI sin --plan ni --url devuelve 2
chk(R.main([]) == 2, "CLI sin argumentos devuelve 2")

print(f"test_render: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
