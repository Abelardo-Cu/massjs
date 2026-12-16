#!/usr/bin/env python3
"""Tests de M13 · OAST."""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import oast as O  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


chk(O.canario("oast.pro", "ocabc123") == "http://ocabc123.oast.pro/", "canario host")
chk(O.canario("https://x.oast.pro", "ocabc") == "https://x.oast.pro/ocabc", "canario url base")

tmp = Path(tempfile.mkdtemp(prefix="oast_"))
con = O.abre(tmp / "o.db")

ep = "https://t.mx/api/fetch?url=https://a&b=1"
tok = "oc1234567890"
can = O.canario("oast.pro", tok)
for tecnica, esperado in [("query", "url=http"), ("path", "oc1234567890"), ("json", "oc1234567890"),
                          ("form", "oc1234567890"), ("xml", "oc1234567890"), ("header", "oc1234567890")]:
    r = O.construye(ep, "url" if tecnica != "header" else "Referer", tecnica, can)
    s = json.dumps(r, ensure_ascii=False)
    chk(esperado in s, f"construye {tecnica}")
    chk(r["url"].startswith("https://t.mx"), f"host {tecnica}")
r = O.construye(ep, "url", "query", can)
chk("url=http%3A%2F%2Foc1234567890.oast.pro%2F" in r["url"], "query urlencoded")
chk("b=1" in r["url"], "query conserva params")
r = O.construye(ep, "Referer", "header", can)
chk(r["headers"]["Referer"] == can, "header referer")

p1 = O.registra_canario(con, "t.mx", "https://t.mx/api/fetch", "url", "query", "oast.pro")
chk(p1["token"].startswith("oc") and len(p1["token"]) == 20, "token form")
p2 = O.registra_canario(con, "t.mx", "https://t.mx/api/fetch", "url", "query", "oast.pro")
chk(p1["token"] != p2["token"], "tokens unicos")
chk("oc" in p1["req"]["url"], "req lleva canario")

g = O.cosecha(con, [{"token": p1["token"], "protocolo": "http", "remoto": "1.2.3.4", "crudo": "GET /", "ts": 100},
                    {"token": "ocdesconocido", "protocolo": "dns", "remoto": "", "crudo": "x"}])
chk(len(g) == 1 and g[0]["token"] == p1["token"], "cosecha solo canario propio")
row = con.execute("select golpeado, golpeado_ts from canaries where token=?", (p1["token"],)).fetchone()
chk(row["golpeado"] == 1 and row["golpeado_ts"] == 100, "marca golpeado")
row2 = con.execute("select golpeado from canaries where token=?", (p2["token"],)).fetchone()
chk(row2["golpeado"] == 0, "no toca otros")
chk(con.execute("select count(*) from interactions").fetchone()[0] == 2, "guarda interacciones")

# cosecha con token dentro del crudo
p3 = O.registra_canario(con, "q.mx", "https://q.mx/u", "url", "json", "oast.pro")
g3 = O.cosecha(con, [{"crudo": f"DNS query {p3['token']}.oast.pro"}])
chk(len(g3) == 1 and g3[0]["token"] == p3["token"], "token extraido del crudo")

w = O.a_witness(con, g[0])
chk(w["kind"] == "oast_callback" and w["requests"][0]["url"].startswith("https://t.mx"), "a_witness")

# plan con max
filas = [{"dominio": "a.mx", "url": f"https://a.mx/{i}", "param": "url"} for i in range(5)]
pl = O.plan(con, filas, "oast.pro", maximo=3)
chk(len(pl) == 3, "plan max")
pl2 = O.plan(con, filas, "oast.pro", maximo=8)
chk(all(x["token"] for x in pl2), "plan tokens")

# dispara con fetch falso
called = []
st, n = O.dispara({"method": "GET", "url": "https://x/y", "headers": {}, "body": None}, fetch=lambda *a: (called.append(a) or (200, 5)))
chk(called and n == 5, "dispara usa fetch")

print(f"test_oast: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
