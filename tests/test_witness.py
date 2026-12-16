#!/usr/bin/env python3
"""Tests de M15 · witness builder (replay sin red: fetch inyectado)."""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import witness as W  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


tmp = Path(tempfile.mkdtemp(prefix="wit_"))
con = W.abre(tmp / "w.db")

# 1. crea y sanea secretos
wid = W.crea(con, "ref:1", "rtdb_open",
             [{"method": "GET", "url": "https://x.firebaseio.com/.json?auth=SECRETO123&x=1",
               "headers": {"Authorization": "Bearer abcdefghijk", "Accept": "application/json"}}],
             {"status": 200})
row = con.execute("select * from witnesses where id=?", (wid,)).fetchone()
w = dict(row)
w["requests"] = json.loads(w["requests_json"])
rq = w["requests"][0]
chk("SECRETO123" not in w["requests_json"], "query token redactado")
chk("abcdefghijk" not in w["requests_json"], "header auth redactado")
chk(rq["headers"]["Accept"] == "application/json", "header no sensible intacto")
chk("x=1" in rq["url"], "query no sensible intacta")
chk("sha256:" in w["requests_json"], "huella presente")

# 2. verifica OK con fetch falso
w2 = {"requests": w["requests"], "expect": {"status": 200, "contains": "hola"}}
r = W.verifica(w2, fetch=lambda *a, **k: (200, "...hola mundo..."))
chk(r["ok"], "verifica contiene ok")
r = W.verifica(w2, fetch=lambda *a, **k: (200, "nada"))
chk(not r["ok"] and "no contiene" in r["why"], "verifica contiene falla")
r = W.verifica(w2, fetch=lambda *a, **k: (403, "hola"))
chk(not r["ok"] and "status" in r["why"], "verifica status falla")

# 3. json_path
wj = {"requests": w["requests"], "expect": {"status": 200, "json_path": "$.data.items|length>1"}}
r = W.verifica(wj, fetch=lambda *a, **k: (200, json.dumps({"data": {"items": [1, 2, 3]}})))
chk(r["ok"], "json_path ok")
r = W.verifica(wj, fetch=lambda *a, **k: (200, json.dumps({"data": {"items": []}})))
chk(not r["ok"], "json_path vacio falla")
r = W.verifica(wj, fetch=lambda *a, **k: (200, "no json"))
chk(not r["ok"], "json_path no json falla")

# 4. replay persiste
hubo = []


def fake(m, u, h, b, t):
    hubo.append(u)
    return 200, "hola"


res = W.replay(con, fetch=fake)
chk(len(res) == 1 and res[0]["ok"], "replay recorre y marco ok")
row = con.execute("select verified_at, replay_ok from witnesses where id=?", (wid,)).fetchone()
chk(row["replay_ok"] == 1 and row["verified_at"] is not None, "replay guarda estado")
chk(hubo and hubo[0].startswith("https://x.firebaseio.com/"), "replay usa la URL")

# 5. curl_de
c = W.curl_de(w)
chk(c.startswith("curl -i -sS -X GET"), "curl generado")
chk("Authorization:" in c and "SECRETO123" not in c, "curl sin secreto")

# 6. desde_breadth
fila = {"dominio": "d.mx", "kind": "rtdb_open", "url": "https://d.firebaseio.com/.json",
        "status": 200, "evidencia": "{\"a\":1}",
        "reqs": [{"m": "GET", "u": "https://d.firebaseio.com/.json", "st": 200, "n": 1234}]}
wid3 = W.desde_breadth(con, fila)
r3 = con.execute("select * from witnesses where id=?", (wid3,)).fetchone()
chk("breadth:d.mx:rtdb_open" in r3["finding_ref"], "desde_breadth ref")
rr = W.replay(con, wid3, fetch=lambda *a, **k: (200, "{}"))
chk(rr[0]["ok"], "desde_breadth verifica 200")

# 7. expect vacío acepta 2xx y rechaza 403
chk(W.verifica({"requests": w["requests"], "expect": {}}, fetch=lambda *a, **k: (204, ""))["ok"], "vacio 204 ok")
chk(not W.verifica({"requests": w["requests"], "expect": {}}, fetch=lambda *a, **k: (403, ""))["ok"], "vacio 403 fallo")

# 8. sin peticiones falla
try:
    W.crea(con, "x", "k", [])
    chk(False, "crea sin requests lanza")
except ValueError:
    chk(True, "crea sin requests lanza")

print(f"test_witness: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
