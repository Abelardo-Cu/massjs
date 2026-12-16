#!/usr/bin/env python3
"""Pruebas offline de M19 (diff engine). Suplanta massjs._pide por un servidor falso.

Uso: python tests/test_diff.py
"""
from __future__ import annotations

import hashlib
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "scanner"))
import massjs as M  # noqa: E402
import estado as E  # noqa: E402

OK = 0
FAIL = 0


def chk(cond, msg):
    global OK, FAIL
    if cond:
        OK += 1
    else:
        FAIL += 1
        print("FALLO:", msg)


class Fake:
    """Servidor HTTP en memoria. Soporta ETag/If-None-Match."""

    def __init__(self):
        self.routes = {}
        self.calls = []
        self.ignore_cond = False

    def set(self, host, path, body, etag=None, lm=None, ctype="text/html"):
        self.routes[(host, path)] = {
            "body": body if isinstance(body, bytes) else body.encode(),
            "etag": etag, "lm": lm, "ctype": ctype}

    def __call__(self, esq, host, camino, tope, to_conn, to_read, extra=None):
        M.PET["n"] += 1
        self.calls.append((host, camino, dict(extra or {})))
        r = self.routes.get((host, camino))
        if not r:
            return 404, {"Content-Type": "text/html"}, b"no"
        hdrs = {"Content-Type": r["ctype"]}
        if r["etag"]:
            hdrs["ETag"] = r["etag"]
        if r["lm"]:
            hdrs["Last-Modified"] = r["lm"]
        if (not self.ignore_cond and extra and r["etag"]
                and extra.get("If-None-Match") == r["etag"]):
            return 304, hdrs, b""
        return 200, hdrs, r["body"]


PAD = "<!-- " + ("x" * 320) + " -->"
HOME1 = ("<html><head><script src='/app.js'></script></head><body>"
         "<a href='/about'>about</a>" + PAD + "</body></html>")
HOME2 = ("<html><head><script src='/app-v2.js'></script></head><body>"
         "<a href='/about'>about</a>" + PAD + "</body></html>")
ABOUT = "<html><body><h1>about</h1>" + PAD + "</body></html>"
JS1 = "console.log('1');" + ("// pad\n" * 40)
JS2 = "console.log('2');" + ("// pad\n" * 40)

fake = Fake()
fake.set("sitio.test", "/", HOME1, etag='"v1"', lm="Mon, 01 Jan 2026 00:00:00 GMT")
fake.set("sitio.test", "/about", ABOUT, etag='"a1"')
fake.set("sitio.test", "/app.js", JS1, etag='"j1"', ctype="application/javascript")
fake.set("sitio.test", "/app-v2.js", JS2, etag='"j2"', ctype="application/javascript")

M._pide = fake
M.TO_CON, M.TO_READ = 1.0, 1.0
M.DIFF = True
M.ADAPTATIVO = False
M.PET["n"] = 0
td = tempfile.mkdtemp()
est = E.Estado(Path(td) / "estado.db")
M.ESTADO = est

# --- 1) primera pasada: baja portada, seccion y JS; guarda estado
r1 = M.procesa_fetch("sitio.test", 2, 5, 4)
chk("piezas" in r1, "1: primera pasada trae piezas")
chk(r1.get("html") == 2 and r1.get("js_bajados") == 1,
    f"1: 2 html + 1 js (vio {r1.get('html')}/{r1.get('js_bajados')})")
chk(M.PET["n"] == 3, f"1: 3 peticiones (vio {M.PET['n']})")
chk("estado" in r1 and r1["estado"].get("manifest_hash"), "1: estado calculado")
M._guarda_estado("sitio.test", r1["estado"])
e = est.carga("sitio.test")
chk(e is not None and e["home_etag"] == '"v1"', "1: estado guardado con ETag")
shas1 = est.shas("sitio.test")
chk(len(shas1) == 3, f"1: 3 shas en estado (vio {len(shas1)})")
chk(e["home_sig"] == M._firma_home(HOME1.encode()), "1: home_sig guardado")

# --- 2) segunda pasada igual: 304 y 1 sola peticion
n0 = M.PET["n"]
r2 = M.procesa_fetch("sitio.test", 2, 5, 4)
chk(r2.get("sin_cambios") is True and "piezas" not in r2, "2: 304 -> sin cambios")
chk(M.PET["n"] - n0 == 1, f"2: solo 1 peticion (vio {M.PET['n'] - n0})")
chk(fake.calls[-1][2].get("If-None-Match") == '"v1"', "2: manda If-None-Match")

# --- 3) servidor que ignora el condicional (200 con mismo ETag y misma firma)
fake.ignore_cond = True
n0 = M.PET["n"]
r3 = M.procesa_fetch("sitio.test", 2, 5, 4)
chk(r3.get("sin_cambios") is True, "3: 200 con firma igual -> sin cambios")
chk(M.PET["n"] - n0 == 1, f"3: 1 peticion (vio {M.PET['n'] - n0})")
fake.ignore_cond = False

# --- 4) cambia la portada (nuevo script): se baja todo y solo se emite el delta
fake.set("sitio.test", "/", HOME2, etag='"v2"', lm="Tue, 02 Jan 2026 00:00:00 GMT")
n0 = M.PET["n"]
r4 = M.procesa_fetch("sitio.test", 2, 5, 4)
chk("piezas" in r4, "4: cambio de portada trae piezas")
etqs = [u for et, _b in r4["piezas"] for u in [et.split("\t", 1)[1]]]
chk(len(r4["piezas"]) == 2, f"4: delta de 2 blobs (vio {len(r4['piezas'])})")
chk(any(u.endswith("/app-v2.js") for u in etqs), "4: delta incluye app-v2.js")
chk(any(u.rstrip("/").endswith("sitio.test") for u in etqs), "4: delta incluye la portada")
chk(not any(u.endswith("/about") for u in etqs), "4: /about sin cambios NO va en el delta")
chk(M.PET["n"] - n0 == 3, f"4: 3 peticiones (condicional + seccion + js, vio {M.PET['n'] - n0})")
M._guarda_estado("sitio.test", r4["estado"])
chk(len(est.shas("sitio.test")) == 3, "4: estado actualizado a los 3 shas nuevos")
e = est.carga("sitio.test")
chk(e["home_etag"] == '"v2"', "4: ETag nuevo en estado")

# --- 5) solo cambia el JS (mismo HTML, pero ETag de portada nuevo): delta = 1 blob
fake.set("sitio.test", "/", HOME2, etag='"v3"', lm="Wed, 03 Jan 2026 00:00:00 GMT")
fake.set("sitio.test", "/app-v2.js", JS2 + "\n//cambio\n", etag='"j3"',
         ctype="application/javascript")
n0 = M.PET["n"]
r5 = M.procesa_fetch("sitio.test", 2, 5, 4)
chk("piezas" in r5, "5: piezas tras cambio solo de JS")
chk(len(r5["piezas"]) == 1, f"5: delta de 1 blob (vio {len(r5['piezas'])})")
chk(r5["piezas"][0][0].endswith("/app-v2.js"), "5: el delta es app-v2.js")
chk(M.PET["n"] - n0 == 3, f"5: 3 peticiones (vio {M.PET['n'] - n0})")
M._guarda_estado("sitio.test", r5["estado"])

# --- 6) reglas/analisis distintos -> no comparable: se escanea todo y se actualiza
M.ANALISIS = "otro"
r6 = M.procesa_fetch("sitio.test", 2, 5, 4)
chk("piezas" in r6 and len(r6["piezas"]) == 3, "6: sin estado comparable baja todo")
M.ANALISIS = "base"

# --- 7) manifiesto: terceros e inline no entran en el hash, first-party si
man1, _ = M._manifiesto("a.test", [("a.test\thttps://a.test/i.html", b"<html>1</html>"),
                                   ("a.test\thttps://cdn.ajeno/x.js", b"js cdn")], "https://a.test/")
man2, _ = M._manifiesto("a.test", [("a.test\thttps://a.test/i.html", b"<html>1</html>"),
                                   ("a.test\thttps://cdn.ajeno/x.js", b"js cdn CAMBIA")], "https://a.test/")
man3, _ = M._manifiesto("a.test", [("a.test\thttps://a.test/i.html", b"<html>2</html>"),
                                   ("a.test\thttps://cdn.ajeno/x.js", b"js cdn")], "https://a.test/")
chk(man1 == man2, "7: cambio en tercero no cambia manifest")
chk(man1 != man3, "7: cambio en first-party si cambia manifest")

# --- 8) firma de portada: tolera cambio de contenido con misma longitud y scripts
a = ("<html><head><script src='/app.js'></script></head><body>" + ("a" * 200) + "</body></html>")
b = ("<html><head><script src='/app.js'></script></head><body>" + ("b" * 200) + "</body></html>")
c = ("<html><head><script src='/app2.js'></script></head><body>" + ("a" * 200) + "</body></html>")
chk(M._firma_home(a.encode()) == M._firma_home(b.encode()), "8: firma ignora texto del cuerpo")
chk(M._firma_home(a.encode()) != M._firma_home(c.encode()), "8: firma cambia con script src")

# --- 9) M19 solo_home: portada dinamica (mismo esqueleto, bytes distintos, sin
# validadores) -> 1 peticion, no se bajan secciones ni JS, delta = la portada
DYN1 = ("<html><head><script src='/app.js'></script></head><body>"
        "<a href='/about'>about</a>" + PAD + "<p>visitas 1</p></body></html>")
DYN2 = ("<html><head><script src='/app.js'></script></head><body>"
        "<a href='/about'>about</a>" + PAD + "<p>visitas 2</p></body></html>")
fake.set("dyn.test", "/", DYN1)
fake.set("dyn.test", "/about", ABOUT)
fake.set("dyn.test", "/app.js", JS1, ctype="application/javascript")
rd1 = M.procesa_fetch("dyn.test", 2, 5, 4)
chk(rd1.get("html") == 2 and rd1.get("js_bajados") == 1, "9: primera pasada completa")
M._guarda_estado("dyn.test", rd1["estado"])
fake.set("dyn.test", "/", DYN2)
n0 = M.PET["n"]
rd2 = M.procesa_fetch("dyn.test", 2, 5, 4)
chk(M.PET["n"] - n0 == 1, f"9: solo_home = 1 peticion (vio {M.PET['n'] - n0})")
chk(len(rd2.get("piezas", [])) == 1, f"9: delta de 1 blob (vio {len(rd2.get('piezas', []))})")
chk(not any(et.split("\t", 1)[-1].endswith(".js") for et, _ in rd2.get("piezas", [])),
    "9: sin JS en el delta")
M._guarda_estado("dyn.test", rd2["estado"])

# --- 10) solo_home con enlace NUEVO: se baja solo la seccion nueva, sin JS
NUEVA = "<html><body><h1>nueva</h1>" + PAD + "</body></html>"
fake.set("dyn.test", "/nueva", NUEVA)
DYN3 = ("<html><head><script src='/app.js'></script></head><body>"
        "<a href='/about'>about</a><a href='/nueva'>nueva</a>" + PAD +
        "<p>visitas 3</p></body></html>")
fake.set("dyn.test", "/", DYN3)
n0 = M.PET["n"]
rd3 = M.procesa_fetch("dyn.test", 2, 5, 4)
chk(M.PET["n"] - n0 == 2, f"10: portada + seccion nueva = 2 peticiones (vio {M.PET['n'] - n0})")
etqs3 = [et.split("\t", 1)[-1] for et, _ in rd3.get("piezas", [])]
chk(any(u.endswith("/nueva") for u in etqs3), "10: delta incluye /nueva")
chk("10: sin JS" if not any(u.endswith(".js") for u in etqs3) else "", "10: sin JS en el delta")

print(f"test_diff: {OK}/{OK + FAIL} ok")
sys.exit(0 if FAIL == 0 else 1)
