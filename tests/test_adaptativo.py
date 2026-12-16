#!/usr/bin/env python3
"""Pruebas offline de M20 (parada adaptativa del crawl). Uso: python tests/test_adaptativo.py"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "scanner"))
import massjs as M  # noqa: E402

OK = 0
FAIL = 0


def chk(cond, msg):
    global OK, FAIL
    if cond:
        OK += 1
    else:
        FAIL += 1
        print("FALLO:", msg)


PAD = "<!-- " + ("z" * 320) + " -->"


def home(n):
    anchors = "".join(f"<a href='/s{i}'>s{i}</a>" for i in range(1, n + 1))
    return ("<html><head><script src='/h.js'></script></head><body>"
            + anchors + PAD + "</body></html>").encode()


def plain(txt):
    return (f"<html><body><h1>{txt}</h1>" + PAD + "</body></html>").encode()


def con_script(txt, src):
    return (f"<html><head><script src='{src}'></script></head>"
            f"<body><h1>{txt}</h1>" + PAD + "</body></html>").encode()


class Fake:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, esq, host, camino, tope, to_conn, to_read, extra=None):
        self.calls.append((host, camino))
        if camino in self.pages:
            return 200, {"Content-Type": "text/html"}, self.pages[camino]
        return 404, {}, b"no"


# --- 1) adaptativo: s1 aporta script nuevo, s2..s8 planos -> corta tras 2 grupos vacios
pages = {"/": home(8)}
for i in range(1, 9):
    pages[f"/s{i}"] = con_script(f"s{i}", "/a1.js") if i == 1 else plain(f"s{i}")
M._pide = Fake(pages)
M.PET["n"] = 0
out, cabs = M.vivo_paginas_cab("adap.test", 9, procs=4, adaptativo=True)
chk(len(out) == 7, f"1: 7 paginas (home + s1..s6) (vio {len(out)})")
chk(not any(c == "/s7" or c == "/s8" for _h, c in M._pide.calls), "1: no pide s7 ni s8")
chk(len(M._pide.calls) == 7, f"1: 7 peticiones (vio {len(M._pide.calls)})")

# --- 2) sin adaptativo: baja las 9 paginas
M.PET["n"] = 0
out2, _ = M.vivo_paginas_cab("adap.test", 9, procs=4, adaptativo=False)
chk(len(out2) == 9, f"2: 9 paginas sin adaptativo (vio {len(out2)})")
chk(len(M._pide.calls) == 7 + 9, "2: 9 peticiones nuevas")

# --- 3) un grupo que aporta reinicia el contador de vacios
pages3 = {"/": home(10)}
for i in range(1, 11):
    if i == 1:
        pages3[f"/s{i}"] = con_script(f"s{i}", "/a1.js")
    elif i == 3:
        pages3[f"/s{i}"] = con_script(f"s{i}", "/a3.js")
    else:
        pages3[f"/s{i}"] = plain(f"s{i}")
M._pide = Fake(pages3)
out3, _ = M.vivo_paginas_cab("adap.test", 11, procs=4, adaptativo=True)
# grupos: [s1,s2] aporta; [s3,s4] aporta (reinicia); [s5,s6] vacio 1; [s7,s8] vacio 2 -> corta
chk(len(out3) == 9, f"3: 9 paginas (home + s1..s8) (vio {len(out3)})")
chk(not any(c == "/s9" or c == "/s10" for _h, c in M._pide.calls), "3: no pide s9/s10")

# --- 4) paginas sin script ni endpoint: con portada plana y un solo grupo, para
pages4 = {"/": home(4)}
for i in range(1, 5):
    pages4[f"/s{i}"] = plain(f"s{i}")
M._pide = Fake(pages4)
out4, _ = M.vivo_paginas_cab("adap.test", 5, procs=4, adaptativo=True)
chk(len(out4) == 5, f"4: 5 paginas (home + s1..s4; corta tras 2 grupos) (vio {len(out4)})")

# --- 5) n<=1 no pide secciones
M._pide = Fake(pages4)
out5, _ = M.vivo_paginas_cab("adap.test", 1, procs=4, adaptativo=True)
chk(len(out5) == 1, "5: n=1 solo portada")

# --- 6) _espropio
chk(M._espropio("www.adap.test", "adap.test"), "6: subdominio es propio")
chk(M._espropio("adap.test", "www.adap.test"), "6: dominio padre es propio")
chk(not M._espropio("cdn.ajeno.com", "adap.test"), "6: tercero no es propio")

# --- 7) senal de terceros: por defecto cuenta (M20_SRC_TODOS=True)
pages7 = {"/": home(10)}
for i in range(1, 11):
    if i == 1:
        pages7[f"/s{i}"] = con_script(f"s{i}", "https://cdn.ajeno.com/x.js")
    else:
        pages7[f"/s{i}"] = plain(f"s{i}")
M._pide = Fake(pages7)
out7, _ = M.vivo_paginas_cab("adap.test", 11, procs=4, adaptativo=True)
# grupos: [s1,s2] aporta (script de terceros); [s3,s4] vacio 1; [s5,s6] vacio 2 -> corta
chk(len(out7) == 7, f"7: 7 paginas con senal de terceros por defecto (vio {len(out7)})")
prev = M.M20_SRC_TODOS
M.M20_SRC_TODOS = False
M._pide = Fake(pages7)
out8, _ = M.vivo_paginas_cab("adap.test", 11, procs=4, adaptativo=True)
# solo first-party: [s1,s2] vacio 1; [s3,s4] vacio 2 -> corta
chk(len(out8) == 5, f"8: 5 paginas con MASSJS_M20_SRC=propio (vio {len(out8)})")
M.M20_SRC_TODOS = prev

print(f"test_adaptativo: {OK}/{OK + FAIL} ok")
sys.exit(0 if FAIL == 0 else 1)
