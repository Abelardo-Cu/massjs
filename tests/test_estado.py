#!/usr/bin/env python3
"""Pruebas de scanner/estado.py (M19, estado por dominio). Uso: python tests/test_estado.py"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scanner"))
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


with tempfile.TemporaryDirectory() as td:
    st = E.Estado(Path(td) / "estado.db")
    d = "sitio.test"
    chk(st.carga(d) is None, "dominio nuevo sin estado")
    chk(st.shas(d) == set(), "dominio nuevo sin shas")

    cambio = st.guarda(d, "m1", "rv1", "base", "https://sitio.test/",
                       [("a" * 64, "https://sitio.test/"), ("b" * 64, "https://sitio.test/app.js")],
                       home_etag='"e1"', home_lm="Mon", home_sig="s1", ts=1000)
    chk(cambio is True, "primer guardado cambia")
    e = st.carga(d)
    chk(e["manifest_hash"] == "m1" and e["ruleset_version"] == "rv1", "manifest y version")
    chk(e["home_etag"] == '"e1"' and e["home_lm"] == "Mon" and e["home_sig"] == "s1",
        "validadores guardados")
    chk(e["last_scan"] == 1000 and e["last_change"] == 1000, "marcas iniciales")
    chk(st.shas(d) == {"a" * 64, "b" * 64}, "2 shas")

    # mismo manifest: no cambia; conserva last_change
    cambio = st.guarda(d, "m1", "rv1", "base", "https://sitio.test/",
                       [("a" * 64, "https://sitio.test/")], ts=2000)
    e = st.carga(d)
    chk(cambio is False, "mismo manifest no cambia")
    chk(e["last_scan"] == 2000 and e["last_change"] == 1000, "last_scan sube, last_change no")
    chk(e["home_etag"] == '"e1"' and e["home_sig"] == "s1",
        "coalesce conserva validadores si llegan None")
    chk(st.shas(d) == {"a" * 64}, "shas reemplazadas por las de la pasada")

    # toca: actualiza last_scan y validadores, no toca last_change ni shas
    st.toca(d, ts=3000, home_etag='"e2"', home_sig="s2")
    e = st.carga(d)
    chk(e["last_scan"] == 3000 and e["last_change"] == 1000, "toca no cambia last_change")
    chk(e["home_etag"] == '"e2"' and e["home_sig"] == "s2", "toca actualiza validadores")
    chk(st.shas(d) == {"a" * 64}, "toca no toca shas")

    # manifest nuevo: cambia y actualiza last_change
    cambio = st.guarda(d, "m2", "rv1", "base", "https://sitio.test/",
                       ["c" * 64], ts=4000)
    e = st.carga(d)
    chk(cambio is True and e["manifest_hash"] == "m2", "manifest nuevo cambia")
    chk(e["last_change"] == 4000, "last_change nuevo")
    chk(st.shas(d) == {"c" * 64}, "sha guardado como str")

    # borrar
    st.borra(d)
    chk(st.carga(d) is None and st.shas(d) == set(), "borra limpia estado y blobs")

    # cerrar la conexion por hilo para que Windows libere el fichero temporal
    try:
        st._loc.c.close()
    except Exception:
        pass

print(f"test_estado: {OK}/{OK + FAIL} ok")
sys.exit(0 if FAIL == 0 else 1)
