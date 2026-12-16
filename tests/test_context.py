#!/usr/bin/env python3
"""Pruebas minimas de scanner/context.py (M1). Uso: python tests/test_context.py"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scanner"))
import context as C  # noqa: E402

CASOS = [
    # (valor, ctx, url, etiqueta esperada)
    ("sk_live_abc", 'const key = "sk_live_abc";', "", "string_literal"),
    ("sk_live_abc", "/* const key = 'sk_live_abc' */", "", "comment"),
    ("sk_live_abc", "// const key = 'sk_live_abc'", "", "comment"),
    ("sk_live_abc", "<!-- <script src='sk_live_abc'> -->", "", "comment"),
    ("API_KEY", "var x = my_API_KEY_value;", "", "identifier"),
    ("abc", 'window.__ENV__ = {"api":"abc"', "", "config"),
    ("abc", "x=1 y=abc z=2", "https://ex.com/static/app.test.js", "test_mock"),
    ("abc", "<p>abc</p>", "", "unknown"),
]

fallos = 0
for val, ctx, url, esp in CASOS:
    got = C.etiqueta(val, ctx, url)
    if got != esp:
        fallos += 1
        print(f"FALLO {val!r} ctx={ctx!r} url={url!r}: esperado {esp}, got {got}")
print(f"{len(CASOS) - fallos}/{len(CASOS)} casos OK")
sys.exit(1 if fallos else 0)
