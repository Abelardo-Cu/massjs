#!/usr/bin/env python3
"""Tests de M7 · shingles normalizados."""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import shingles as S  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


# normalización
toks = S.normaliza(b'function foo(a){ return "hola" + 123; }')
chk([t for t in toks if t in (b"I", b"S", b"N")].count(b"I") >= 3, "identificadores normalizados")
chk(b"S" in toks and b"N" in toks, "string y numero")

# renombrar identificadores no cambia la firma
a = b"function calcTotal(items){ var suma = 0; for (var i=0;i<items.length;i++){ suma += items[i].price * 2; } return suma; }"
b = b"function otraCosa(lista){ var acc = 0; for (var k=0;k<lista.length;k++){ acc += lista[k].precio * 2; } return acc; }"
ha, hb = S.shingles(a, k=5, w=4), S.shingles(b, k=5, w=4)
chk(len(ha) > 0 and ha == hb, "renombrar identificadores da misma firma")

# código distinto → jaccard baja
c = b"document.getElementById('x').addEventListener('click', function(){ fetch('/api/token?x=1').then(r=>r.json()) });"
hc = S.shingles(c, k=5, w=4)
chk(0.0 <= S.jaccard(ha, hc) < 0.5, "codigo distinto jaccard baja")

# determinista
chk(S.shingles(a, 5, 4) == ha, "determinista")

# corto: sin shingles
chk(S.shingles(b"x=1", 25, 32) == set(), "corto vacio")

# winnowing reduce
full = S.shingles(a, k=5, w=1)
chk(len(ha) <= len(full), "winnnowing reduce")

# índice de duplicados
tmp = Path(tempfile.mkdtemp(prefix="sh_"))
con = S.abre(tmp / "s.db")
S.guarda(con, "shaA", ha)
chk(S.de_blob(con, "shaA") == ha, "persistencia fp")
idx = S.Indice()
for row in con.execute("select sha, fp from blob_fp"):
    from array import array
    arr = array("I")
    arr.frombytes(row["fp"])
    idx.agrega(row["sha"], set(arr))
chk(idx.busca(hb, 0.85)[0] == "shaA", "duplicado detectado")
chk(idx.busca(hc, 0.85)[0] is None, "distinto no duplicado")
chk(idx.busca(set(), 0.85)[0] is None, "vacio")

# umbral estricto con contenido parcial: mitad conocida, mitad nueva
parte = sorted(ha)[: max(1, len(ha) // 2)]
mixto = set(parte) | {900000 + i for i in range(len(parte))}
chk(idx.busca(mixto, 0.85)[0] is None, "umbral 85 respeta")
chk(idx.busca(mixto, 0.40)[0] == "shaA", "umbral 40 detecta")

print(f"test_shingles: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
