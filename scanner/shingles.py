#!/usr/bin/env python3
"""M7 · Shingles normalizados + winnowing para saltar bundles duplicados.

Tokens: identificadores→I, literales de cadena→S, números→N, puntuación tal
cual. Shingles de k=25 tokens (crc32) y winnowing w=32. Un blob es duplicado
si ≥85 % de sus shingles ya están en el índice; entonces se guarda dup_of y
M8–M11 se saltan (ahorro de ≤50 % de bytes con ≤5 % de pérdida).

    python scanner/shingles.py --file bundle.js
    python scanner/shingles.py --file bundle.js --k 25 --w 32 --json
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import zlib
from array import array
from collections import Counter, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TOK = re.compile(
    rb'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|'
    rb'[A-Za-z_$][A-Za-z0-9_$]*|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[^\sA-Za-z0-9_$]+'
)
DDL = """
CREATE TABLE IF NOT EXISTS blob_fp(
  sha TEXT PRIMARY KEY,
  fp BLOB NOT NULL,
  n_shingles INTEGER NOT NULL,
  dup_of TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS fp_dup ON blob_fp(dup_of);
"""


def normaliza(data: bytes) -> list[bytes]:
    out = []
    for m in TOK.finditer(data):
        t = m.group(0)
        c = t[0]
        if c in (34, 39, 96):  # " ' `
            out.append(b"S")
        elif 48 <= c <= 57:
            out.append(b"N")
        elif (65 <= c <= 90) or (97 <= c <= 122) or c in (95, 36):  # A-Z a-z _ $
            out.append(b"I")
        else:
            out.append(t)
    return out


def shingles(data: bytes, k: int = 25, w: int = 32) -> set:
    toks = normaliza(data)
    if len(toks) < k:
        return set()
    hs = [zlib.crc32(b"\x00".join(toks[i:i + k])) for i in range(len(toks) - k + 1)]
    if w <= 1:
        return set(hs)
    sel = set()
    q: deque = deque()
    for i, h in enumerate(hs):
        while q and q[-1][0] >= h:
            q.pop()
        q.append((h, i))
        while q[0][1] <= i - w:
            q.popleft()
        if i >= w - 1:
            sel.add(q[0][0])
    return sel


def jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    u = len(a | b)
    return len(a & b) / u if u else 0.0


def abre(dbp):
    con = sqlite3.connect(str(dbp))
    con.row_factory = sqlite3.Row
    con.executescript(DDL)
    return con


def guarda(con, sha: str, hs: set, dup_of: str = "") -> None:
    buf = array("I", sorted(hs)).tobytes()
    con.execute("INSERT OR REPLACE INTO blob_fp(sha,fp,n_shingles,dup_of) VALUES (?,?,?,?)",
                (sha, buf, len(hs), dup_of))
    con.commit()


def de_blob(con, sha: str) -> set:
    row = con.execute("SELECT fp FROM blob_fp WHERE sha=?", (sha,)).fetchone()
    if not row:
        return set()
    a = array("I")
    a.frombytes(row["fp"])
    return set(a)


class Indice:
    """Índice invertido hash→{sha: veces} para contención (≥85 % del nuevo)."""

    def __init__(self):
        self.por_hash: dict[int, dict[str, int]] = {}
        self.tam: dict[str, int] = {}

    def agrega(self, sha: str, hs: set) -> None:
        self.tam[sha] = len(hs)
        for h in hs:
            d = self.por_hash.setdefault(h, {})
            d[sha] = d.get(sha, 0) + 1

    def busca(self, hs: set, umbral: float = 0.85):
        if not hs:
            return None, 0.0
        c: Counter = Counter()
        for h in hs:
            for sha, n in self.por_hash.get(h, {}).items():
                c[sha] += n
        for sha, n in c.most_common(8):
            frac = n / len(hs)
            if frac >= umbral:
                return sha, round(frac, 4)
        return None, 0.0

    def tam_sha(self, sha: str) -> int:
        return self.tam.get(sha, 0)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M7 shingles + winnowing")
    ap.add_argument("--file", required=True)
    ap.add_argument("--k", type=int, default=25)
    ap.add_argument("--w", type=int, default=32)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    data = Path(a.file).read_bytes()
    toks = normaliza(data)
    hs = shingles(data, a.k, a.w)
    if a.json:
        print(json.dumps({"tokens": len(toks), "shingles": len(hs), "k": a.k, "w": a.w}))
    else:
        print(f"tokens={len(toks)} shingles={len(hs)} k={a.k} w={a.w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
