#!/usr/bin/env python3
"""M1 - Clasificador de contexto sobre `ctx` (Ola 0, heuristico, sin tocar Rust).

Etiqueta cada fact con su contexto sintactico aproximado: string_literal, comment,
identifier, config, test_mock o unknown. El `ctx` que guarda uatools son 90 B antes
del match + valor + 30 B despues; no hay bytes del blob, asi que el clasificador es
un mini-lexer de estado sobre la ventana (se reinicia en cada salto de linea y se
ancla en las comillas adyacentes al valor).

Uso:
  python scanner/context.py <facts.db> [<facts.db> ...] [--write] [--json FICHERO]

  --write   anade la columna `context` a la tabla facts y la rellena (idempotente).
  --json    vuelca las metricas a un fichero JSON.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sqlite3
import sys

ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
RE_CONFIG = re.compile(
    r"__NEXT_DATA__|__NUXT__|__ENV__|import\.meta\.env|process\.env"
    r"|application/(?:ld\+)?json|__INITIAL_STATE__|window\.config|__APOLLO_STATE__",
    re.I,
)
RE_TEST = re.compile(
    r"(?:^|/)(?:tests?|specs?|__tests__|__mocks__|mocks?|fixtures?|stories)(?:/|$)"
    r"|\.(?:test|spec)\.[a-z]+",
    re.I,
)
LABELS = ("string_literal", "comment", "identifier", "config", "test_mock", "unknown")
KEEP = ("string_literal", "config")


def estado_final(seg: str) -> str:
    """Mini-lexer de estado sobre un trozo de texto (estado inicial: code)."""
    st, q, i, n = "code", "", 0, len(seg)
    while i < n:
        ch = seg[i]
        if st == "code":
            if ch == "/" and i + 1 < n and seg[i + 1] == "*":
                st, i = "block", i + 2
                continue
            if ch == "/" and i + 1 < n and seg[i + 1] == "/" and (i == 0 or seg[i - 1] != ":"):
                st, i = "line", i + 2
                continue
            if ch == "<" and seg.startswith("<!--", i):
                st, i = "htmlc", i + 4
                continue
            if ch in "\"'`":
                st, q, i = "str", ch, i + 1
                continue
            i += 1
            continue
        if st == "block":
            if ch == "*" and i + 1 < n and seg[i + 1] == "/":
                st, i = "code", i + 2
                continue
            i += 1
            continue
        if st == "line":
            i += 1
            continue
        if st == "htmlc":
            if seg.startswith("-->", i):
                st, i = "code", i + 3
                continue
            i += 1
            continue
        if st == "str":
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                st, i = "code", i + 1
                continue
            i += 1
            continue
    return st


def etiqueta(val: str, ctx: str, url: str = "") -> str:
    """Devuelve la etiqueta de contexto de un fact."""
    if url and RE_TEST.search(url):
        return "test_mock"
    i = ctx.rfind(val)
    if i < 0 or len(ctx) - (i + len(val)) > 40:
        return "unknown"
    pre, suf = ctx[:i], ctx[i + len(val):]
    nl = pre.rfind("\n")
    st = estado_final(pre[nl + 1:] if nl >= 0 else pre)
    j = pre.rfind("/*")
    if j >= 0 and "*/" not in pre[j:] and j > pre.rfind("*/"):
        st = "block"
    k = pre.rfind("<!--")
    if k >= 0 and "-->" not in pre[k:]:
        st = "htmlc"
    if st == "str":
        return "config" if RE_CONFIG.search(ctx) else "string_literal"
    if st in ("line", "block", "htmlc"):
        return "comment"
    if (val[:1] in ID and pre[-1:] in ID) or (val[-1:] in ID and suf[:1] in ID):
        return "identifier"
    if pre[-1:] in "\"'`" or suf[:1] in "\"'`":
        return "string_literal"
    if RE_CONFIG.search(ctx):
        return "config"
    return "unknown"


def lee(db: str):
    """Devuelve (facts, url_de_blob) de una base de facts de massjs."""
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tablas = {r[0] for r in c.execute("select name from sqlite_master where type='table'")}
        url = {}
        if "blobs" in tablas:
            for sha, u in c.execute("select sha, url from blobs"):
                url[sha] = u or ""
        sev = {}
        if "rule_log" in tablas:
            for rid, s in c.execute("select rule_id, sev from rule_log"):
                sev[rid] = (s or "").lower()
        rows = c.execute(
            "select id, rule_id, value, ctx, blob_hash from facts order by id"
        ).fetchall()
    finally:
        c.close()
    return rows, url, sev


def etiqueta_db(db: str, escribir: bool = False):
    rows, url, sev = lee(db)
    cuenta = collections.Counter()
    crit = collections.Counter()
    por_regla = collections.defaultdict(collections.Counter)
    pares = collections.Counter()
    for _id, rid, val, ctx, sha in rows:
        val = val or ""
        ctx = ctx or ""
        L = etiqueta(val, ctx, url.get(sha, ""))
        cuenta[L] += 1
        por_regla[L][rid] += 1
        if sev.get(rid) == "critical":
            crit[L] += 1
            pares[(rid, val)] += 1
    total = sum(cuenta.values())
    kept = sum(cuenta[k] for k in KEEP)
    ct = sum(crit.values())
    ck = sum(crit[k] for k in KEEP)
    res = {
        "db": db,
        "facts": total,
        "etiquetas": dict(cuenta),
        "criticos": dict(crit),
        "drop_pct": round(100 * (1 - kept / total), 2) if total else 0.0,
        "critical_recall": round(ck / ct, 4) if ct else None,
        "top_unknown": por_regla["unknown"].most_common(10),
    }
    if escribir:
        c = sqlite3.connect(db)
        cols = {r[1] for r in c.execute("pragma table_info(facts)")}
        if "context" not in cols:
            c.execute("alter table facts add column context text")
        c.executemany(
            "update facts set context=? where id=?",
            [(etiqueta((val or ""), (ctx or ""), url.get(sha, "")), _id)
             for _id, rid, val, ctx, sha in rows],
        )
        c.commit()
        c.close()
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description="M1 - clasificador de contexto sobre ctx")
    ap.add_argument("dbs", nargs="+")
    ap.add_argument("--write", action="store_true", help="anade facts.context y lo rellena")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--detalle", action="store_true", help="tabla completa de etiquetas")
    a = ap.parse_args(argv)
    salida = []
    for db in a.dbs:
        r = etiqueta_db(db, a.write)
        salida.append(r)
        print(f"== {db}  facts={r['facts']}")
        for L in LABELS + ("noloc",):
            if r["etiquetas"].get(L):
                print(f"  {L:16} {r['etiquetas'][L]:8}  crit {r['criticos'].get(L, 0)}")
        print(f"  drop {r['drop_pct']}%  critical_recall {r['critical_recall']}")
        if a.detalle:
            print("  top unknown:", r["top_unknown"])
    if a.json_out:
        with open(a.json_out, "w", encoding="utf-8") as fh:
            json.dump(salida, fh, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
