#!/usr/bin/env python3
"""Tests de items_de_facts (M14): extraccion de candidatos criticos (sin red)."""
from __future__ import annotations

import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import verify_dispatch as V  # noqa: E402

ok = 0
tot = 0


def chk(c, n):
    global ok, tot
    tot += 1
    if c:
        ok += 1
    else:
        print("FALLO", n)


def main():
    d = Path(tempfile.mkdtemp())
    db = d / "facts.db"
    c = sqlite3.connect(db)
    c.execute("create table facts(blob_hash text, rule_id text, value text, ctx text)")
    c.execute("create table rule_log(rule_id text, source text, sev text, descr text)")
    c.execute("create table blobs(sha text, dominio text, url text)")
    c.executemany("insert into rule_log values(?,?,?,?)", [
        ("r-crit", "s", "critical", ""),
        ("r-high", "s", "high", ""),
        ("r-low", "s", "low", ""),
    ])
    c.execute("insert into blobs values('a','x.mx','https://x.mx/a.js')")
    c.execute("insert into blobs values('b','x.mx','https://x.mx/b.js')")
    c.execute("insert into blobs values('c','y.mx','https://y.mx/c.js')")
    c.executemany("insert into facts(blob_hash, rule_id, value, ctx) values(?,?,?,'')", [
        ("a", "r-crit", "VAL1"),
        ("a", "r-crit", "VAL1"),      # duplicado en misma base
        ("b", "r-crit", "VAL2"),
        ("c", "r-crit", "VAL3"),      # otro dominio
        ("a", "r-high", "VAL4"),
        ("a", "r-low", "VAL5"),
        ("a", "r-crit", "  "),        # vacio
    ])
    c.commit()
    c.close()

    it = V.items_de_facts([db])
    chk(len(it) == 3, "items 3 unicos %r" % it)
    k = {(i["regla"], i["valor"]) for i in it}
    chk(("r-crit", "VAL1") in k and ("r-crit", "VAL2") in k and ("r-crit", "VAL3") in k, "valores")
    chk(all(i["regla"] == "r-crit" for i in it), "solo critical")
    e = {i["valor"]: i["extra"] for i in it}
    chk(e["VAL1"]["dominio"] == "x.mx" and e["VAL1"]["url"] == "https://x.mx/a.js", "extra dom/url")
    it2 = V.items_de_facts([db], dominios={"y.mx"})
    chk(len(it2) == 1 and it2[0]["valor"] == "VAL3", "filtro dominios")
    it3 = V.items_de_facts([db], sevs=("critical", "high"))
    chk(len(it3) == 4, "sevs multiple")
    chk(V.items_de_facts([d / "noexiste.db"]) == [], "db inexistente")
    # db sin blobs ni rule_log no revienta
    db2 = d / "b.db"
    c = sqlite3.connect(db2)
    c.execute("create table facts(blob_hash text, rule_id text, value text)")
    c.commit()
    c.close()
    chk(V.items_de_facts([db2]) == [], "sin rule_log")
    print(f"test_verify_items: {ok}/{tot} ok")
    return 0 if ok == tot else 1


if __name__ == "__main__":
    raise SystemExit(main())
