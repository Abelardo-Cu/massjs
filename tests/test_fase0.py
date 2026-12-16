#!/usr/bin/env python3
"""Fase 0: sellado de marcas de tiempo y versiones en facts/blobs, y que el
resumen no recorte la lista de criticos a 40.

Sin red: base SQLite sintetica + una fila de resumen.
"""
from __future__ import annotations

import sqlite3
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "cc"))
import massjs as M  # noqa: E402


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="fase0_"))
    db = td / "x.db"
    c = sqlite3.connect(db)
    c.execute("create table facts(id integer primary key, rule_id text, blob_hash text, value text)")
    c.execute("create table blobs(sha text primary key, dominio text, url text)")
    c.executemany("insert into facts(rule_id, blob_hash, value) values(?,?,?)",
                  [("r1", "a", "v1"), ("r2", "b", "v2")])
    c.execute("insert into blobs values('a','d1','u1')")
    c.commit()
    c.close()

    assert len(M.version_reglas()) == 12
    M.sella_tiempos(db, ts=111)
    c = sqlite3.connect(db)
    f = c.execute("select first_seen, last_seen, ruleset_version, analysis_version from facts").fetchall()
    b = c.execute("select first_seen, last_seen, ruleset_version, analysis_version from blobs").fetchall()
    c.close()
    assert all(x[:2] == (111, 111) and x[2] == M.version_reglas() for x in f + b), (f, b)
    # idempotente: no pisa marcas ya puestas
    M.sella_tiempos(db, ts=222)
    c = sqlite3.connect(db)
    f2 = c.execute("select first_seen from facts").fetchall()
    c.close()
    assert [x[0] for x in f2] == [111, 111], f2

    # el resumen de lote no recorta criticos: 60 criticos => 60
    db2 = td / "y.db"
    c = sqlite3.connect(db2)
    c.execute("create table facts(id integer primary key, rule_id text, blob_hash text, value text)")
    c.execute("create table rule_log(rule_id text, sev text)")
    c.execute("insert into rule_log values('r1','critical')")
    c.executemany("insert into facts(rule_id, blob_hash, value) values('r1','a',?)",
                  [(f"v{i}",) for i in range(60)])
    c.commit()
    c.close()
    sha_de = {"a": ["d1\tu1"]}
    por = M.reporta_lote(db2, sha_de, ["d1"])
    assert len(por["d1"]["criticos"]) == 60, len(por["d1"]["criticos"])
    # cab_slim: solo cabeceras relevantes
    c = M.cab_slim({"Server": "nginx", "X-Foo": "bar", "Set-Cookie": "a=1", "Content-Type": "text/html"})
    assert c == {"server": "nginx", "x-foo": "bar", "content-type": "text/html"}, c
    print("OK fase0: marcas, version, idempotencia, sin tope de 40 y cabeceras")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
