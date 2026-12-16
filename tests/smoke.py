#!/usr/bin/env python3
"""Smoke test de MassJS, sin red: pack sintetico -> uatools scan -> facts + rule_log.

Comprueba que la copia del repo es autosuficiente: encuentra cc/ccscan.py, el binario
uatools, el ruleset de rules/packs y produce un fact critical con su severidad.

El directorio de trabajo va DENTRO del repo (tests/_work): en el %TEMP% del sistema este
uatools devuelve `sin base de hechos` (Connection::open falla solo para rutas bajo %TEMP%;
medido con _debug3/_debug4). El repo trabaja siempre bajo su propio arbol.
"""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "cc"))
import ccscan as C  # noqa: E402

# AIza + 35 chars de [\w-] : la muestra que pide gl-gcp-api-key
FAKE = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
WORK = HERE / "tests" / "_work"


def _run(body: bytes, sha: str) -> int:
    td = WORK
    td.mkdir(parents=True, exist_ok=True)
    pack = td / "p.pack"
    pack.write_bytes(b"\n<<<SHA:" + sha.encode() + b">>>\n" + body + b"\n<<<END>>>\n")
    facts = td / "facts"
    facts.mkdir()
    base = td / "base"
    base.mkdir()
    rules = HERE / "rules" / "packs"
    assert C.UA_BIN.exists(), f"falta el binario {C.UA_BIN}"
    r = subprocess.run(
        [str(C.UA_BIN), "scan", "smoke", str(pack), str(facts), str(base), str(rules)],
        capture_output=True, text=True, timeout=300)
    sys.stdout.write(r.stdout[-1500:])
    sys.stderr.write(r.stderr[-1500:])
    db = facts / "smoke.db"
    if not db.exists():
        print("FALLO: uatools no creo la base de facts")
        return 1
    c = sqlite3.connect(db)
    rows = c.execute(
        "select rule_id, value, lower((select sev from rule_log r where r.rule_id=f.rule_id)) "
        "from facts f where f.rule_id='gl-gcp-api-key'").fetchall()
    n = c.execute("select count(*) from rule_log").fetchone()[0]
    c.close()
    print(f"facts gl-gcp-api-key: {rows}")
    assert n > 1000, f"rule_log con {n} reglas: el ruleset no se cargo"
    assert rows and rows[0][1] == FAKE and rows[0][2] == "critical", rows
    print(f"OK: {len(rows)} fact(s) critical, rule_log {n} reglas")
    return 0


def main() -> int:
    assert len(FAKE) == 39, len(FAKE)
    body = ('<script>const apiKey = "' + FAKE + '";</script>\n').encode()
    sha = hashlib.sha256(body).hexdigest()
    shutil.rmtree(WORK, ignore_errors=True)
    try:
        return _run(body, sha)
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
