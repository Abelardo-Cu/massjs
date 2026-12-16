#!/usr/bin/env python3
"""M17 proveniencia/comunidades/supresión: banco sintético offline."""
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner import provenance as P  # noqa: E402

K = 0


def ok(cond, msg):
    global K
    if not cond:
        raise SystemExit("FALLO " + msg)
    K += 1


def crea(ruta, blobs, facts, reglas):
    c = sqlite3.connect(ruta)
    c.executescript("""
    CREATE TABLE blobs(sha TEXT, dominio TEXT, url TEXT);
    CREATE TABLE facts(blob_hash TEXT, rule_id TEXT, value TEXT);
    CREATE TABLE rule_log(rule_id TEXT, sev TEXT);
    """)
    c.executemany("INSERT INTO blobs VALUES (?,?,?)", blobs)
    c.executemany("INSERT INTO facts VALUES (?,?,?)", facts)
    c.executemany("INSERT INTO rule_log VALUES (?,?)", reglas)
    c.commit()
    c.close()


def main():
    ok(P.es_first_party("a.mx", "https://a.mx/x.js"), "host igual")
    ok(P.es_first_party("a.mx", "https://www.a.mx/x.js"), "subdominio")
    ok(not P.es_first_party("a.mx", "https://cdn.example.net/lib.js"), "cdn no fp")
    ok(not P.es_first_party("a.mx", ""), "url vacía")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        d1, d2 = td / "b1.db", td / "b2.db"
        crea(d1, [
            ("sh_s", "a.mx", "https://cdn.example.net/lib.js"),
            ("sh_s", "b.mx", "https://cdn.example.net/lib.js"),
            ("sh_a", "a.mx", "https://a.mx/"),
        ], [
            ("sh_s", "x-critical", "v1"),
            ("sh_a", "x-critical", "v2"),
            ("sh_s", "x-low", "v3"),
            ("sh_a", "x-low", "v4"),
        ], [("x-critical", "critical"), ("x-low", "low")])
        crea(d2, [
            ("sh1", "e.mx", "https://e.mx/a.js"),
            ("sh2", "e.mx", "https://e.mx/b.js"),
            ("sh1", "f.mx", "https://f.mx/a.js"),
            ("sh2", "f.mx", "https://f.mx/b.js"),
        ], [("sh1", "x-low", "v5")], [("x-low", "low")])

        R = P.agrega([str(d1), str(d2)], df_umbral=2, jacc=0.6)
        m = R["metricas"]
        ok(m["dominios"] == 3, "dominios con sha first-party (a, e, f)")
        ok(m["sha"] == 4, "shas")
        ok(m["shas_compartidos"] == 3, "shared = sh_s, sh1, sh2")
        ok(m["facts_total"] == 5, "facts total")
        ok(m["facts_shared_library"] == 2, "facts suprimidos = v1 y v3 de sh_s no-fp")
        ok(m["critical_total"] == 2, "crit total")
        ok(m["critical_shared_library"] == 1, "crit en shared_library")
        ok(m["critical_first_party"] == 1, "crit first-party conservado")
        ok(m["comunidades"] == 1, "comunidad e/f")
        ok(m["dominios_en_comunidad_ge2"] == 2, "2 dominios en comunidad")
        ok(abs(m["frac_dominios_en_comunidad"] - 0.6667) < 1e-4, "frac 2/3")
        ok(m["apps_white_label"] == 1 and m["dominios_white_label"] == 2, "white-label e/f")

        out = td / "idx.db"
        P.escribe(str(out), R)
        c = sqlite3.connect(out)
        n = c.execute("SELECT COUNT(*) FROM community_member").fetchone()[0]
        ok(n == 2, "community_member")
        prov = dict(c.execute("SELECT (sha||'|'||dominio), provenance FROM blob_origin"))
        ok(prov["sh_s|a.mx"] == "shared_library", "provenance shared_library")
        ok(prov["sh1|e.mx"] == "first_party", "provenance first_party")
        c.close()

        # df umbral alto ⇒ nada suprimido
        R2 = P.agrega([str(d1), str(d2)], df_umbral=25, jacc=0.6)
        ok(R2["metricas"]["facts_shared_library"] == 0, "umbral 25 no suprime")
        ok(R2["metricas"]["shas_compartidos"] == 0, "umbral 25 sin shared")

    print(f"M17 provenance: {K}/{K} ok")


if __name__ == "__main__":
    main()
