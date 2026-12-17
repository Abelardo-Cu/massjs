#!/usr/bin/env python3
"""Tests de M26 postscan: derivacion, sondas simuladas y run (sin red)."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import postscan as P  # noqa: E402
from scanner import estado as E  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO", name)


def main():
    # ---------- planes ----------
    rows = [
        {"dominio": "x.mx", "cab": {"https://x.mx/": {"X-Pingback": "https://x.mx/xmlrpc.php"}}},
        {"dominio": "y.mx", "cab": {"https://y.mx/": {"x-pingback": "https://y.mx/xmlrpc.php"}}},
    ]
    t = P.plan_xmlrpc(rows)
    chk(len(t) == 2 and t[0][1] == "xmlrpc" and t[0][2] == "https://x.mx/xmlrpc.php", "plan_xmlrpc")
    t = P.plan_xmlrpc(rows, solo={"y.mx"})
    chk(len(t) == 1 and t[0][0] == "y.mx", "plan_xmlrpc solo")
    # dedupe
    rows2 = rows + [{"dominio": "x.mx", "cab": {"https://x.mx/a": {"x-pingback": "https://x.mx/xmlrpc.php"}}}]
    chk(len(P.plan_xmlrpc(rows2)) == 2, "plan_xmlrpc dedupe")
    chk(P.plan_xmlrpc(None) == [], "plan_xmlrpc None")

    d = Path(tempfile.mkdtemp())
    edb = d / "estado.db"
    E.Estado(edb)
    c = sqlite3.connect(edb)
    for u in ("https://a.mx/admin", "https://a.mx/login", "https://a.mx/page",
              "https://cdn.otro.mx/admin", "https://a.mx/wp-admin.php"):
        c.execute("insert into domain_link(domain,url,first_seen,last_seen) values('a.mx',?,0,0)", (u,))
    c.execute("insert into domain_blob(domain,sha,url,first_seen,last_seen) values('a.mx','s1','https://a.mx/admin',0,0)")
    c.commit()
    c.close()
    tp = P.plan_panel(edb)
    urls = [x[2] for x in tp]
    chk("https://a.mx/login" in urls and "https://a.mx/admin" not in urls, "plan_panel visitado excluido")
    chk("https://cdn.otro.mx/admin" not in urls, "plan_panel otro dominio excluido")
    chk("https://a.mx/wp-admin.php" in urls, "plan_panel wp-admin")
    chk("https://a.mx/page" not in urls, "plan_panel no-panel")
    chk(P.plan_panel(None) == [] and P.plan_panel(d / "no.db") == [], "plan_panel sin db")
    chk(P.mismo_sitio("https://www.a.com.mx/x", "a.com.mx"), "mismo_sitio sub")
    chk(not P.mismo_sitio("https://a.com/x", "a.com.mx"), "mismo_sitio distinto")
    chk(P._sitio("www.x.gob.mx") == "x.gob.mx", "_sitio gob.mx")
    chk(P._sitio("cdn.x.com.mx") == "x.com.mx", "_sitio com.mx")

    # ---------- sondas simuladas ----------
    orig_pide, orig_get = P.pide, P._get
    try:
        xml = (b"<methodResponse><params><param><value><array><data>"
               b"<value><string>system.listMethods</string></value>"
               b"<value><string>system.multicall</string></value>"
               b"<value><string>pingback.ping</string></value>"
               b"<value><string>demo.sayHello</string></value>"
               b"</data></array></value></param></params></methodResponse>")
        P.pide = lambda url, method="GET", body=None, headers=None, tc=3.0, tr=8.0: (200, {}, xml)
        h, recs = P._p_xmlrpc("https://x.mx/xmlrpc.php", {}, 3, 8)
        chk(h is not None and h["kind"] == "xmlrpc_abierto" and "4 metodos" in h["ev"], "xmlrpc abierto")
        chk("system.multicall" in h["ev"] and "pingback.ping" in h["ev"], "xmlrpc flags")
        P.pide = lambda url, method="GET", body=None, headers=None, tc=3.0, tr=8.0: (
            200, {}, b"<methodResponse><fault><value><struct></struct></value></fault></methodResponse>")
        h, _ = P._p_xmlrpc("u", {}, 3, 8)
        chk(h is None, "xmlrpc fault")
        P.pide = lambda url, method="GET", body=None, headers=None, tc=3.0, tr=8.0: (403, {}, b"")
        h, recs = P._p_xmlrpc("u", {}, 3, 8)
        chk(h is None and recs and recs[0]["st"] == 403, "xmlrpc 403")
        P.pide = lambda url, method="GET", body=None, headers=None, tc=3.0, tr=8.0: None
        h, recs = P._p_xmlrpc("u", {}, 3, 8)
        chk(h is None and recs == [], "xmlrpc sin red")

        for m in list(P.SONDA):
            pass
        # panel normal
        html_panel = b"<html><head><title>Iniciar sesi&oacute;n</title></head><body><input type='password' name='p'></body></html>"
        html_base = b"not found"
        P._get = lambda u, tc=3.0, tr=8.0, saltos=2: (200, {}, html_base, u) if "__nx_" in u else (200, {}, html_panel, u)
        h, recs = P._p_panel("https://a.mx/login", {"dominio": "a.mx"}, 3, 8)
        chk(h is not None and h["kind"] == "panel_login" and "pwd=1" in h["ev"], "panel login pwd")
        # soft-404: mismo tamano que baseline
        P._get = lambda u, tc=3.0, tr=8.0, saltos=2: (200, {}, html_panel, u)
        h, _ = P._p_panel("https://a.mx/login", {"dominio": "a.mx"}, 3, 8)
        chk(h is None, "panel soft-404")
        # redireccion fuera de sitio
        P._get = lambda u, tc=3.0, tr=8.0, saltos=2: (200, {}, html_panel, "https://otro.com/login")
        h, _ = P._p_panel("https://a.mx/login", {"dominio": "a.mx"}, 3, 8)
        chk(h is None, "panel redireccion ajena")
        # 200 sin pwd ni titulo login
        P._get = lambda u, tc=3.0, tr=8.0, saltos=2: (200, {}, b"<html><title>Inicio</title><body>hola mundo</body></html>", u)
        h, _ = P._p_panel("https://a.mx/login", {"dominio": "a.mx"}, 3, 8)
        chk(h is None, "panel no login")
        P._get = lambda u, tc=3.0, tr=8.0, saltos=2: (302, {}, b"", u)
        h, _ = P._p_panel("https://a.mx/login", {"dominio": "a.mx"}, 3, 8)
        chk(h is None, "panel 302")
    finally:
        P.pide, P._get = orig_pide, orig_get

    # ---------- run ----------
    out = d / "post.jsonl"
    orig_sonda = dict(P.SONDA)
    P.SONDA["xmlrpc"] = lambda u, ctx, tc, tr: (
        {"kind": "xmlrpc_abierto", "ev": "4 metodos", "url": u,
         "reqs": [{"m": "POST", "u": u, "st": 200, "n": 100}]},
        [{"m": "POST", "u": u, "st": 200, "n": 100}])
    P.SONDA["panel"] = lambda u, ctx, tc, tr: (None, [{"m": "GET", "u": u, "st": 403, "n": 0}])
    try:
        r = P.run(rows=rows, estado=edb, out=str(out), workers=2)
        r2 = P.run(rows=rows, estado=None, workers=1)
    finally:
        P.SONDA = orig_sonda
    chk(r["checks"] == 4, "run checks %r" % r)
    chk(r["requests"] == 2 + 2, "run requests")
    chk(r["findings"] == 2 and r["by_hit"].get("xmlrpc_abierto") == 2, "run findings")
    cs = {} if not out.exists() else [json.loads(x) for x in out.read_text(encoding="utf-8").splitlines() if x.strip()]
    chk(len(cs) == 2 and cs[0]["dominio"] == "x.mx" and cs[0]["pre"] == "xmlrpc", "run jsonl")
    chk(r2["checks"] == 2 and r2["findings"] == 2, "run sin estado")
    chk("\n" not in P._titulo(b"<title>a\n b</title>"), "_titulo colapsa")

    print(f"M26 postscan: {ok}/{tot} ok")
    return 0 if ok == tot else 1


if __name__ == "__main__":
    raise SystemExit(main())
