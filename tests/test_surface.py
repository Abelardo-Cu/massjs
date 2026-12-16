#!/usr/bin/env python3
"""Pruebas minimas de scanner/surface.py (M9). Uso: python tests/test_surface.py"""
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scanner"))
import surface as S  # noqa: E402

OK = 0
FAIL = 0


def chk(cond, msg):
    global OK, FAIL
    if cond:
        OK += 1
    else:
        FAIL += 1
        print("FALLO:", msg)


def ana(html_bytes, url="https://site.com/", dom="site.com"):
    return S.analiza_blob(html_bytes, "a" * 64, url, dom, 123)


# 1) GET con csrf hidden
h1 = (b'<html><body><form action="/buscar" method="get">'
      b'<input name="q" type="text" required>'
      b'<input type="hidden" name="_token" value="abc">'
      b'<input type="submit" value="Buscar"></form></body></html>')
r = ana(h1)
chk(len(r["forms"]) == 1, "form GET extraido")
f = r["forms"][0]
chk(f["method"] == "GET" and f["path"] == "/buscar", "GET /buscar")
chk(f["has_csrf"] == 1 and f["n_params"] == 2, "csrf + 2 params")
chk(f["confidence"] == 0.95 and f["reconstructible"] == 1, "confianza literal")
import json as _json
pj = _json.loads(f["params_json"])
chk({p["n"] for p in pj} == {"q", "_token"}, "nombres de params")
chk(all(p["in"] == "query" for p in pj), "params de GET en query")
chk(any(p["n"] == "q" and p.get("req") == 1 for p in pj), "required")
chk(len(r["endpoints"]) == 1 and len(r["endpoints"][0]["params"]) == 2, "endpoint con params")
chk(r["feats"].get("forms_con_params") == 1 and r["feats"].get("forms_csrf") == 1, "feats")

# 2) POST multipart con password y file
h2 = (b'<form action="https://site.com/login" method="POST" enctype="multipart/form-data">'
      b'<input name="user"><input name="pass" type="password">'
      b'<input type="file" name="foto"></form>')
r = ana(h2)
chk(len(r["forms"]) == 1, "form POST")
f = r["forms"][0]
chk(f["method"] == "POST" and f["enctype"] == "multipart/form-data", "POST multipart")
chk(f["has_password"] == 1, "password detectado")
pj = _json.loads(f["params_json"])
chk([p["n"] for p in pj] == ["user", "pass", "foto"], "params body")
chk(all(p["in"] == "body" for p in pj), "POST params en body")
chk(any(p["type"] == "password" for p in pj) and any(p["type"] == "file" for p in pj), "tipos")
chk(r["feats"].get("forms_post_sin_csrf") == 1, "POST sin csrf")

# 3) form sin action -> self (path de la pagina)
h3 = b'<form method="post"><input name="x"></form>'
r = ana(h3, "https://site.com/a/b")
f = r["forms"][0]
chk(f["path"] == "/a/b" and f["confidence"] == 0.9, "self form")

# 4) action javascript: se descarta
r = ana(b'<html><form action="javascript:void(0)"><input name="a"></form></html>')
chk(len(r["forms"]) == 0 and r["feats"].get("forms_descartados") == 1, "javascript: descartado")

# 5) form dentro de comentario HTML no cuenta
r = ana(b'<html><!-- <form action="/x"><input name="a"></form> --></html>')
chk(len(r["forms"]) == 0 and r["feats"].get("comments") == 1, "comentario HTML enmascarado")

# 6) form dentro de <script> no cuenta
r = ana(b"<html><script>var s='<form action=\"/x\"><input name=\"a\"></form>';</script></html>")
chk(len(r["forms"]) == 0 and r["feats"].get("scripts") == 1, "script enmascarado")

# 7) <a href> con query -> html_params
h7 = b'<html><a href="/list?page=2&q=hola#frag">ir</a><a href="/sinquery">x</a></html>'
r = ana(h7)
pares = {(p[1], p[2]) for p in r["params"]}
chk(pares == {("page", "2"), ("q", "hola")}, "html_params de <a>")
chk(r["feats"].get("links") == 2 and r["feats"].get("links_query") == 1, "links")

# 8) handler inline con flujo
r = ana(b'<html><button onclick="el.innerHTML = location.hash">x</button></html>')
chk(len(r["flows"]) == 1 and r["flows"][0]["flow_conf"] == 2, "handler flow conf 2")
chk(r["flows"][0]["source_kind"] == "location.hash", "handler source")
chk(r["flows"][0]["kind_hint"] == "html", "handler kind html")

# 9) handler literal -> conf 0
r = ana(b"<html><button onclick=\"this.innerHTML='hola'\">x</button></html>")
chk(len(r["flows"]) == 1 and r["flows"][0]["flow_conf"] == 0, "handler literal conf 0")

# 10) meta csrf
r = ana(b'<html><head><meta name="csrf-token" content="tok123"></head></html>')
chk(r["feats"].get("csrf_meta") == 1, "meta csrf")

# 11) scripts sin SRI
h11 = (b'<html><script src="https://cdn.x/a.js"></script>'
       b'<script src="https://cdn.x/b.js" integrity="sha384-abc"></script></html>')
r = ana(h11)
chk(r["feats"].get("scripts") == 2 and r["feats"].get("scripts_ext") == 2
    and r["feats"].get("scripts_ext_nosri") == 1, "SRI")

# 12) iframe cross-origin
r = ana(b'<html><iframe src="https://other.com/e"></iframe></html>')
chk(r["feats"].get("iframes") == 1 and r["feats"].get("iframes_cross") == 1, "iframe cross")

# 13) normalizacion de path
chk(S.normaliza_path("/api/user/123/profile") == "/api/user/{n}/profile", "path {n}")
chk(S.normaliza_path("/x/550e8400-e29b-41d4-a716-446655440000/y") == "/x/{uuid}/y", "path uuid")
chk(S.normaliza_path("/d/abcdef0123456789abc") == "/d/{hex}", "path {hex}")
chk(S.normaliza_path("") == "/", "path vacio")

# 14) csrf nombres
chk(S.es_csrf("__RequestVerificationToken") and S.es_csrf("_csrf"), "nombres csrf")
chk(not S.es_csrf("username"), "username no es csrf")

# 15) manifiesto + corre sobre directorio de datos
html15 = b'<html><form action="/enviar" method="post"><input name="email" type="email"></form></html>'
import hashlib
sha15 = hashlib.sha256(html15).hexdigest()
with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    (d / "blobs").mkdir()
    (d / "blobs" / sha15).write_bytes(html15)
    (d / "manifest.tsv").write_text(f"{sha15}\t{len(html15)}\thttps://otro.mx/form\n", encoding="utf-8")
    man = S.carga_manifiesto(d / "manifest.tsv")
    chk(man.get(sha15) == "https://otro.mx/form", "manifiesto tsv")
    db = d / "surface.db"
    res = S.corre([d], man=None, db=str(db))
    chk(res["blobs"] == 1 and res["html"] == 1 and res["domains_html"] == 1, "corre html")
    chk(res["forms"] == 1 and res["domains_endpoints_params"] == 1
        and res["pct_dom_endpoints_params"] == 100.0, "corre forms/endpoints")
    import sqlite3
    c = sqlite3.connect(str(db))
    n = c.execute("select count(*) from forms").fetchone()[0]
    ne = c.execute("select count(*) from endpoints").fetchone()[0]
    np = c.execute("select count(*) from posture").fetchone()[0]
    chk(n == 1 and ne == 1 and np >= 1, "tablas sqlite")
    chk(c.execute("select domain, action from forms").fetchone() == ("otro.mx", "https://otro.mx/enviar"),
        "accion resuelta con url de pagina")
    c.close()

# 16) action con plantilla -> conf 0.5 y reconstructible 0
r = ana(b'<html><form action="/api/{{id}}/x"><input name="a"></form></html>')
f = r["forms"][0]
chk(f["confidence"] == 0.5 and f["reconstructible"] == 0, "plantilla")

# 17) action a otro dominio
r = ana(b'<html><form action="https://pay.other.com/checkout"><input name="a"></form></html>')
f = r["forms"][0]
chk(f["host"] == "pay.other.com" and f["confidence"] == 0.9, "form cross-domain")

# 18) query en action se fusiona con params del form
r = ana(b'<form action="/search?tab=all" method="get"><input name="q"></form>', "https://site.com/")
pj = _json.loads(r["forms"][0]["params_json"])
chk({p["n"] for p in pj} == {"q", "tab"}, "query de action fusionada")

# 19) endpoint sin params no cuenta como endpoint_con_params
r = ana(b'<form action="/logout" method="post"></form>')
res19 = S.corre.__doc__ is not None
chk(len(r["endpoints"]) == 1 and r["endpoints"][0]["params"] == [], "form sin params")

print(f"OK {OK}  FALLO {FAIL}")
sys.exit(0 if FAIL == 0 else 1)
