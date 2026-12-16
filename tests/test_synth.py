#!/usr/bin/env python3
"""Pruebas de scanner/synth.py (M10). Uso: python tests/test_synth.py"""
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scanner"))
import synth as SYN  # noqa: E402

OK = 0
FAIL = 0


def chk(cond, msg):
    global OK, FAIL
    if cond:
        OK += 1
    else:
        FAIL += 1
        print("FALLO:", msg)


def ana(js, url="https://site.com/app.js", dom="site.com"):
    if isinstance(js, str):
        js = js.encode("utf-8")
    return SYN.analiza_js(js.decode("utf-8", "replace"), "a" * 64, url, dom, 123)["endpoints"]


def uno(js, url="https://site.com/app.js", dom="site.com"):
    eps = ana(js, url, dom)
    return eps[0] if eps else None


# 1) fetch literal
e = uno("fetch('/api/v2/users')")
chk(e is not None and e["path"] == "/api/v2/users", "fetch literal")
chk(e["method"] == "GET" and e["source_kind"] == "js_fetch", "fetch GET js_fetch")
chk(e["confidence"] == 0.95 and e["reconstructible"] == 1, "fetch literal conf 0.95 recon 1")
chk(e["host"] == "site.com" and e["path_norm"] == "/api/v2/users", "host/dominio + path_norm")

# 2) plantilla con placeholder
e = uno("fetch(`/api/users/${id}`)")
chk(e is not None and e["path"] == "/api/users/{id}", "template placeholder en path")
chk(e["path_norm"] == "/api/users/{n}", "path_norm {n}")
chk(e["confidence"] == 0.8, "un placeholder -> conf 0.8")
ps = e["params"]
chk(len(ps) == 1 and ps[0]["n"] == "id" and ps[0]["in"] == "path", "param path id")

# 3) query con literales + template
e = uno("fetch(`/api/users/${id}?page=${page}&size=20`)")
ps = {p["n"]: p for p in e["params"]}
chk(ps.get("id", {}).get("in") == "path", "id en path")
chk(ps.get("page", {}).get("in") == "query" and ps.get("page", {}).get("type") == "int",
    "page query int")
chk(ps.get("size", {}).get("type") == "int", "size query int")
chk(e["path"] == "/api/users/{id}", "path sin query")

# 4) constante plegada
e = uno("const BASE = '/api/v2';\nfetch(BASE + '/items');")
chk(e is not None and e["path"] == "/api/v2/items", "const BASE + literal")
chk(e["confidence"] == 0.95 and e["path_norm"] == "/api/v2/items", "plegado conf 0.95")

# 5) plantilla con constante absoluta
e = uno("const API = 'https://api.site.com';\nfetch(`${API}/v1/ping`);")
chk(e is not None and e["host"] == "api.site.com", "host de constante absoluta")
chk(e["path"] == "/v1/ping" and e["path_norm"] == "/v1/ping",
    "path absoluto plegado sin esquema ni host")

# 6) fetch con method y Bearer
e = uno("fetch('/api/items', {method: 'POST', headers: {Authorization: 'Bearer ' + t}})")
chk(e is not None and e["method"] == "POST", "fetch method POST")
chk(e["auth_hint"] == "Bearer", "auth_hint Bearer")

# 7) fetch con method DELETE
e = uno('fetch("/api/items/7", {method: "DELETE"})')
chk(e is not None and e["method"] == "DELETE", "fetch method DELETE")
chk(e["path_norm"] == "/api/items/{n}", "digitos -> {n}")

# 8) axios.get
e = uno("axios.get('/api/orders/42')")
chk(e is not None and e["source_kind"] == "js_axios" and e["method"] == "GET", "axios.get")
chk(e["path_norm"] == "/api/orders/{n}", "axios digitos normalizados")

# 9) axios.post
e = uno("axios.post('/api/orders', {a: 1})")
chk(e is not None and e["method"] == "POST" and e["source_kind"] == "js_axios", "axios.post")

# 10) axios({url, method})
e = uno("axios({ url: '/api/login', method: 'post' })")
chk(e is not None and e["method"] == "POST" and e["path"] == "/api/login", "axios objeto")

# 11) axios.create baseURL
e = uno("const c = axios.create({baseURL: 'https://api.example.com'});\naxios.get('/x');")
chk(e is not None and e["host"] == "api.example.com", "baseURL en host")
chk(e["reconstructible"] == 1 and e["path_norm"] == "/x", "baseURL reconstruible")

# 12) $.ajax con type
e = uno('$.ajax({url: "/ajax/data", type: "POST"})')
chk(e is not None and e["method"] == "POST" and e["source_kind"] == "js_jquery", "$.ajax type POST")

# 13) $.post
e = uno("$.post('/api/save', {x: 1})")
chk(e is not None and e["method"] == "POST" and e["source_kind"] == "js_jquery", "$.post")

# 14) xhr.open
e = uno("xhr.open('PUT', '/api/item/' + id)")
chk(e is not None and e["method"] == "PUT" and e["source_kind"] == "js_xhr", "xhr.open PUT")
chk(e["path"] == "/api/item/{id}" and e["confidence"] == 0.8, "xhr placeholder id")

# 15) WebSocket
e = uno("new WebSocket('wss://ws.site.com/socket')")
chk(e is not None and e["source_kind"] == "js_ws" and e["host"] == "ws.site.com", "WebSocket")

# 16) EventSource
e = uno("new EventSource('/events')")
chk(e is not None and e["source_kind"] == "js_sse" and e["path"] == "/events", "EventSource")

# 17) sendBeacon
e = uno("navigator.sendBeacon('/beacon', data)")
chk(e is not None and e["source_kind"] == "js_beacon" and e["method"] == "POST", "sendBeacon")

# 18) gql
e = uno("gql`query GetUser($id: ID!) { user(id: $id) { id } }`")
chk(e is not None and e["graphql_op"] == "GetUser" and e["method"] == "POST", "gql operation")
chk(e["source_kind"] == "js_gql" and e["path"] == "/graphql", "gql /graphql")

# 19) identificador sin constante -> placeholder, no reconstruible
e = uno("fetch(API_URL + '/v1/search')")
chk(e is not None and e["reconstructible"] == 0, "identificador sin const -> recon 0")
chk(e["confidence"] == 0.5 and e["path"] == "{API_URL}/v1/search", "conf 0.5 y placeholder")

# 20) uuid literal
e = uno("fetch('/api/item/123e4567-e89b-12d3-a456-426614174000')")
chk(e is not None and e["path_norm"] == "/api/item/{uuid}", "uuid -> {uuid}")

# 21) Number(...) -> int
e = uno("fetch(`/api/users/${Number(uid)}/orders`)")
ps = e["params"] if e else []
chk(e is not None and any(p["n"] == "uid" and p["type"] == "int" for p in ps), "Number() int")

# 22) sin disparadores -> nada
r = SYN.analiza_js("var x = 1; console.log(x);", "a" * 64, "https://site.com/a.js", "site.com", 123)
chk(r["calls"] == 0 and not r["endpoints"], "sin llamadas -> 0")

# 23) expresion opaca (ternario) -> se descarta sin romper
eps = ana("fetch(cond ? '/a' : '/b')")
chk(isinstance(eps, list), "ternario no revienta")

# 24) sin dominio (pack sin manifest) -> recon 0
e = uno("fetch('/api/x')", "https://x/", "")
chk(e is not None and e["reconstructible"] == 0 and e["host"] == "", "sin dominio -> recon 0")

# 25) dedupe por id en dos blobs
sha = "b" * 64
r1 = SYN.analiza_js("fetch('/api/v1/list')", "a" * 64, "https://site.com/a.js", "site.com", 1)
r2 = SYN.analiza_js("fetch(`/api/v1/list`)", sha, "https://site.com/b.js", "site.com", 2)
chk(r1["endpoints"][0]["id"] == r2["endpoints"][0]["id"], "mismo id entre blobs")

# 26) integration: corre() sobre un pack sintetico con manifest
with tempfile.TemporaryDirectory() as td:
    tdp = Path(td)
    sh = "c" * 64
    cuerpo = b"const B='/api';function f(){return fetch(B+'/v1/items?q='+x)}"
    pack = tdp / "p.bin"
    pack.write_bytes(b"\n<<<SHA:" + sh.encode() + b">>>\n" + cuerpo + b"\n<<<END>>>\n")
    man = tdp / "man.tsv"
    man.write_text(f"{sh}\t{len(cuerpo)}\thttps://site2.com/static/app.js\n", encoding="utf-8")
    res = SYN.corre([str(pack)], man=SYN.S.carga_manifiesto(man),
                    db=str(tdp / "out.db"), json_out=str(tdp / "out.json"))
    chk(res["endpoints"] == 1, "corre(): 1 endpoint")
    chk(res["domains_con_endpoints"] == 1 and res["pct_dom_endpoints"] == 100.0, "dominio con params")
    import sqlite3
    c = sqlite3.connect(str(tdp / "out.db"))
    fila = c.execute("select domain, method, path_norm, params_json, reconstructible from endpoints").fetchone()
    c.close()
    chk(fila is not None and fila[0] == "site2.com" and fila[1] == "GET", "fila en sqlite")
    chk(fila[2] == "/api/v1/items" and fila[4] == 1, "path_norm y recon")

# 27) URL absoluta: path sin esquema/host y el puerto no se normaliza a {n}
e = uno('fetch("https://api.site.com:8443/v1/users/42?x=1")')
chk(e is not None and e["path"] == "/v1/users/42", "path absoluto limpio")
chk(e["path_norm"] == "/v1/users/{n}", "path_norm de URL absoluta")
chk(e["host"] == "api.site.com" and e["base_url"] == "https://api.site.com:8443",
    "host y base_url con puerto")

print(f"OK {OK} FALLOS {FAIL}")
sys.exit(1 if FAIL else 0)
