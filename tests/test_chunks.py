#!/usr/bin/env python3
"""Tests de M11 · chunks."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import chunks as C  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO:", name)


base = "https://t.mx/app.js"
html_next = '''<html><head>
<script src="/_next/static/chunks/main-abc123.js"></script>
<link rel="preload" href="/_next/static/chunks/framework-xyz.js">
</head><body><script id="__NEXT_DATA__" type="application/json">{"buildId":"BID123","page":"/x"}</script>
<script>__webpack_require__.e(12).then(function(){return __webpack_require__(5)})</script>
</body></html>'''
r = C.analiza(html_next, "https://t.mx/", 8)
chk(r["bundler"] == "next", "bundler next")
chk(any("main-abc123.js" in c for c in r["chunks"]), "chunk next main")
chk(any("framework-xyz.js" in x for x in r["chunks"]), "chunk link next")
chk(r["build_id"] == "BID123", "build id")

js_wp = '''
var s=document.createElement("script");
s.src="https://cdn.otro.com/x.js";  // otro host: fuera
__webpack_require__.u = function(e){ return "static/chunks/chunk-" + e + ".js"; };
var a=["static/chunks/1-aaaa.js","/dist/js/app.js","https://t.mx/static/chunks/2-bbbb.js"];
//# sourceMappingURL=app.js.map
//# sourceMappingURL=https://otro.com/app.js.map
'''
r = C.analiza(js_wp, base, 8)
chk(r["bundler"] == "webpack", "bundler webpack js")
chk(any("1-aaaa.js" in c for c in r["chunks"]), "chunk webpack statico")
chk(any("dist/js/app.js" in c for c in r["chunks"]), "chunk dist app")
chk(any("2-bbbb.js" in c for c in r["chunks"]), "chunk absoluto same host")
chk(not any("otro.com" in c for c in r["chunks"]), "excluye otro host")
chk(r["sourcemaps"] == ["https://t.mx/app.js.map"], "sourcemap relativo same host")

vite = 'import("./assets/Page-AB12CD34.js"); const x = new URL("/assets/y-ZZ99.js", import.meta.url); __vitePreload(() => import("./assets/z-12ab34.js"));'
r = C.analiza(vite, "https://t.mx/assets/index-aa11.js")
chk(r["bundler"] == "vite", "bundler vite")
chk(any("Page-AB12CD34.js" in c for c in r["chunks"]), "vite import")
chk(any("z-12ab34.js" in c for c in r["chunks"]), "vite preload")

r = C.analiza("<script src=\"http://t.mx/a.js\"></script>", "https://t.mx/")
chk(len(r["chunks"]) == 1 and r["chunks"][0] == "http://t.mx/a.js", "script http")

# tope max_chunks
many = "<script src=\"/" + "\"></script><script src=\"/".join(f"c{i}.js" for i in range(30)) + '"></script>'
r = C.analiza(many, "https://t.mx/", 5)
chk(len(r["chunks"]) == 5, "tope max_chunks")

# data: sourcemap se ignora
r = C.analiza("//# sourceMappingURL=data:application/json;base64,AAAA", "https://t.mx/a.js")
chk(r["sourcemaps"] == [], "sourcemap data ignorado")

# next data
html = '<script src="/_next/static/BID/_buildManifest.js"></script><script>fetch("/_next/data/BID/x.json")</script>'
r = C.analiza(html, "https://t.mx/")
chk(r["build_id"] == "BID", "buildId por manifest")
chk(any("/_next/data/BID/x.json" in d for d in r["data"]), "data next")

# duplicados
r = C.analiza('"a.js"; "a.js"; "a.js"', "https://t.mx/x.js")
chk(len(r["chunks"]) == 1, "dedupe chunks")

print(f"test_chunks: {ok}/{tot} ok")
raise SystemExit(0 if ok == tot else 1)
