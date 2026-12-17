#!/usr/bin/env python3
"""M11 · Chunk graph y sourceMappingURL: qué bundles referencia un JS/HTML
sin ejecutarlo, y qué .map lo acompañan.

Cubre webpack (__webpack_require__.e/.u, static/chunks), Next.js
(_next/static/chunks, buildId, _next/data/<buildId>/<ruta>.json), Vite
(import("./x-AB12.js"), __vitePreload), Angular (loadChildren) y Nuxt.
Solo URLs literales same-host; tope --chunks por documento.

    python scanner/chunks.py --file bundle.js --url https://t.mx/app.js
    python scanner/chunks.py --file bundle.js --url https://t.mx/app.js --json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent.parent

RX_SM = re.compile(r"(?is)//[#@]\s*sourceMappingURL=([^\s'\"*<>]+)")
RX_LIT = re.compile(r"""(?is)["'`]([^"'`\s<>]{1,400}\.js)(?:[?#][^"'`\s]*)?["'`]""")
RX_NEXT_CHUNK = re.compile(r"(?is)[\"'`]([^\"'`\s<>]*(?:_next/static/chunks/|/_next/static/chunks/)[^\"'`\s<>]+\.js)[\"'`]")
RX_NEXT_DATA = re.compile(r"""(?is)["'`](/?(?:_next/data/)?[^"'`\s<>]*_next/data/([A-Za-z0-9_\-.]+)/[^"'`\s<>]+\.json)["'`]""")
RX_BUILDID = re.compile(r"""(?is)"buildId"\s*:\s*"([^"]+)"|/_next/static/([A-Za-z0-9_\-]+)/_buildManifest\.js""")
RX_WEBPACK_STATIC = re.compile(r"""(?is)["'`]([^"'`\s<>]*(?:static|dist|assets)/(?:js|chunks)/[^"'`\s<>]+\.js)["'`]""")
RX_VITE_IMPORT = re.compile(r"""(?is)(?:import|__vitePreload)\s*\(\s*["'`]([^"'`\s<>]++)["'`]""")
RX_LINK_JS = re.compile(r"""(?is)<script[^>]+src\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']""")
RX_LINK_DATA = re.compile(r"""(?is)<link[^>]+href\s*=\s*["']([^"']+\.json)["']""")


def _mismo_host(a: str, b: str) -> bool:
    ha = urlsplit(a).netloc.lower().lstrip("www.")
    hb = urlsplit(b).netloc.lower().lstrip("www.")
    return ha == hb or ha.endswith("." + hb) or hb.endswith("." + ha)


def _limpia(u: str) -> str:
    s = urlsplit(u)
    return urlunsplit((s.scheme, s.netloc, s.path, "", ""))


def detecta_bundler(texto: str) -> str:
    t = texto[:400_000]
    if "_next/static" in t or "__NEXT_DATA__" in t:
        return "next"
    if "__webpack_require__" in t or "webpackChunk" in t or ".webpack.js" in t:
        return "webpack"
    if "__vitePreload" in t or "vite/modulepreload" in t or re.search(r"/assets/[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]{6,}\.js", t):
        return "vite"
    if "__NUXT__" in t or "_nuxt/" in t:
        return "nuxt"
    if "loadChildren" in t or "ngfactory" in t:
        return "angular"
    return "desconocido"


def analiza(texto: str, url: str, max_chunks: int = 8) -> dict:
    """Devuelve {bundler, build_id, chunks[], sourcemaps[], data[]}."""
    base = url
    bundler = detecta_bundler(texto)
    crudos: list[str] = []
    if "_next/static/chunks" in texto:
        crudos.extend(m.group(1) for m in RX_NEXT_CHUNK.finditer(texto))
    if "/js/" in texto or "/chunks/" in texto:
        crudos.extend(m.group(1) for m in RX_WEBPACK_STATIC.finditer(texto))
    if "import" in texto or "__vitePreload" in texto:
        crudos.extend(m.group(1) for m in RX_VITE_IMPORT.finditer(texto)
                      if m.group(1).endswith(".js"))
    if "<script" in texto:
        crudos.extend(m.group(1) for m in RX_LINK_JS.finditer(texto))
    if ".js" in texto:
        crudos.extend(m.group(1) for m in RX_LIT.finditer(texto))
    chunks, vistos = [], set()
    for c in crudos:
        c = c.strip().strip("()")
        if not c or c.startswith("data:") or c.startswith("http://") is False and "://" in c and not c.startswith("http"):
            continue
        if "://" in c and not c.startswith(("http://", "https://")):
            continue
        absu = urljoin(base, c)
        if not absu.startswith(("http://", "https://")):
            continue
        if not _mismo_host(absu, base):
            continue
        p = _limpia(absu)
        if p in vistos:
            continue
        vistos.add(p)
        if len(chunks) >= max_chunks:
            break
        chunks.append(p)

    sms, vistos_sm = [], set()
    for m in (RX_SM.finditer(texto) if "sourceMappingURL" in texto else ()):
        u = m.group(1).strip()
        if u.startswith("data:"):
            continue
        absu = urljoin(base, u)
        if not absu.startswith(("http://", "https://")) or not _mismo_host(absu, base):
            continue
        p = _limpia(absu)
        if p in vistos_sm:
            continue
        vistos_sm.add(p)
        sms.append(p)

    build_id = None
    mb = RX_BUILDID.search(texto) if ("buildId" in texto or "_buildManifest" in texto) else None
    if mb:
        build_id = mb.group(1) or mb.group(2)

    data, vd = [], set()
    for m in (RX_NEXT_DATA.finditer(texto) if "_next/data" in texto else ()):
        p = _limpia(urljoin(base, m.group(1)))
        if p not in vd:
            vd.add(p)
            data.append(p)
    for m in (RX_LINK_DATA.finditer(texto) if "<link" in texto else ()):
        p = _limpia(urljoin(base, m.group(1)))
        if p not in vd and _mismo_host(p, base):
            vd.add(p)
            data.append(p)
    return {"bundler": bundler, "build_id": build_id, "chunks": chunks, "sourcemaps": sms, "data": data}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M11 chunk graph / sourcemap")
    ap.add_argument("--file", required=True)
    ap.add_argument("--url", required=True)
    ap.add_argument("--chunks", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    texto = Path(a.file).read_bytes().decode("utf-8", "replace")
    r = analiza(texto, a.url, a.chunks)
    if a.json:
        print(json.dumps(r, ensure_ascii=False))
    else:
        print(f"bundler={r['bundler']} build_id={r['build_id']} chunks={len(r['chunks'])} maps={len(r['sourcemaps'])}")
        for u in r["chunks"]:
            print("  chunk", u)
        for u in r["sourcemaps"]:
            print("  map  ", u)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
