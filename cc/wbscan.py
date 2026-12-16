#!/usr/bin/env python3
"""wbscan - escaneo de vulnerabilidades sobre el archivo de Internet (Wayback).

Por que existe: Common Crawl guarda solo la respuesta del documento, nunca los
subrecursos (0 `.js` en 9 512 URLs de actinver.com). El archivo de Internet si
los guarda, porque su crawler ejecuta la pagina y pide todo. Medido aqui: el
bundle `main.c2dfb12e678dda45bccd.js` de `identidad.declaranet.campeche.gob.mx`
se recupera con HTTP 200, 477 KB, y trae `SECRET_KEY` x4 y
`KLDSJLRASFIUERKJHIOD` x1 — el VULN-38 completo.

Cadena: CDX (indice) -> `/{timestamp}id_/{url}` (bytes originales, sin reescribir).

Uso:
    python cc/wbscan.py run  campeche.gob.mx juarez.gob.mx --max 120
    python cc/wbscan.py list campeche.gob.mx
    python cc/wbscan.py scan campeche-gob-mx

Tasa: el CDX aguanta ~1-3 consultas/s y devuelve 503 si se le aprieta; las
descargas van a 3 hilos con reintento exponencial. Un dominio de 120 URLs
tarda 40-90 s.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import ssl
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ccscan as C  # reutiliza escanea(), reporta(), BASE, RULES, UA_BIN

HERE = Path(__file__).resolve().parent
DATA = HERE / "data_wb"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
CDX = "https://web.archive.org/cdx/search/cdx"
ORIG = "https://web.archive.org/web"
_local = threading.local()

NO = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff",
      ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".zip", ".gz", ".css")


def _conn(host: str, timeout: float = 60.0) -> http.client.HTTPSConnection:
    c = getattr(_local, "c", None)
    if c is None or getattr(_local, "host", None) != host:
        c = http.client.HTTPSConnection(host, 443, timeout=timeout,
                                        context=ssl._create_unverified_context())
        _local.c, _local.host = c, host
    return c


def pide(url: str, intentos: int = 4) -> tuple[int, bytes, dict]:
    """GET con keep-alive por hilo y reintento exponencial (429/503)."""
    u = urllib.parse.urlsplit(url)
    for i in range(intentos):
        try:
            c = _conn(u.netloc)
            ruta = u.path + (("?" + u.query) if u.query else "")
            c.request("GET", ruta, headers={"User-Agent": UA,
                                            "Accept-Encoding": "identity",
                                            "Connection": "keep-alive"})
            r = c.getresponse()
            b = r.read()
            h = {k.lower(): v for k, v in r.getheaders()}
            if r.status in (429, 503, 502, 504) and i < intentos - 1:
                time.sleep(2 ** (i + 1))
                continue
            return r.status, b, h
        except Exception:
            _local.c = None
            if i == intentos - 1:
                raise
            time.sleep(1.5 ** (i + 1))
    return 0, b"", {}


def cdx(dominio: str, limite: int = 4000, filtro: str = "") -> list[dict]:
    """Registros del CDX. `domain` es caro y da 503; se cae a `prefix`.

    `filtro` acepta la sintaxis del archivo (`original:.*\\.js`). Con filtro se
    puede pedir solo JS: es la unica forma de llegar a los bundles cuando el
    dominio tiene miles de URLs y `limit` trunca antes de la letra `j`.
    """
    cola = f"&filter={urllib.parse.quote(filtro, safe='')}" if filtro else ""
    for modo, url in [("domain", dominio),
                      ("prefix", f"www.{dominio}/"),
                      ("prefix", f"{dominio}/")]:
        q = (f"{CDX}?url={urllib.parse.quote(url, safe='')}"
             f"&output=json&limit={limite}&collapse=urlkey&fl=timestamp,"
             f"original,mimetype,statuscode,length&matchType={modo}{cola}")
        try:
            st, b, _ = pide(q, intentos=3)
        except Exception:
            continue
        if st != 200 or not b.strip():
            continue
        rows = json.loads(b)
        if len(rows) <= 1:
            continue
        cab = rows[0]
        return [dict(zip(cab, r)) for r in rows[1:]]
    return []


def sirve(reg: dict) -> bool:
    try:
        return str(reg.get("statuscode")) == "200"
    except Exception:
        return False


def baja(dominio: str, regs: list[dict], workers: int = 3):
    """Fase B: bytes originales con `id_` (sin reescritura del archivo)."""
    t0 = time.time()
    slug = dominio.replace(".", "-")
    dirb = DATA / slug / "blobs"
    dirb.mkdir(parents=True, exist_ok=True)
    lock, vistos, items = threading.Lock(), set(), []

    def uno(reg):
        url = reg["original"]
        ts = reg["timestamp"]
        try:
            st, body, h = pide(f"{ORIG}/{ts}id_/{url}", intentos=3)
        except Exception:
            return None
        if st != 200 or not body or len(body) < 200:
            return None
        sha = hashlib.sha256(body).hexdigest()
        with lock:
            if sha in vistos:
                return None
            vistos.add(sha)
        (dirb / sha).write_bytes(body)
        return (sha, reg.get("timestamp", "")[:8], url, len(body))

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for x in ex.map(uno, regs):
            if x:
                items.append(x)
    seg = max(time.time() - t0, 1e-6)
    mb = sum(i[3] for i in items) / 1e6
    print(f"  {len(items)} blobs, {mb:.1f} MB, {seg:.1f}s "
          f"({len(items) / seg:.1f} urls/s)", flush=True)
    return items


def ordena(regs: list[dict]) -> list[dict]:
    """JS primero, luego sin extension, luego el resto; fuera imagenes y css."""
    def clave(r):
        u = (r.get("original") or "").split("?")[0].lower()
        if u.endswith(NO):
            return (9, u)
        if u.endswith(".js") or u.endswith(".mjs"):
            return (0, u)
        cola = u.rsplit("/", 1)[-1]
        if "." not in cola:
            return (1, u)
        if u.endswith((".json", ".txt", ".xml", ".html", ".php", ".aspx", ".asp")):
            return (2, u)
        return (3, u)

    vistos, out = set(), []
    for r in sorted(regs, key=clave):
        k = clave(r)[0]
        if k == 9:
            continue
        if r["original"] in vistos:
            continue
        vistos.add(r["original"])
        out.append(r)
    return out


def main():
    ap = argparse.ArgumentParser(description="escaneo sobre Wayback")
    ap.add_argument("cmd", choices=["run", "list", "scan"])
    ap.add_argument("dominios", nargs="+")
    ap.add_argument("--max", type=int, default=120)
    ap.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()

    for dom in a.dominios:
        slug = dom.replace(".", "-")
        print(f"\n== {dom}  (slug {slug})", flush=True)
        d = DATA / slug

        if a.cmd == "scan":
            man = d / "manifest.tsv"
            if not man.exists():
                print("  nada que escanear", flush=True)
                continue
            db, sha_de = C.escanea(slug, d)
            C.reporta(db, sha_de)
            continue

        t0 = time.time()
        regs = cdx(dom, filtro=r"original:.*\.js")
        n_js = len(regs)
        print(f"  {n_js:5} JS en el CDX ({time.time() - t0:.1f}s)", flush=True)
        if a.cmd != "list":
            regs += cdx(dom, limite=1500)
            print(f"  +{len(regs) - n_js} URLs de cualquier tipo", flush=True)
        regs = [r for r in ordena(regs) if sirve(r)]
        print(f"  {len(regs):5} servibles, {sum(1 for r in regs if r['original'].lower().split('?')[0].endswith(('.js', '.mjs')))} son JS", flush=True)
        if a.cmd == "list":
            for r in regs[:40]:
                print(f"    {r['timestamp'][:8]}  {str(r.get('mimetype'))[:22]:24} "
                      f"{r['original'][:96]}")
            continue

        items = baja(dom, regs[:a.max], a.workers)
        vistos, man = {}, d / "manifest.tsv"
        if man.exists():
            for ln in man.read_text(encoding="utf-8").splitlines():
                if ln.count("\t") == 2:
                    s, n, u = ln.split("\t")
                    vistos[s] = (s, n, u)
        for s, _f, u, n in items:
            vistos[s] = (str(s), str(n), str(u))
        man.write_text("".join("\t".join(v) + "\n" for v in vistos.values()),
                       encoding="utf-8")
        if not man.exists():
            continue
        db, sha_de = C.escanea(slug, d)
        C.reporta(db, sha_de)


if __name__ == "__main__":
    main()
