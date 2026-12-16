#!/usr/bin/env python3
"""ccscan - escaneo de vulnerabilidades sobre Common Crawl, sin tocar al objetivo.

La idea: el archivo publico ya tiene los bytes (HTML y bundles JS) y su indice
CDX es publico. En vez de crawlear 10 dominios (180 s cada uno, WAF, stubs,
429), se pide el indice, se bajan solo los registros WARC que interesan con
Range y se pasan por el mismo motor de reglas del pipeline (uatools, 22 MB/s
por nucleo, 1 340 reglas).

Cadena de datos, toda sobre data.commoncrawl.org (CloudFront, HTTP/1.1 + Range):

  cluster.idx  ->  cdx-NNNNN.gz (offset/length por linea)  ->  WARC (offset/length)
       SURT            registro CDXJ (url, warc, offset)         bytes del body

Cada registro del CDX es un miembro gzip independiente, asi que un Range de
`length` bytes en `offset` se descomprime solo: no hay que bajar el fichero.

Uso:
    python cc/ccscan.py run  actinver.com juarez.gob.mx --max 200
    python cc/ccscan.py index juarez.gob.mx          # solo listar candidatos
    python cc/ccscan.py pull  juarez.gob.mx --max 200
    python cc/ccscan.py scan  juarez-gob-mx          # re-escanear lo bajado

Escalable: el indice se cachea una vez por crawl; el resto son peticiones
independientes, asi que se puede subir --workers a 64 y repartir por dominios.
"""
from __future__ import annotations

import argparse
import bisect
import gzip
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CC = Path(__file__).resolve().parent
CACHE = CC / "_cache"
DATA = CC / "data"
HOST = "data.commoncrawl.org"
BASE = f"https://{HOST}/"
UA = "uanl-recon/1.0 (ccscan experiment)"
UA_BIN = ROOT / "uatools" / "target" / "release" / "uatools.exe"
RULES = ROOT / "_rules_all"

# Extensiones que valen para buscar secretos y endpoints. El JS manda: cinco de
# las doce criticas verificadas del proyecto viven en un bundle.
EXT_OK = {".js", ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".json",
          ".xml", ".txt", ".map", ".do", ".action"}
EXT_NO = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css",
          ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3",
          ".zip", ".rar", ".7z", ".pdf", ".doc", ".docx", ".xls", ".xlsx"}

_tl = threading.local()


# ----------------------------------------------------------------------------
# HTTP con keep-alive por hilo: el cuello es la latencia, no el ancho de banda
# ----------------------------------------------------------------------------
def _conn() -> http.client.HTTPSConnection:
    c = getattr(_tl, "c", None)
    if c is None:
        c = http.client.HTTPSConnection(HOST, 443, timeout=45,
                                        context=ssl.create_default_context())
        _tl.c = c
    return c


def rango(path: str, off: int, ln: int, intentos: int = 4) -> bytes:
    """Trae exactamente `ln` bytes en `off`. Reintenta con espera creciente."""
    ultimo = b""
    for i in range(intentos):
        try:
            c = _conn()
            c.request("GET", "/" + path.lstrip("/"),
                      headers={"Range": f"bytes={off}-{off + ln - 1}",
                               "User-Agent": UA, "Accept-Encoding": "identity"})
            r = c.getresponse()
            d = r.read()
            if r.status in (200, 206):
                return d
            if r.status in (429, 503, 500):
                ultimo = d[:200]
            else:
                raise RuntimeError(f"HTTP {r.status} en {path}[{off}+{ln}]")
        except (http.client.HTTPException, OSError, RuntimeError) as e:
            ultimo = str(e).encode()[:200]
            try:
                _tl.c.close()
            except Exception:
                pass
            _tl.c = None
        time.sleep(0.4 * (i + 1))
    raise RuntimeError(f"fallo tras {intentos} intentos: {ultimo!r}")


def descomprime_miembro(d: bytes) -> bytes:
    """CDX y WARC van en miembros gzip independientes: uno por registro."""
    if not d:
        return b""
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(d)
    except zlib.error:
        try:
            return gzip.decompress(d)
        except Exception:
            return d


# ----------------------------------------------------------------------------
# Indice: cluster.idx del crawl -> lista ordenada de (urlkey, ts, file, off, len)
# ----------------------------------------------------------------------------
def cluster_path(crawl: str) -> Path:
    CACHE.mkdir(parents=True, exist_ok=True)
    p = CACHE / f"cluster-{crawl}.idx"
    if p.exists() and p.stat().st_size > 1_000_000:
        return p
    print(f"  bajando cluster.idx de {crawl} (~100-150 MB) ...", flush=True)
    t0 = time.time()
    d = rango(f"cc-index/collections/{crawl}/indexes/cluster.idx", 0, 1 << 30)
    p.write_bytes(d)
    print(f"  cluster.idx {len(d) / 1e6:.0f} MB en {time.time() - t0:.1f}s", flush=True)
    return p


def carga_cluster(p: Path):
    keys, rows = [], []
    with p.open("rb") as f:
        for line in f:
            try:
                head, fil, off, ln, _n = line.rstrip(b"\n").split(b"\t")
            except ValueError:
                continue
            i = head.rfind(b" ")
            if i < 0:
                continue
            keys.append(head[:i].decode("utf-8", "replace"))
            rows.append((fil.decode(), int(off), int(ln), head[i + 1:].decode()))
    return keys, rows


def surt(dominio: str) -> str:
    """SURT del dominio: mx,gob,juarez) - sin www, para coger subdominios."""
    partes = [p for p in dominio.lower().strip(".").split(".") if p]
    if partes and partes[0] == "www":
        partes = partes[1:]
    mx = {"gob", "com", "edu", "org", "net", "mil", "int", "salud", "gob2"}
    if len(partes) >= 3 and partes[-2] in mx:
        base = partes[-3:]
    else:
        base = partes[-2:]
    return ",".join(reversed(base)) + ")"


def rangos(dominio: str, keys, rows, extra: int = 3):
    """Rangos del cdx que pueden contener el SURT del dominio.

    cluster.idx es un indice **disperso**: cada linea marca el inicio de un
    tramo del cdx y el tramo se extiende hasta la linea siguiente. Un dominio
    sin linea propia (monterrey, juarez, uanl) vive dentro del tramo cuya marca
    es la anterior en orden lexicografico. Por eso se baja desde
    `bisect_right - 1` y se leen unos cuantos tramos seguidos.
    """
    pre = surt(dominio)
    i = bisect.bisect_right(keys, pre) - 1
    if i < 0:
        i = 0
    out = []
    for j in range(i, min(i + extra, len(keys))):
        fil, off, ln, ts = rows[j]
        out.append((keys[j], ts, fil, off, ln))
    return out


def registros_del_tramo(crawl: str, fil: str, off: int, ln: int, pre: str):
    """Baja un tramo del cdx y devuelve solo los registros del prefijo."""
    try:
        raw = descomprime_miembro(rango(f"cc-index/collections/{crawl}/indexes/{fil}",
                                        off, ln))
    except Exception:
        return []
    out = []
    for line in raw.split(b"\n"):
        i = line.find(b"{")
        if i < 0:
            continue
        # la linea es: <urlkey> <timestamp> {cdxj}
        head = line[:i].rstrip()
        j = head.rfind(b" ")
        if j < 0:
            continue
        urlkey = head[:j].decode("utf-8", "replace")
        if not urlkey.startswith(pre):
            continue
        try:
            r = json.loads(line[i:])
        except Exception:
            continue
        r["urlkey"] = urlkey
        out.append(r)
    return out


def candidatos(dominio: str, crawl: str, keys, rows, tope: int):
    pre = surt(dominio)
    tramos = rangos(dominio, keys, rows)
    out = []
    for _k, _ts, fil, off, ln in tramos:
        out += registros_del_tramo(crawl, fil, off, ln, pre)

    def score(r):
        k = r.get("urlkey", "")
        ext = os.path.splitext(k.rsplit("/", 1)[-1])[1].lower()
        if ext in EXT_NO:
            return (9, "")
        s = 0 if ext == ".js" else (2 if ext == "" else 3)
        return (s, "".join(chr(255 - ord(c)) for c in str(r.get("timestamp", ""))))
    out.sort(key=score)
    out = [r for r in out if score(r)[0] < 9][:tope]
    return out


# ----------------------------------------------------------------------------
# Resolver CDX y bajar el WARC
# ----------------------------------------------------------------------------
def lee_cdx(crawl: str, fil: str, off: int, ln: int) -> dict | None:
    try:
        raw = descomprime_miembro(
            rango(f"cc-index/collections/{crawl}/indexes/{fil}", off, ln))
        return json.loads(raw.split(b"\n")[0])
    except Exception:
        return None


def cuerpo_warc(warc: str, off: int, ln: int) -> tuple[int, bytes]:
    rec = descomprime_miembro(rango(warc, off, ln))
    # WARC/1.0 headers \r\n\r\n HTTP/1.1 headers \r\n\r\n body
    p = rec.find(b"\r\n\r\n")
    if p < 0:
        return 0, b""
    cab = rec[:p].decode("latin-1", "replace")
    resto = rec[p + 4:]
    q = resto.find(b"\r\n\r\n")
    if q < 0:
        return 0, b""
    http_cab = resto[:q].decode("latin-1", "replace")
    body = resto[q + 4:]
    m = re.search(r"^HTTP/\d\.\d (\d{3})", http_cab, re.M)
    status = int(m.group(1)) if m else 0
    if re.search(r"(?i)^content-encoding:\s*gzip", http_cab, re.M):
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    if f"Content-Length: {len(body)}" not in http_cab and len(body) > ln:
        body = body[:ln]
    return status, body


def baja(dominio: str, regs: list, workers: int):
    """Fase B: bajar los cuerpos de los registros ya resueltos por el indice."""
    t0 = time.time()
    dirb = DATA / dominio.replace(".", "-") / "blobs"
    dirb.mkdir(parents=True, exist_ok=True)
    vistos, items = set(), []

    def trae(r):
        try:
            st, body = cuerpo_warc(r["filename"], int(r["offset"]), int(r["length"]))
        except Exception:
            return None
        if st != 200 or not body or len(body) < 200:
            return None
        sha = hashlib.sha256(body).hexdigest()
        if sha in vistos:
            return None
        vistos.add(sha)
        (dirb / sha).write_bytes(body)
        return (sha, r["url"], len(body))

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for x in ex.map(trae, regs):
            if x:
                items.append(x)
    seg = max(time.time() - t0, 1e-6)
    mb = sum(i[2] for i in items) / 1e6
    print(f"  {len(items)} blobs, {mb:.1f} MB, {seg:.1f}s "
          f"({len(items) / seg:.1f} urls/s)", flush=True)
    return items


# ----------------------------------------------------------------------------
# Motor de reglas: el mismo binario del pipeline, con el pack del motor
# ----------------------------------------------------------------------------
def escanea(slug: str, directorio: Path):
    pack = directorio / "pack.bin"
    sha_de = {}
    n = 0
    with pack.open("wb") as f:
        for line in (directorio / "manifest.tsv").read_text(encoding="utf-8").splitlines():
            sha, _ln, url = line.split("\t")
            b = (directorio / "blobs" / sha).read_bytes()
            f.write(b"\n<<<SHA:" + sha.encode() + b">>>\n")
            f.write(b)
            f.write(b"\n<<<END>>>\n")
            sha_de[sha] = url
            n += 1
    facts = directorio / "facts"
    facts.mkdir(exist_ok=True)
    env = dict(os.environ, UA_JOBS="4")
    t0 = time.time()
    r = subprocess.run([str(UA_BIN), "scan", slug, str(pack), str(facts),
                        str(directorio), str(RULES)],
                       capture_output=True, text=True, env=env, timeout=3600)
    seg = time.time() - t0
    print(f"  pack {pack.stat().st_size / 1e6:.1f} MB ({n} blobs) "
          f"escaneado en {seg:.1f}s", flush=True)
    if r.returncode != 0:
        print("  motor:", (r.stdout + r.stderr)[-500:], flush=True)
    return facts / f"{slug}.db", sha_de


def reporta(db: Path, sha_de: dict, tope: int = 12):
    import sqlite3
    if not db.exists():
        print("  sin base de facts", flush=True)
        return
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tot = c.execute("select count(*) from facts").fetchone()[0]
        sev = dict(c.execute(
            "select r.sev, count(*) from facts f join rule_log r on r.rule_id=f.rule_id"
            " group by 1"))
        print(f"  facts {tot}  {sev}", flush=True)
        filas = c.execute(
            "select r.sev, f.rule_id, f.value, f.blob_hash, count(*) n"
            " from facts f join rule_log r on r.rule_id=f.rule_id"
            " where r.sev in ('critical','high')"
            " group by f.rule_id, f.value order by n desc limit ?", (tope,)).fetchall()
        for s, rid, v, sha, n in filas:
            print(f"    [{s}] {rid} x{n}  {v[:90]}", flush=True)
            print(f"        {sha_de.get(sha, sha)[:110]}", flush=True)
    finally:
        c.close()


# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="escaneo sobre Common Crawl")
    ap.add_argument("cmd", choices=["index", "pull", "scan", "run"])
    ap.add_argument("dominios", nargs="+")
    ap.add_argument("--crawl", default="CC-MAIN-2025-05",
                    help="crawl(s) separados por coma; el mas nuevo primero")
    ap.add_argument("--max", type=int, default=200, help="URLs por dominio")
    ap.add_argument("--workers", type=int, default=24)
    a = ap.parse_args()

    crawls = [c.strip() for c in a.crawl.split(",") if c.strip()]
    cand: dict[str, list] = {d: [] for d in a.dominios}

    if a.cmd in ("index", "pull", "run"):
        # Bucle por crawl (fuera) y dominio (dentro): el cluster.idx se carga
        # UNA vez por crawl y se libera, en vez de una vez por dominio.
        for crawl in crawls:
            t0 = time.time()
            try:
                p = cluster_path(crawl)
                keys, rows = carga_cluster(p)
            except Exception as e:
                print(f"  {crawl}: {type(e).__name__}: {str(e)[:120]}", flush=True)
                continue
            print(f"  {crawl}: {len(keys):,} claves ({time.time() - t0:.0f}s)", flush=True)
            for dom in a.dominios:
                try:
                    cand[dom] += candidatos(dom, crawl, keys, rows, 1 << 30)
                except Exception as e:
                    print(f"    {dom}: {type(e).__name__}: {str(e)[:100]}", flush=True)
            del keys, rows

        for dom in a.dominios:
            print(f"\n== {dom}  (slug {dom.replace('.', '-')})", flush=True)
            vistos, uniq = set(), []
            for r in sorted(cand[dom], key=lambda r: (
                    0 if str(r.get("urlkey", "")).endswith(".js") else 1,
                    r.get("urlkey", ""))):
                if r.get("url") in vistos:
                    continue
                vistos.add(r.get("url"))
                uniq.append(r)
            print(f"  {len(uniq)} URLs en el indice de {len(crawls)} crawls", flush=True)
            if a.cmd == "index":
                for r in uniq[:40]:
                    print(f"    {r.get('timestamp', '')[:8]}  {r.get('status')}  "
                          f"{r.get('url', '')[:100]}")
                continue
            regs = [r for r in uniq if str(r.get("status")) == "200"
                    and str(r.get("mime", "")).startswith(
                        ("text/", "application/json", "application/javascript"))
                    ][:a.max]
            print(f"  {len(regs)} registros 200 de texto a bajar", flush=True)
            items = baja(dom, regs, a.workers)
            d = DATA / dom.replace(".", "-")
            vistos2 = {}
            man = d / "manifest.tsv"
            if man.exists():
                for ln in man.read_text(encoding="utf-8").splitlines():
                    if ln.count("\t") == 2:
                        s, n, u = ln.split("\t")
                        vistos2[s] = (s, n, u)
            for s, u, n in items:
                vistos2[s] = (str(s), str(n), str(u))
            man.write_text("".join("\t".join(v) + "\n" for v in vistos2.values()),
                           encoding="utf-8")
            if a.cmd == "pull":
                continue
            if not man.exists():
                print("  nada que escanear", flush=True)
                continue
            db, sha_de = escanea(dom.replace(".", "-"), d)
            reporta(db, sha_de)


if __name__ == "__main__":
    main()
