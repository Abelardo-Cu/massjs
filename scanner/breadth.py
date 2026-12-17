"""M12 · breadth checker: precondicion desde los facts -> 1-4 peticiones -> hallazgo.

Catalogo CERRADO, solo lectura. Cada hallazgo guarda la peticion y un testigo
de la respuesta (no se cree nada sin response). Coste acotado: <=6 comprobaciones
por dominio. No necesita re-descargar nada: lee los facts guardados por massjs
(`facts` + `blobs(sha, dominio, url)`) y verifica en vivo lo que las reglas
marcaron.

Integracion: `massjs.py --breadth` llama a `run_db()` justo despues de
`reporta_lote()`, con la base de la tanda ya escrita. Off por defecto.
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import socket
import sqlite3
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urljoin, urlparse

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
CTX = ssl.create_default_context()
TOPE = 65536
MAX_CHECKS = 6

# prioridad: menor numero = primero
PRIO = {"rtdb": 0, "graphql": 1, "swagger": 2, "actuator": 3, "sourcemap": 4}

PRECOND = {
    "rtdb": {"firebase-database-url", "sec-firebase-database-url",
             "amp-firebase-rtdb", "x-firebase-rtdb-shallow"},
    "sourcemap": {"sec-sourcemap-url", "build-sourcemap-ref", "p2-sourcemap-ref"},
    "graphql": {"graphql-endpoint", "u-graphql-endpoint", "p2-graphql-endpoint"},
    "swagger": {"u-swagger-ui", "path-swagger", "p2-swagger-json",
                "u-openapi-json", "x-swagger-json"},
    "actuator": {"path-actuator", "u-actuator", "p2-actuator-env"},
}
REGLA_KIND = {r: k for k, rs in PRECOND.items() for r in rs}

RX_GQL = re.compile(r"^/[A-Za-z0-9_\-/]{1,60}$")
RE_GQL_BAD = re.compile(r"(docs?|guide|swagger|node_modules|\.js|\.css|\.png|"
                        r"\.svg|\.json|\.map|blog|changelog|static/|assets/)", re.I)


# ------------------------------------------------------------------ red ----
def pide(url, method="GET", body=None, headers=None, to_conn=3.0, to_read=8.0,
         tope=TOPE):
    """Una peticion con timeouts separados de conexion y lectura (copia minima
    del `_pide` de massjs; aqui no se importa massjs para no acoplar)."""
    esq, _, resto = url.partition("://")
    if esq not in ("http", "https"):
        return None
    host, _, camino = resto.partition("/")
    host = host.split("@")[-1]
    puerto = 443 if esq == "https" else 80
    if ":" in host:
        host, _, p = host.partition(":")
        try:
            puerto = int(p)
        except Exception:
            return None
    c = None
    try:
        s = socket.create_connection((host, puerto), timeout=to_conn)
        s.settimeout(to_read)
        if esq == "https":
            s = CTX.wrap_socket(s, server_hostname=host)
        c = (http.client.HTTPSConnection(host, puerto) if esq == "https"
             else http.client.HTTPConnection(host, puerto))
        c.sock = s
        h = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity",
             "Connection": "close"}
        if headers:
            h.update(headers)
        c.request(method, "/" + (camino or ""), body=body, headers=h)
        r = c.getresponse()
        cuerpo, n, t = b"", 0, time.time()
        while n < tope:
            if time.time() - t > to_read:
                break
            try:
                b = r.read1(65536)
            except Exception:
                break
            if not b:
                break
            cuerpo += b
            n += len(b)
        return r.status, {k.lower(): v for k, v in r.getheaders()}, cuerpo
    except Exception:
        return None
    finally:
        try:
            if c:
                c.close()
        except Exception:
            pass


def _get(url, to_conn=3.0, to_read=8.0, saltos=2):
    for _ in range(saltos + 1):
        r = pide(url, "GET", None, None, to_conn, to_read)
        if not r:
            return None
        st, h, b = r
        if st in (301, 302, 303, 307, 308) and h.get("location"):
            url = urljoin(url, h["location"])
            continue
        return st, h, b, url
    return r[0], r[1], r[2], url


# ------------------------------------------------------------ sondas -------
def _p_rtdb(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    txt = b.decode("utf-8", "replace").strip()
    if txt.startswith('{"error"') or txt in ("", "null"):
        return None, [rec]
    if txt[:1] in ("{", "["):
        clave = "open-dict" if txt[:1] == "{" else "open-array"
        return {"kind": "rtdb_open", "ev": f"{clave} {txt[:160]}",
                "url": url, "reqs": [rec]}, [rec]
    return None, [rec]


def _p_sourcemap(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    ok = (b'"mappings"' in b) or (b'"sources"' in b and b'"version"' in b)
    if not ok:
        return None, [rec]
    sc = b'"sourcesContent"' in b
    return {"kind": "sourcemap_public", "ev": ("sourcesContent " if sc else "")
            + f"{txt_resumen(b)}", "url": final, "reqs": [rec],
            "sources_content": sc}, [rec]


def txt_resumen(b, n=160):
    return b[:n].decode("utf-8", "replace").replace("\n", " ")


def _p_graphql(url, ctx, tc, tr):
    recs = []
    body = b'{"query":"{__typename}"}'
    r = pide(url, "POST", body, {"Content-Type": "application/json",
                                 "Accept": "application/json"}, tc, tr)
    if not r:
        return None, recs
    st, h, b = r
    recs.append({"m": "POST", "u": url, "st": st, "n": len(b)})
    if st != 200:
        return None, recs
    try:
        j = json.loads(b.decode("utf-8", "replace"))
    except Exception:
        return None, recs
    data = j.get("data") if isinstance(j, dict) else None
    if not isinstance(data, dict) or not data:
        return None, recs
    # introspeccion
    q = b'{"query":"{__schema{queryType{name} mutationType{name} types{name kind}}}"}'
    r2 = pide(url, "POST", q, {"Content-Type": "application/json"}, tc, tr)
    if not r2:
        return None, recs
    st2, h2, b2 = r2
    recs.append({"m": "POST", "u": url, "st": st2, "n": len(b2)})
    if st2 != 200:
        return None, recs
    try:
        j2 = json.loads(b2.decode("utf-8", "replace"))
        tipos = j2["data"]["__schema"]["types"]
    except Exception:
        return None, recs
    if not isinstance(tipos, list) or not tipos:
        return None, recs
    return {"kind": "graphql_introspection", "ev": f"{len(tipos)} types "
            f"{txt_resumen(b2, 120)}", "url": url, "reqs": recs}, recs


def _p_swagger(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    if (b'"openapi"' in b or b'"swagger"' in b) and b'"paths"' in b:
        return {"kind": "openapi_public", "ev": txt_resumen(b, 160),
                "url": final, "reqs": [rec]}, [rec]
    return None, [rec]


def _p_actuator(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    if b'"_links"' in b or b'"propertySources"' in b or b'"activeProfiles"' in b:
        return {"kind": "actuator_public", "ev": txt_resumen(b, 160),
                "url": final, "reqs": [rec]}, [rec]
    return None, [rec]


SONDA = {"rtdb": _p_rtdb, "sourcemap": _p_sourcemap, "graphql": _p_graphql,
         "swagger": _p_swagger, "actuator": _p_actuator}


# --------------------------------------------------------- precondiciones --
def plan_db(db, tc=3.0, tr=8.0, solo=None, max_checks=MAX_CHECKS):
    """Lee los facts de la base y devuelve trabajos: (dominio, kind, url, ctx)."""
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    trabajos = []
    try:
        rules = tuple(REGLA_KIND)
        marks = ",".join("?" * len(rules))
        q = (f"select f.rule_id, f.value, b.dominio, b.url from facts f "
             f"join blobs b on b.sha = f.blob_hash where f.rule_id in ({marks})")
        filas = c.execute(q, rules).fetchall()
    except Exception:
        c.close()
        return trabajos
    c.close()
    vistos = set()
    por_dom = {}
    for rid, val, dom, src in filas:
        if not val:
            continue
        kind = REGLA_KIND.get(rid)
        v = val.strip().strip('"').strip("'").strip()
        if not v:
            continue
        src = src or f"https://{dom}/"
        tgt = None
        ctx = {}
        if kind == "rtdb":
            if not v.startswith("http"):
                base = v if "." in v else v + ".firebaseio.com"
                v = "https://" + base
            pu = urlparse(v)
            if not pu.netloc:
                continue
            tgt = f"{pu.scheme or 'https'}://{pu.netloc}/.json?shallow=true"
        elif kind == "sourcemap":
            if v.startswith("data:") or len(v) > 200:
                continue
            u = urljoin(src, v)
            if not urlparse(u).path.endswith(".map"):
                continue
            tgt = u
        elif kind == "graphql":
            if not RX_GQL.match(v) or RE_GQL_BAD.search(v):
                continue
            if "graphql" not in v.lower() and "gql" not in v.lower():
                continue
            tgt = urljoin(src, v)
        elif kind == "swagger":
            if rid == "p2-swagger-json":
                # el spec es el propio blob; se verifica contra su URL
                tgt = src
                ctx = {"self": True}
            else:
                if not (v.startswith("/") or v.endswith((".json", ".yaml"))):
                    if "swagger" not in v and "openapi" not in v:
                        continue
                    v = "/" + v.lstrip("/")
                tgt = urljoin(src, v)
        elif kind == "actuator":
            if not v.startswith("/"):
                v = "/" + v
            tgt = urljoin(src, v)
        if not tgt:
            continue
        pu = urlparse(tgt)
        if pu.scheme not in ("http", "https") or not pu.netloc:
            continue
        ctx["src"] = src
        clave = (dom, kind, tgt)
        if clave in vistos:
            continue
        vistos.add(clave)
        por_dom.setdefault(dom, []).append((PRIO[kind], kind, tgt, ctx))
    for dom, lst in por_dom.items():
        if solo and dom not in solo:
            continue
        lst.sort(key=lambda x: x[0])
        n = 0
        for _, kind, tgt, ctx in lst:
            if n >= max_checks:
                break
            trabajos.append((dom, kind, tgt, ctx))
            n += 1
    return trabajos


# --------------------------------------------------------------- ejecuta ---
def run_db(db, out=None, workers=8, tc=3.0, tr=8.0, solo=None,
           max_checks=MAX_CHECKS, lock=None, verbose=False, limite=0):
    """Ejecuta una base. Devuelve {checks, requests, findings, by_kind}."""
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    trabajos = plan_db(db, tc, tr, solo, max_checks)
    if limite:
        trabajos = trabajos[:limite]
    res = {"checks": 0, "requests": 0, "findings": 0, "by_kind": {},
           "by_hit": {}, "seg": 0.0, "dominios": 0}
    doms = set()
    lock = lock or threading.Lock()

    def uno(t):
        dom, kind, tgt, ctx = t
        try:
            hunt, recs = SONDA[kind](tgt, ctx, tc, tr)
        except Exception:
            return None
        return dom, kind, tgt, hunt, recs, ctx

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for r in ex.map(uno, trabajos):
            if not r:
                continue
            dom, kind, tgt, hunt, recs, ctx = r
            doms.add(dom)
            with lock:
                res["checks"] += 1
                res["requests"] += len(recs)
                res["by_kind"][kind] = res["by_kind"].get(kind, 0) + 1
            if hunt:
                with lock:
                    res["findings"] += 1
                    k = hunt["kind"]
                    res["by_hit"][k] = res["by_hit"].get(k, 0) + 1
                fila = {"ts": int(time.time()), "dominio": dom, "kind": hunt["kind"],
                        "pre": kind, "url": hunt.get("url") or tgt,
                        "status": (hunt["reqs"][-1]["st"] if hunt.get("reqs") else None),
                        "bytes": (hunt["reqs"][-1]["n"] if hunt.get("reqs") else None),
                        "evidencia": hunt.get("ev", "")[:300], "reqs": hunt["reqs"],
                        "src": ctx.get("src")}
                if out:
                    with lock:
                        with open(out, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps(fila, ensure_ascii=False) + "\n")
                if verbose:
                    print(f"  [breadth] {dom} {hunt['kind']} {hunt.get('url', tgt)}",
                          flush=True)
    res["dominios"] = len(doms)
    res["seg"] = round(time.time() - t0, 2)
    return res


def _dirs_a_dbs(dirs):
    out = []
    for d in dirs:
        p = Path(d)
        if p.is_file() and p.suffix == ".db":
            out.append(p)
        elif p.is_dir():
            out += sorted(p.glob("*.db"))
    return out


def main():
    ap = argparse.ArgumentParser(description="M12 breadth checker (solo lectura)")
    ap.add_argument("--db", nargs="*", default=[], help="bases de facts de massjs")
    ap.add_argument("--dir", nargs="*", default=[], help="carpetas con *.db")
    ap.add_argument("--out", default="")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--to-con", type=float, default=3.0)
    ap.add_argument("--to-read", type=float, default=8.0)
    ap.add_argument("--dominio", nargs="*", default=None)
    ap.add_argument("--max-checks", type=int, default=MAX_CHECKS)
    ap.add_argument("--limite", type=int, default=0, help="max trabajos por base")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    dbs = _dirs_a_dbs(a.db + a.dir)
    if not dbs:
        ap.error("sin bases")
    out = a.out or str(Path(db := dbs[0]).parent / "_breadth.jsonl")
    solo = set(a.dominio) if a.dominio else None
    tot = {"checks": 0, "requests": 0, "findings": 0, "by_kind": {}, "by_hit": {}}
    for db in dbs:
        r = run_db(db, out, a.workers, a.to_con, a.to_read, solo,
                   a.max_checks, verbose=a.verbose, limite=a.limite)
        for k in ("checks", "requests", "findings"):
            tot[k] += r[k]
        for k in ("by_kind", "by_hit"):
            for kk, vv in r[k].items():
                tot[k][kk] = tot[k].get(kk, 0) + vv
        print(f"{db.name}: checks={r['checks']} req={r['requests']} "
              f"hit={r['findings']} {r['seg']:.1f}s", flush=True)
    print(json.dumps(tot, ensure_ascii=False))


if __name__ == "__main__":
    main()
