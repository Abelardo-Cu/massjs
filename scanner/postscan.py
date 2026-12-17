"""M26 · postscan: subproductos de la corrida massjs -> comprobaciones baratas.

Dos familias que se derivan de artefactos ya escritos por massjs (cero red para
descubrir):

  * xmlrpc: la cabecera ``X-Pingback`` guardada en ``run.json`` (campo
    ``cab`` por URL) -> un ``POST system.listMethods`` por URL unica. Hallazgo
    si responde ``<methodResponse>`` sin ``<fault>`` y lista metodos
    (``system.multicall``, ``pingback.ping``, ``wp.getUsersBlogs``...).
  * panel: enlaces no visitados de ``estado.db`` (``domain_link`` sin fila en
    ``domain_blob``) cuyo path parece login/admin -> un GET. Se confirma si hay
    ``<input type=password>`` o el título es de login, y se descarta soft-404
    con un baseline aleatorio en el mismo directorio. Redirecciones fuera del
    sitio (otro dominio registrable) se ignoran.

Solo lectura. El JSONL tiene el mismo formato que breadth/derivados:
``{ts, dominio, kind, pre, url, status, bytes, evidencia, reqs, src}``.

Integracion: ``massjs.py --postscan`` lo ejecuta UNA vez al final (no por
tanda): ``xmlrpc`` usa las filas ``res`` en memoria (con su ``cab``) y ``panel``
necesita ``estado.db`` de ``--diff``. Off por defecto.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse, urlunparse

try:
    from scanner.breadth import _get, pide
except ImportError:  # ejecucion como script suelto
    from breadth import _get, pide  # type: ignore  # noqa: F401

MAX_PANEL = 8

# path que parece panel/login (segmento exacto, no subcadena de "accesorios")
RX_PANEL = re.compile(
    r"(?:^|/)(admin|administrador|administracion|login|signin|sign-in|log-in|panel|"
    r"cpanel|dashboard|backup|acceso|ingresar|intranet|wp-admin|wp-login\.php)"
    r"(?=/|\.php|$)", re.I)
RX_PWD = re.compile(rb"<input\b[^>]*\btype\s*=\s*[\"']?password", re.I)
RX_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
RX_LOGIN_T = re.compile(
    r"\b(login|log\s*in|sign\s*in|signin|entrar|iniciar\s+sesi[oó]n|ingresar|"
    r"dashboard|administraci[oó]n|panel\s+de\s+control|cpanel|"
    r"control\s+panel|acceso\s+administrativo|área\s+privada)\b", re.I)
RX_STR = re.compile(rb"<string>([^<]{1,80})</string>")
RX_FAULT = re.compile(rb"<fault>", re.I)

XMLRPC = (b'<?xml version="1.0"?><methodCall>'
          b'<methodName>system.listMethods</methodName><params></params>'
          b'</methodCall>')

# dominios donde las ultimas 2 etiquetas NO son el sufijo registrable
_SUFIJOS_2 = {"com.mx", "gob.mx", "org.mx", "edu.mx", "net.mx", "gob.ar",
              "com.ar", "com.co", "com.pe", "com.br", "com.cl", "gob.es",
              "com.es", "org.es", "co.uk", "org.uk", "ac.uk"}


# ---------------------------------------------------------- derivacion -----
def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _sitio(host: str) -> str:
    """Dominio registrable aproximado (ultimas 2 o 3 etiquetas)."""
    host = (host or "").lower().strip(".")
    partes = host.split(".")
    if len(partes) >= 3 and ".".join(partes[-2:]) in _SUFIJOS_2:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:]) if len(partes) >= 2 else host


def mismo_sitio(url: str, dominio: str) -> bool:
    h = _host(url)
    return bool(h) and _sitio(h) == _sitio(dominio)


def plan_xmlrpc(rows, solo=None):
    """Trabajos (dominio, 'xmlrpc', url, ctx) a partir de las cabeceras ya
    guardadas en `run.json` (o en `res` en memoria)."""
    out = []
    vistos = set()
    for r in rows or []:
        try:
            dom = (r.get("dominio") or "").strip().lower()
            cab = r.get("cab") or {}
        except AttributeError:
            continue
        if solo and dom not in solo:
            continue
        if not isinstance(cab, dict):
            continue
        for page, hdr in cab.items():
            if not isinstance(hdr, dict):
                continue
            for k, v in hdr.items():
                if str(k).lower() != "x-pingback":
                    continue
                u = (v or "").strip()
                if not u.startswith(("http://", "https://")):
                    continue
                clave = u.lower()
                if clave in vistos:
                    continue
                vistos.add(clave)
                out.append((dom, "xmlrpc", u, {"src": page}))
    return out


def plan_panel(estado_db, solo=None, max_panel=MAX_PANEL):
    """Trabajos (dominio, 'panel', url, ctx) desde domain_link no visitados."""
    out = []
    if not estado_db:
        return out
    p = Path(estado_db)
    if not p.exists():
        return out
    try:
        c = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    except Exception:
        return out
    try:
        try:
            filas = c.execute(
                "select l.domain, l.url from domain_link l where not exists "
                "(select 1 from domain_blob b where b.domain = l.domain and b.url = l.url)"
            ).fetchall()
        except sqlite3.OperationalError:
            filas = []
    except Exception:
        filas = []
    finally:
        c.close()
    vistos = set()
    por_dom = {}
    for dom, url in filas:
        dom = (dom or "").lower()
        if solo and dom not in solo:
            continue
        try:
            pu = urlparse(url)
        except Exception:
            continue
        if not RX_PANEL.search(pu.path or ""):
            continue
        if not mismo_sitio(url, dom):
            continue
        clave = url.lower()
        if clave in vistos:
            continue
        vistos.add(clave)
        por_dom.setdefault(dom, []).append(url)
    for dom, urls in por_dom.items():
        for u in urls[:max_panel]:
            out.append((dom, "panel", u, {"src": "domain_link"}))
    return out


# ---------------------------------------------------------------- sondas ---
def _p_xmlrpc(url, ctx, tc, tr):
    r = pide(url, "POST", XMLRPC, {"Content-Type": "text/xml"}, tc, tr)
    if not r:
        return None, []
    st, h, b = r
    rec = {"m": "POST", "u": url, "st": st, "n": len(b)}
    if st != 200 or b"methodResponse" not in b or RX_FAULT.search(b[:4000]):
        return None, [rec]
    ms = [x.decode("utf-8", "replace").strip() for x in RX_STR.findall(b)]
    if len(ms) < 3:
        return None, [rec]
    nombres = set(ms)
    flags = [x for x in ("system.multicall", "pingback.ping", "wp.getUsersBlogs",
                         "wp.uploadFile", "wp.getPosts", "system.exec")
             if x in nombres]
    ev = f"{len(ms)} metodos"
    if flags:
        ev += ": " + ", ".join(flags)
    return {"kind": "xmlrpc_abierto", "ev": ev, "url": url, "reqs": [rec]}, [rec]


def _titulo(b: bytes) -> str:
    m = RX_TITLE.search(b[:30000])
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1).decode("utf-8", "replace")).strip()[:80]


def _baseline(url: str) -> str:
    """Mismo directorio, ultimo segmento aleatorio determinista."""
    pu = urlparse(url)
    partes = (pu.path or "/").rstrip("/").split("/")
    if len(partes) <= 2:
        ast = "/__nx_" + hashlib.sha1(url.encode()).hexdigest()[:10] + "__"
    else:
        ast = "/".join(partes[:-1]) + "/__nx_" + hashlib.sha1(url.encode()).hexdigest()[:10] + "__"
    return urlunparse((pu.scheme, pu.netloc, ast, "", "", ""))


def _p_panel(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    tit = _titulo(b)
    pwd = bool(RX_PWD.search(b[:60000]))
    if not pwd and not RX_LOGIN_T.search(tit):
        return None, [rec]
    # la redireccion puede irse a otro dominio (no es el panel del sitio)
    finalhost = _host(final)
    if finalhost and not mismo_sitio(final, ctx.get("dominio", "")):
        rec2 = dict(rec)
        rec2["fuera"] = finalhost
        return None, [rec]
    base = _baseline(final)
    rb = _get(base, tc, tr)
    recs = [rec]
    if rb:
        st2, h2, b2, _ = rb
        recs.append({"m": "GET", "u": base, "st": st2, "n": len(b2)})
        if st2 == 200 and abs(len(b2) - len(b)) <= max(64, int(len(b) * 0.02)):
            return None, recs  # soft-404
    ev = f"title={tit!r} pwd={int(pwd)}"
    if final != url:
        ev += f" -> {final[:80]}"
    return {"kind": "panel_login", "ev": ev[:300], "url": final or url, "reqs": recs}, recs


SONDA = {"xmlrpc": _p_xmlrpc, "panel": _p_panel}


# --------------------------------------------------------------- ejecuta ---
def run(rows=None, estado=None, out=None, workers=8, tc=3.0, tr=8.0,
        solo=None, verbose=False, limite=0, max_panel=MAX_PANEL):
    """Ejecuta postscan. Devuelve {checks, requests, findings, by_kind,
    by_hit, seg, dominios}."""
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    trabajos = plan_xmlrpc(rows or [], solo) + plan_panel(estado, solo, max_panel)
    if limite:
        trabajos = trabajos[:limite]
    res = {"checks": 0, "requests": 0, "findings": 0, "by_kind": {},
           "by_hit": {}, "seg": 0.0, "dominios": 0}
    doms = set()
    lock = threading.Lock()

    def uno(t):
        dom, kind, tgt, ctx = t
        try:
            ctx2 = dict(ctx)
            ctx2.setdefault("dominio", dom)
            hunt, recs = SONDA[kind](tgt, ctx2, tc, tr)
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
                fila = {"ts": int(time.time()), "dominio": dom,
                        "kind": hunt["kind"], "pre": kind,
                        "url": hunt.get("url") or tgt,
                        "status": (hunt["reqs"][-1]["st"] if hunt.get("reqs") else None),
                        "bytes": (hunt["reqs"][-1]["n"] if hunt.get("reqs") else None),
                        "evidencia": hunt.get("ev", "")[:300],
                        "reqs": hunt["reqs"], "src": ctx.get("src")}
                if out:
                    with lock:
                        with open(out, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps(fila, ensure_ascii=False) + "\n")
                if verbose:
                    print(f"  [postscan] {dom} {hunt['kind']} {hunt.get('url', tgt)}",
                          flush=True)
    res["dominios"] = len(doms)
    res["seg"] = round(time.time() - t0, 2)
    return res


def main():
    ap = argparse.ArgumentParser(description="M26 postscan: XML-RPC de X-Pingback y paneles no visitados")
    ap.add_argument("--run-json", default="", help="run.json de massjs (cabeceras)")
    ap.add_argument("--estado", default="", help="estado.db de massjs --diff")
    ap.add_argument("--out", default="")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--to-con", type=float, default=3.0)
    ap.add_argument("--to-read", type=float, default=8.0)
    ap.add_argument("--dominio", nargs="*", default=None)
    ap.add_argument("--limite", type=int, default=0)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    rows = []
    if a.run_json:
        p = Path(a.run_json)
        if p.exists():
            try:
                rows = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                rows = []
        if not rows:
            ap.error("run-json vacio o ilegible")
    if not rows and not a.estado:
        ap.error("sin fuentes (--run-json / --estado)")
    out = a.out or "_postscan.jsonl"
    solo = set(a.dominio) if a.dominio else None
    r = run(rows=rows, estado=a.estado, out=out, workers=a.workers,
            tc=a.to_con, tr=a.to_read, solo=solo, verbose=a.verbose,
            limite=a.limite)
    r.pop("seg", None)
    print(json.dumps(r, ensure_ascii=False))


if __name__ == "__main__":
    main()
