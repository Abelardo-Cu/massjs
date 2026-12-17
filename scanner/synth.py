#!/usr/bin/env python3
"""M10 — sintetizador de endpoints (Request Graph) desde JS y HTML.  Cero red.

Lee packs (`<<<SHA:...>>>` + cuerpo + `<<<END>>>`), directorios de packs o
directorios con `manifest.tsv` + `blobs/<sha>` y saca las llamadas de red que
el codigo declara:

  fetch(...)              axios.get/post/put/delete/patch(...)
  axios({url,method})     $.ajax({url,method}), $.get, $.post
  xhr.open(m, url)        new WebSocket(url), new EventSource(url)
  navigator.sendBeacon(url)   gql`...` / graphql(...)

Cada fila de `endpoints` es una solicitud ejecutable (mismo esquema que M9):

  id = sha1(domain|method|path_norm)   path_norm normaliza uuid/hex/digitos
                                        y placeholders `${x}` -> {n}
  params_json = [{"n","in","type","src"}]   in: path|query|body
  confidence  0.95 literal | 0.8 un placeholder | 0.5 >=2 o plegado fallido
  reconstructible 1 solo con host (o dominio) y ruta resuelta

Uso:
  python scanner/synth.py PACK_O_DIR [--manifiesto man.tsv] [--db out.db]
                           [--json out.json] [--limite N]
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

AQUI = Path(__file__).resolve().parent
if str(AQUI) not in sys.path:
    sys.path.insert(0, str(AQUI))
import surface as S  # noqa: E402  (itera_ruta, normaliza_path, abre_db)

# Disparadores baratos (bytes, C-level) antes de gastar regexes en un blob.
TRIGGERS = (b"fetch(", b"fetch (", b"axios", b"XMLHttpRequest", b".open(",
            b"WebSocket", b"EventSource", b"sendBeacon", b"$.ajax", b"$.post",
            b"$.get", b"jQuery.ajax", b"gql`", b"graphql")

RE_STR = r"""(?:'((?:\\.|[^'\\]){0,4000})'|"((?:\\.|[^"\\]){0,4000})"|`((?:\\.|[^`\\]){0,4000})`)"""
RE_FETCH = re.compile(r"\bfetch\s*\(\s*", re.S)
RE_AXIOS_M = re.compile(r"\baxios\s*\.\s*(get|post|put|delete|patch|head|options)\s*\(\s*", re.I)
RE_AXIOS_OBJ = re.compile(r"\baxios\s*\(\s*\{")
RE_JQ_AJAX = re.compile(r"(?:\$|jQuery)\s*\.\s*ajax\s*\(\s*\{")
RE_JQ_M = re.compile(r"(?:\$|jQuery)\s*\.\s*(get|post|getJSON)\s*\(\s*")
RE_XHR_OPEN = re.compile(r"\.\s*open\s*\(\s*(['\"])([A-Za-z]{3,10})\1\s*,\s*")
RE_WS = re.compile(r"\bnew\s+(WebSocket|EventSource)\s*\(\s*")
RE_BEACON = re.compile(r"\bsendBeacon\s*\(\s*")
RE_GQL = re.compile(r"\b(?:gql|graphql)\s*(?:\(\s*)?`")
RE_CONST_DECL = re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"])([^'"\n]{1,300})\2""")
RE_CONST_PROP = re.compile(r"""(?<![A-Za-z0-9_$])([A-Za-z_$][\w$]*+)\s*+:\s*+(['"])([^'"\n]{1,300}+)\2""")
RE_METHOD_OPT = re.compile(r"""\b(?:method|type)\s*:\s*(['"])([A-Za-z]{3,8})\1""", re.I)
RE_URL_OBJ = re.compile(r"""\burl\s*:\s*(['"`])((?:\\.|(?!\1).){1,500})\1""")
RE_AUTH_BAD = re.compile(r"Bearer|Authorization", re.I)
RE_AUTH_COOK = re.compile(r"credentials\s*:\s*['\"]include['\"]|withCredentials", re.I)
RE_IDENT = re.compile(r"^[A-Za-z_$][\w$]*$")
RE_NUMCALL = re.compile(r"^(?:Number|parseInt|parseFloat)\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)$")
RE_ENC = re.compile(r"^(?:encodeURIComponent|encodeURI|escape)\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)$")
RE_QUERY = re.compile(r"(?m)^(.*)$")


# ------------------------------------------------------------------ lectura JS
def _salta_cadena(t: str, i: int) -> int:
    """i apunta a una comilla; devuelve el indice siguiente a la que cierra."""
    q = t[i]
    i += 1
    n = len(t)
    while i < n:
        c = t[i]
        if c == "\\":
            i += 2
            continue
        if c == q:
            return i + 1
        i += 1
    return n


def _lee_expresion(t: str, i: int, tope: int = 3000) -> str:
    """Lee el primer argumento de una llamada hasta ',' o ')' en profundidad 0."""
    n = len(t)
    fin = min(n, i + tope)
    prof = 0
    j = i
    while j < fin:
        c = t[j]
        if c in "'\"`":
            j = _salta_cadena(t, j)
            continue
        if c in "([{":
            prof += 1
        elif c in ")]}":
            if prof == 0:
                break
            prof -= 1
        elif c == "," and prof == 0:
            break
        j += 1
    return t[i:j].strip()


def _partir_suma(expr: str):
    """Parte una expresion por '+' de primer nivel, sin tocar cadenas."""
    partes = []
    i = 0
    n = len(expr)
    ini = 0
    prof = 0
    while i < n:
        c = expr[i]
        if c in "'\"`":
            i = _salta_cadena(expr, i)
            continue
        if c in "([{":
            prof += 1
        elif c in ")]}":
            prof -= 1
        elif c == "+" and prof == 0:
            partes.append(expr[ini:i].strip())
            ini = i + 1
        i += 1
    partes.append(expr[ini:].strip())
    return [p for p in partes if p]


def _desesc(s: str) -> str:
    return (s.replace("\\/", "/").replace("\\'", "'").replace('\\"', '"')
            .replace("\\`", "`").replace("\\\\", "\\"))


def _cadena_literal(p: str):
    """Si la parte es un literal de cadena, devuelve su texto; si no, None."""
    if len(p) >= 2 and p[0] == p[-1] and p[0] in "'\"":
        return _desesc(p[1:-1])
    return None


def _tipo_de(expr: str):
    """(nombre_sugerido, tipo) para un ${...} o variable de plantilla."""
    e = expr.strip()
    m = RE_NUMCALL.match(e)
    if m:
        return _ultimo_ident(m.group(1)), "int"
    if RE_ENC.match(e):
        return _ultimo_ident(RE_ENC.match(e).group(1)), "str"
    if e.startswith("+") and RE_IDENT.match(e[1:].strip()):
        return e[1:].strip(), "int"
    if RE_IDENT.match(e):
        return e, ("int" if e.lower() in ("page", "limit", "offset", "id") else "str")
    if re.match(r"^[A-Za-z_$][\w$.]*$", e):
        u = _ultimo_ident(e)
        return u, ("int" if u.lower() in ("page", "limit", "offset", "id") else "str")
    return "n", "str"


def _ultimo_ident(e: str) -> str:
    p = re.split(r"[.\[]", e)
    for x in reversed(p):
        x = x.strip("[] ()")
        if x and re.match(r"^[A-Za-z_$][\w$]*$", x):
            return x
    return "n"


def _partir_plantilla(t: str):
    """`...${x}...` -> lista de ('txt', s) | ('ph', expr)."""
    out = []
    i = 0
    n = len(t)
    buf = []
    while i < n:
        if t[i] == "\\" and i + 1 < n:
            buf.append(t[i:i + 2])
            i += 2
            continue
        if t[i] == "$" and i + 1 < n and t[i + 1] == "{":
            if buf:
                out.append(("txt", _desesc("".join(buf))))
                buf = []
            j = i + 2
            prof = 0
            while j < n:
                c = t[j]
                if c in "'\"`":
                    j = _salta_cadena(t, j)
                    continue
                if c == "{":
                    prof += 1
                elif c == "}":
                    if prof == 0:
                        break
                    prof -= 1
                j += 1
            out.append(("ph", t[i + 2:j]))
            i = j + 1
            continue
        buf.append(t[i])
        i += 1
    if buf:
        out.append(("txt", _desesc("".join(buf))))
    return out


class BlobJS:
    """Contexto de un blob: constantes de cadena y base URL conocidas."""

    def __init__(self, txt: str):
        self.t = txt
        self.const = {}
        for m in RE_CONST_DECL.finditer(txt):
            if len(self.const) < 800:
                self.const[m.group(1)] = _desesc(m.group(3))
        for m in RE_CONST_PROP.finditer(txt):
            k = m.group(1)
            if k not in self.const and len(self.const) < 800:
                self.const[k] = _desesc(m.group(3))
        self.base = ""
        for k, v in self.const.items():
            kl = k.lower()
            if ("baseurl" in kl or "base_url" in kl or "api_url" in kl or "apiurl" in kl
                    or "api_base" in kl or "apibase" in kl or "base_api" in kl
                    or "backend" in kl or "api_host" in kl or "apihost" in kl):
                if v.startswith(("http://", "https://", "/")) and not self.base:
                    self.base = v

    def resuelve(self, ident: str):
        return self.const.get(ident)

    def composicion(self, expr: str):
        """expr -> (url_template, param_names) o None si no reduce."""
        out = []
        phs = []
        for p in _partir_suma(expr):
            p = p.strip()
            while p.startswith("(") and p.endswith(")") and _balanceado(p[1:-1]):
                p = p[1:-1].strip()
            if len(p) >= 2 and p[0] == p[-1] and p[0] in "'\"":
                out.append(_desesc(p[1:-1]))
                continue
            if len(p) >= 2 and p[0] == "`" and p[-1] == "`":
                inner = p[1:-1]
                if "${" in inner:
                    for tipo, v in _partir_plantilla(inner):
                        if tipo == "txt":
                            out.append(v)
                        else:
                            rv = self.resuelve(v.strip()) if RE_IDENT.match(v.strip()) else None
                            if rv is not None:
                                out.append(rv)
                                continue
                            nom, tip = _tipo_de(v)
                            out.append("{" + nom + "}")
                            phs.append((nom, tip))
                else:
                    out.append(_desesc(inner))
                continue
            v = self.resuelve(p)
            if v is not None:
                out.append(v)
                continue
            m = RE_NUMCALL.match(p) or RE_ENC.match(p)
            if m:
                nom, tip = _tipo_de(p)
                out.append("{" + nom + "}")
                phs.append((nom, tip))
                continue
            if re.match(r"^[A-Za-z_$][\w$.]*$", p):
                nom, tip = _tipo_de(p)
                out.append("{" + nom + "}")
                phs.append((nom, tip))
                continue
            # opaco: no se puede plegar
            return None
        return "".join(out), phs


def _balanceado(s: str) -> bool:
    prof = 0
    i = 0
    while i < len(s):
        c = s[i]
        if c in "'\"`":
            i = _salta_cadena(s, i)
            continue
        if c in "([{":
            prof += 1
        elif c in ")]}":
            prof -= 1
            if prof < 0:
                return False
        i += 1
    return prof == 0


def _normaliza(camino: str) -> str:
    """Normaliza la ruta (ya sin esquema/host/query): placeholders -> {n}."""
    # los placeholders ya vienen como {nom}; pasan a centinela para no romper
    # normaliza_path y al final se sustituyen por {n}
    c = re.sub(r"\{[^}/]*\}", "\x00", camino)
    np = S.normaliza_path(c)
    return np.replace("\x00", "{n}")


def _camino_de(url_tpl: str) -> str:
    """Ruta de un URL plantilla; los absolutos pierden esquema+host."""
    c = url_tpl.split("?", 1)[0].split("#", 1)[0]
    if re.match(r"^(?:https?:|wss?:)?//", c, re.I):
        try:
            p = urlsplit(c if not c.startswith("//") else "https:" + c).path
            return p or "/"
        except Exception:
            return "/"
    return c or "/"


def _params(url_tpl: str, phs: list, src: str):
    """Params de ruta (placeholders del camino) y de query (k=v)."""
    out = []
    vistos = set()
    camino, sep, q = url_tpl.partition("?")
    for nom, tip in phs:
        # solo los que quedan en el camino (no los de query, se recogen abajo)
        if ("{" + nom + "}") in camino:
            if ("p", nom) in vistos:
                continue
            vistos.add(("p", nom))
            out.append({"n": nom, "in": "path", "type": tip, "src": src})
    if sep and q:
        for par in q.split("#", 1)[0].split("&"):
            if not par:
                continue
            if "=" in par:
                k, v = par.split("=", 1)
            else:
                k, v = par, ""
            k = k.strip()
            if not k or len(k) > 100:
                continue
            ph = re.match(r"^\{([^}]+)\}$", v)
            if ph:
                nom = ph.group(1)
                tip = "str"
                for pn, pt in phs:
                    if pn == nom:
                        tip = pt
                if ("q", k) in vistos:
                    continue
                vistos.add(("q", k))
                out.append({"n": k[:100], "in": "query", "type": tip, "src": src})
            else:
                if ("q", k) in vistos:
                    continue
                vistos.add(("q", k))
                tip = "int" if re.fullmatch(r"-?\d{1,12}", v) else "str"
                out.append({"n": k[:100], "in": "query", "type": tip, "src": src})
    return out


def _auth_hint(txt: str, pos: int) -> str:
    win = txt[max(0, pos - 200):pos + 400]
    if "Bearer" in win:
        return "Bearer"
    if "Authorization" in win or "authorization" in win:
        return "Authorization"
    if RE_AUTH_COOK.search(win):
        return "cookie"
    return "unknown"


def _metodo_de(txt: str, pos: int, default: str) -> str:
    win = txt[pos:pos + 400]
    m = RE_METHOD_OPT.search(win)
    if m:
        return m.group(2).upper()
    return default


def _base_y_host(url_tpl: str, domain: str, base: str):
    """Devuelve (host, base_url, reconstructible, tpl_con_host)."""
    u = url_tpl
    if u.startswith("//"):
        u = "https:" + u
    if re.match(r"^(?:https?|wss?)://", u, re.I):
        try:
            tu = urlsplit(u)
            return (tu.hostname or "").lower(), f"{tu.scheme}://{tu.netloc}", 1, u
        except Exception:
            return "", "", 0, u
    if base:
        b = base if re.match(r"^https?://", base, re.I) else "https://" + domain + base
        try:
            tu = urlsplit(b)
            host = (tu.hostname or "").lower()
            full = b.rstrip("/") + "/" + u.lstrip("/")
            return host, f"{tu.scheme}://{tu.netloc}", 1, full
        except Exception:
            pass
    if domain and u.startswith("/"):
        return domain, f"https://{domain}", 1, f"https://{domain}{u}"
    return "", "", 0, u


def _gql_op(txt: str) -> str:
    m = re.search(r"\b(?:query|mutation|subscription)\s+([A-Za-z_]\w*)", txt[:4000])
    return m.group(1) if m else ""


def analiza_js(txt: str, sha: str, url: str, domain: str, ts: int) -> dict:
    """Extrae endpoints de un blob JS (texto ya decodificado)."""
    out = {"endpoints": [], "gql": 0, "calls": 0}
    ctx = BlobJS(txt)

    def add(expr_txt: str, method: str, pos: int, kind: str, gqlop: str = ""):
        comp = ctx.composicion(expr_txt)
        if comp is None:
            return
        url_tpl, phs = comp
        if not url_tpl or len(url_tpl) > 1000:
            return
        # descarta basura: sin / ni ? ni http
        if not ("/" in url_tpl or url_tpl.startswith(("http", "//"))):
            return
        host, base_url, rec, full = _base_y_host(url_tpl, domain, ctx.base)
        camino = _camino_de(url_tpl)
        pn = _normaliza(camino)
        params = _params(url_tpl, phs, kind.replace("js_", ""))
        nph = len(re.findall(r"\{[^}]+\}", url_tpl))
        if nph == 0:
            conf = 0.95
        elif nph == 1:
            conf = 0.8
        else:
            conf = 0.5
        if not rec:
            conf = min(conf, 0.5)
        eid = hashlib.sha1(f"{domain}|{method}|{pn}".encode("utf-8")).hexdigest()
        out["calls"] += 1
        out["endpoints"].append({
            "id": eid, "domain": domain, "host": host, "method": method,
            "path": camino[:500], "path_norm": pn,
            "params": params, "base_url": base_url[:300], "graphql_op": gqlop,
            "source_sha": sha, "source_url": url[:500], "source_kind": kind,
            "confidence": conf, "reconstructible": rec,
            "auth_hint": _auth_hint(txt, pos), "first_seen": ts, "last_seen": ts,
        })

    # fetch(...)  [tambien fetch ( ...]
    for m in (RE_FETCH.finditer(txt) if "fetch" in txt else ()):
        i = m.end()
        if i >= len(txt):
            continue
        e = _lee_expresion(txt, i)
        if not e:
            continue
        meth = _metodo_de(txt, i, "GET")
        add(e, meth, i, "js_fetch")

    # axios.get/post/...
    for m in (RE_AXIOS_M.finditer(txt) if "axios" in txt else ()):
        meth = m.group(1).upper()
        i = m.end()
        e = _lee_expresion(txt, i)
        if e:
            add(e, meth, i, "js_axios")

    # axios({url, method})
    for m in (RE_AXIOS_OBJ.finditer(txt) if "axios" in txt else ()):
        obj = txt[m.end():m.end() + 2000]
        mu = RE_URL_OBJ.search(obj)
        if not mu:
            continue
        e = mu.group(1) + mu.group(2) + mu.group(1)
        mm = RE_METHOD_OPT.search(obj)
        meth = mm.group(2).upper() if mm else "GET"
        add(e, meth, m.end(), "js_axios")

    # $.ajax({url, method/type})
    for m in (RE_JQ_AJAX.finditer(txt) if ("$" in txt or "jQuery" in txt) else ()):
        obj = txt[m.end():m.end() + 2000]
        mu = RE_URL_OBJ.search(obj)
        if not mu:
            continue
        e = mu.group(1) + mu.group(2) + mu.group(1)
        mm = RE_METHOD_OPT.search(obj)
        meth = mm.group(2).upper() if mm else "GET"
        add(e, meth, m.end(), "js_jquery")

    for m in (RE_JQ_M.finditer(txt) if ("$" in txt or "jQuery" in txt) else ()):
        meth = "POST" if m.group(1).lower() == "post" else "GET"
        i = m.end()
        e = _lee_expresion(txt, i)
        if e:
            add(e, meth, i, "js_jquery")

    # xhr.open("GET", url)
    for m in (RE_XHR_OPEN.finditer(txt) if "open" in txt else ()):
        meth = m.group(2).upper()
        i = m.end()
        e = _lee_expresion(txt, i)
        if e:
            add(e, meth, i, "js_xhr")

    # WebSocket / EventSource
    for m in (RE_WS.finditer(txt) if ("WebSocket" in txt or "EventSource" in txt) else ()):
        kind = "js_ws" if m.group(1) == "WebSocket" else "js_sse"
        i = m.end()
        e = _lee_expresion(txt, i)
        if e:
            add(e, "GET", i, kind)

    # sendBeacon(url)
    for m in (RE_BEACON.finditer(txt) if "sendBeacon" in txt else ()):
        i = m.end()
        e = _lee_expresion(txt, i)
        if e:
            add(e, "POST", i, "js_beacon")

    # gql`...` / graphql(...)
    for m in (RE_GQL.finditer(txt) if ("gql" in txt or "graphql" in txt) else ()):
        i = m.end()
        j = txt.find("`", i)
        if j < 0:
            j = min(len(txt), i + 4000)
        cuerpo = txt[i:j]
        op = _gql_op(cuerpo)
        if not op:
            continue
        out["gql"] += 1
        base = ctx.base
        u = (base.rstrip("/") if base and base.startswith(("http", "/")) else "") + "/graphql"
        add(repr(u), "POST", i, "js_gql", gqlop=op)

    return out


# ------------------------------------------------------------------ recorrido
def abre_db(path: str):
    return S.abre_db(path)


def corre(packs, man=None, db=None, json_out=None, limite=0):
    t0 = time.perf_counter()
    man = man or {}
    con = abre_db(db) if db else None
    ts = int(time.time())
    n_blobs = n_bytes = n_trig = 0
    por_kind = collections.Counter()
    por_conf = collections.Counter()
    ep = {}
    dom_ep = set()
    dom_all = set()
    hosts = collections.Counter()
    n_recon = 0
    n_calls = 0
    muestra = []
    for ruta in packs:
        pp = Path(ruta)
        for sha, blob, dom, url in S.itera_ruta(pp, man):
            n_blobs += 1
            n_bytes += len(blob)
            if limite and n_blobs >= limite:
                break
            if not any(t in blob for t in TRIGGERS):
                continue
            n_trig += 1
            txt = blob.decode("utf-8", "replace")
            r = analiza_js(txt, sha, url, dom, ts)
            n_calls += r["calls"]
            for e in r["endpoints"]:
                eid = e["id"]
                por_kind[e["source_kind"]] += 1
                if dom:
                    dom_all.add(dom)
                    if e["params"]:
                        dom_ep.add(dom)
                if e["host"]:
                    hosts[e["host"]] += 1
                if e["reconstructible"]:
                    n_recon += 1
                if eid in ep:
                    v = ep[eid]
                    v["params"] = S._merge_params(v["params"], e["params"])
                    if e["confidence"] > v["confidence"]:
                        v["confidence"] = e["confidence"]
                    v["reconstructible"] = max(v["reconstructible"], e["reconstructible"])
                    v["last_seen"] = max(v["last_seen"], e["last_seen"])
                    if e["auth_hint"] != "unknown":
                        v["auth_hint"] = e["auth_hint"]
                    if e["graphql_op"] and not v["graphql_op"]:
                        v["graphql_op"] = e["graphql_op"]
                else:
                    ep[eid] = e
            if limite and n_blobs >= limite:
                break
        if limite and n_blobs >= limite:
            break

    if con is not None:
        filas = []
        for e in ep.values():
            filas.append((e["id"], e["domain"], e["host"], e["method"], e["path"],
                          e["path_norm"],
                          json.dumps(e["params"], ensure_ascii=False, separators=(",", ":")),
                          e["base_url"], e["graphql_op"], e["source_sha"], e["source_url"],
                          e["source_kind"], e["confidence"], e["reconstructible"],
                          e["auth_hint"], e["first_seen"], e["last_seen"]))
            por_conf[e["confidence"]] += 1
        con.executemany(
            "insert or replace into endpoints values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", filas)
        con.commit()
        con.close()
    else:
        for e in ep.values():
            por_conf[e["confidence"]] += 1
    seg = time.perf_counter() - t0
    res = {
        "packs": [str(p) for p in packs],
        "blobs": n_blobs, "bytes": n_bytes, "seg": round(seg, 3),
        "blobs_con_disparador": n_trig, "calls": n_calls,
        "endpoints": len(ep),
        "reconstructible": n_recon,
        "pct_reconstructible": round(100.0 * n_recon / max(1, n_calls), 1),
        "domains": len(dom_all),
        "domains_con_endpoints": len(dom_ep),
        "pct_dom_endpoints": round(100.0 * len(dom_ep) / max(1, len(dom_all)), 1),
        "por_kind": dict(por_kind),
        "por_conf": {str(k): v for k, v in sorted(por_conf.items())},
        "hosts_top": hosts.most_common(25),
    }
    if json_out:
        Path(json_out).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description="M10: sintetizador de endpoints JS/HTML")
    ap.add_argument("packs", nargs="+")
    ap.add_argument("--manifiesto", default="")
    ap.add_argument("--db", default="")
    ap.add_argument("--json", dest="json_out", default="")
    ap.add_argument("--limite", type=int, default=0)
    a = ap.parse_args(argv)
    man = S.carga_manifiesto(a.manifiesto) if a.manifiesto else {}
    res = corre(a.packs, man=man, db=a.db or None, json_out=a.json_out or None, limite=a.limite)
    print(json.dumps({k: res[k] for k in (
        "blobs", "bytes", "seg", "blobs_con_disparador", "calls", "endpoints",
        "reconstructible", "pct_reconstructible", "domains", "domains_con_endpoints",
        "pct_dom_endpoints")}, ensure_ascii=True))


if __name__ == "__main__":
    main()
