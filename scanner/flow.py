#!/usr/bin/env python3
"""M8a — flujo fuente->sink heuristico (flow_conf 0..3) sobre packs de blobs.

Lee un pack (`<<<SHA:...>>>` + cuerpo + `<<<END>>>`), aplica las reglas
`kind: sink` de `rules/packs/04-web.yaml` y clasifica cada sink con la
cascada del brief (M8):

  0 argumento literal/constante, fin de ventana, sink en comentario/cadena
  1 identificador cuya asignacion mas cercana es un literal (o flujo sanitizado)
  2 fuente y sink en la misma funcion/bloque con propagacion directa
  3 fuente en otra funcion/modulo o via helper (getParam, URLSearchParams, ...)

No es un AST: un mini-lexer de bytes y una ventana de +-4 KB alrededor del
sink bastan para tokenizar identificadores, asignaciones y comillas.

Uso:
  python scanner/flow.py PACK_O_DIR [--db flows.db] [--json out.json]
  python scanner/flow.py PACK --muestra 50 --muestra-out muestras.txt

La tabla `flows` (schema del brief) se escribe con --db.  `sink_off` es el
offset en bytes dentro del cuerpo del blob, igual que `facts.col`.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

AQUI = Path(__file__).resolve().parent
RAIZ = AQUI.parent
RULES = RAIZ / "rules" / "packs" / "04-web.yaml"

HEAD = b"\n<<<SHA:"
TAIL = b"\n<<<END>>>\n"
WIN = 4096
MAX_TOPE_RHS = 400

PALABRAS = {
    "true", "false", "null", "undefined", "new", "typeof", "void", "this",
    "super", "instanceof", "in", "of", "function", "return", "await", "async",
    "delete", "yield", "else", "do", "while", "for", "if", "NaN", "Infinity",
}
RE_IDENT = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$]*")
RE_ATRIB = re.compile(rb"(?<![\w$.])([A-Za-z_$][A-Za-z0-9_$]*)\s*(\+?=)(?!=|>)\s*")

# Fuentes de datos controlables por el atacante (brief M8).
FUENTES = [
    ("location.search", re.compile(rb"\blocation\s*\.\s*search\b", re.I)),
    ("location.hash", re.compile(rb"\blocation\s*\.\s*hash\b", re.I)),
    ("location.href", re.compile(rb"\blocation\s*\.\s*href\b", re.I)),
    ("location.pathname", re.compile(rb"\blocation\s*\.\s*pathname\b", re.I)),
    ("document", re.compile(
        rb"\bdocument\s*\.\s*(?:URL|documentURI|referrer|cookie|domain)\b", re.I)),
    ("window.name", re.compile(rb"\bwindow\s*\.\s*name\b", re.I)),
    ("storage", re.compile(
        rb"\b(?:localStorage|sessionStorage)\s*(?:\.\s*(?:getItem|key)\s*\(|\[)", re.I)),
    ("history.state", re.compile(rb"\bhistory\s*\.\s*state\b", re.I)),
    ("message", re.compile(
        rb"\b(?:e|ev|evt|event|msg|message)\s*\.\s*data\b", re.I)),
    ("URLSearchParams", re.compile(rb"\bURLSearchParams\b")),
    ("opener", re.compile(rb"\b(?:window\s*\.\s*)?opener\b", re.I)),
    ("BroadcastChannel", re.compile(rb"\bBroadcastChannel\b")),
    ("IndexedDB", re.compile(rb"\bindexedDB\b", re.I)),
    ("helper", re.compile(
        rb"\b(?:getParam|getParams|getQueryParam|getQueryString|getUrlParam"
        rb"|getURLParam|getParameterByName|getParameter|getQueryVariable"
        rb"|getSearchParam|useSearchParams|useParams|useQuery|decodeURIComponent"
        rb"|decodeURI)\b", re.I)),
]
RE_SAN = re.compile(
    rb"\b(?:DOMPurify\s*\.\s*sanitize|sanitize\s*\(|escapeHtml\s*\("
    rb"|encodeURIComponent\s*\(|encodeURI\s*\(|textContent\b|createTextNode\s*\("
    rb"|Number\s*\(|parseInt\s*\(|parseFloat\s*\()", re.I)
RE_AYUDA = re.compile(
    rb"\b(?:getParam|getParams|getQueryParam|getQueryString|getUrlParam"
    rb"|getURLParam|getParameterByName|getParameter|getQueryVariable"
    rb"|getSearchParam|useSearchParams|useParams|useQuery|decodeURIComponent"
    rb"|decodeURI|URLSearchParams)\b", re.I)
RE_FUNCION = re.compile(rb"\bfunction\b|=>")
# `x || window.location.href` es el idioma de "vuelve a la pagina actual si x
# falta": el location.href es el valor por defecto, no una fuente del flujo.
RE_FALLBACK = re.compile(
    rb"\|\|\s*(?:(?:window|document|top|self|parent)\s*\.\s*)?location\s*\.\s*href\s*$")


def _sin_fallback(expr: bytes) -> bytes:
    while True:
        m = RE_FALLBACK.search(expr)
        if not m:
            return expr
        expr = expr[:m.start()].rstrip()


# --------------------------------------------------------------------------- YAML
def _val(v: str):
    v = v.strip()
    if v.startswith('"'):
        try:
            return json.loads(v)
        except Exception:
            return v.strip('"')
    if len(v) >= 2 and v.startswith("'") and v.endswith("'"):
        return v[1:-1].replace("''", "'")
    if v.startswith("["):
        try:
            return json.loads(v)
        except Exception:
            return [x.strip().strip("\"'") for x in v[1:-1].split(",") if x.strip()]
    return v


def carga_reglas_sink(ruta: str | Path = RULES):
    txt = Path(ruta).read_text(encoding="utf-8")
    out = []
    for b in re.split(r"(?m)^- ", txt)[1:]:
        campos = {}
        for line in b.splitlines():
            m = re.match(r"^(?:  )?([a-z_]+):\s*(.*)$", line)
            if m and m.group(1) not in campos:
                campos[m.group(1)] = _val(m.group(2))
        if campos.get("kind") != "sink" or not str(campos.get("id", "")).startswith("sink-"):
            continue
        rx = campos.get("rx")
        if not isinstance(rx, str):
            continue
        kw = campos.get("kw") or []
        if isinstance(kw, str):
            kw = [kw]
        out.append({
            "id": campos.get("id", ""),
            "rx": re.compile(rx.encode("utf-8")),
            "kw": [str(k).lower().encode("utf-8") for k in kw],
        })
    return out


# ------------------------------------------------------------------ lexer minimo
def estado_bytes(seg: bytes) -> str:
    """Estado sintactico al final de `seg` (code/line/block/htmlc/str)."""
    st, q, i, n = "code", 0, 0, len(seg)
    while i < n:
        c = seg[i]
        if st == "code":
            if c == 47 and i + 1 < n and seg[i + 1] == 42:
                st, i = "block", i + 2
                continue
            if c == 47 and i + 1 < n and seg[i + 1] == 47 and (i == 0 or seg[i - 1] != 58):
                st, i = "line", i + 2
                continue
            if c == 60 and seg.startswith(b"<!--", i):
                st, i = "htmlc", i + 4
                continue
            if c in (39, 34, 96):
                st, q, i = "str", c, i + 1
                continue
            i += 1
            continue
        if st == "block":
            if c == 42 and i + 1 < n and seg[i + 1] == 47:
                st, i = "code", i + 2
                continue
            i += 1
            continue
        if st == "line":
            i += 1
            continue
        if st == "htmlc":
            if seg.startswith(b"-->", i):
                st, i = "code", i + 3
                continue
            i += 1
            continue
        if st == "str":
            if c == 92:
                i += 2
                continue
            if c == q:
                st, i = "code", i + 1
                continue
            i += 1
            continue
    return st


RE_TOKEN = re.compile(
    rb"(?<!:)//[^\n]*"
    rb"|/\*.*?\*/"
    rb"|<!--.*?-->"
    rb'|"(?:\\.|[^"\\])*"'
    rb"|'(?:\\.|[^'\\])*'"
    rb"|`(?:\\.|[^`\\])*`",
    re.S,
)


def en_no_codigo(blob: bytes, off: int, win_start: int) -> str:
    """Devuelve block/htmlc/line/str si `off` cae ahi, o '' si cae en codigo."""
    w = blob[win_start:off]
    j = w.rfind(b"/*")
    if j >= 0 and w.rfind(b"*/", j) < j:
        return "block"
    k = w.rfind(b"<!--")
    if k >= 0 and w.rfind(b"-->", k) < k:
        return "htmlc"
    nl = w.rfind(b"\n")
    seg = w[nl + 1:] if nl >= 0 else w
    st = estado_bytes(seg)
    if st in ("line", "block", "htmlc", "str"):
        return st
    return ""


def estado_por_pos(blob: bytes, offsets):
    """Para offsets ordenados devuelve el tipo de token ('comment'/'string'/'')
    en que cae cada uno.  Un unico recorrido de tokens (C-level) por blob."""
    offsets = list(offsets)
    if not offsets:
        return []
    res = [""] * len(offsets)
    k = 0
    for tm in RE_TOKEN.finditer(blob):
        ini, fin = tm.start(), tm.end()
        if ini > offsets[-1]:
            break
        tipo = "comment" if tm.group(0)[:2] in (b"//", b"/*") or tm.group(0)[:4] == b"<!--" else "string"
        while k < len(offsets) and offsets[k] < ini:
            k += 1
        while k < len(offsets) and offsets[k] < fin:
            res[k] = tipo
            k += 1
    return res


def es_literal(expr: bytes) -> bool:
    """True si `expr` no tiene ningun identificador ni plantilla dinamica."""
    i, n = 0, len(expr)
    while i < n:
        c = expr[i]
        if c in (39, 34):
            q = c
            i += 1
            while i < n and expr[i] != q:
                if expr[i] == 92:
                    i += 1
                i += 1
            i += 1
            continue
        if c == 96:  # template literal
            j = expr.find(b"`", i + 1)
            seg = expr[i + 1:(j if j >= 0 else n)]
            if b"${" in seg:
                return False
            i = (j + 1) if j >= 0 else n
            continue
        if (65 <= c <= 90) or (97 <= c <= 122) or c in (95, 36):
            m = RE_IDENT.match(expr, i)
            w = m.group(0).decode("ascii", "ignore")
            if w not in PALABRAS:
                return False
            i = m.end()
            continue
        if 48 <= c <= 57:
            i += 1
            while i < n and (chr(expr[i]).isalnum() or expr[i] in (46, 95)):
                i += 1
            continue
        i += 1
    return True


def _fuente(seg: bytes):
    for kind, rx in FUENTES:
        m = rx.search(seg)
        if m:
            return kind, m.group(0).decode("utf-8", "replace")[:80]
    return None, ""


def _sanitizador(seg: bytes) -> str:
    m = RE_SAN.search(seg)
    return m.group(0).decode("utf-8", "replace")[:60] if m else ""


def _ayuda(seg: bytes) -> str:
    m = RE_AYUDA.search(seg)
    return m.group(0).decode("utf-8", "replace")[:60] if m else ""


def _cruza_funcion(win: bytes, desde: int, hasta: int) -> bool:
    return bool(RE_FUNCION.search(win, desde, hasta))


def _lee_rhs(win: bytes, start: int) -> bytes:
    n = len(win)
    i, depth, ini = start, 0, start
    while i < n and i - ini < MAX_TOPE_RHS:
        c = win[i]
        if c in (39, 34, 96):
            q = c
            i += 1
            while i < n and win[i] != q:
                if win[i] == 92:
                    i += 1
                i += 1
            i += 1
            continue
        if c in (40, 91, 123):
            depth += 1
            i += 1
            continue
        if c in (41, 93, 125):
            if depth == 0:
                break
            depth -= 1
            i += 1
            continue
        if depth == 0 and c in (59, 10, 44):
            break
        i += 1
    return win[start:i]


def _clasifica_rhs(rhs: bytes, win: bytes, pos: int, uso: int, depth: int, vistos: set,
                   wmask=None):
    if not rhs.strip():
        return None
    rhs = _sin_fallback(rhs)
    if not rhs.strip():
        return None
    kind, mat = _fuente(rhs)
    san = _sanitizador(rhs)
    if kind and san:
        return (1, kind, mat, san)
    if kind:
        conf = 3 if _ayuda(rhs) else 2
        if conf < 3 and _cruza_funcion(win, pos + len(rhs), uso):
            conf = 3
        return (conf, kind, mat, "")
    ay = _ayuda(rhs)
    if ay:
        return (3, "helper", ay, "")
    if es_literal(rhs):
        return (1, "", "", "")
    if depth <= 0:
        return None
    for m in RE_IDENT.finditer(rhs):
        w = m.group(0).decode("ascii", "ignore")
        if w in PALABRAS or w in vistos:
            continue
        sub = _traza(w.encode("ascii"), win, uso, depth - 1, vistos | {w.encode("ascii")}, wmask)
        if sub:
            conf, sk, sm, ss = sub
            if conf < 3 and _cruza_funcion(win, pos + len(rhs), uso):
                conf = 3
            return (conf, sk, sm, ss)
    return None


def _enmascara(win: bytes) -> bytes:
    """Copia de `win` con el interior de cadenas y comentarios en espacios.

    Evita que `_traza` lea `url=` dentro de `"workspace.do?url="` como una
    asignacion.  Misma longitud: los offsets siguen alineados con `win`.
    """
    out = bytearray(win)
    for tm in RE_TOKEN.finditer(win):
        g = tm.group(0)
        if g[:2] in (b"//", b"/*") or g[:4] == b"<!--" or g[:1] in (b'"', b"'", b"`"):
            for i in range(tm.start(), tm.end()):
                out[i] = 0  # NUL: no es \s ni \w, asi RE_ATRIB no se come el literal
    return bytes(out)


def _traza(ident: bytes, win: bytes, uso: int, depth: int, vistos: set, wmask=None):
    if depth <= 0 or len(vistos) > 6:
        return None
    if wmask is None:
        wmask = _enmascara(win[:uso]) + win[uso:]
    ms = [m for m in RE_ATRIB.finditer(wmask, 0, uso)
          if m.group(1) == ident and m.end() <= uso]
    if not ms:
        return None
    resultados = []
    for m in reversed(ms):
        op = m.group(2)
        rhs = _lee_rhs(win, m.end())
        res = _clasifica_rhs(rhs, win, m.end(), uso, depth - 1, vistos | {ident}, wmask)
        if res is not None and res[0] >= 2:
            return res
        if res is not None:
            resultados.append(res)
            if res[0] == 1 and res[3]:
                return res  # sanitizado: corta
        if op == b"=":
            break
    return resultados[-1] if resultados else None


def clasifica(blob: bytes, off: int, expr: bytes, win_start: int, nc: str = ""):
    """Devuelve (flow_conf, source_kind, source_text, sanitizer, snippet)."""
    if nc:
        return 0, nc, "", "", ""
    expr = _sin_fallback(expr.strip())
    if not expr:
        return 0, "literal", "", "", ""
    win = blob[win_start:off]
    uso = off - win_start
    kind, mat = _fuente(expr)
    san = _sanitizador(expr)
    if kind and san:
        return 1, kind, mat, san, ""
    if kind:
        conf = 3 if _ayuda(expr) else 2
        return conf, kind, mat, "", ""
    ay = _ayuda(expr)
    if ay:
        return 3, "helper", ay, "", ""
    if es_literal(expr):
        return 0, "literal", "", "", ""
    mejores = []
    wmask = _enmascara(win)
    for m in RE_IDENT.finditer(expr):
        w = m.group(0).decode("ascii", "ignore")
        if w in PALABRAS:
            continue
        sub = _traza(w.encode("ascii"), win, uso, 2, {w.encode("ascii")}, wmask)
        if sub:
            mejores.append(sub)
    if mejores:
        mejores.sort(key=lambda x: -x[0])
        conf, sk, sm, ss = mejores[0]
        return conf, sk, sm, ss, ""
    return 0, "unknown", "", "", ""


# ------------------------------------------------------------------- recorrido
def itera_pack(path: Path):
    data = path.read_bytes()
    pos = 0
    n = len(data)
    while True:
        a = data.find(HEAD, pos)
        if a < 0:
            break
        b = a + len(HEAD)
        sha = data[b:b + 64].decode("ascii", "ignore")
        fin_cab = data.find(b">>>\n", b)
        if fin_cab < 0:
            break
        ini = fin_cab + 4
        fin = data.find(TAIL, ini)
        if fin < 0:
            fin = n
        yield sha, data[ini:fin]
        pos = fin + len(TAIL) if fin + len(TAIL) <= n else n


def analiza_blob(blob: bytes, sha: str, reglas):
    low = blob.lower()
    hits = []
    for r in reglas:
        if r["kw"] and not any(k in low for k in r["kw"]):
            continue
        for m in r["rx"].finditer(blob):
            off = m.start()
            try:
                expr = m.group(1) if r["rx"].groups and m.lastindex else m.group(0)
            except IndexError:
                expr = m.group(0)
            if expr is None:
                expr = b""
            pre = b""
            if r["id"] == "sink-location-assign" and m.groups() and m.start(1) is not None:
                pre = blob[off:m.start(1)]
                p = re.sub(rb"\s+", b"", pre)
                if not (re.search(rb"\.href=(?!=)", p) or b".assign(" in p or b".replace(" in p):
                    continue
            hits.append((off, r["id"], expr))
    hits.sort(key=lambda x: x[0])
    tipos = estado_por_pos(blob, [h[0] for h in hits])
    out = []
    for (off, rid, expr), nc in zip(hits, tipos):
        win_start = max(0, off - WIN)
        conf, sk, sm, ss, _ = clasifica(blob, off, expr, win_start, nc)
        snip_ini = max(0, off - 120)
        snip = blob[snip_ini:off + 260].decode("utf-8", "replace")
        fid = hashlib.sha1(f"{sha}|{rid}|{off}".encode()).hexdigest()
        out.append({
            "id": fid,
            "sha": sha,
            "sink": rid,
            "sink_off": off,
            "sink_expr": expr.decode("utf-8", "replace")[:200],
            "source": sm,
            "source_kind": sk,
            "sanitizer": ss,
            "flow_conf": conf,
            "snippet": snip,
        })
    return out


def abre_db(path: str):
    c = sqlite3.connect(path)
    c.execute("""
        create table if not exists flows (
          id text primary key, domain text, sha text, url text, kind_hint text,
          sink text, sink_off integer, sink_expr text, source text,
          source_kind text, sanitizer text, flow_conf integer,
          snippet text, rule_id text, first_seen integer
        )""")
    return c


def corre(packs, db=None, muestra=0, muestra_out=None, solo="", dominio="",
          json_out=None, limite=0):
    t0 = time.perf_counter()
    reglas = carga_reglas_sink()
    if solo:
        reglas = [r for r in reglas if r["id"] == solo]
    if not reglas:
        raise SystemExit("sin reglas sink")
    rutas = []
    for p in packs:
        pp = Path(p)
        if pp.is_dir():
            rutas += sorted(pp.glob("*.bin"))
        else:
            rutas.append(pp)
    con = abre_db(db) if db else None
    n_blobs = n_bytes = 0
    por_sink = collections.Counter()
    por_conf = collections.Counter()
    por_conf_sink = collections.defaultdict(collections.Counter)
    por_sk = collections.Counter()
    muestras = []
    ts = int(time.time())
    for ruta in rutas:
        n_blobs_p = 0
        for sha, blob in itera_pack(ruta):
            n_blobs += 1
            n_blobs_p += 1
            n_bytes += len(blob)
            for row in analiza_blob(blob, sha, reglas):
                row["domain"] = dominio
                row["url"] = ""
                row["kind_hint"] = "html"
                row["rule_id"] = row["sink"]
                row["first_seen"] = ts
                por_sink[row["sink"]] += 1
                por_conf[row["flow_conf"]] += 1
                por_conf_sink[row["sink"]][row["flow_conf"]] += 1
                por_sk[row["source_kind"]] += 1
                if muestra and len(muestras) < muestra and row["flow_conf"] >= 2:
                    muestras.append(row)
                if con is not None:
                    con.execute(
                        "insert or replace into flows values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (row["id"], row["domain"], row["sha"], row["url"],
                         row["kind_hint"], row["sink"], row["sink_off"],
                         row["sink_expr"], row["source"], row["source_kind"],
                         row["sanitizer"], row["flow_conf"], row["snippet"],
                         row["rule_id"], row["first_seen"]))
            if limite and n_blobs >= limite:
                break
        if con is not None:
            con.commit()
        if limite and n_blobs >= limite:
            break
    if con is not None:
        con.close()
    seg = time.perf_counter() - t0
    ih = por_conf_sink.get("sink-innerhtml", collections.Counter())
    tot_ih = sum(ih.values())
    ge2 = sum(v for k, v in ih.items() if k >= 2)
    res = {
        "packs": [str(r) for r in rutas],
        "blobs": n_blobs,
        "bytes": n_bytes,
        "seg": round(seg, 3),
        "hits": sum(por_conf.values()),
        "por_sink": dict(por_sink),
        "por_conf": {str(k): v for k, v in sorted(por_conf.items())},
        "por_conf_sink": {k: {str(c): v for c, v in sorted(vv.items())}
                          for k, vv in por_conf_sink.items()},
        "por_source_kind": dict(por_sk),
        "innerhtml": {
            "total": tot_ih,
            "conf_ge2": ge2,
            "conserva_pct": round(100 * ge2 / tot_ih, 2) if tot_ih else 0.0,
            "baja_pct": round(100 * (1 - ge2 / tot_ih), 2) if tot_ih else 0.0,
            "por_conf": {str(c): v for c, v in sorted(ih.items())},
        },
    }
    if muestra_out:
        with open(muestra_out, "w", encoding="utf-8") as fh:
            for r in muestras[:muestra]:
                fh.write(f"=== conf={r['flow_conf']} {r['sink']} sha={r['sha'][:12]} "
                         f"off={r['sink_off']} source={r['source_kind']}:{r['source']}\n")
                fh.write(f"EXPR: {r['sink_expr']}\nSNIP: {r['snippet']}\n\n")
    if json_out:
        Path(json_out).write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                  encoding="utf-8")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description="M8a: flujo fuente->sink (flow_conf 0..3)")
    ap.add_argument("packs", nargs="+", help="pack .bin o directorio de packs")
    ap.add_argument("--db", default="", help="escribe la tabla flows en este sqlite")
    ap.add_argument("--json", dest="json_out", default="", help="vuelca metricas a JSON")
    ap.add_argument("--muestra", type=int, default=0, help="n muestras conf>=2")
    ap.add_argument("--muestra-out", default="", help="fichero de muestras")
    ap.add_argument("--solo", default="", help="analiza solo una regla sink")
    ap.add_argument("--dominio", default="", help="dominio para la tabla flows")
    ap.add_argument("--limite", type=int, default=0, help="maximo de blobs (pruebas)")
    a = ap.parse_args(argv)
    res = corre(a.packs, db=a.db or None, muestra=a.muestra,
                muestra_out=a.muestra_out or None, solo=a.solo,
                dominio=a.dominio, json_out=a.json_out or None, limite=a.limite)
    print(json.dumps({k: res[k] for k in ("blobs", "bytes", "seg", "hits",
                                          "por_conf", "innerhtml")}, ensure_ascii=True))


if __name__ == "__main__":
    main()
