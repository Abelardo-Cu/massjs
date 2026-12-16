#!/usr/bin/env python3
"""M9 — extractor de superficie HTML: formularios, parametros, CSRF, links,
handlers inline y postura.  Cero peticiones.

Lee packs (`<<<SHA:...>>>` + cuerpo + `<<<END>>>`) o directorios de datos con
`manifest.tsv` (sha <TAB> size <TAB> url) + `blobs/<sha>`, y extrae:

  forms       <form action method enctype> + inputs -> params tipados
  endpoints   accion de cada form como solicitud ejecutable (schema del brief)
  html_params <a href> con query -> pares nombre=valor reales
  flows       atributos on*= con sink DOM y fuente (kind_hint='html')
  posture     contadores por dominio (csrf, inputs, scripts sin SRI, iframes...)
  html_params meta csrf (name="csrf*") cuenta en posture.

Uso:
  python scanner/surface.py PACK_O_DIR [--manifiesto man.tsv] [--db out.db]
                            [--json out.json] [--limite N]
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import html
import json
import re
import sqlite3
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit

AQUI = Path(__file__).resolve().parent
if str(AQUI) not in sys.path:
    sys.path.insert(0, str(AQUI))
import flow as F  # noqa: E402  (misma tabla `flows` y mismas fuentes/sanitizadores)

HEAD = b"\n<<<SHA:"
TAIL = b"\n<<<END>>>\n"

RE_FORM = re.compile(rb"(?is)<form\b([^>]{0,4000})>(.*?)</form\s*>")
RE_INPUT = re.compile(rb"(?is)<(input|select|textarea|button)\b([^>]{0,4000})/?>")
RE_ANCHOR = re.compile(rb"(?is)<a\b([^>]{0,4000})>")
RE_META = re.compile(rb"(?is)<meta\b([^>]{0,2000})>")
RE_SCRIPT = re.compile(rb"(?is)<script\b([^>]{0,2000})>")
RE_FRAME = re.compile(rb"(?is)<(iframe|object|embed)\b([^>]{0,2000})>")
RE_HANDLER = re.compile(
    rb"(?is)<[a-z][a-z0-9:_-]*\b[^>]{0,4000}?\s(on[a-z]{3,20})\s*=\s*"
    rb"(?:\"([^\"]{0,4000})\"|'([^']{0,4000})')")
RE_COMMENT = re.compile(rb"(?s)<!--(.*?)-->")
RE_SCRIPT_BODY = re.compile(rb"(?is)(<script\b[^>]{0,2000}>)(.*?)(</script\s*>)")
RE_ATTR = re.compile(
    rb"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*"""
    rb"""(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?""")
RE_CSRF_NAME = re.compile(r"(?:csrf|xsrf)", re.I)
CSRF_NAMES = {"_token", "__requestverificationtoken", "authenticity_token",
              "csrfmiddlewaretoken", "_csrf", "_xsrf", "xsrf-token", "csrf-token"}
RE_SINK_ON = re.compile(
    rb"(?i)(innerHTML|outerHTML|document\s*\.\s*write(?:ln)?|insertAdjacentHTML|"
    rb"eval\s*\(|new\s+Function|window\s*\.\s*open|location\s*\.\s*(?:href|assign|replace)|"
    rb"setTimeout\s*\(|setInterval\s*\(|postMessage\s*\()")
RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RE_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
RE_DIGS = re.compile(r"\d+")
RE_TPL = re.compile(r"\{\{|\$\{|<%|<\?")

TIPO = {
    "hidden": "hidden", "text": "str", "email": "email", "password": "password",
    "number": "int", "tel": "tel", "url": "url", "date": "date",
    "datetime-local": "datetime", "checkbox": "bool", "radio": "enum",
    "file": "file", "submit": "submit", "button": "button", "reset": "submit",
    "search": "str", "range": "int", "color": "str", "time": "time",
    "month": "str", "week": "str", "image": "submit", "select": "enum",
    "textarea": "str",
}
MAX_PARAMS = 200


# ----------------------------------------------------------------- utilidades
def dominio_de(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


def normaliza_path(path: str) -> str:
    """Placeholders por segmento: uuid, hex largo, digitos -> {uuid}/{hex}/{n}."""
    if not path:
        return "/"
    out = []
    for seg in path.split("/"):
        if not seg:
            continue
        if RE_UUID.match(seg):
            seg = "{uuid}"
        elif re.match(r"^v\d+(?:\.\d+)?$", seg):
            pass  # version de API: v2 y v3 son endpoints distintos
        elif RE_HEX.match(seg):
            seg = "{hex}"
        elif RE_DIGS.search(seg):
            seg = RE_DIGS.sub("{n}", seg)
        out.append(seg)
    return "/" + "/".join(out)


def attrs_de(b: bytes) -> dict:
    out = {}
    for m in RE_ATTR.finditer(b):
        k = m.group(1).decode("ascii", "ignore").lower()
        if k in out:
            continue
        v = (m.group(2) if m.group(2) is not None
             else m.group(3) if m.group(3) is not None else m.group(4))
        if v is None:
            v = b""
        if len(v) > 2000:
            v = v[:2000]
        out[k] = html.unescape(v.decode("utf-8", "replace")).strip()
    return out


def es_csrf(nombre: str) -> bool:
    n = (nombre or "").strip().lower()
    return n in CSRF_NAMES or "csrf" in n or "xsrf" in n


def enmascara(blob: bytes) -> bytes:
    """Misma longitud: espacios en comentarios HTML y cuerpos de <script>.

    Asi `<form>` dentro de un comentario o de un literal JS no se confunde con
    un formulario real; las etiquetas <script ...> siguen presentes para la
    postura (SRI, origen).
    """
    if b"<!--" in blob:
        blob = RE_COMMENT.sub(lambda m: b" " * len(m.group(0)), blob)
    if b"<script" in blob.lower():
        def _sp(m):
            return m.group(1) + b" " * len(m.group(2)) + m.group(3)
        blob = RE_SCRIPT_BODY.sub(_sp, blob)
    return blob


# ------------------------------------------------------------------- analisis
def _params_entrada(body: bytes, method: str):
    params = []
    csrf = 0
    passwd = 0
    for m in RE_INPUT.finditer(body):
        clase = m.group(1).lower()
        a = attrs_de(m.group(2))
        nombre = (a.get("name") or "").strip()
        if not nombre:
            continue
        if clase == b"input":
            tipo = (a.get("type") or "text").strip().lower()
        else:
            tipo = clase.decode("ascii", "ignore")
            if tipo == "button" and "type" not in a:
                tipo = "submit"
        if tipo == "hidden" and es_csrf(nombre):
            csrf = 1
        if tipo == "password":
            passwd = 1
        p = {
            "n": nombre[:120],
            "in": "query" if method == "GET" else "body",
            "type": TIPO.get(tipo, "str"),
            "hidden": 1 if tipo == "hidden" else 0,
        }
        if "required" in a:
            p["req"] = 1
        if a.get("autocomplete"):
            p["ac"] = a["autocomplete"][:40]
        if a.get("maxlength") and a["maxlength"].isdigit():
            p["max"] = int(a["maxlength"])
        if len(params) < MAX_PARAMS:
            params.append(p)
    return params, csrf, passwd


def _merge_params(a: list, b: list) -> list:
    seen = {(p.get("n"), p.get("in")): p for p in a}
    out = list(a)
    for p in b:
        k = (p.get("n"), p.get("in"))
        if k not in seen:
            seen[k] = p
            out.append(p)
        else:
            # conserva la info mas rica del mismo parametro
            viejo = seen[k]
            for kk, vv in p.items():
                if kk not in viejo or (not viejo.get(kk) and vv):
                    viejo[kk] = vv
    return out


def analiza_blob(blob: bytes, sha: str, url: str = "", domain: str = "",
                 ts: int | None = None) -> dict:
    """Devuelve dict con forms, endpoints, params, flows, feats y tipos."""
    out = {"forms": [], "endpoints": [], "params": [], "flows": [],
           "feats": collections.Counter(), "tipos": collections.Counter()}
    if not blob or b"<" not in blob:
        return out
    low = blob.lower()
    es_html = (b"<html" in low or b"<!doctype" in low or b"<body" in low
               or b"<head" in low or b"<form" in low or b"<div" in low
               or b"<a " in low or b"<meta" in low)
    if not es_html:
        return out
    feats = out["feats"]
    feats["html_docs"] = 1
    ts = ts or int(time.time())
    sc = enmascara(blob)

    # comentarios HTML (pueden contener rutas/credenciales de dev: solo se cuentan)
    if b"<!--" in blob:
        feats["comments"] = sum(1 for _ in RE_COMMENT.finditer(blob))

    # postura: scripts, integridad, iframes/objects, meta csrf
    for m in RE_SCRIPT.finditer(sc):
        feats["scripts"] += 1
        a = attrs_de(m.group(1))
        src = a.get("src") or ""
        if src:
            feats["scripts_ext"] += 1
            if not a.get("integrity"):
                feats["scripts_ext_nosri"] += 1
            if a.get("crossorigin"):
                feats["scripts_crossorigin"] += 1
    for m in RE_FRAME.finditer(sc):
        tag = m.group(1).lower()
        a = attrs_de(m.group(2))
        feats["iframes"] += 1
        feats["frames_" + tag.decode("ascii", "ignore")] += 1
        src = a.get("src") or a.get("data") or ""
        h = dominio_de(urljoin(url, src)) if src else ""
        if tag == b"iframe" and src and h and h != domain:
            feats["iframes_cross"] += 1
    for m in RE_META.finditer(sc):
        a = attrs_de(m.group(1))
        if "csrf" in (a.get("name") or "").lower() and a.get("content"):
            feats["csrf_meta"] += 1

    # formularios -> forms + endpoints
    page = url or ""
    for m in RE_FORM.finditer(sc):
        fa = attrs_de(m.group(1))
        body = m.group(2)
        action_raw = (fa.get("action") or "").strip()
        arl = action_raw.lower()
        if arl.startswith("javascript:") or arl == "#":
            feats["forms_descartados"] += 1
            continue
        method = (fa.get("method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            feats["forms_descartados"] += 1
            continue
        params, csrf, passwd = _params_entrada(body, method)
        plantilla = bool(RE_TPL.search(action_raw))
        accion = action_raw if action_raw else page
        try:
            absu = urljoin(page if page else "", accion) if page else accion
            tu = urlsplit(absu)
        except Exception:
            tu = urlsplit("")
        host = (tu.hostname or "").lower()
        path = tu.path or ("/" if host or tu.scheme else "")
        if tu.scheme and tu.scheme not in ("http", "https"):
            feats["forms_descartados"] += 1
            continue
        # query de la accion -> params in=query
        if tu.query:
            qp = [{"n": n[:120], "in": "query", "type": "str", "hidden": 0}
                  for n, _v in parse_qsl(tu.query, keep_blank_values=True) if n][:40]
            params = _merge_params(params, qp)
        pn = normaliza_path(path)
        if plantilla:
            conf = 0.5
            recon = 0
        elif host and domain and host != domain:
            conf = 0.9
            recon = 1
        elif not action_raw:
            conf = 0.9 if (host or page) else 0.5
            recon = 1 if (host or page) else 0
        else:
            conf = 0.95
            recon = 1 if (host or path) else 0
        enctype = (fa.get("enctype") or "application/x-www-form-urlencoded").lower()
        pj = json.dumps(params, ensure_ascii=False, separators=(",", ":"))
        fid = hashlib.sha1(
            (f"{domain}|{method}|{pn}|" + ",".join(sorted(p["n"] for p in params)))
            .encode("utf-8")).hexdigest()
        out["forms"].append({
            "id": fid, "domain": domain, "source_sha": sha, "source_url": page,
            "action": absu[:2000], "host": host, "path": path[:1000],
            "path_norm": pn, "method": method, "enctype": enctype[:80],
            "params_json": pj, "n_params": len(params), "has_csrf": csrf,
            "has_password": passwd, "confidence": conf, "reconstructible": recon,
            "first_seen": ts,
        })
        if params:
            feats["forms_con_params"] += 1
        base = f"{tu.scheme}://{tu.netloc}" if tu.netloc else ""
        eid = hashlib.sha1(f"{domain}|{method}|{pn}".encode("utf-8")).hexdigest()
        out["endpoints"].append({
            "id": eid, "domain": domain, "host": host, "method": method,
            "path": path[:1000], "path_norm": pn, "params": params,
            "params_json": pj, "base_url": base[:300], "graphql_op": "",
            "source_sha": sha, "source_url": page, "source_kind": "html_form",
            "confidence": conf, "reconstructible": recon, "auth_hint": "unknown",
            "first_seen": ts, "last_seen": ts,
        })
        feats["forms"] += 1
        feats["forms_post" if method == "POST" else "forms_get"] += 1
        if csrf:
            feats["forms_csrf"] += 1
        if method == "POST" and not csrf:
            feats["forms_post_sin_csrf"] += 1
        if passwd:
            feats["forms_password"] += 1
        for p in params:
            out["tipos"][p["type"]] += 1

    # <a href> con query -> html_params (pares reales)
    n_links = 0
    for m in RE_ANCHOR.finditer(sc):
        n_links += 1
        a = attrs_de(m.group(1))
        href = a.get("href") or ""
        if "?" not in href:
            continue
        hl = href.lower()
        if hl.startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        h = href.split("#", 1)[0]
        if "?" not in h:
            continue
        feats["links_query"] += 1
        q = h.split("?", 1)[1]
        for nombre, valor in parse_qsl(q, keep_blank_values=True):
            if not nombre or len(nombre) > 100:
                continue
            if len(valor) > 200:
                valor = valor[:200]
            if len(out["params"]) < 500:
                out["params"].append((domain, nombre[:100], valor, sha, page[:300], ts))
    if n_links:
        feats["links"] = n_links

    # on*= inline -> flows kind html
    for m in RE_HANDLER.finditer(sc):
        ev = m.group(1).lower().decode("ascii", "ignore")
        val = m.group(2) if m.group(2) is not None else m.group(3)
        if not val:
            continue
        feats["inline_handlers"] += 1
        sm = RE_SINK_ON.search(val)
        if not sm:
            continue
        feats["handler_sinks"] += 1
        fuente_k, fuente_txt = F._fuente(val)
        san = F._sanitizador(val)
        conf = 0 if not fuente_k else (1 if san else 2)
        snip_ini = max(0, m.start() - 100)
        fid = hashlib.sha1(f"{sha}|htmlon|{m.start()}".encode()).hexdigest()
        out["flows"].append({
            "id": fid, "domain": domain, "sha": sha, "url": page,
            "kind_hint": "html", "sink": "html:" + ev, "sink_off": m.start(),
            "sink_expr": val.decode("utf-8", "replace")[:200],
            "source": fuente_txt, "source_kind": fuente_k,
            "sanitizer": san, "flow_conf": conf,
            "snippet": sc[snip_ini:m.start() + 260].decode("utf-8", "replace"),
            "rule_id": "html:" + ev, "first_seen": ts,
        })
        feats["handler_flows"] += 1
    return out


# --------------------------------------------------------------------- packs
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


def carga_manifiesto(path) -> dict:
    """sha -> url.  Acepta tsv (sha, size, url), jsonl {sha,url}, o dict JSON
    {sha: ["dominio\\turl"]} (formato de massjs.sha_de)."""
    p = Path(path)
    txt = p.read_text(encoding="utf-8", errors="replace")
    man = {}
    ls = [x for x in txt.splitlines() if x.strip()]
    if not ls:
        return man
    if ls[0].lstrip().startswith("{"):
        # jsonl o un dict JSON completo
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                for sha, v in obj.items():
                    url = ""
                    if isinstance(v, list) and v:
                        v = v[0]
                    if isinstance(v, str):
                        url = v.split("\t")[-1]
                    elif isinstance(v, dict):
                        url = v.get("url") or ""
                    man[sha] = url
                return man
        except Exception:
            pass
        for line in ls:
            try:
                o = json.loads(line)
                man[o.get("sha", "")] = o.get("url") or o.get("url_efectiva") or ""
            except Exception:
                continue
        return man
    for line in ls:
        parts = line.split("\t")
        if len(parts) >= 3 and parts[1].strip().isdigit():
            man[parts[0]] = parts[2].strip()
        elif len(parts) >= 2:
            man[parts[0]] = parts[1].strip()
    return man


def itera_datadir(pp: Path, man: dict):
    """Directorio con manifest.tsv y blobs/<sha>."""
    for sha, url in man.items():
        f = pp / "blobs" / sha
        try:
            data = f.read_bytes()
        except OSError:
            continue
        yield sha, data, dominio_de(url), url


def itera_ruta(ruta: Path, man: dict):
    """Genera (sha, blob, domain, url) desde fichero pack, directorio de packs
    o directorio de datos (manifest.tsv + blobs/)."""
    if ruta.is_dir():
        mf = ruta / "manifest.tsv"
        mj = ruta / "manifest.jsonl"
        local = dict(man)
        if mf.exists():
            local.update(carga_manifiesto(mf))
        elif mj.exists():
            local.update(carga_manifiesto(mj))
        if (ruta / "blobs").is_dir():
            yield from itera_datadir(ruta, local)
            return
        bins = sorted(ruta.glob("*.bin"))
        if not bins:
            # directorio de proyectos: cada subdirectorio puede tener su pack + manifest
            for sub in sorted(x for x in ruta.iterdir() if x.is_dir()):
                yield from itera_ruta(sub, man)
            return
        for p in bins:
            for sha, blob in itera_pack(p):
                url = local.get(sha, "")
                yield sha, blob, dominio_de(url), url
        return
    for sha, blob in itera_pack(ruta):
        url = man.get(sha, "")
        yield sha, blob, dominio_de(url), url


# ------------------------------------------------------------------------ db
def abre_db(path: str):
    c = sqlite3.connect(str(path))
    F.abre_db(path).close()  # asegura tabla flows y libera la conexion auxiliar
    c.execute("""
        create table if not exists forms (
          id text primary key, domain text, source_sha text, source_url text,
          action text, host text, path text, path_norm text, method text,
          enctype text, params_json text, n_params integer, has_csrf integer,
          has_password integer, confidence real, reconstructible integer,
          first_seen integer
        )""")
    c.execute("""
        create table if not exists endpoints (
          id text primary key, domain text, host text, method text, path text,
          path_norm text, params_json text, base_url text, graphql_op text,
          source_sha text, source_url text, source_kind text, confidence real,
          reconstructible integer, auth_hint text, first_seen integer,
          last_seen integer
        )""")
    c.execute("""
        create table if not exists html_params (
          domain text, name text, value text, source_sha text, source_url text,
          ts integer, primary key(domain, name, value, source_sha)
        )""")
    c.execute("""
        create table if not exists posture (
          domain text not null, feature text not null, value text, updated integer,
          primary key(domain, feature)
        )""")
    return c


def corre(packs, man=None, db=None, json_out=None, limite=0):
    t0 = time.perf_counter()
    man = man or {}
    rutas = []
    for p in packs:
        pp = Path(p)
        if pp.is_dir():
            rutas.append(pp)
        else:
            rutas.append(pp)
    ts = int(time.time())
    con = abre_db(db) if db else None
    n_blobs = n_bytes = n_html = 0
    por_feat = collections.Counter()
    por_tipo = collections.Counter()
    dom_html = set()
    dom_forms = set()
    dom_ep_params = set()
    dom_params = set()
    dom_csrf = set()
    conf_form = collections.Counter()
    ep = {}          # id -> row (con params list)
    params_vistos = set()
    n_forms = 0
    n_params = 0
    n_ep_params = 0
    h_conf = collections.Counter()
    posture = collections.defaultdict(collections.Counter)
    por_pack = []

    def _vuelca_ep(con):
        if con is None or not ep:
            return
        filas = []
        for e in ep.values():
            filas.append((e["id"], e["domain"], e["host"], e["method"], e["path"],
                          e["path_norm"],
                          json.dumps(e["params"], ensure_ascii=False, separators=(",", ":")),
                          e["base_url"], e["graphql_op"], e["source_sha"],
                          e["source_url"], e["source_kind"], e["confidence"],
                          e["reconstructible"], e["auth_hint"], e["first_seen"],
                          e["last_seen"]))
        con.executemany("insert or replace into endpoints values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", filas)

    for ruta in rutas:
        tp = time.perf_counter()
        nb = 0
        for sha, blob, dom, url in itera_ruta(ruta, man):
            n_blobs += 1
            nb += 1
            n_bytes += len(blob)
            r = analiza_blob(blob, sha, url, dom, ts)
            f = r["feats"]
            if not f.get("html_docs"):
                continue
            n_html += 1
            if dom:
                dom_html.add(dom)
            por_feat.update(f)
            por_tipo.update(r["tipos"])
            if f.get("forms") or f.get("forms_con_params"):
                if dom:
                    dom_forms.add(dom)
            if f.get("csrf_meta") or f.get("forms_csrf"):
                if dom:
                    dom_csrf.add(dom)
            if dom:
                posture[dom].update(f)
            for row in r["forms"]:
                n_forms += 1
                conf_form[row["confidence"]] += 1
                if con is not None:
                    con.execute("insert or replace into forms values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (row["id"], row["domain"], row["source_sha"], row["source_url"],
                                 row["action"], row["host"], row["path"], row["path_norm"],
                                 row["method"], row["enctype"], row["params_json"],
                                 row["n_params"], row["has_csrf"], row["has_password"],
                                 row["confidence"], row["reconstructible"], row["first_seen"]))
            for row in r["endpoints"]:
                eid = row["id"]
                if eid in ep:
                    v = ep[eid]
                    v["params"] = _merge_params(v["params"], row["params"])
                    if row["confidence"] > v["confidence"]:
                        v["confidence"] = row["confidence"]
                    v["last_seen"] = max(v["last_seen"], row["last_seen"])
                    if row["reconstructible"]:
                        v["reconstructible"] = 1
                else:
                    r2 = dict(row)
                    ep[eid] = r2
            for row in r["flows"]:
                h_conf[row["flow_conf"]] += 1
                if con is not None:
                    con.execute(
                        "insert or replace into flows values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (row["id"], row["domain"], row["sha"], row["url"], row["kind_hint"],
                         row["sink"], row["sink_off"], row["sink_expr"], row["source"],
                         row["source_kind"], row["sanitizer"], row["flow_conf"],
                         row["snippet"], row["rule_id"], row["first_seen"]))
            for p in r["params"]:
                clave = (p[0], p[1], p[2], p[3])
                if clave in params_vistos:
                    continue
                params_vistos.add(clave)
                n_params += 1
                if p[0]:
                    dom_params.add(p[0])
                if con is not None:
                    con.execute("insert or ignore into html_params values (?,?,?,?,?,?)", p)
            if limite and n_blobs >= limite:
                break
        if con is not None:
            con.commit()
        por_pack.append({"ruta": str(ruta), "blobs": nb, "seg": round(time.perf_counter() - tp, 2)})
        if limite and n_blobs >= limite:
            break

    # cierre de endpoints (merge de params) y postura
    if con is not None:
        _vuelca_ep(con)
        for dom, c in posture.items():
            for k, v in c.items():
                con.execute("insert or replace into posture values (?,?,?,?)",
                            (dom, k, str(v), ts))
        con.commit()
        con.close()

    for e in ep.values():
        if e["params"]:
            n_ep_params += 1
            if e["domain"]:
                dom_ep_params.add(e["domain"])
    seg = time.perf_counter() - t0
    res = {
        "packs": [str(r) for r in rutas],
        "blobs": n_blobs, "bytes": n_bytes, "seg": round(seg, 3),
        "html": n_html, "domains_html": len(dom_html),
        "forms": n_forms, "forms_domains": len(dom_forms),
        "forms_con_params": por_feat.get("forms_con_params", 0),
        "forms_csrf": por_feat.get("forms_csrf", 0),
        "forms_password": por_feat.get("forms_password", 0),
        "endpoints": len(ep),
        "endpoints_con_params": n_ep_params,
        "domains_endpoints_params": len(dom_ep_params),
        "pct_dom_endpoints_params": round(100 * len(dom_ep_params) / max(1, len(dom_html)), 1),
        "html_params": n_params,
        "html_params_domains": len(dom_params),
        "csrf_domains": len(dom_csrf),
        "handlers": por_feat.get("inline_handlers", 0),
        "handler_sinks": por_feat.get("handler_sinks", 0),
        "handler_flows": {str(k): v for k, v in sorted(h_conf.items())},
        "conf_forms": {str(k): v for k, v in sorted(conf_form.items())},
        "por_feat": dict(por_feat),
        "por_tipo_input": dict(por_tipo.most_common(25)),
        "por_pack": por_pack,
    }
    if json_out:
        Path(json_out).write_text(json.dumps(res, ensure_ascii=False, indent=1),
                                  encoding="utf-8")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description="M9: extractor de superficie HTML")
    ap.add_argument("packs", nargs="+", help="pack .bin, dir de packs o dir con manifest.tsv")
    ap.add_argument("--manifiesto", default="", help="sha -> url (tsv/jsonl/json)")
    ap.add_argument("--db", default="", help="sqlite de salida (forms, endpoints, html_params, posture, flows)")
    ap.add_argument("--json", dest="json_out", default="", help="metricas JSON")
    ap.add_argument("--limite", type=int, default=0, help="maximo de blobs (pruebas)")
    a = ap.parse_args(argv)
    man = carga_manifiesto(a.manifiesto) if a.manifiesto else {}
    res = corre(a.packs, man=man, db=a.db or None, json_out=a.json_out or None,
                limite=a.limite)
    print(json.dumps({k: res[k] for k in (
        "blobs", "bytes", "seg", "html", "domains_html", "forms", "forms_domains",
        "endpoints", "endpoints_con_params", "domains_endpoints_params",
        "pct_dom_endpoints_params", "html_params", "handlers", "handler_sinks")},
        ensure_ascii=True))


if __name__ == "__main__":
    main()
