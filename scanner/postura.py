#!/usr/bin/env python3
"""M21 · Outlier de postura relativo al clúster.

Vector de postura por dominio (features de cabecera capturadas en vivo + pistas
ya presentes en los facts) y comparación con su comunidad (M17): un dominio es
outlier cuando la comunidad coincide en un valor (>= 90 %) y ese dominio se
desvía en la dirección *peor* (le falta un control que el resto tiene, o tiene
una exposición que el resto no tiene).

Salida: _val/postura.json  ·  uso:
    python scanner/postura.py --comunidades          # solo facts (0 red)
    python scanner/postura.py --en-vivo --top 50     # + cabeceras en vivo
"""
from __future__ import annotations

import argparse
import glob as _glob
import json
import re
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

# ---------------------------------------------------------------------------
# Features.  BUENAS: su presencia es mejor postura.  MALAS: su presencia es
# una exposición/higiene peor.  Un outlier solo cuenta en la dirección peor.
# ---------------------------------------------------------------------------
BUENAS = {
    "h_csp", "h_hsts", "h_xfo", "h_xcto", "h_referrer_policy",
    "h_permissions_policy", "h_coop", "h_coep", "h_corp",
}
MALAS = {
    "h_csp_unsafe", "h_csp_report_only", "h_hsts_short",
    "h_cookie_no_secure", "h_cookie_no_httponly", "h_cookie_samesite_none",
    "h_cookie_no_samesite", "h_server_banner", "h_x_powered_by",
    "f_csp_missing", "f_inline_script", "f_csp_unsafe", "f_sri_missing",
    "f_unpinned", "f_tabnabbing", "f_sourcemap", "f_samesite_none",
    "f_cookie_no_httponly", "f_cookie_no_secure", "f_debug_console",
    "f_admin_path", "f_graphql", "f_dir_listing", "f_framework_debug",
    "f_form_no_csrf", "f_localstorage_token",
}

# rule_id de los facts -> nombre de feature "f_*"
CUE_RULES = {
    "p2-csp-missing": "f_csp_missing",
    "csp-absent-inline": "f_inline_script",
    "csp-unsafe-eval": "f_csp_unsafe",
    "csp-unsafe-inline": "f_csp_unsafe",
    "p2-csp-unsafe": "f_csp_unsafe",
    "sri-missing": "f_sri_missing",
    "p2-cdn-no-sri": "f_sri_missing",
    "dep-cdn-unpinned": "f_unpinned",
    "tabnabbing-target-blank": "f_tabnabbing",
    "build-sourcemap-ref": "f_sourcemap",
    "p2-sourcemap-ref": "f_sourcemap",
    "sec-sourcemap-url": "f_sourcemap",
    "cookie-samesite-none": "f_samesite_none",
    "cookie-no-httponly": "f_cookie_no_httponly",
    "cookie-no-secure": "f_cookie_no_secure",
    "p2-cookie-no-secure": "f_cookie_no_secure",
    "path-debug-console": "f_debug_console",
    "framework-debug-on": "f_framework_debug",
    "p2-admin-path": "f_admin_path",
    "graphql-endpoint": "f_graphql",
    "p2-dir-listing": "f_dir_listing",
    "form-no-csrf": "f_form_no_csrf",
    "sec-localstorage-token-set": "f_localstorage_token",
}


def feats_cab(cab: Message) -> set:
    """Vector de postura a partir de las cabeceras HTTP de una respuesta."""
    low = {}
    for k, v in cab.items():
        low.setdefault(k.lower(), v)
    csps = cab.get_all("Content-Security-Policy") or []
    csp = " ".join(csps).lower()
    f = set()
    if csp:
        f.add("h_csp")
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            f.add("h_csp_unsafe")
    else:
        f.add("h_csp_missing")
    if cab.get_all("Content-Security-Policy-Report-Only"):
        f.add("h_csp_report_only")
    hsts = low.get("strict-transport-security", "")
    if hsts:
        f.add("h_hsts")
        m = re.search(r"max-age=(\d+)", hsts)
        if m and int(m.group(1)) < 15552000:
            f.add("h_hsts_short")
    if low.get("x-frame-options"):
        f.add("h_xfo")
    if low.get("x-content-type-options"):
        f.add("h_xcto")
    if low.get("referrer-policy"):
        f.add("h_referrer_policy")
    if low.get("permissions-policy"):
        f.add("h_permissions_policy")
    if low.get("cross-origin-opener-policy"):
        f.add("h_coop")
    if low.get("cross-origin-embedder-policy"):
        f.add("h_coep")
    if low.get("cross-origin-resource-policy"):
        f.add("h_corp")
    if low.get("x-powered-by"):
        f.add("h_x_powered_by")
    sv = low.get("server", "")
    if re.search(r"\d+(\.\d+)+", sv):
        f.add("h_server_banner")
    cookies = [c.lower() for c in (cab.get_all("Set-Cookie") or [])]
    if cookies:
        if any("secure" not in c for c in cookies):
            f.add("h_cookie_no_secure")
        if any("httponly" not in c for c in cookies):
            f.add("h_cookie_no_httponly")
        if any("samesite=none" in c for c in cookies):
            f.add("h_cookie_samesite_none")
        if any("samesite=" not in c for c in cookies):
            f.add("h_cookie_no_samesite")
    return f


def pide_cab(dominio: str, timeout: float = 8.0):
    """GET / (sigue redirecciones) y devuelve (estado, url_final, cabeceras)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ultimo = None
    for esquema in ("https", "http"):
        url = f"{esquema}://{dominio}/"
        req = urllib.request.Request(url, headers={
            "User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.status, r.geturl(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.geturl(), e.headers
        except Exception as e:  # noqa: BLE001
            ultimo = e
    return None, "", Message()


def carga_comunidades(index_db: Path):
    """{community_id: [dominios]} a partir del índice M17."""
    c = sqlite3.connect(f"file:{index_db}?mode=ro", uri=True)
    com: dict[str, list[str]] = {}
    for cid, dom in c.execute(
            "select community_id, domain from community_member order by community_id"):
        com.setdefault(cid, []).append(dom)
    c.close()
    return com


def cues_de_facts(dirs, dominios: set):
    """Pistas de postura ya presentes en los facts (solo dominios pedidos)."""
    vec: dict[str, set] = {d: set() for d in dominios}
    q = ",".join("?" * len(dominios))
    dlist = list(dominios)
    for base in dirs:
        for f in sorted(_glob.glob(str(Path(base) / "*.db"))):
            try:
                c = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
                if not c.execute("select 1 from sqlite_master where type='table' and name='blobs'").fetchone():
                    c.close()
                    continue
                sha_dom: dict = {}
                for sha, dom in c.execute(f"select sha, dominio from blobs where dominio in ({q})", dlist):
                    sha_dom.setdefault(sha, set()).add(dom)
                if not sha_dom:
                    c.close()
                    continue
                sl = list(sha_dom)
                for i in range(0, len(sl), 500):
                    ch = sl[i:i + 500]
                    qq = ",".join("?" * len(ch))
                    filas = c.execute(
                        f"select distinct blob_hash, rule_id from facts where blob_hash in ({qq})",
                        ch).fetchall()
                    for sha, rid in filas:
                        feat = CUE_RULES.get(rid)
                        if feat:
                            for dom in sha_dom[sha]:
                                vec[dom].add(feat)
                c.close()
            except Exception as e:  # noqa: BLE001
                print(f"  aviso {f}: {e}", file=sys.stderr)
    return vec


def outliers(vec: dict, com: dict, piso: float = 0.9):
    """Puntúa desviaciones en la dirección peor frente a la comunidad.

    vec: {dominio: set(features)} · com: {cid: [dominios]}
    Devuelve lista ordenada de outliers con detalle.
    """
    features = BUENAS | MALAS
    con_datos = {d for d in vec}
    todos = list(vec)
    p0 = {}
    for f in features:
        p0[f] = sum(1 for d in todos if f in vec[d]) / max(1, len(todos))
    out = []
    for cid, ds in com.items():
        ds = [d for d in ds if d in con_datos]
        n = len(ds)
        if n < 2:
            continue
        for d in ds:
            otros = [x for x in ds if x != d]
            det = []
            for f in sorted(features):
                p = sum(1 for x in otros if f in vec[x]) / len(otros)
                if f in BUENAS:
                    peor = (f not in vec[d]) and p >= piso
                else:
                    peor = (f in vec[d]) and (1 - p) >= piso
                if not peor:
                    continue
                p_peer = p if f not in vec[d] else (1 - p)
                det.append({"feature": f, "peer_rate": round(p, 2),
                            "global_rate": round(p0[f], 3),
                            "peso": round(p_peer, 2)})
            if det:
                out.append({"domain": d, "community": cid, "n": n,
                            "score": round(sum(x["peso"] for x in det), 2),
                            "detalle": det})
    out.sort(key=lambda r: (-r["score"], -r["n"], r["domain"]))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="M21 outlier de postura vs comunidad")
    ap.add_argument("--index", default=str(ROOT / "_val" / "index_all.db"))
    ap.add_argument("--facts-dirs", nargs="*", default=[
        str(ROOT.parent / "uanl-recon" / "massjs" / p)
        for p in ("_facts_bb18", "_facts_bb18_p001", "_facts_bb18_p002",
                  "_facts_bb18_p003", "_facts_bb18_p004", "_facts_cl",
                  "_facts_pe", "_facts_w0", "_facts_w1", "_facts_json",
                  "_facts", "_facts_json_p000", "_facts_p004",
                  "_facts_w0_p002", "_facts_w0_p004", "_facts_w1_p003",
                  "_facts_w1_p005", "_facts_bb12_p000", "_facts_bb12_p001",
                  "_facts_bb12_p002", "_facts_ia")
    ])
    ap.add_argument("--en-vivo", action="store_true", help="añade cabeceras en vivo de cada miembro")
    ap.add_argument("--hilos", type=int, default=48)
    ap.add_argument("--top", type=int, default=50)
    ap.add_argument("--out", default=str(ROOT / "_val" / "postura.json"))
    ap.add_argument("--reusa", action="store_true", help="reutiliza el vector de la salida anterior")
    a = ap.parse_args(argv)

    t0 = time.time()
    com = carga_comunidades(Path(a.index))
    doms = {d for ds in com.values() for d in ds}
    print(f"comunidades {len(com)} · dominios {len(doms)}", file=sys.stderr)
    previo = Path(a.out)
    if a.reusa and previo.exists():
        vec = {d: set(s) for d, s in json.loads(previo.read_text(encoding="utf-8"))["vec"].items()}
        print(f"vector reutilizado: {len(vec)} dominios", file=sys.stderr)
    else:
        vec = cues_de_facts([Path(x) for x in a.facts_dirs], doms)
    con_cue = sum(1 for s in vec.values() if s)
    print(f"facts: {con_cue} dominios con pistas ({time.time()-t0:.1f}s)", file=sys.stderr)

    estado = {}
    if a.en_vivo:
        def uno(d):
            st, url, cab = pide_cab(d)
            return d, st, url, cab
        t1 = time.time()
        hechos = 0
        with ThreadPoolExecutor(max_workers=a.hilos) as ex:
            for d, st, url, cab in ex.map(uno, sorted(doms)):
                if st is not None:
                    vec.setdefault(d, set()).update(feats_cab(cab))
                    estado[d] = [st, url]
                    hechos += 1
        print(f"en vivo: {hechos}/{len(doms)} respuestas ({time.time()-t1:.1f}s)", file=sys.stderr)

    res = outliers(vec, com)
    out = {"generado": int(time.time()), "n_dominios": len(doms), "estado": estado,
           "n_vec_con_datos": sum(1 for d in doms if vec.get(d)),
           "n_outliers": len(res),
           "n_outliers_dominio": len({r["domain"] for r in res}),
           "top": res[:a.top],
           "vec": {d: sorted(vec.get(d, ())) for d in sorted(doms)}}
    Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({"outliers": len(res), "dominios_outlier": out["n_outliers_dominio"],
                      "com_dominios": len(doms), "seg": round(time.time() - t0, 1)}))
    for r in res[:10]:
        print(f"  {r['score']:5.2f} n={r['n']:2} {r['domain']:45} {','.join(x['feature'] for x in r['detalle'])}")


if __name__ == "__main__":
    main()
