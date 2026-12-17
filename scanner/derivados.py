"""M25 · derivados: recursos cloud deducidos de los facts -> 1 peticion -> hallazgo.

Catalogo CERRADO, solo lectura. massjs ya guarda en los facts los nombres de
buckets S3/GCS/Firebase Storage y los project id de Firebase; este modulo los
convierte en comprobaciones baratas: 1 GET por bucket (listado max-keys=5) y
2 por project id (``<pid>-default-rtdb`` y ``<pid>``). Nada modifica estado.

Integracion: ``massjs.py --derivados`` llama a ``run_db()`` justo despues de
``reporta_lote()`` (y de breadth si se pidio), con la base de la tanda ya
escrita. Off por defecto. El formato del JSONL es el mismo que breadth:
``{ts, dominio, kind, pre, url, status, bytes, evidencia, reqs, src}``.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlparse

try:
    from scanner.breadth import _get, pide  # noqa: F401
except ImportError:  # ejecucion como script suelto
    from breadth import _get, pide  # type: ignore  # noqa: F401

MAX_CHECKS = 12
PRIO = {"rtdb": 0, "s3": 1, "gcs": 2, "fb": 3}

PRECOND = {
    "s3": {"s3-bucket-url", "u-s3-bucket-host"},
    "gcs": {"gcs-bucket-url", "u-gcs-bucket-host"},
    "fb": {"firebase-storage-bucket", "x-firebase-storage-list"},
    "rtdb": {"firebase-project-id", "x-firebase-config-js"},
}
REGLA_KIND = {r: k for k, rs in PRECOND.items() for r in rs}

RX_BUCKET = re.compile(r"[a-z0-9][a-z0-9._-]{2,62}")
RX_PID = re.compile(r"[a-z0-9][a-z0-9-]{2,40}")
RX_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
RX_KEY = re.compile(rb"<Key>(.*?)</Key>")
RX_TRUNC = re.compile(rb"<IsTruncated>(true|false)</IsTruncated>")


# ---------------------------------------------------------- derivacion -----
def bucket(valor):
    """Nombre de bucket a partir del valor del fact; None si no parece uno."""
    v = (valor or "").strip().strip('"\'').strip()
    if not v:
        return None
    if v[:2] in ("2F", "2f"):
        v = v[2:]
    if "://" in v:
        pu = urlparse(v)
        partes = [x for x in pu.path.split("/") if x]
        v = partes[0] if partes else pu.netloc.split(".")[0]
    v = v.lower()
    if "/" in v or "@" in v or len(v) > 63 or not RX_BUCKET.fullmatch(v):
        return None
    return v


def project_id(valor):
    """Project id de Firebase; None para UUIDs u otros valores sueltos."""
    v = (valor or "").strip().strip('"\'').strip().lower()
    if not v:
        return None
    if "://" in v:
        v = urlparse(v).netloc.split(":")[0]
    if v.endswith(".firebaseapp.com"):
        v = v[: -len(".firebaseapp.com")]
    if "." in v:
        v = v.split(".")[0]
    if RX_UUID.fullmatch(v) or not RX_PID.fullmatch(v):
        return None
    return v


def deriva(regla, valor):
    """Lista de (kind, url) que hay que probar para (regla, valor)."""
    k = REGLA_KIND.get(regla)
    v = (valor or "").strip()
    if not k or not v:
        return []
    out = []
    if k == "s3":
        b = bucket(v)
        if b:
            out.append(("s3", f"https://{b}.s3.amazonaws.com/?max-keys=5"))
    elif k == "gcs":
        b = bucket(v)
        if b:
            out.append(("gcs", f"https://storage.googleapis.com/{b}?max-keys=5"))
    elif k == "fb":
        b = bucket(v)
        if b:
            out.append(("fb", f"https://firebasestorage.googleapis.com/v0/b/{b}/o?maxResults=5"))
    elif k == "rtdb":
        p = project_id(v)
        if p:
            out.append(("rtdb", f"https://{p}-default-rtdb.firebaseio.com/.json?shallow=true"))
            out.append(("rtdb", f"https://{p}.firebaseio.com/.json?shallow=true"))
    return out


# -------------------------------------------------------------- sondas -----
def _p_s3(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200 or b"<ListBucketResult" not in b:
        return None, [rec]
    keys = RX_KEY.findall(b)
    if not keys:
        return None, [rec]
    tr_ = RX_TRUNC.search(b)
    trunc = bool(tr_ and tr_.group(1) == b"true")
    nombres = ", ".join(x.decode("utf-8", "replace")[:48] for x in keys[:3])
    ev = f"{len(keys)}{'+' if trunc else ''} keys: {nombres}"
    return {"kind": "bucket_s3", "ev": ev, "url": final, "reqs": [rec]}, [rec]


def _p_gcs(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200 or b"<ListBucketResult" not in b:
        return None, [rec]
    keys = RX_KEY.findall(b)
    if not keys:
        return None, [rec]
    tr_ = RX_TRUNC.search(b)
    trunc = bool(tr_ and tr_.group(1) == b"true")
    nombres = ", ".join(x.decode("utf-8", "replace")[:48] for x in keys[:3])
    ev = f"{len(keys)}{'+' if trunc else ''} keys: {nombres}"
    return {"kind": "bucket_gcs", "ev": ev, "url": final, "reqs": [rec]}, [rec]


def _p_fb(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    try:
        j = json.loads(b.decode("utf-8", "replace"))
    except Exception:
        return None, [rec]
    if not isinstance(j, dict):
        return None, [rec]
    items = j.get("items") or []
    prefixes = j.get("prefixes") or []
    if not items and not prefixes:
        return None, [rec]
    nombres = ", ".join((it.get("name") or "")[:48] for it in items[:3])
    ev = f"{len(items)} items: {nombres}"
    return {"kind": "bucket_firebase", "ev": ev, "url": final, "reqs": [rec]}, [rec]


def _p_rtdb(url, ctx, tc, tr):
    r = _get(url, tc, tr)
    if not r:
        return None, []
    st, h, b, final = r
    rec = {"m": "GET", "u": url, "st": st, "n": len(b)}
    if st != 200:
        return None, [rec]
    t = b.strip()
    if not t or t[:1] not in (b"{", b"["):
        return None, [rec]
    if t[:40].startswith(b'{"error"') or t[:40].startswith(b'{\n  "error"'):
        return None, [rec]
    clave = "open-dict" if t[:1] == b"{" else "open-array"
    ev = f"{clave} {t[:120].decode('utf-8', 'replace')}"
    return {"kind": "rtdb_open", "ev": ev, "url": url, "reqs": [rec]}, [rec]


SONDA = {"s3": _p_s3, "gcs": _p_gcs, "fb": _p_fb, "rtdb": _p_rtdb}


# ------------------------------------------------------- precondiciones ---
def plan_db(db, solo=None, max_checks=MAX_CHECKS):
    """Lee los facts de la base y devuelve trabajos: (dominio, kind, url, ctx)."""
    trabajos = []
    try:
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    except Exception:
        return trabajos
    try:
        rules = tuple(REGLA_KIND)
        marks = ",".join("?" * len(rules))
        try:
            filas = c.execute(
                f"select f.rule_id, f.value, b.dominio from facts f "
                f"join blobs b on b.sha = f.blob_hash where f.rule_id in ({marks})",
                rules).fetchall()
        except sqlite3.OperationalError:
            filas = [(r[0], r[1], "") for r in c.execute(
                f"select rule_id, value from facts where rule_id in ({marks})",
                rules).fetchall()]
    except Exception:
        filas = []
    finally:
        c.close()
    vistos = set()
    por_dom = {}
    for rid, val, dom in filas:
        for kind, tgt in deriva(rid, val):
            clave = (kind, tgt)
            if clave in vistos:
                continue
            vistos.add(clave)
            por_dom.setdefault(dom or "", []).append(
                (PRIO[kind], kind, tgt, {"src": (val or "")[:200]}))
    for dom, lst in por_dom.items():
        if solo and dom not in solo:
            continue
        lst.sort(key=lambda x: x[0])
        for _, kind, tgt, ctx in lst[:max_checks]:
            trabajos.append((dom, kind, tgt, ctx))
    return trabajos


# --------------------------------------------------------------- ejecuta ---
def run_db(db, out=None, workers=8, tc=3.0, tr=8.0, solo=None,
           max_checks=MAX_CHECKS, lock=None, verbose=False, limite=0):
    """Ejecuta una base. Devuelve {checks, requests, findings, by_kind,
    by_hit, seg, dominios}."""
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    trabajos = plan_db(db, solo, max_checks)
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
                    print(f"  [derivados] {dom} {hunt['kind']} {hunt.get('url', tgt)}",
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
    ap = argparse.ArgumentParser(description="M25 derivados: recursos cloud desde facts (solo lectura)")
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
    out = a.out or str(dbs[0].parent / "_derivados.jsonl")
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
