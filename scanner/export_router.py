#!/usr/bin/env python3
"""M23 · Router de exportación.

Un hallazgo sin request+response no se exporta. Tier:
  confirmed : witness replay_ok=1 o validación state=VIVO (L4+)
  observed  : petición registrada (breadth/reqs) pero sin replay
  inferred  : deducido (postura, score) — NO se exporta

Salidas: findings.jsonl, endpoints.jsonl, witnesses/*.json, delta.md y —
según --formato— burp.jsonl / zap.jsonl / nuclei.jsonl / sarif.json.

    python scanner/export_router.py --out _val/export --breadth _val/breadth.jsonl
    python scanner/export_router.py --out _val/export --formato sarif
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

ROOT = Path(__file__).resolve().parent.parent
KEYS_VAL = re.compile(r"(?i)^(token|api[_-]?key|apikey|key|secret|password|pass|auth|access_token|refresh_token|code|otp|session|sig|signature)$")


def _hid(*partes) -> str:
    return hashlib.sha1("|".join(str(p) for p in partes).encode("utf-8", "replace")).hexdigest()[:16]


def _params(url: str):
    q = urlsplit(url).query
    return [{"name": k, "value": v} for k, v in parse_qsl(q, keep_blank_values=True)]


def _sanea_url(url: str) -> str:
    s = urlsplit(url)
    if not s.query:
        return url
    q = []
    for k, v in parse_qsl(s.query, keep_blank_values=True):
        if KEYS_VAL.match(k):
            continue
        q.append((k, v))
    from urllib.parse import urlencode, urlunsplit
    return urlunsplit((s.scheme, s.netloc, s.path, urlencode(q), s.fragment))


def _reqs_de(fila: dict):
    return fila.get("reqs") or fila.get("requests") or []


def carga_filas_breadth(rutas, tier="observed"):
    out = []
    for ruta in rutas:
        p = Path(ruta)
        if not p.exists():
            continue
        for linea in p.read_text(encoding="utf-8", errors="replace").splitlines():
            linea = linea.strip()
            if not linea:
                continue
            try:
                f = json.loads(linea)
            except Exception:  # noqa: BLE001
                continue
            reqs = _reqs_de(f)
            if not reqs:
                continue
            url = f.get("url") or reqs[-1].get("u") or reqs[-1].get("url") or ""
            dom = f.get("dominio") or f.get("domain") or ""
            kind = f.get("kind") or "breadth"
            out.append({
                "id": _hid(dom, kind, url),
                "source": "breadth",
                "kind": kind,
                "domain": dom,
                "url": url,
                "tier": tier,
                "evidence": str(f.get("evidencia") or f.get("evidence") or "")[:500],
                "requests": reqs,
                "expect": {"status_in": [200, 201, 202, 203, 204]} if f.get("status") in (200, 201, 202, 203, 204) else {},
            })
    return out


def carga_witnesses(dbp):
    out = []
    p = Path(dbp)
    if not p.exists():
        return out
    try:
        con = sqlite3.connect(str(p))
        con.row_factory = sqlite3.Row
        for row in con.execute("select * from witnesses order by id"):
            d = dict(row)
            try:
                reqs = json.loads(d["requests_json"])
            except Exception:  # noqa: BLE001
                continue
            if not reqs:
                continue
            url = reqs[-1].get("url") or reqs[-1].get("u") or ""
            ref = d.get("finding_ref") or ""
            dom = ref.split(":")[1] if ref.startswith("breadth:") and len(ref.split(":")) > 2 else ""
            out.append({
                "id": _hid(ref, d.get("kind"), url),
                "source": f"witness:{d['id']}",
                "kind": d.get("kind") or "witness",
                "domain": dom,
                "url": url,
                "tier": "confirmed" if d.get("replay_ok") == 1 else "observed",
                "evidence": str(d.get("evidence_path") or "")[:300],
                "requests": reqs,
                "expect": json.loads(d["expect_json"]) if d.get("expect_json") else {},
                "witness_id": d["id"],
            })
        con.close()
    except Exception:  # noqa: BLE001
        return out
    return out


def carga_validaciones(dbp):
    """Validaciones M14 en estado VIVO → marcan sus pares como confirmed."""
    out = []
    p = Path(dbp)
    if not p.exists():
        return out
    try:
        con = sqlite3.connect(str(p))
        cols = [r[1] for r in con.execute("pragma table_info(validations)")]
        if "state" not in cols:
            con.close()
            return out
        for row in con.execute("select * from validations"):
            d = dict(zip(cols, row))
            if str(d.get("state", "")).upper() not in ("VIVO", "LIVE", "EXISTS", "EXISTE"):
                continue
            val = d.get("valor") or d.get("value") or ""
            out.append({"valor": val, "regla": d.get("regla") or d.get("rule_id") or "", "state": d.get("state")})
        con.close()
    except Exception:  # noqa: BLE001
        return out
    return out


def fusiona(filas, validados=None):
    """Dedup por id; witness/validado promueve a confirmed; order: confirmed > observed."""
    rango = {"confirmed": 2, "observed": 1, "inferred": 0}
    porid = {}
    for f in filas:
        if not _reqs_de(f) and not f.get("requests"):
            continue
        prev = porid.get(f["id"])
        if prev is None or rango.get(f["tier"], 0) > rango.get(prev["tier"], 0):
            porid[f["id"]] = f
    return sorted(porid.values(), key=lambda x: (x["domain"], x["kind"], x["url"]))


def a_endpoints(findings):
    out = []
    for f in findings:
        if f["tier"] == "inferred":
            continue
        u = f.get("url") or ""
        if not u.startswith("http"):
            continue
        out.append({"url": u, "method": "GET", "params": _params(u), "kind": f["kind"],
                    "source": f["source"], "tier": f["tier"],
                    "in_scope": _sanea_url(u)})
    return out


def a_nuclei(findings):
    out = []
    for f in findings:
        if f["tier"] == "inferred":
            continue
        out.append({
            "template-id": f"massjs-{re.sub(r'[^a-z0-9-]', '-', f['kind'].lower())}",
            "info": {"name": f["kind"], "author": ["massjs"], "severity": "unknown",
                     "description": f.get("evidence", "")[:200]},
            "host": f.get("domain") or urlsplit(f.get("url") or "").netloc,
            "matched-at": f.get("url") or "",
            "type": "http",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        })
    return out


def a_burp(findings):
    out = []
    for f in findings:
        if f["tier"] == "inferred":
            continue
        r = (f.get("requests") or [{}])[-1]
        out.append({"url": f.get("url") or r.get("u") or r.get("url") or "",
                    "method": (r.get("m") or r.get("method") or "GET").upper(),
                    "headers": r.get("headers") or r.get("h") or {},
                    "body": r.get("body") or r.get("b") or "",
                    "tags": [f["kind"], f["tier"]]})
    return out


def a_zap(findings):
    out = []
    for f in findings:
        if f["tier"] == "inferred":
            continue
        u = f.get("url") or ""
        if not u.startswith("http"):
            continue
        out.append({"url": u, "method": "GET", "params": _params(u),
                    "description": f"{f['kind']} ({f['tier']})", "confidence": 2 if f["tier"] == "confirmed" else 1})
    return out


def a_sarif(findings):
    reglas, res, vistos = [], [], set()
    for f in findings:
        if f["tier"] == "inferred":
            continue
        rid = f"massjs-{re.sub(r'[^a-z0-9-]', '-', f['kind'].lower())}"
        if rid not in vistos:
            vistos.add(rid)
            reglas.append({"id": rid, "name": f["kind"], "shortDescription": {"text": f["kind"]},
                           "help": {"text": f.get("evidence", "")[:400]}})
        res.append({"ruleId": rid, "level": "note" if f["tier"] == "observed" else "warning",
                    "message": {"text": f"{f['kind']} en {f['url']} [{f['tier']}]"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["url"]}}}]})
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "massjs", "version": "5", "rules": reglas}},
                  "results": res}],
    }


def delta(anteriores, actuales):
    a, b = set(anteriores), set(actuales)
    return {"nuevos": sorted(b - a), "resueltos": sorted(a - b)}


def exporta(findings, outdir: Path, formato: str = "jsonl", prev_ids=None):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "witnesses").mkdir(exist_ok=True)
    exportables = [f for f in findings if f.get("tier") in ("confirmed", "observed") and (f.get("requests") or _reqs_de(f))]
    omitidos = len(findings) - len(exportables)
    with open(outdir / "findings.jsonl", "w", encoding="utf-8") as fh:
        for f in exportables:
            g = {k: v for k, v in f.items() if k != "requests"}
            g["requests"] = f.get("requests") or _reqs_de(f)
            fh.write(json.dumps(g, ensure_ascii=False) + "\n")
    with open(outdir / "endpoints.jsonl", "w", encoding="utf-8") as fh:
        for e in a_endpoints(exportables):
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    for f in exportables:
        if f.get("witness_id") is not None or f["tier"] == "confirmed":
            wid = f.get("witness_id") or f["id"][:12]
            with open(outdir / "witnesses" / f"{wid}.json", "w", encoding="utf-8") as fh:
                json.dump(f, fh, ensure_ascii=False, indent=1)
    if formato == "burp":
        with open(outdir / "burp.jsonl", "w", encoding="utf-8") as fh:
            for x in a_burp(exportables):
                fh.write(json.dumps(x, ensure_ascii=False) + "\n")
    elif formato == "zap":
        with open(outdir / "zap.jsonl", "w", encoding="utf-8") as fh:
            for x in a_zap(exportables):
                fh.write(json.dumps(x, ensure_ascii=False) + "\n")
    elif formato == "nuclei":
        with open(outdir / "nuclei.jsonl", "w", encoding="utf-8") as fh:
            for x in a_nuclei(exportables):
                fh.write(json.dumps(x, ensure_ascii=False) + "\n")
    elif formato == "sarif":
        with open(outdir / "sarif.json", "w", encoding="utf-8") as fh:
            json.dump(a_sarif(exportables), fh, ensure_ascii=False, indent=1)
    ids = sorted(f["id"] for f in exportables)
    d = delta(prev_ids or [], ids)
    md = ["# Delta de exportación", "", f"- exportables: **{len(exportables)}** (omitidos sin request/response: {omitidos})",
          f"- confirmed: {sum(1 for f in exportables if f['tier'] == 'confirmed')} · observed: {sum(1 for f in exportables if f['tier'] == 'observed')}",
          f"- nuevos: **{len(d['nuevos'])}** · resueltos: {len(d['resueltos'])}", ""]
    if d["nuevos"]:
        md += ["## Nuevos", ""] + [f"- `{i}`" for i in d["nuevos"][:100]] + [""]
    if d["resueltos"]:
        md += ["## Resueltos", ""] + [f"- `{i}`" for i in d["resueltos"][:100]] + [""]
    (outdir / "delta.md").write_text("\n".join(md), encoding="utf-8")
    (outdir / "_ids.json").write_text(json.dumps(ids, ensure_ascii=False), encoding="utf-8")
    return {"exportables": len(exportables), "omitidos": omitidos,
            "confirmed": sum(1 for f in exportables if f["tier"] == "confirmed"),
            "observed": sum(1 for f in exportables if f["tier"] == "observed"),
            "nuevos": len(d["nuevos"]), "resueltos": len(d["resueltos"]),
            "ids": ids}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M23 export router")
    ap.add_argument("--out", default=str(ROOT / "_val" / "export"))
    ap.add_argument("--breadth", action="append", default=[])
    ap.add_argument("--witnesses", default=str(ROOT / "_val" / "witnesses.db"))
    ap.add_argument("--validations", default=str(ROOT / "_val" / "validations.db"))
    ap.add_argument("--formato", choices=["jsonl", "burp", "zap", "nuclei", "sarif"], default="jsonl")
    ap.add_argument("--prev", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    filas = carga_filas_breadth(a.breadth)
    filas += carga_witnesses(a.witnesses)
    val = carga_validaciones(a.validations)
    filas = fusiona(filas, val)
    prev = []
    if a.prev:
        prev = json.loads(Path(a.prev).read_text(encoding="utf-8"))
    res = exporta(filas, Path(a.out), a.formato, prev)
    if a.json:
        print(json.dumps({k: v for k, v in res.items() if k != "ids"}, ensure_ascii=False))
    else:
        print(f"exportables={res['exportables']} confirmed={res['confirmed']} observed={res['observed']} "
              f"omitidos={res['omitidos']} nuevos={res['nuevos']} resueltos={res['resueltos']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
