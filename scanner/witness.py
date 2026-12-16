#!/usr/bin/env python3
"""M15 · Witness builder: testigos reproducibles para hallazgos L4+.

Un witness guarda la petición (método, URL, cabeceras, cuerpo; saneada), la
expectativa (status, texto, ruta JSON) y la evidencia. `replay` la re-ejecuta y
compara: convierte minutos de revisión manual en un comando.

    python scanner/witness.py --db _val/witnesses.db replay [--id N]
    python scanner/witness.py --db _val/witnesses.db curl <id>
    python scanner/witness.py --db _val/witnesses.db lista
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

SENS = re.compile(r"(?i)^(authorization|cookie|set-cookie|x-api-key|x-auth-token|api[_-]?key|token|secret|password|proxy-authorization)$")
SENS_Q = re.compile(r"(?i)^(token|api[_-]?key|apikey|key|secret|password|pass|auth|access_token|refresh_token|sig|signature)$")

DDL = """
CREATE TABLE IF NOT EXISTS witnesses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_ref TEXT NOT NULL,
  kind TEXT DEFAULT '',
  requests_json TEXT NOT NULL,
  expect_json TEXT DEFAULT '{}',
  evidence_path TEXT DEFAULT '',
  created_at INTEGER NOT NULL,
  verified_at INTEGER,
  replay_ok INTEGER
);
CREATE INDEX IF NOT EXISTS w_ref ON witnesses(finding_ref);
"""


def abre(dbp):
    con = sqlite3.connect(str(dbp))
    con.row_factory = sqlite3.Row
    con.executescript(DDL)
    return con


def _huella(v: str) -> str:
    return hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()[:12]


def _sanea_req(req: dict) -> dict:
    r = copy.deepcopy(req)
    h = r.get("headers") or r.get("h") or {}
    if isinstance(h, dict):
        nh = {}
        for k, v in h.items():
            if SENS.match(str(k)):
                sv = str(v)
                nh[k] = f"<redactado sha256:{_huella(sv)} prefijo:{sv[:4]}>"
            else:
                nh[k] = v
        r["headers"] = nh
        r.pop("h", None)
    u = r.get("url") or r.get("u") or ""
    if u and "?" in u:
        from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
        s = urlsplit(u)
        q = []
        for k, v in parse_qsl(s.query, keep_blank_values=True):
            if SENS_Q.match(k) and v:
                q.append((k, f"<red sha256:{_huella(v)} prefijo:{v[:3]}>"))
            else:
                q.append((k, v))
        u = urlunsplit((s.scheme, s.netloc, s.path, urlencode(q), s.fragment))
        if "url" in r:
            r["url"] = u
        elif "u" in r:
            r["u"] = u
    return r


def crea(con, finding_ref: str, kind: str, requests, expect: dict = None,
         evidence_path: str = "") -> int:
    """Inserta un witness. `requests`: lista de {method/url/headers/body} o
    el formato corto de breadth ({m,u,st,n}). Devuelve id."""
    reqs = [_sanea_req(dict(r)) for r in (requests or [])]
    if not reqs:
        raise ValueError("witness sin peticiones")
    cur = con.execute(
        "INSERT INTO witnesses(finding_ref, kind, requests_json, expect_json, evidence_path, created_at)"
        " VALUES (?,?,?,?,?,?)",
        (finding_ref, kind or "", json.dumps(reqs, ensure_ascii=False),
         json.dumps(expect or {}, ensure_ascii=False), evidence_path or "", int(time.time())))
    con.commit()
    return int(cur.lastrowid)


def _url_de(r: dict) -> str:
    return r.get("url") or r.get("u") or ""


def _m_de(r: dict) -> str:
    return (r.get("method") or r.get("m") or "GET").upper()


def _headers_de(r: dict) -> dict:
    h = r.get("headers") or r.get("h") or {}
    return dict(h) if isinstance(h, dict) else {}


def _body_de(r: dict):
    return r.get("body") or r.get("b") or r.get("body_text")


def _fetch(method: str, url: str, headers: dict = None, body=None, timeout: float = 8.0):
    data = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"User-Agent": UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(200_000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return e.code, ""
    except Exception as e:  # noqa: BLE001
        return None, f"<error {type(e).__name__}>"


def _json_path(d, path: str):
    if path.startswith("$"):
        path = path[1:]
    cur = d
    for part in [p for p in path.split(".") if p]:
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except Exception:  # noqa: BLE001
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _chequea(expect: dict, st, texto: str) -> tuple[bool, str]:
    """Devuelve (ok, motivo). expect admite status, contains, json_path
    (`$.a.b|length>0`), status_in."""
    if not expect:
        return (st is not None and 200 <= st < 400), "sin expectativa: 2xx/3xx"
    if "status" in expect and st != expect["status"]:
        return False, f"status {st} != esperado {expect['status']}"
    if "status_in" in expect and st not in expect["status_in"]:
        return False, f"status {st} no en {expect['status_in']}"
    if "contains" in expect and expect["contains"] not in (texto or ""):
        return False, "no contiene el texto esperado"
    if "json_path" in expect:
        try:
            d = json.loads(texto or "")
        except Exception:  # noqa: BLE001
            return False, "respuesta no es JSON"
        expr = expect["json_path"]
        op = None
        if "|length" in expr:
            expr, tail = expr.split("|length", 1)
            op = tail
        v = _json_path(d, expr)
        if v is None:
            return False, f"ruta {expr} ausente"
        if op is not None:
            n = len(v)
            m = re.match(r"\s*(>=|<=|>|<|==)\s*(\d+)", op)
            if m:
                o, num = m.group(1), int(m.group(2))
                okc = {">": n > num, "<": n < num, ">=": n >= num, "<=": n <= num,
                       "==": n == num}[o]
                if not okc:
                    return False, f"length {n} no cumple {op}"
        elif not v:
            return False, f"valor vacío en {expr}"
    return True, "ok"


def verifica(w: dict, fetch=None, timeout: float = 8.0) -> dict:
    """Re-ejecuta la última petición del witness y compara la expectativa."""
    reqs = w.get("requests") or json.loads(w["requests_json"]) if "requests_json" in w else w.get("requests")
    if not reqs:
        return {"ok": False, "why": "sin peticiones"}
    r = reqs[-1]
    fetcher = fetch or _fetch
    try:
        st, texto = fetcher(_m_de(r), _url_de(r), _headers_de(r), _body_de(r), timeout)
    except TypeError:
        st, texto = fetcher(_m_de(r), _url_de(r))
    expect = w.get("expect") or (json.loads(w["expect_json"]) if w.get("expect_json") else {})
    ok, why = _chequea(expect, st, texto)
    return {"ok": bool(ok), "status": st, "why": why}


def replay(con, wid=None, fetch=None, timeout: float = 8.0):
    q = "SELECT * FROM witnesses" + (" WHERE id=?" if wid is not None else "") + " ORDER BY id"
    res = []
    for row in con.execute(q, (wid,) if wid is not None else ()):
        w = dict(row)
        try:
            w["requests"] = json.loads(w["requests_json"])
            w["expect"] = json.loads(w["expect_json"]) if w.get("expect_json") else {}
            r = verifica(w, fetch=fetch, timeout=timeout)
        except Exception as e:  # noqa: BLE001
            r = {"ok": False, "why": f"error: {type(e).__name__}: {e}"}
        con.execute("UPDATE witnesses SET verified_at=?, replay_ok=? WHERE id=?",
                    (int(time.time()), 1 if r["ok"] else 0, w["id"]))
        res.append({"id": w["id"], "finding_ref": w.get("finding_ref"), "kind": w.get("kind"), **r})
    con.commit()
    return res


def curl_de(w: dict) -> str:
    reqs = w.get("requests") or json.loads(w["requests_json"])
    r = reqs[-1]
    u = _url_de(r).replace("'", "'\\''")
    partes = [f"curl -i -sS -X {_m_de(r)} '{u}'"]
    for k, v in _headers_de(r).items():
        partes.append(f"  -H '{k}: {str(v).replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'")
    b = _body_de(r)
    if b:
        partes.append(f"  --data-raw '{str(b).replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'")
    return " \\\n".join(partes)


def desde_breadth(con, fila: dict) -> int:
    """Convierte una fila `_breadth.jsonl` en witness (tier observed)."""
    reqs = fila.get("reqs") or []
    expect = {"status_in": [200, 201, 202, 203, 204]} if fila.get("status") in (200, 201, 202, 203, 204) else {}
    return crea(con, finding_ref=f"breadth:{fila.get('dominio')}:{fila.get('kind')}:{fila.get('url')}",
                kind=fila.get("kind", "breadth"), requests=reqs, expect=expect,
                evidence_path=str(fila.get("evidencia", ""))[:300])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M15 witness builder")
    ap.add_argument("--db", default=str(ROOT / "_val" / "witnesses.db"))
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("replay")
    p.add_argument("--id", type=int, default=None)
    sub.add_parser("lista")
    p = sub.add_parser("curl")
    p.add_argument("id", type=int)
    a = ap.parse_args(argv)
    con = abre(a.db)
    if a.cmd == "replay":
        res = replay(con, a.id)
        for r in res:
            print(f"{r['id']:4} {'OK  ' if r['ok'] else 'FALLO'} {r['kind']:14} {r['why']}  {r['finding_ref'][:80]}")
        print(json.dumps({"total": len(res), "ok": sum(1 for r in res if r["ok"])}))
    elif a.cmd == "curl":
        row = con.execute("SELECT * FROM witnesses WHERE id=?", (a.id,)).fetchone()
        if not row:
            print("no existe", file=sys.stderr)
            return 1
        print(curl_de(dict(row)))
    else:
        for row in con.execute("SELECT id, finding_ref, kind, verified_at, replay_ok FROM witnesses ORDER BY id"):
            print(row["id"], row["kind"], row["replay_ok"], (row["finding_ref"] or "")[:100])
    con.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
