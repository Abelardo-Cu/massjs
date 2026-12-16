#!/usr/bin/env python3
"""M13 · OAST: canarios out-of-band por hallazgo (5 % top de M10).

Cada parámetro/endpoint sospechoso de M10 recibe un canario único; si el
servidor lo llama (DNS/HTTP), la interacción se cosecha y el canario se asocia
a un witness reproducible.

    python scanner/oast.py --db _val/oast.db --plan endpoints.jsonl --base oast.pro
    python scanner/oast.py --db _val/oast.db --ingesta interacciones.jsonl
    python scanner/oast.py --db _val/oast.db --servidor 8080
"""
from __future__ import annotations

import argparse
import http.server
import json
import re
import secrets
import sqlite3
import socketserver
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"

TECNICAS = ("query", "path", "json", "header", "xml", "form")
HDRS = ("User-Agent", "Referer", "X-Forwarded-For", "Origin", "X-Forwarded-Host")

DDL = """
CREATE TABLE IF NOT EXISTS canaries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT UNIQUE NOT NULL,
  dominio TEXT DEFAULT '',
  endpoint TEXT DEFAULT '',
  param TEXT DEFAULT '',
  tecnica TEXT DEFAULT 'query',
  canario TEXT NOT NULL,
  creado INTEGER NOT NULL,
  golpeado INTEGER DEFAULT 0,
  golpeado_ts INTEGER
);
CREATE TABLE IF NOT EXISTS interactions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT NOT NULL,
  protocolo TEXT DEFAULT '',
  remoto TEXT DEFAULT '',
  crudo TEXT DEFAULT '',
  ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS i_token ON interactions(token);
"""


def abre(dbp):
    con = sqlite3.connect(str(dbp))
    con.row_factory = sqlite3.Row
    con.executescript(DDL)
    return con


def token_nuevo() -> str:
    return "oc" + secrets.token_hex(9)


def canario(base: str, token: str) -> str:
    base = (base or "oast.pro").strip().rstrip("/")
    if "://" in base:
        return f"{base}/{token}"
    return f"http://{token}.{base}/"


def construye(endpoint: str, param: str, tecnica: str, can_url: str) -> dict:
    """Devuelve {method,url,headers,body} que envía el canario por `tecnica`."""
    s = urlsplit(endpoint)
    q = parse_qsl(s.query, keep_blank_values=True)
    ctype = "application/x-www-form-urlencoded"
    if tecnica == "query":
        if param:
            q = [(k, v) for k, v in q if k != param] + [(param, can_url)]
        else:
            q = q + [("url", can_url)]
        url = urlunsplit((s.scheme, s.netloc, s.path, urlencode(q), ""))
        return {"method": "GET", "url": url, "headers": {}, "body": None}
    if tecnica == "path":
        path = s.path.rstrip("/") + "/" + can_url.replace("://", ":").replace("/", "_")
        url = urlunsplit((s.scheme, s.netloc, path, s.query, ""))
        return {"method": "GET", "url": url, "headers": {}, "body": None}
    if tecnica == "json":
        body = json.dumps({param or "url": can_url}, ensure_ascii=False)
        return {"method": "POST", "url": endpoint, "headers": {"Content-Type": "application/json"}, "body": body}
    if tecnica == "form":
        body = urlencode({param or "url": can_url})
        return {"method": "POST", "url": endpoint, "headers": {"Content-Type": ctype}, "body": body}
    if tecnica == "xml":
        body = f"<?xml version=\"1.0\"?><root><{param or 'url'}>{can_url}</{param or 'url'}></root>"
        return {"method": "POST", "url": endpoint, "headers": {"Content-Type": "application/xml"}, "body": body}
    if tecnica == "header":
        h = param if param in HDRS else "User-Agent"
        return {"method": "GET", "url": endpoint, "headers": {h: can_url}, "body": None}
    raise ValueError(f"tecnica desconocida: {tecnica}")


def registra_canario(con, dominio, endpoint, param, tecnica, base) -> dict:
    tok = token_nuevo()
    can = canario(base, tok)
    cur = con.execute(
        "INSERT INTO canaries(token,dominio,endpoint,param,tecnica,canario,creado) VALUES (?,?,?,?,?,?,?)",
        (tok, dominio or "", endpoint or "", param or "", tecnica, can, int(time.time())))
    con.commit()
    return {"id": int(cur.lastrowid), "token": tok, "canario": can,
            "req": construye(endpoint, param, tecnica, can)}


def plan(con, filas, base: str, maximo: int = 10) -> list[dict]:
    """filas: {dominio, url/endpoint, param?} — hasta `maximo` canarios."""
    out = []
    vistos = set()
    for f in filas:
        if len(out) >= maximo:
            break
        ep = f.get("endpoint") or f.get("url") or ""
        if not ep.startswith("http"):
            continue
        param = f.get("param") or ""
        tec = f.get("tecnica") or ("query" if param else "header")
        clave = (f.get("dominio", ""), ep, param, tec)
        if clave in vistos:
            continue
        vistos.add(clave)
        out.append(registra_canario(con, f.get("dominio", ""), ep, param, tec, base))
    return out


def dispara(req: dict, timeout: float = 8.0, fetch=None) -> tuple:
    if fetch:
        return fetch(req["method"], req["url"], req.get("headers") or {}, req.get("body"), timeout)
    import urllib.request
    data = req.get("body").encode() if req.get("body") else None
    r = urllib.request.Request(req["url"], data=data, method=req.get("method", "GET"),
                               headers={"User-Agent": UA, **(req.get("headers") or {})})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, len(resp.read(4096))
    except Exception as e:  # noqa: BLE001
        code = getattr(e, "code", None)
        return (code, 0)


def cosecha(con, interacciones) -> list[dict]:
    """interacciones: dicts {token|raw, protocolo, remoto, crudo, ts}."""
    golpeados = []
    for it in interacciones:
        tok = it.get("token") or ""
        if not tok:
            crudo = json.dumps(it, ensure_ascii=False) if not isinstance(it, str) else it
            m = re.search(r"\b(oc[0-9a-f]{6,})\b", crudo)
            tok = m.group(1) if m else ""
        crudo = it.get("crudo") if isinstance(it, dict) else str(it)
        if isinstance(crudo, (dict, list)):
            crudo = json.dumps(crudo, ensure_ascii=False)
        ts = int(it.get("ts") or time.time()) if isinstance(it, dict) else int(time.time())
        con.execute("INSERT INTO interactions(token,protocolo,remoto,crudo,ts) VALUES (?,?,?,?,?)",
                    (tok, (it.get("protocolo") if isinstance(it, dict) else "") or "",
                     (it.get("remoto") if isinstance(it, dict) else "") or "", crudo or "", ts))
        if not tok:
            continue
        row = con.execute("SELECT id,dominio,endpoint,param,tecnica FROM canaries WHERE token=?", (tok,)).fetchone()
        if row:
            con.execute("UPDATE canaries SET golpeado=1, golpeado_ts=? WHERE id=? AND golpeado=0", (ts, row["id"]))
            golpeados.append({"token": tok, "canary_id": row["id"], "dominio": row["dominio"],
                              "endpoint": row["endpoint"], "param": row["param"], "tecnica": row["tecnica"],
                              "remoto": (it.get("remoto") if isinstance(it, dict) else "") or ""})
    con.commit()
    return golpeados


def a_witness(con_can, golpe: dict) -> dict:
    """Convierte un canario golpeado en witness (requests + expect)."""
    row = con_can.execute("SELECT * FROM canaries WHERE token=?", (golpe["token"],)).fetchone()
    req = construye(row["endpoint"], row["param"], row["tecnica"], row["canario"])
    return {"finding_ref": f"oast:{row['dominio']}:{row['tecnica']}:{row['param']}",
            "kind": "oast_callback", "requests": [req], "expect": {"status_in": [200, 201, 202, 203, 204, 302, 400, 401, 403, 404, 405]},
            "evidence_path": f"callback {golpe.get('remoto', '')}"}


def _sirve(con, host: str, port: int):
    class H(http.server.BaseHTTPRequestHandler):
        def _atiende(self):
            cuerpo = ""
            if self.headers.get("Content-Length"):
                try:
                    cuerpo = self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    cuerpo = ""
            crudo = self.path + "\n" + str(dict(self.headers)) + "\n" + cuerpo
            m = re.search(r"(oc[0-9a-f]{6,})", crudo)
            cosecha(con, [{"token": m.group(1) if m else "", "protocolo": "http",
                           "remoto": self.client_address[0], "crudo": crudo[:4000], "ts": int(time.time())}])
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        do_GET = do_POST = do_PUT = do_HEAD = do_OPTIONS = _atiende

        def log_message(self, *a):
            return

    class S(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    with S((host, port), H) as srv:
        srv.serve_forever()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M13 OAST canarios")
    ap.add_argument("--db", default=str(ROOT / "_val" / "oast.db"))
    ap.add_argument("--base", default="oast.pro")
    ap.add_argument("--plan", default=None, help="jsonl con {dominio,url,param,tecnica}")
    ap.add_argument("--ingesta", default=None, help="jsonl de interacciones")
    ap.add_argument("--servidor", type=int, default=None)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--max", type=int, default=10)
    a = ap.parse_args(argv)
    con = abre(a.db)
    if a.servidor is not None:
        _sirve(con, a.host, a.servidor)
        return 0
    if a.plan:
        filas = [json.loads(x) for x in Path(a.plan).read_text(encoding="utf-8").splitlines() if x.strip()]
        p = plan(con, filas, a.base, a.max)
        print(json.dumps([{k: v for k, v in x.items() if k != "req"} for x in p], ensure_ascii=False))
    if a.ingesta:
        its = [json.loads(x) for x in Path(a.ingesta).read_text(encoding="utf-8").splitlines() if x.strip()]
        g = cosecha(con, its)
        print(json.dumps({"interacciones": len(its), "golpeados": g}, ensure_ascii=False))
    con.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
