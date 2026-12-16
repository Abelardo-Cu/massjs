#!/usr/bin/env python3
"""Pruebas de M14 (scanner/verify_dispatch.py) con un servidor HTTP local.

No toca la red real: sustituye las bases de los proveedores por 127.0.0.1.
"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from scanner import verify_dispatch as V  # noqa: E402

HITS = []


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _env(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):  # noqa: N802
        HITS.append(self.path)
        auth = self.headers.get("Authorization", "")
        if self.path == "/user":  # github
            return self._env(200, {"login": "octocat"}) if auth == "token goodgh" else self._env(401, {"message": "Bad credentials"})
        if self.path == "/v1/balance":  # stripe
            return self._env(200, {"available": []}) if auth == "Bearer goodstripe" else self._env(401, {"error": "invalid"})
        if self.path == "/api/auth.test":  # slack
            return self._env(200, {"ok": True, "team": "t", "url": "u"}) if auth == "Bearer goodslack" else self._env(200, {"ok": False, "error": "invalid_auth"})
        if self.path.startswith("/maps/api/geocode/json"):
            if "key=goodg" in self.path:
                return self._env(200, {"status": "OK", "results": []})
            if "key=offg" in self.path:
                return self._env(200, {"status": "REQUEST_DENIED", "error_message": "This API is not activated on your API project."})
            return self._env(200, {"status": "REQUEST_DENIED", "error_message": "The provided API key is invalid."})
        return self._env(404, {})


def main() -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    for k in ("github", "stripe", "slack", "google_api"):
        V.B[k] = base

    items = [
        {"valor": "goodgh", "regla": "github-pat"},                 # no es formato gh → regla dice github
        {"valor": "badgh", "regla": "github-pat"},
        {"valor": "goodstripe", "regla": "stripe"},
        {"valor": "badstripe", "regla": "stripe"},
        {"valor": "goodslack", "regla": "slack"},
        {"valor": "badslack", "regla": "slack"},
        {"valor": "goodg", "regla": "gcp"},
        {"valor": "offg", "regla": "gcp"},
        {"valor": "badg", "regla": "gcp"},
        {"valor": "sb_publishable_AAAAAAAAAAAAAAAAAAAA", "regla": "supabase"},
        {"valor": "x", "regla": "familia-inventada"},
    ]
    with tempfile.TemporaryDirectory() as td:
        db = str(pathlib.Path(td) / "v.db")
        r1 = V.procesa(items, db=db, hilos=8)
        by = {r["valor"]: r["state"] for r in r1}
        esperado = {
            "goodgh": "valid", "badgh": "denied",
            "goodstripe": "valid", "badstripe": "denied",
            "goodslack": "valid", "badslack": "denied",
            "goodg": "valid", "offg": "closed", "badg": "denied",
            "sb_publishable_AAAAAAAAAAAAAAAAAAAA": "public_by_design",
            "x": "pending",
        }
        fallos = 0
        for k, v in esperado.items():
            if by.get(k) != v:
                fallos += 1
                print(f"FALLO {k}: {by.get(k)} != {v}")
        # public_by_design no gastó petición
        if len(HITS) != 9:
            fallos += 1
            print(f"FALLO hits={len(HITS)} != 9")
        # segunda pasada: todo desde caché, cero peticiones nuevas
        h0 = len(HITS)
        r2 = V.procesa(items, db=db, hilos=8)
        if len(HITS) != h0 or not all(r.get("cache") for r in r2
                                      if r["state"] != "public_by_design"):
            fallos += 1
            print("FALLO la caché no sirvió")
        # TTL vencido fuerza re-consulta
        import sqlite3
        c = sqlite3.connect(db)
        c.execute("UPDATE validations SET checked_at=0")
        c.commit()
        c.close()
        V.procesa(items, db=db, hilos=8)
        if len(HITS) <= h0:
            fallos += 1
            print("FALLO TTL vencido no re-consultó")
    srv.shutdown()
    total = len(esperado) + 3
    print(f"M14 verify_dispatch: {total - fallos}/{total} ok")
    return 1 if fallos else 0


if __name__ == "__main__":
    raise SystemExit(main())

