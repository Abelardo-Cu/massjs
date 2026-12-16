#!/usr/bin/env python3
"""M16 · blob store content-addressed (Ola 0 del brief).

Guarda los bytes que se empaquetan para poder re-aplicar reglas sin red.
El pack se borra al terminar cada tanda; esto es lo que permite que las reglas
nuevas cuesten CPU y cero red.

Formato: `<root>/blobs/<sha[:2]>/<sha>.z` (zlib; no hay zstandard instalado),
indice `<root>/index.db`:
  blobs_v2(sha PK, size, zsize, kind, first_seen, last_seen)
  blob_origin(sha, domain, url, first_seen, last_seen)
"""
from __future__ import annotations

import sqlite3
import threading
import time
import zlib
from pathlib import Path

SCHEMA = """
create table if not exists blobs_v2(
  sha text primary key, size integer not null, zsize integer not null,
  kind text, first_seen integer, last_seen integer);
create table if not exists blob_origin(
  sha text not null, domain text not null, url text not null,
  first_seen integer, last_seen integer,
  primary key(sha, domain, url));
create index if not exists origin_dom on blob_origin(domain);
"""


def kind_de(url: str) -> str:
    u = (url or "").lower()
    if u.startswith("inline"):
        return "inline"
    if ".js" in u.rsplit("/", 1)[-1]:
        return "js"
    if u.endswith(".map"):
        return "map"
    return "html"


class Store:
    def __init__(self, root: str | Path, max_bytes: int = 50 << 30):
        self.root = Path(root)
        self.dir = self.root / "blobs"
        self.dir.mkdir(parents=True, exist_ok=True)
        # massjs.pack_stream() llama a guarda() desde hilos de trabajo (--par);
        # la conexion se crea en el hilo principal, asi que hace falta
        # check_same_thread=False y serializar el acceso con un Lock.
        self.db = sqlite3.connect(str(self.root / "index.db"), timeout=30,
                                  check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript(SCHEMA)
        self.max_bytes = max_bytes
        self.usados = self.db.execute("select coalesce(sum(zsize),0) from blobs_v2").fetchone()[0]
        self.nuevos = 0
        self.omitidos = 0

    def path(self, sha: str) -> Path:
        return self.dir / sha[:2] / f"{sha}.z"

    def lee(self, sha: str) -> bytes:
        return zlib.decompress(self.path(sha).read_bytes())

    def guarda(self, sha_de: dict, cuerpos: dict) -> None:
        """Escribe los blobs que falten y registra todas sus etiquetas."""
        with self.lock:
            self._guarda(sha_de, cuerpos)

    def _guarda(self, sha_de: dict, cuerpos: dict) -> None:
        t = int(time.time())
        vistos = {r[0] for r in self.db.execute("select sha from blobs_v2")}
        nv = 0
        for sha, body in cuerpos.items():
            if sha not in vistos:
                z = zlib.compress(body, 6)
                if self.usados + len(z) > self.max_bytes:
                    self.omitidos += 1
                    continue
                p = self.path(sha)
                p.parent.mkdir(parents=True, exist_ok=True)
                if not p.exists():
                    p.write_bytes(z)
                self.db.execute(
                    "insert or ignore into blobs_v2(sha,size,zsize,kind,first_seen,last_seen) "
                    "values(?,?,?,?,?,?)",
                    (sha, len(body), len(z), kind_de(sha_de[sha][0].partition("\t")[2]),
                     t, t))
                self.usados += len(z)
                vistos.add(sha)
                nv += 1
            for et in sha_de[sha]:
                dom, sep, url = et.partition("\t")
                if not sep:
                    dom, url = "", et
                self.db.execute(
                    "insert into blob_origin(sha,domain,url,first_seen,last_seen) "
                    "values(?,?,?,?,?) on conflict(sha,domain,url) do update set "
                    "last_seen=excluded.last_seen", (sha, dom, url, t, t))
        self.db.commit()
        self.nuevos += nv

    def stats(self) -> dict:
        with self.lock:
            c = self.db.execute(
                "select count(*), coalesce(sum(size),0), coalesce(sum(zsize),0) from blobs_v2").fetchone()
            return {"blobs": c[0], "bytes": c[1], "zbytes": c[2],
                    "ratio": round(c[1] / c[2], 2) if c[2] else 0,
                    "origin": self.db.execute("select count(*) from blob_origin").fetchone()[0],
                    "nuevos": self.nuevos, "omitidos": self.omitidos}


def main() -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("stats")
    p.add_argument("root")
    p = sub.add_parser("get")
    p.add_argument("root")
    p.add_argument("sha")
    p = sub.add_parser("export")  # reconstruye un pack desde el store
    p.add_argument("root")
    p.add_argument("pack")
    a = ap.parse_args()
    s = Store(a.root)
    if a.cmd == "stats":
        print(s.stats())
    elif a.cmd == "get":
        sys.stdout.buffer.write(s.lee(a.sha))
    else:
        n = 0
        with open(a.pack, "wb") as f:
            for (sha,) in s.db.execute("select sha from blobs_v2 order by first_seen"):
                b = s.lee(sha)
                f.write(b"\n<<<SHA:" + sha.encode() + b">>>\n")
                f.write(b)
                f.write(b"\n<<<END>>>\n")
                n += 1
        print(f"pack {a.pack}: {n} blobs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
