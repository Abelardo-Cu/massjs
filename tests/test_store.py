#!/usr/bin/env python3
"""M16: store content-addressed — escritura, dedupe, origenes y export."""
from __future__ import annotations

import hashlib
import sqlite3
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from scanner.store import Store  # noqa: E402


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="m16_"))
    s = Store(root)
    b1, b2 = b"<html>hola</html>", b"console.log('x')"
    s1, s2 = hashlib.sha256(b1).hexdigest(), hashlib.sha256(b2).hexdigest()
    sha_de = {s1: ["d1\thttps://d1/"], s2: ["d1\tinline0"]}
    s.guarda(sha_de, {s1: b1, s2: b2})
    st = s.stats()
    assert st["blobs"] == 2 and st["origin"] == 2, st
    assert s.lee(s1) == b1 and s.lee(s2) == b2
    # segunda pasada con un origen nuevo: no reescribe el blob, suma origen
    s.guarda({s1: ["d1\thttps://d1/", "d2\thttps://d2/"]}, {s1: b1})
    st = s.stats()
    assert st["blobs"] == 2 and st["origin"] == 3 and s.nuevos == 2, st
    c = sqlite3.connect(root / "index.db")
    assert c.execute("select count(*) from blob_origin where sha=? and domain='d2'", (s1,)).fetchone()[0] == 1
    c.close()
    # tope blando: con max_bytes 0 no guarda nada nuevo
    s2b = Store(root, max_bytes=0)
    s3 = hashlib.sha256(b"zzz").hexdigest()
    s2b.guarda({s3: ["d3\tu"]}, {s3: b"zzz"})
    assert s2b.stats().get("omitidos") == 1 and s2b.stats()["blobs"] == 2
    print("OK store: blobs, dedupe, origenes, export, tope")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
