#!/usr/bin/env python3
"""Tests de M25 Â· derivados: derivacion y sondas simuladas (sin red)."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scanner import derivados as D  # noqa: E402

ok = 0
tot = 0


def chk(cond, name):
    global ok, tot
    tot += 1
    if cond:
        ok += 1
    else:
        print("FALLO", name)


def simula(status, cuerpo=b"", final=None):
    def _g(url, to_conn=3.0, to_read=8.0, saltos=2):
        return status, {}, cuerpo, final or url
    return _g


def main():
    chk(D.bucket("artbrokerage") == "artbrokerage", "bucket simple")
    chk(D.bucket("2Fcms-strapi-staging") == "cms-strapi-staging", "bucket 2F")
    chk(D.bucket("https://storage.googleapis.com/aserta_cdn_public_wp/x") == "aserta_cdn_public_wp", "bucket url")
    chk(D.bucket("no v\u00e1lido") is None, "bucket invalido")
    chk(D.project_id("admissio-8d4a5.firebaseapp.com") == "admissio-8d4a5", "pid firebaseapp")
    chk(D.project_id("253363ad-fc14-48b0-8f9b-43255432d472") is None, "pid uuid")
    chk(D.project_id("perflay-mobile") == "perflay-mobile", "pid simple")
    chk(D.deriva("s3-bucket-url", "artbrokerage") == [("s3", "https://artbrokerage.s3.amazonaws.com/?max-keys=5")], "deriva s3")
    chk(D.deriva("gcs-bucket-url", "gmw") == [("gcs", "https://storage.googleapis.com/gmw?max-keys=5")], "deriva gcs")
    chk(D.deriva("firebase-storage-bucket", "prueba-9fa4f.appspot.com") == [("fb", "https://firebasestorage.googleapis.com/v0/b/prueba-9fa4f.appspot.com/o?maxResults=5")], "deriva fb")
    d = D.deriva("firebase-project-id", "perflay-mobile")
    chk(len(d) == 2 and d[0][1] == "https://perflay-mobile-default-rtdb.firebaseio.com/.json?shallow=true", "deriva rtdb")

    orig = D._get
    try:
        xml = (b"<?xml version='1.0'?><ListBucketResult><IsTruncated>true</IsTruncated>"
               b"<Contents><Key>a.txt</Key></Contents><Contents><Key>b.pdf</Key></Contents></ListBucketResult>")
        D._get = simula(200, xml)
        h, recs = D._p_s3("https://x.s3.amazonaws.com/?max-keys=5", {}, 3, 8)
        chk(h is not None and h["kind"] == "bucket_s3" and "2+" in h["ev"], "s3 200 listing")
        chk(recs[0]["st"] == 200 and recs[0]["u"].endswith("max-keys=5"), "s3 rec")
        D._get = simula(403, b"<Error><Code>AccessDenied</Code></Error>")
        h, recs = D._p_s3("https://x.s3.amazonaws.com/?max-keys=5", {}, 3, 8)
        chk(h is None and len(recs) == 1, "s3 403 no hallazgo")

        D._get = simula(200, xml)
        h, _ = D._p_gcs("https://storage.googleapis.com/gw?max-keys=5", {}, 3, 8)
        chk(h is not None and h["kind"] == "bucket_gcs", "gcs 200 listing")
        D._get = simula(200, b"<ListBucketResult></ListBucketResult>")
        h, _ = D._p_gcs("https://storage.googleapis.com/gw?max-keys=5", {}, 3, 8)
        chk(h is None, "gcs vacio")

        D._get = simula(200, json.dumps({"items": [{"name": "MaterialPrueba/a.pdf"}, {"name": "MaterialPrueba/b.pdf"}]}).encode())
        h, _ = D._p_fb("https://firebasestorage.googleapis.com/v0/b/b/o?maxResults=5", {}, 3, 8)
        chk(h is not None and h["kind"] == "bucket_firebase" and "2 items" in h["ev"], "fb 200 items")
        D._get = simula(412, b'{"error":{"code":412}}')
        h, _ = D._p_fb("u", {}, 3, 8)
        chk(h is None, "fb 412")

        D._get = simula(200, b'{"stores":true}')
        h, _ = D._p_rtdb("https://x.firebaseio.com/.json?shallow=true", {}, 3, 8)
        chk(h is not None and h["kind"] == "rtdb_open", "rtdb dict")
        D._get = simula(200, b'{"error":"Permission denied"}')
        h, _ = D._p_rtdb("u", {}, 3, 8)
        chk(h is None, "rtdb error")
    finally:
        D._get = orig

    db = Path(tempfile.mkdtemp()) / "facts.db"
    c = sqlite3.connect(db)
    c.execute("create table facts(blob_hash text, rule_id text, value text, kind text, ctx text)")
    c.execute("create table blobs(sha text, dominio text, url text)")
    c.execute("insert into blobs values('a','x.mx','https://x.mx/')")
    for rid, v in [("s3-bucket-url", "artbrokerage"), ("gcs-bucket-url", "gmw"),
                   ("firebase-storage-bucket", "prueba-9fa4f.appspot.com"),
                   ("firebase-project-id", "perflay-mobile"),
                   ("firebase-project-id", "253363ad-fc14-48b0-8f9b-43255432d472"),
                   ("s3-bucket-url", "artbrokerage")]:
        c.execute("insert into facts values('a',?,?,'','')", (rid, v))
    c.commit()
    c.close()
    trab = D.plan_db(db)
    kinds = sorted(t[1] for t in trab)
    chk(len(trab) == 5, "plan_db n trabajos (1 s3 + 1 gcs + 1 fb + 2 rtdb) -> %d" % len(trab))
    chk(kinds == ["fb", "gcs", "rtdb", "rtdb", "s3"], "plan_db kinds %r" % kinds)
    chk(all(t[0] == "x.mx" for t in trab), "plan_db dominio")
    chk([t[2] for t in trab if t[1] == "rtdb"][0].endswith("perflay-mobile-default-rtdb.firebaseio.com/.json?shallow=true"), "plan_db rtdb urls")

    out = db.parent / "out.jsonl"
    sonda_orig = dict(D.SONDA)
    _hit = lambda u, ctx, tc, tr: (
        {"kind": "bucket_s3", "ev": "5 keys: a", "url": u,
         "reqs": [{"m": "GET", "u": u, "st": 200, "n": 100}]},
        [{"m": "GET", "u": u, "st": 200, "n": 100}])
    D.SONDA["s3"] = _hit
    for _k in ("gcs", "fb", "rtdb"):
        D.SONDA[_k] = lambda *a, **kw: (None, [])
    try:
        r = D.run_db(db, str(out), workers=2)
    finally:
        D.SONDA = sonda_orig
    chk(r["findings"] == 1 and r["by_hit"].get("bucket_s3") == 1, "run_db findings")
    chk(r["checks"] == 5 and r["requests"] == 1, "run_db checks/requests %s" % r)
    lines = out.read_text(encoding="utf-8").splitlines()
    chk(len(lines) == 1, "run_db jsonl 1")
    fila = json.loads(lines[0]) if lines else {}
    chk(fila.get("dominio") == "x.mx" and fila.get("kind") == "bucket_s3" and fila.get("status") == 200, "run_db fila %r" % fila)

    print(f"M25 derivados: {ok}/{tot} ok")
    return 0 if ok == tot else 1


if __name__ == "__main__":
    raise SystemExit(main())
