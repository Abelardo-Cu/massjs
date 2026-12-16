#!/usr/bin/env python3
"""Pruebas de M3 (scanner/capability.py): clasificación por tipo y ajuste por contexto."""
from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from scanner import capability as C  # noqa: E402


def nivel(valor: str, regla: str = "") -> str:
    return C.clasifica(valor, regla)["nivel"]


CASOS = [
    # (valor, regla, nivel esperado)
    ("AIzaSyDQtuw04WyGWiY3JULv0HDpHdTK16H4_nI", "amp-gcp-key", "quota"),
    ("sk_live_51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz", "amp-stripe-live", "billing"),
    ("rk_live_51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz", "", "billing"),
    ("whsec_AbCdEfGhIjKlMnOpQrStUvWxYz012345", "", "signing"),
    ("ghp_" + "A" * 36, "amp-github-pat", "write"),
    ("glpat-AbCdEfGhIjKlMnOpQr12", "", "write"),
    ("AKIAABCDEFGHIJKLMNOP", "gl-aws-access-key", "read"),
    ("ASIAABCDEFGHIJKLMNOP", "", "none"),
    ("sk-proj-" + "A" * 48, "", "billing"),
    ("sk-" + "a" * 48, "", "billing"),
    ("hf_" + "A" * 34, "", "write"),
    ("xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx", "", "admin"),
    ("123456789:AAH" + "a" * 30, "", "admin"),
    ("-----BEGIN RSA PRIVATE KEY-----", "gl-private-key", "signing"),
    ("SG." + "A" * 22 + "." + "B" * 43, "", "write"),
    ("key-" + "0" * 32, "", "write"),
    ("shpat_" + "0" * 32, "", "write"),
    ("sb_secret_" + "A" * 20, "", "admin"),
    ("sb_publishable_" + "A" * 20, "", "public"),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc", "", "read"),
    ("mysql://root:hunter2@db.internal:3306/app", "", "admin"),
    ("https://admin:V3rde-2024@db.internal.mx:5432/prod", "", "write"),
    ("d41d8cd98f00b204e9800998ecf8427e", "", "none"),
    ("$2y$10$abcdefghijklmnopqrstuv", "", "none"),
    # formato desconocido → decide la regla que lo cazó
    ("valorraro123", "x-conekta-key", "billing"),
    ("valorrraro", "x-netlify-token", "write"),
    ("valorrrraro", "p2-mx-phone", "none"),
    ("valorrrrraro", "regla-inventada", "unknown"),
]


def main() -> int:
    fallos = 0
    for valor, regla, esperado in CASOS:
        got = nivel(valor, regla)
        if got != esperado:
            fallos += 1
            print(f"FALLO {regla!r} {valor[:40]!r}: {got} != {esperado}")
    # ajuste por contexto (M1)
    base = C.clasifica("sk_live_51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz")
    en_com = C.ajusta(base, "comment", "// sk_live_51H8x...")
    en_cfg = C.ajusta(base, "config", "window.__ENV__={STRIPE:'sk_live_x'}")
    en_hdr = C.ajusta(base, "string_literal", "headers:{Authorization:'Bearer x'}")
    en_tst = C.ajusta(base, "test_mock", "fixture")
    checks = [
        ("comment→none", en_com["nivel"] == "none"),
        ("test_mock→none", en_tst["nivel"] == "none"),
        ("config→+1 (admin)", en_cfg["nivel"] == "admin"),
        ("headers→+1 (admin)", en_hdr["nivel"] == "admin"),
        ("sin contexto no cambia", C.ajusta(base)["nivel"] == "billing"),
    ]
    for nom, ok in checks:
        if not ok:
            fallos += 1
            print("FALLO ajuste:", nom)
    total = len(CASOS) + len(checks)
    print(f"M3 capability: {total - fallos}/{total} ok")
    return 1 if fallos else 0


if __name__ == "__main__":
    raise SystemExit(main())
