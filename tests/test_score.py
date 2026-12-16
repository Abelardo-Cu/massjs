#!/usr/bin/env python3
"""M18 score compuesto: offline, determinista."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner import score as S  # noqa: E402

K = 0


def ok(cond, msg):
    global K
    if not cond:
        raise SystemExit("FALLO " + msg)
    K += 1


def relleno_stripe(n=9):
    return [{"valor": "sk_live_" + "b" * 20 + f"{i:04d}ccc", "regla": "", "dominios": [f"s{i}"]}
            for i in range(n)]


def relleno_github(n=9):
    return [{"valor": "ghp_" + "b" * 32 + f"{i:04d}", "regla": "", "dominios": [f"g{i}"]}
            for i in range(n)]


def relleno_google(n=9, ini=0):
    return [{"valor": "AIza" + "C" * 30 + f"{i + ini:05d}", "regla": "amp-gcp-key",
             "dominios": [f"h{i}"]} for i in range(n)]


def relleno_supabase(n=9):
    return [{"valor": "sb_publishable_" + "y" * 12 + f"{i:04d}", "regla": "",
             "dominios": [f"p{i}"]} for i in range(n)]


def main():
    # 1) rareza monótona y acotada
    ok(S.rareza(1, 100) > S.rareza(10, 100) > S.rareza(90, 100), "rareza no monótona")
    ok(0.0 <= S.rareza(1000, 100) <= 1.0 and S.rareza(1, 2) <= 1.0, "rareza fuera de rango")

    # 2) orden por capability_weight con igual df y igual N_prov (10 valores por proveedor)
    base = [
        {"valor": "sk_live_" + "a" * 24, "regla": "", "dominios": ["d1"], "estado": "VIVO"},
        {"valor": "ghp_" + "a" * 36, "regla": "", "dominios": ["d2"], "estado": "VIVO"},
        {"valor": "AIza" + "B" * 35, "regla": "amp-gcp-key", "dominios": ["d3"], "estado": "VIVO"},
        {"valor": "sb_publishable_" + "x" * 20, "regla": "", "dominios": ["d4"], "estado": "VIVO"},
    ]
    items = base + relleno_stripe() + relleno_github() + relleno_google() + relleno_supabase()
    p = S.puntua(items)
    by = {x["valor"][:10]: x for x in p}
    ok(by["sk_live_aa"]["score"] > by["ghp_aaaaaa"]["score"] > by["AIzaBBBBBB"]["score"] > 0, "orden capability")
    ok(by["sb_publish"]["score"] == 0.0, "public_by_design debe ser 0")

    # 3) factor de validación M14 (valid 1.0 frente a denied 0.05 = 20x)
    val = {"sk_live_" + "a" * 24: "valid", "ghp_" + "a" * 36: "denied"}
    p2 = S.puntua(items, validaciones=val)
    b2 = {x["valor"][:10]: x for x in p2}
    ok(abs(b2["sk_live_aa"]["val"] / b2["ghp_aaaaaa"]["val"] - 20.0) < 1e-9,
       "factor valid/denied")
    ok(b2["AIzaBBBBBB"]["val"] == 1.0, "sin validación debe ser neutro")

    # 4) evalúa: top-1 % con etiquetas
    big = []
    for i in range(200):
        big.append({"valor": "sk_live_" + "a" * 20 + f"{i:04d}", "regla": "",
                    "dominios": [f"q{i}"], "estado": "VIVO" if i < 6 else "MUERTA"})
    ev = S.evalua(S.puntua(big))
    ok(ev["n"] == 200 and ev["k"] == 2, "k=1%")
    ok(ev["top_precision"] >= 0.5, "precisión en top")
    ok(ev["public_en_top100"] == 0, "públicos en top100")

    # 5) con validación, una cuota valid supera a un signing denied
    mesa = ([{"valor": "AIza" + "B" * 35, "regla": "amp-gcp-key", "dominios": ["x"], "estado": "VIVO"}]
            + relleno_google(9, ini=1)
            + [{"valor": "GOCSPX-" + "Z" * 28, "regla": "", "dominios": ["y"], "estado": "MUERTA"}]
            + [{"valor": "GOCSPX-" + "Q" * 27 + str(i), "regla": "", "dominios": [f"z{i}"]}
               for i in range(9)])
    pm = S.puntua(mesa, validaciones={"AIza" + "B" * 35: "valid", "GOCSPX-" + "Z" * 28: "denied"})
    ok(pm[0]["score"] > pm[10]["score"], "valid debe superar a denied aunque denied tenga nivel alto")

    print(f"M18 score: {K}/{K} ok")


if __name__ == "__main__":
    main()
