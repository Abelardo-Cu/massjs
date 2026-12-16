#!/usr/bin/env python3
"""M18 · Score compuesto: capability (M3) × rareza intra-proveedor × validación (M14).

Fórmula del brief §8.3 (los factores que aún no existen valen 1):

  score = capability_weight(provider, context)   # nivel de M3, 0..1
        * rarity_within_provider(value)          # log(N_prov/(df+1)) / log(N_prov), 0..1
        * validation_factor                      # M14: valid 1.0 · closed 0.6 · pending 0.5
                                                 #      · denied/dead 0.05 · public_by_design 0
        * sink_or_flow_confidence                # M8 (1.0 por defecto)
        * (0.5 + 0.5 * endpoint_evidence)        # M10 (1.0 por defecto)
        * recency_factor                         # first/last_seen (1.0 por defecto)

`df` = dominios distintos donde aparece el valor; `N_prov` = valores distintos
vistos para ese proveedor en el corpus. Así una clave de plantilla repetida en
200 sitios baja (df alto) y una clave única de un proveedor con pocos valores
sube. `public_by_design` (M3 public/none, o M14 `valid` de un `sk_test_`) tiene
score 0: nunca entra al top.

Uso:
  python -m scanner.score --triage ../uanl-recon/_exp/triage.json --eval
  python -m scanner.score --facts massjs/_facts/batch00000.db --top 20
  python -m scanner.score --validaciones validations.db --capacidades ../uanl-recon/_exp/capacidades.json
"""
from __future__ import annotations

import argparse
import collections
import json
import math
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scanner import capability as C  # noqa: E402

FACTOR_VALID = {"valid": 1.0, "closed": 0.6, "pending": 0.5, "denied": 0.05,
                "dead": 0.05, "public_by_design": 0.0}

# estados del triaje (veredicto humano/oráculo de uanl-recon) → "real"
REALES = {"VIVO", "PII-REAL"}


def rareza(df, n_prov):
    """log(N_prov/(df+1)) / log(N_prov) recortado a [0,1]."""
    n_prov = max(int(n_prov or 0), int(df or 0) + 1, 2)
    r = math.log(n_prov / (int(df) + 1)) / math.log(n_prov)
    return max(0.0, min(1.0, r))


def pesos_de(items):
    """{provider: N_prov} = valores distintos vistos para el proveedor en el corpus."""
    vals = collections.defaultdict(set)
    for it in items:
        cl = C.clasifica(it.get("valor", ""), it.get("regla", ""))
        vals[cl["proveedor"]].add(it.get("valor", ""))
    return {p: max(len(s), 2) for p, s in vals.items()}


def puntua(items, n_prov_map=None, validaciones=None):
    """Devuelve items con: proveedor, nivel, peso, df, rareza, val, score."""
    n_prov_map = n_prov_map or pesos_de(items)
    out = []
    for it in items:
        v = it.get("valor", "") or ""
        regla = it.get("regla", "") or ""
        cl = C.clasifica(v, regla)
        doms = it.get("dominios")
        df = len(doms) if doms is not None else int(it.get("df", 1) or 1)
        n_prov = n_prov_map.get(cl["proveedor"], 2)
        rar = rareza(df, n_prov)
        peso = float(cl.get("peso", 0.3))
        val = 1.0
        estado = (validaciones or {}).get(v[:120]) or (validaciones or {}).get(v)
        if estado:
            val = FACTOR_VALID.get(estado, 0.5)
        if cl["nivel"] in ("public", "none"):
            val = 0.0
        score = peso * rar * val
        out.append({**it, "proveedor": cl["proveedor"], "nivel": cl["nivel"],
                    "peso": peso, "df": df, "rareza": round(rar, 4),
                    "val": round(val, 3), "score": round(score, 6)})
    return out


def evalua(puntuados, k_frac=0.01):
    """Precision@top-k y recall de 'reales' (VIVO/PII-REAL)."""
    s = sorted(puntuados, key=lambda x: -x["score"])
    n = len(s)
    k = max(1, round(n * k_frac))
    top = s[:k]
    reales = [x for x in s if x.get("estado") in REALES or x.get("veredicto") in REALES]
    aciertos = [x for x in top if x.get("estado") in REALES or x.get("veredicto") in REALES]
    prec = len(aciertos) / k
    rec = len(aciertos) / len(reales) if reales else 0.0
    # public_by_design en top 100
    pbd = sum(1 for x in s[:100] if x["nivel"] in ("public", "none"))
    return {"n": n, "k": k, "top_precision": round(prec, 4), "top_recall": round(rec, 4),
            "reales": len(reales), "aciertos_top": len(aciertos), "public_en_top100": pbd,
            "top10": [(x.get("valor", "")[:44], x["score"], x.get("estado") or x.get("veredicto"))
                      for x in s[:10]]}


def indexa_facts(db_or_dir):
    """Lee facts+blobs de una base (o directorio) y devuelve items tipo triaje."""
    paths = [Path(db_or_dir)] if Path(db_or_dir).is_file() else sorted(Path(db_or_dir).glob("*.db"))
    acc = collections.defaultdict(lambda: {"dominios": set(), "n": 0})
    for p in paths:
        c = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        try:
            q = ("SELECT f.rule_id, f.value, b.dominio FROM facts f "
                 "JOIN blobs b ON b.sha = f.blob_hash")
            for rid, val, dom in c.execute(q):
                k = (rid, val)
                acc[k]["dominios"].add(dom)
                acc[k]["n"] += 1
        except sqlite3.Error as e:
            print(f"# {p.name}: {e}", file=sys.stderr)
        c.close()
    items = []
    for (rid, val), d in acc.items():
        items.append({"regla": rid, "valor": val, "dominios": list(d["dominios"]),
                      "n": d["n"]})
    return items


def main() -> int:
    ap = argparse.ArgumentParser(description="M18 score compuesto")
    ap.add_argument("--triage", help="triage.json con dominios/estado (eval)")
    ap.add_argument("--capacidades", help="capacidades.json (eval con apariciones)")
    ap.add_argument("--facts", help="base o directorio de facts (mode indexa)")
    ap.add_argument("--validaciones", help="validations.db de M14")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--json")
    a = ap.parse_args()

    valid = {}
    if a.validaciones and Path(a.validaciones).exists():
        c = sqlite3.connect(a.validaciones)
        try:
            for vh, res in c.execute("SELECT value_hash, result FROM validations"):
                valid[vh] = res
        finally:
            c.close()

    if a.triage:
        items = json.load(open(a.triage, encoding="utf-8"))
        punto = puntua(items)
        ev = evalua(punto)
        print(json.dumps({"triage": ev}, ensure_ascii=False, indent=1))
        if a.json:
            json.dump(punto, open(a.json, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        return 0

    if a.capacidades:
        items = json.load(open(a.capacidades, encoding="utf-8"))
        # dominios = apariciones (proxy: no hay lista de dominios en capacidades.json)
        for it in items:
            it["dominios"] = list(range(min(int(it.get("apariciones", 1) or 1), 5000)))
        # mapear validaciones por sha256 si existe
        if valid:
            import hashlib
            for it in items:
                vh = hashlib.sha256((it.get("valor") or "").encode()).hexdigest()[:32]
                if vh in valid:
                    it.setdefault("estado_v", valid[vh])
        punto = puntua(items)
        ev = evalua(punto)
        print(json.dumps({"capacidades": ev}, ensure_ascii=False, indent=1))
        if a.json:
            json.dump(punto, open(a.json, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        return 0

    if a.facts:
        items = indexa_facts(a.facts)
        punto = puntua(items, validaciones=valid)
        punto.sort(key=lambda x: -x["score"])
        print(f"items={len(punto)} top={a.top}")
        for x in punto[:a.top]:
            print(f"{x['score']:.4f}  {x['nivel']:8} {x['proveedor']:12} "
                  f"df={x['df']:<5} {x['regla'][:28]:28} {(x['valor'] or '')[:50]}")
        if a.json:
            json.dump(punto[:500], open(a.json, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
