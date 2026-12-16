#!/usr/bin/env python3
"""M24 · Feedback: etiquetas humanas → precisión posterior por regla/proveedor.

Suavizado de Laplace: precision ≈ (TP + α) / (TP + FP + α + β). Una regla con
<5 % de precisión posterior y ≥100 pares etiquetados se marca como sospechosa
(se revisa o retira); las de >50 % se confirman como señal.

    python scanner/feedback.py --add rtdb_open TP --provider firebase --flow 4
    python scanner/feedback.py --json
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VEREDICTOS = ("TP", "FP", "REVISAR")

DDL = """
CREATE TABLE IF NOT EXISTS labels(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL,
  provider TEXT DEFAULT '',
  flow_conf INTEGER,
  verdict TEXT NOT NULL,
  ts INTEGER NOT NULL,
  notes TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS l_rule ON labels(rule_id);
"""


def abre(dbp):
    con = sqlite3.connect(str(dbp))
    con.row_factory = sqlite3.Row
    con.executescript(DDL)
    return con


def etiqueta(con, rule_id, verdict, provider="", flow_conf=None, notes="") -> int:
    v = (verdict or "").upper()
    if v not in VEREDICTOS:
        raise ValueError(f"veredicto invalido: {verdict}")
    cur = con.execute(
        "INSERT INTO labels(rule_id,provider,flow_conf,verdict,ts,notes) VALUES (?,?,?,?,?,?)",
        (rule_id, provider or "", int(flow_conf) if flow_conf is not None else None, v, int(time.time()), notes or ""))
    con.commit()
    return int(cur.lastrowid)


def _post(tp, fp, alpha=1.0, beta=1.0):
    return (tp + alpha) / (tp + fp + alpha + beta)


def puntuacion(con, alpha=1.0, beta=1.0) -> list[dict]:
    out = []
    for row in con.execute(
            "SELECT rule_id, COUNT(*) n, "
            "SUM(CASE WHEN verdict='TP' THEN 1 ELSE 0 END) tp, "
            "SUM(CASE WHEN verdict='FP' THEN 1 ELSE 0 END) fp "
            "FROM labels GROUP BY rule_id ORDER BY n DESC"):
        tp, fp, n = row["tp"] or 0, row["fp"] or 0, row["n"]
        out.append({"rule_id": row["rule_id"], "n": n, "tp": tp, "fp": fp,
                    "post": round(_post(tp, fp, alpha, beta), 4)})
    return out


def por_proveedor(con, alpha=1.0, beta=1.0) -> list[dict]:
    out = []
    for row in con.execute(
            "SELECT rule_id, provider, COUNT(*) n, "
            "SUM(CASE WHEN verdict='TP' THEN 1 ELSE 0 END) tp, "
            "SUM(CASE WHEN verdict='FP' THEN 1 ELSE 0 END) fp "
            "FROM labels GROUP BY rule_id, provider ORDER BY n DESC"):
        tp, fp, n = row["tp"] or 0, row["fp"] or 0, row["n"]
        out.append({"rule_id": row["rule_id"], "provider": row["provider"], "n": n, "tp": tp, "fp": fp,
                    "post": round(_post(tp, fp, alpha, beta), 4)})
    return out


def revisa(con, min_pares=100, umbral=0.05, alpha=1.0, beta=1.0) -> list[dict]:
    """Reglas con n≥min_pares y posterior<umbral: revisar o retirar."""
    malas = []
    for r in puntuacion(con, alpha, beta):
        if r["n"] >= min_pares and r["post"] < umbral:
            malas.append({**r, "accion": "revisar/retirar"})
    return malas


def por_flow(con, alpha=1.0, beta=1.0) -> dict:
    """Precisión observada por nivel de flow_conf (calibración)."""
    out = {}
    for row in con.execute(
            "SELECT flow_conf, COUNT(*) n, SUM(CASE WHEN verdict='TP' THEN 1 ELSE 0 END) tp, "
            "SUM(CASE WHEN verdict='FP' THEN 1 ELSE 0 END) fp "
            "FROM labels WHERE flow_conf IS NOT NULL GROUP BY flow_conf ORDER BY flow_conf"):
        tp, fp, n = row["tp"] or 0, row["fp"] or 0, row["n"]
        out[str(row["flow_conf"])] = {"n": n, "tp": tp, "fp": fp, "post": round(_post(tp, fp, alpha, beta), 4)}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M24 feedback")
    ap.add_argument("--db", default=str(ROOT / "_val" / "feedback.db"))
    ap.add_argument("--add", nargs=2, metavar=("RULE_ID", "VEREDICTO"))
    ap.add_argument("--provider", default="")
    ap.add_argument("--flow", type=int, default=None)
    ap.add_argument("--notes", default="")
    ap.add_argument("--min-pares", type=int, default=100)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    con = abre(a.db)
    if a.add:
        etiqueta(con, a.add[0], a.add[1], a.provider, a.flow, a.notes)
        print(json.dumps({"ok": True, "rule_id": a.add[0], "verdict": a.add[1].upper()}))
    res = {"reglas": puntuacion(con), "sospechosas": revisa(con, a.min_pares), "por_flow": por_flow(con)}
    if a.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(f"reglas etiquetadas: {len(res['reglas'])} · sospechosas: {len(res['sospechosas'])}")
        for r in res["reglas"][:20]:
            print(f"  {r['rule_id']:36} n={r['n']:4} tp={r['tp']:4} fp={r['fp']:4} post={r['post']}")
        for r in res["sospechosas"]:
            print(f"  SOSPECHOSA {r['rule_id']} n={r['n']} post={r['post']}")
    con.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
