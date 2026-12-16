# M24 · Feedback: etiquetas humanas → precisión posterior

**Qué hace.** Acumula veredictos `TP` / `FP` (o `REVISAR`) por `rule_id`,
proveedor y `flow_conf` y calcula la precisión posterior con suavizado de
Laplace: `(TP + α) / (TP + FP + α + β)` (`α=β=1` por defecto).

- Una regla con **≥100 pares etiquetados y posterior <5 %** se marca
  `sospechosa` → se revisa o se retira.
- `por_flow` calibra `flow_conf` contra la precisión observada (¿el nivel 3
  realmente acierta?) para re-pesar `score.py`.

**API** (`scanner/feedback.py`)
- `abre(dbp)`, `etiqueta(con, rule_id, verdict, provider="", flow_conf=None, notes="") -> id`
- `puntuacion(con, alpha=1.0, beta=1.0) -> [{rule_id,n,tp,fp,post}]`
- `por_proveedor(con)`, `por_flow(con)`, `revisa(con, min_pares=100, umbral=0.05) -> [sospechosas]`
- CLI: `python scanner/feedback.py --db _val/feedback.db --add <rule_id> TP --provider firebase --flow 4 --json`

**Tabla** `labels(id, rule_id, provider, flow_conf, verdict, ts, notes)`.

**Tests.** `tests/test_feedback.py` 10/10: conteo, Laplace 81/102, regla al
<5 % con ≥100 pares queda sospechosa, regla buena no, agrupación por proveedor
y flow, veredicto inválido lanza, umbral `min_pares` respetado.

**Uso.** Tras `score.py` / revisión manual: registrar TP/FP y ejecutar
`revisa()` para proponer reglas a retirar; las etiquetas son el único criterio
de "precision@" reproducible.
