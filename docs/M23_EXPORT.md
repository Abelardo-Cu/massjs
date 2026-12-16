# M23 · Router de exportación

**Qué hace.** Convierte los hallazgos en artefactos consumibles por un
pentester: `findings.jsonl` (todos los exportables, con su petición),
`endpoints.jsonl` (método+URL+params, URL saneada en `in_scope`),
`witnesses/*.json`, `delta.md` (nuevos/resueltos contra la corrida anterior) y
—según `--formato`— `burp.jsonl`, `zap.jsonl`, `nuclei.jsonl` o `sarif.json`
(SARIF 2.1.0).

**Regla dura.** Un hallazgo sin `request+response` **no se exporta**
(`tier=inferred` o `requests=[]` se descartan y se cuentan en `omitidos`).
Tiers: `confirmed` (witness `replay_ok=1` o validación `VIVO`), `observed`
(petición registrada en breadth con `reqs`). Dedup por `id` = sha1(dominio|kind|url)[:16].

**API** (`scanner/export_router.py`)
- `carga_filas_breadth(rutas, tier="observed")`, `carga_witnesses(dbp)`,
  `carga_validaciones(dbp)`, `fusiona(filas)`
- `a_endpoints`, `a_nuclei`, `a_burp`, `a_zap`, `a_sarif`
- `delta(anteriores, actuales) -> {nuevos, resueltos}`
- `exporta(findings, outdir, formato="jsonl", prev_ids=None) -> resumen`
- CLI: `python scanner/export_router.py --out _val/export --breadth _val/breadth.jsonl --formato sarif`

**Tests.** `tests/test_export_router.py` 19/19: filtra inferred, dedup,
`in_scope` sin tokens, generadores burp/zap/nuclei/sarif, delta nuevos/resueltos,
carga de breadth y de witness DB.

**Uso típico.**
```
python scanner/export_router.py --out _val/export --breadth _val/breadth_corpus.jsonl \
  --formato burp --prev _val/export/_ids.json
```
