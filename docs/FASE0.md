# Fase 0 — correcciones de medición (Ola 0, puntos 1–3 del brief)

Objetivo: que dos barridos se puedan comparar fila a fila. Sin esto, cualquier
mejora de análisis (M1, M2…) se mide contra cifras infladas o recortadas.

## Hecho

| Fix | Dónde | Antes | Ahora |
|---|---|---|---|
| 1. Sin tope de 40 críticos | `massjs.py` `reporta()` (lote aislado) y `reporta_lote()` (modo batch) | `limit 40` en SQL; `len(criticos) < 40` en Python | lista completa; `sev["critical"]` ya coincidía con las apariciones |
| 2. Contador del runner | `_corre_csv.py` | `len(x["criticos"])` (recortado a 40) | `sum(sev.critical)` |
| 3. `first_seen` / `last_seen` | `sella_tiempos()` en `massjs.py`, tras `reporta_lote` (y tras `reporta` en modo aislado) | no existían | `ALTER TABLE` + `UPDATE` idempotente (COALESCE); `facts` y `blobs` |
| 4. Dedupe canónico | `uatools/src/scan.rs` | ya existía `f_uniq(blob_hash, rule_id, value)` | sin cambio (verificado: 0 duplicados en el banco) |
| 5. `ruleset_version` / `analysis_version` | `version_reglas()` (sha1 de 12 hex de los YAML de `reglas_motor()`) y `sella_tiempos()` | `facts.rules_ver = 'rust-e2'` (constante del compilado) | `ruleset_version` cambia con las reglas; `analysis_version` = `MASSJS_ANALISIS` o `base` |

## Medición

* Prueba unitaria `tests/test_fase0.py`: marcas, versión, idempotencia y 60
  críticos en un lote → 60 (no 40). Pasa.
* `tests/smoke.py` y `tests/test_context.py` (8/8) sin cambios.
* Corrida real de 6 dominios (`_t200.txt`, `--batch 6 --paginas 1 --js 4`):
  485 facts; `facts.first_seen = last_seen = 1797399329` en 472/472;
  `ruleset_version = 4d8d861bc607`; `analysis_version = base`;
  `blobs(18 filas)` sellados igual. `criticos`/`sev.critical` vacíos (0).

## Pendiente de Fase 0

* Punto 5 del brief: **persistir cabeceras de respuesta** por dominio
  (~0.5 KB/dominio). Requiere que `baja_vivo()` deje de descartar el dict que ya
  devuelve `_pide()`.
* Resto de Ola 0: **M16 store** en `pack_stream()` (guardar payloads por sha con
  tope de disco), luego Ola 1 (M1 Rust, M2 flow_conf, M3 capability, M14).
