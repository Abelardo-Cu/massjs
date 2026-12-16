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

## Punto 5: cabeceras de respuesta (hecho)

* `baja_vivo(..., con_cab=True)` devuelve `(cuerpo, cabeceras)`; `cab_slim()`
  filtra a las de seguridad/stack/cache (`Server`, `X-Powered-By`, CSP, HSTS,
  XFO, CORS, `X-*`, cache/CDN...) recortadas a 300 B; se guardan por URL en
  `vivo_paginas_cab()` (HTML y JS) y salen en la fila del dominio como `cab`.
* Medición en 6 dominios: 1-2 URLs con ~55-435 B por dominio (abloy.mx 1 998 B
  por CSP larga); 6/6 con `cab`. Prueba en `tests/test_fase0.py`.

## Pendiente

* Ola 1: M1 lexer Rust, M2 flow_conf, M3 capability, M14 validadores (§10).
