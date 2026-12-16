# M7 · Shingles normalizados + winnowing

**Qué hace.** Huella estructural de un JS/HTML-`.js`: tokeniza, normaliza
(identificadores → `I`, cadenas → `S`, números → `N`, puntuación literal),
construye shingles de `k=25` tokens (crc32) y aplica winnowing `w=32`. Si
≥85 % de los shingles de un blob **ya están** en el índice (`Indice.busca`),
el blob es duplicado de su `dup_of` y M8–M11 se saltan.

**Por qué.** Entre 44 000 dominios hay miles de copias de la misma plantilla
(apps builder, jQuery, frameworks). Reescanearlas cuesta bytes de matching
(la señal sale de bytes × reglas activas) y no aporta value_hash nuevos.

**API** (`scanner/shingles.py`)
- `normaliza(data: bytes) -> list[bytes]`
- `shingles(data, k=25, w=32) -> set[int]`
- `jaccard(a, b) -> float`
- `Indice.agrega(sha, hs)` / `Indice.busca(hs, umbral=0.85) -> (sha|None, frac)`
- `guarda(con, sha, hs, dup_of)` / `de_blob(con, sha)` (tabla `blob_fp`)
- CLI: `python scanner/shingles.py --file f.js [--json]`

**Límites medidos.** El muestreo sistemático de k-gramas (paso k) NO es
invariante a desplazamiento (recall 0,9 %); winnowing sí. La contención del
85 % se mide sobre los shingles del blob nuevo (no sobre el índice).

**Tests.** `tests/test_shingles.py` 13/13: normalización, renombrado de
identificadores da la misma firma, código distinto baja Jaccard, umbral 85.

**Estado.** Prototipo Python en el repo `massjs`. En el brief (Ola 1) el
cálculo final se propone en Rust (uajs) dentro del presupuesto `UJ_BUDGET_MS`.
