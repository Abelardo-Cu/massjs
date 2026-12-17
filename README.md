# MassJS

Escaneo masivo de secretos y exposición en el JavaScript y HTML **público** de dominios
en Internet, sin navegador: portada → secciones de primer nivel → `<script src>` +
`<script>` inline → un pack por tanda → motor `uatools scan` (Rust) → SQLite con
`facts`, severidad y `blobs(sha, dominio, url)`.

El flujo corto evita crawlear: el JS está listado en el HTML. Medido: crawlear para
descubrir bundles tira el 99 % de las peticiones y en un municipio grande hace falta
un crawl de 38 669 páginas para ver los 1 024 bundles (100 páginas = 15 %).

## Estructura

| Pieza | Qué es |
|---|---|
| `massjs.py` | Orquestador: prevuelo DNS → prueba TCP → portada + secciones → JS → pack → `uatools scan` → resumen JSON. |
| `cc/ccscan.py` | Utilidades y fallback de Common Crawl (`--archivo`) por byte-ranges al WARC; define `UA_BIN`, `RULES`, `DATA`. |
| `cc/wbscan.py` | Variante Wayback Machine (CDX + `id_`). |
| `rules/packs/*.yaml` | 24 packs, ~1 900 reglas (`id`, `sev`, `kind`, `kw`, `rx`, `unless`). Es el ruleset del motor. |
| `scanner/breadth.py` | M12 breadth checker: tras cada tanda verifica en vivo precondiciones de los facts (RTDB `/.json`, sourcemap público, GraphQL introspection, Swagger/OpenAPI, Actuator). Solo lectura. `--breadth` (off por defecto). |
| `scanner/derivados.py` | M25 derivados: buckets S3/GCS/Firebase Storage y RTDB abierto deducidos de los facts (solo lectura, `--derivados`). |
| `scanner/postscan.py` | M26 postscan: XML-RPC de `X-Pingback` (14 activos en e2e) y paneles login/admin no visitados de `estado.db`; `--postscan` una vez al terminar. |
| `scanner/postura.py` | M21 outlier de postura vs comunidad: vector de cabeceras + pistas de facts, comparado con M17; `--en-vivo`, `--reusa`. |
| `scanner/witness.py` | M15 witness builder: testigo saneado (petición+expectativa), `replay`, `curl`, `desde_breadth`. |
| `scanner/export_router.py` | M23 router de exportación: `findings.jsonl`, `endpoints.jsonl`, `witnesses/`, `delta.md`; `--formato burp\|zap\|nuclei\|sarif`. |
| `scanner/oast.py` | M13 OAST: canarios por parámetro (query/path/json/header/xml/form), cosecha y witness. |
| `scanner/chunks.py` | M11 chunk graph y `sourceMappingURL` (webpack/Next/Vite/Angular/Nuxt) sin ejecutar JS. |
| `scanner/shingles.py` | M7 shingles normalizados + winnowing y dedupe por contención ≥85 %. |
| `scanner/render.py` | M22 renderer dirigido: presupuesto 0,1 % (máx 44) por `flow_conf`/SPA/score. |
| `scanner/feedback.py` | M24 feedback: etiquetas TP/FP, precisión posterior Laplace, reglas sospechosas. |
| `uatools/` | Motor Rust (`src/scan.rs` gate Aho–Corasick de keywords + regex; `src/main.rs` CLI; `src/near.rs` near-dup). Incluye el binario release en `uatools/target/release/uatools.exe`. |
| `_corre_csv.py` | Runner reanudable por partes (`POR_PARTE`, `PAGINAS`, `PAR`, `WORKER`/`PARALELO`, `MASSJS_FACTS`); conserva los facts de cada parte (`_facts_w0_p00X`). |
| `bench/urls_200.txt` | Banco congelado de 200 dominios para A/B. |
| `docs/` | Teoría y briefs: v2 (fusión), v3 (diagnóstico), v4 (teoría), v5 (brief de implementación), `MASSJS_V5_M12_BREADTH.md`, `OPT_MASSJS.md`. |

## Requisitos

- Python **3.12+** (el código usa f-strings con comillas anidadas).
- El binario `uatools/target/release/uatools.exe` está incluido (Windows x64).
  Para Linux u otro compilador:
  ```bash
  cargo build --release --manifest-path uatools/Cargo.toml
  ```

## Uso

```bash
# 1 dominio, solo portada (por defecto en esta versión)
python massjs.py ejemplo.gob.mx --json _exp/ej.json

# lote de dominios, 3 secciones de primer nivel y 10 JS por dominio
python massjs.py --lote dominios.txt --paginas 3 --js 10 --par 64 --batch 300 --overlap 2

# barrido por partes con runner reanudable
FUENTE=../dominios-intl/_lote.txt PREFIJO=lote POR_PARTE=20000 PAGINAS=8 PAR=128 \
  MASSJS_FACTS=massjs/_facts ./python _corre_csv.py
```

Banderas principales (todas las instrucciones de detalle están en `python massjs.py -h`):

- `--paginas N`: portada + N−1 secciones de primer nivel del mismo dominio. Por defecto 1
  (modo *masscanjs* solo portada); `--home` fuerza 1.
- `--js N`: cuántos `<script src>` se bajan por dominio (se ordenan por probabilidad:
  first-party, nombre caliente, menos vendor/CDN).
- `--par N`: paralelismo. `--batch N`: un solo pack y un solo `uatools scan` por cada N
  dominios. `--overlap N`: hilos escaneando mientras se sigue bajando.
- `--to-con`, `--to-read`: timeouts separados de conexión TCP / lectura (defecto 3 s / 12 s).
- `--sin-dns`, `--dns-hilos`, `--sin-tcp`, `--tcp-hilos`, `--tcp-to`: prevuelo DNS en bloque
  y prueba TCP.
- `--archivo`: si el sitio no responde, sacar el HTML de Common Crawl (baja por rangos).
- `--breadth`: M12 verificación de precondiciones en vivo (solo lectura).
- `--derivados`: M25 prueba en vivo los recursos cloud deducidos de los facts
  (`--derivados-dir DIR`, JSONL `_derivados.jsonl`).
- `--postscan`: M26, una vez al terminar: `X-Pingback` → `system.listMethods`
  (kind `xmlrpc_abierto`) y paneles login/admin no visitados de `estado.db`
  (necesita `--diff`; kind `panel_login`). `--postscan-dir DIR`,
  `_postscan.jsonl` mismo formato que breadth (`docs/M26_POSTSCAN.md`).
- `--verify`: M14, una vez al terminar: valida con oráculos de sólo lectura los
  valores únicos de facts `critical` de la tanda (`items_de_facts` →
  `procesa`), con caché sqlite (`--verify-db`, `--verify-dir`,
  `--verify-hilos`); salida `_verify.jsonl` (`docs/M14_VERIFY.md`).
- `--ctx`: M1, tras cada tanda etiqueta los facts por contexto (`string_literal`,
  `comment`, `identifier`, `config`, `test_mock`, `unknown`) y cuenta solo
  `string_literal`+`config` en `reporta`/`reporta_lote`; la columna
  `facts.context` queda en la base. Apagado por defecto (`docs/M1_CONTEXTO.md`).
- `--surface` / `--synth`: M9/M10 offline sobre el pack de cada tanda (0
  peticiones): formularios, endpoints, params, flujos y endpoints JS
  sintetizados en la sqlite común `--analisis-db` (defecto
  `WORK/_endpoints.db`). Ver `docs/M9_SUPERFICIE.md` y `docs/M10_ENDPOINTS.md`.
- `--chunks N` / `--chunks-out PATH`: M11 offline sobre los JS del pack de cada tanda tras escanear (chunks dinámicos, sourcemaps, `_next/data`); N = tope de chunks por documento (0 apaga), salida JSONL (defecto `WORK/_chunks.jsonl`), imprime `chunks: docs · chunks · maps · data · filas` (`docs/M11_CHUNKS.md`).
- `--diff [--estado PATH]`: M19 motor de diff entre pasadas; estado SQLite por
  dominio (`manifest_hash`, ETag/Last-Modified, firma de portada `home_sig`,
  `home_sha`, blobs y enlaces). Con 304 o portada igual no se re-escanea; con
  cambio solo se escanea el delta de blobs (`docs/M19_DIFF.md`).
- `--adaptativo`: M20 parada adaptativa del presupuesto de secciones (grupos
  de 2; `MASSJS_M20_VACIOS` grupos sin script src ni endpoint nuevos cortan,
  defecto 2; `MASSJS_M20_SRC=propio` limita la señal a first-party; por
  defecto off; `docs/M20_ADAPTATIVO.md`).
- `--json PATH`: escribe el resumen por dominio.

## Salidas

- `massjs/<slug>.db`: SQLite con `facts(blob_hash, url_id, kind, value, fn_id, line, col,
  confidence, ctx, rule_id, rules_ver)`, `rule_log(rule_id, source, sev, descr)`,
  `blobs(sha, dominio, url)`. `ctx` = 90 B antes + 30 B después del match.
- `--json`: lista de filas `dominio, html, js_listados, js_bajados, inline, mb, facts,
  sev{facts,…}, criticos[(regla, valor, url)], t_* , seg`.
- `--breadth --breadth-dir DIR`: `DIR/_breadth.jsonl` con cada check probado y su resultado.

El corpus (`.pack`, `.db`) y `_rules_all/` no se versionan: se regeneran.

## Verificación

```bash
python tests/smoke.py
```

Construye un pack sintético, corre `uatools scan` con el ruleset del repo y comprueba que
sale la regla `gl-gcp-api-key` con severidad `critical`. No toca la red.

## Versiones

Ver `CHANGELOG.md`. Las versiones se marcan con tags de git (`v5.0.0-dev` en el import
inicial).
