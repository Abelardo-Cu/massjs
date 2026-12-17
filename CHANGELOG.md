# Changelog — MassJS

## v5.0.0-dev · análisis offline 2,6× más rápido (synth M10 y chunks M11) (2026-12-16)

- **`scanner/synth.py`**: `RE_CONST_PROP` pasa a `(?<![A-Za-z0-9_$])([A-Za-z_$][\w$]*+)\s*+:\s*+(['"])([^'"\n]{1,300}+)\2` (lookbehind + cuantificadores posesivos); en un pack de 157 JS / 30,6 MB el barrido baja de **8,6 s a 1,37 s (6,3×)** con las mismas 5 216 claves. `analiza_js` solo ejecuta cada regex si su disparador literal está presente (fetch/axios/`$`/open/WebSocket/sendBeacon/gql). `synth.corre` sobre 670 blobs pasa de **16,9 s a 5,65 s (3,0×)** y los 60 endpoints salen idénticos.
- **`scanner/chunks.py`**: guardas literales por regex (`_next/static/chunks`, `_next/data`, `/js/`-`/chunks/`, `buildId`/`_buildManifest`, `sourceMappingURL`, `<script`, `<link`, `.js`) y `RX_VITE_IMPORT` captura el token completo con posesivo y filtra `.js` en Python; `chunks.analiza` sobre 670 docs / 42,4 MB pasa de **6,67 s a 2,23 s (3,0×)** con salida idéntica (670/670).
- **Verificación real en 100 dominios** (`_t_flow100b`, mismas banderas que la corrida de 82,8 s): **53,7 s de pared**, `analisis` **18,4 s → 7,0 s (2,6×)**, 117 forms / 118 endpoints / 103 llamadas js / 166 filas de chunks idénticos, 9 963 facts y 40 critical idénticos. Medición de fases por tanda añadida con `--fases` (`analisis`, `ctx`, `reporta`, `sella`, `estado`).

## v5.0.0-dev · M11 chunks integrado en massjs (`--chunks N`) (2026-12-16)

- **`--chunks N` / `--chunks-out`**: tras `escanea()` de cada tanda, `analiza_offline()` recorre el pack con `surface.itera_pack()`, atribuye URL por `sha_de` y llama a `chunks.analiza(texto, url, N)`; salida JSONL `{sha, url, dominio, bundler, build_id, chunks, sourcemaps, data}` (defecto `WORK/_chunks.jsonl`). Resumen: `chunks: docs · chunks · maps · data · filas`. Apagado por defecto (0 peticiones).
- Verificado con pack sintético: 2 docs, 2 chunks, 1 map. `ast.parse` ok, `--help` muestra las banderas.
## v5.0.0-dev · M9/M10 offline en massjs (`--surface`, `--synth`) (2026-12-16)

- **`--surface` / `--synth`**: tras `escanea()` de cada tanda, `analiza_offline()`
  ejecuta `surface.corre` (M9) y/o `synth.corre` (M10) sobre el pack ya en
  disco (0 peticiones), con manifiesto derivado de `sha_de` y volcado a la
  sqlite común `--analisis-db` (defecto `WORK/_endpoints.db`: `forms`,
  `endpoints`, `html_params`, `posture`, `flows`). Protegido por lock propio.
- Verificado con pack sintético: 1 form, 2 endpoints, 1 llamada JS. Al final
  imprime `analisis: N forms · M endpoints · K llamadas js · Xs`.
- Apagado por defecto; sin coste si no se marca.

## v5.0.0-dev · M1 contexto integrado en massjs (`--ctx`) (2026-12-16)

- **`massjs.py --ctx`**: tras cada `escanea()` se ejecuta
  `context.etiqueta_db(db, escribir=True)` y `reporta`/`reporta_lote` cuentan
  solo los facts `string_literal`/`config` (política KEEP de M1). La columna
  `facts.context` se persiste. Apagado por defecto.
- Medición sobre la base almacenada de 2 dominios (`_val/_m14int`, 207 facts):
  207 → 89 facts (**−57,0 %**) con `critical_recall = 1,000` (8/8 críticos).
  En bancos congelados M1 ya medía −69,8 % y −84,6 % con recall ≥0,96.

## v5.0.0-dev · M14 verificación en vivo de críticos al terminar (`--verify`) (2026-12-16)

- **`scanner/verify_dispatch.py` · `items_de_facts`**: extrae candidatos únicos
  `(regla, valor)` de los facts `critical` de las bases de `MASSJS_FACTS`,
  uniendo `rule_log` para severidad y `blobs` para dominio/url de procedencia,
  filtrados a los dominios de la tanda. `tests/test_verify_items.py` 8/8.
- **`massjs.py --verify`**: tras el resumen llama a `procesa()` (oráculos de
  sólo lectura, caché sqlite `--verify-db`, carpeta `--verify-dir`,
  `--verify-hilos` 8), escribe `_verify.jsonl` e imprime
  `verify: N valores · {estado: n}`. Apagado por defecto.
- Medición integrada (2 dominios): `verify: 6 valores · {'closed': 4, 'valid': 2}`
  en 0,2 s. Sin regresión de rendimiento con el flag apagado (código no se ejecuta).

## v5.0.0-dev · M26 postscan: XML-RPC de X-Pingback y paneles no visitados (2026-12-16)

- **`scanner/postscan.py` (M26)**: aprovecha dos subproductos ya guardados por
  massjs sin red de descubrimiento: (1) `x-pingback` de las cabeceras `cab` de
  `run.json` → un `POST system.listMethods` por URL única; hallazgo
  `xmlrpc_abierto` si responde `<methodResponse>` sin `<fault>` con sus métodos
  (multicall, pingback.ping, wp.getUsersBlogs…); (2) enlaces `domain_link` no
  visitados de `estado.db` (necesita `--diff`) con path de login/admin → un
  GET, confirmado si hay `<input type=password>` o título de login, con
  baseline aleatorio en el mismo directorio para descartar soft-404 y
  descarte de redirecciones fuera del dominio registrable.
- **`massjs.py --postscan` / `--postscan-dir`**: se ejecuta UNA vez al
  terminar la corrida (no por tanda), con `rows=ok` en memoria y
  `ESTADO.path`/`--estado`/`_estado.db`; imprime `postscan: N checks · M req ·
  K hallazgos`. JSONL `_postscan.jsonl` mismo formato que breadth/derivados.
- Medido sobre `_val\_e2e` (2 146 dominios): **92 checks · 115 req · 37
  hallazgos** — 14 `xmlrpc_abierto` (80–97 métodos, `system.multicall` y
  `pingback.ping` activos) y 23 `panel_login`. Integración verificada con
  `massjs.py --diff --postscan` en 3 dominios (6 checks · 8 req · 4 hallazgos).
- `tests/test_postscan.py` 29/29 (sin red) y `docs/M26_POSTSCAN.md`.

## v5.0.0-dev · M25 derivados: recursos cloud desde los facts (2026-12-16)

- **`scanner/derivados.py` (M25)**: convierte las precondiciones ya presentes
  en los facts (`s3-bucket-url`, `gcs-bucket-url`, `firebase-storage-bucket`,
  `firebase-project-id`, etc.) en una petición de sólo lectura por recurso
  (`max-keys=5`/`maxResults=5`), detecta listados públicos de S3/GCS/Firebase
  Storage y RTDB abierto, con `plan_db`/`run_db`/CLI. `--derivados` en
  `massjs.py` lo ejecuta tras cada tanda; JSONL con evidencia de los primeros
  objetos (mismo formato que breadth).
- Medido sobre `_val\_e2e\facts` (2 146 dominios con precondición):
  **47 peticiones · 9 hallazgos (19,1 %)** — 4 S3, 3 GCS, 1 Firebase Storage,
  1 RTDB (incl. `snake-images` no visto en la sonda manual).
- `tests/test_derivados.py` 28/28 (sin red) y `docs/M25_DERIVADOS.md`.

## v5.0.0-dev · M7, M11, M13, M15, M22, M23, M24: módulos pendientes (2026-12-16)

- **`scanner/witness.py` (M15)**: testigos reproducibles con petición saneada
  (`<redactado sha256:… prefijo:…>` en cabeceras sensibles y query tokens),
  expectativa (`status`, `status_in`, `contains`, `json_path`), `replay`
  (re-ejecuta y guarda `replay_ok`), `curl` y `desde_breadth`.
- **`scanner/export_router.py` (M23)**: exporta sólo hallazgos con
  request+response (tier `confirmed`/`observed`; `inferred` se omite y cuenta);
  `findings.jsonl`, `endpoints.jsonl`, `witnesses/`, `delta.md` y formato
  `burp|zap|nuclei|sarif` (SARIF 2.1.0); `in_scope` sanea tokens de query.
- **`scanner/oast.py` (M13)**: canarios `oc…` por parámetro/endpoint con seis
  técnicas (`query|path|json|header|xml|form`), cosecha de interacciones
  (token explícito o extraído del crudo), witness y servidor HTTP de ingesta;
  tope `--max` (10) por dominio.
- **`scanner/chunks.py` (M11)**: grafo de chunks y `sourceMappingURL` sin
  ejecutar (webpack/Next/Vite/Angular/Nuxt), `buildId`, `_next/data`, same-host,
  dedupe y tope `--chunks` (8).
- **`scanner/shingles.py` (M7)**: tokens normalizados (I/S/N), shingles k=25
  + winnowing w=32, `Indice` de contención ≥85 % → `dup_of`, tabla `blob_fp`.
- **`scanner/render.py` (M22)**: presupuesto 0,1 % (máx 44) por `flow_conf≥3`
  > SPA sin endpoints > score; `renderiza` con Playwright captura DOM+red+consola.
- **`scanner/feedback.py` (M24)**: etiquetas TP/FP con Laplace `(TP+α)/(TP+FP+α+β)`,
  `revisa` (<5 % con ≥100 pares), precisión por proveedor y por `flow_conf`.
- Pruebas nuevas: `test_witness` 21, `test_export_router` 19, `test_oast` 29,
  `test_chunks` 19, `test_shingles` 13, `test_render` 15, `test_feedback` 10;
  suite completa 21 ficheros en verde. Docs `docs/M7_SHINGLES.md`,
  `M11_CHUNKS.md`, `M13_OAST.md`, `M15_WITNESS.md`, `M22_RENDER.md`,
  `M23_EXPORT.md`, `M24_FEEDBACK.md`.

## v5.0.0-dev · M21 outlier de postura vs comunidad (2026-12-16)

- **`scanner/postura.py`**: vector de postura por dominio (cabeceras en vivo
  con `--en-vivo` + pistas `f_*` de los facts) y comparación con la comunidad
  M17 (Jaccard >= 0,6, 201 comunidades / 785 dominios). Outlier = desviación
  en la dirección peor: control mejor ausente donde >= 90 % de los vecinos lo
  tiene, o exposición presente donde <= 10 % de los vecinos la tiene.
  `score = suma de P(valor observado en el vecindario)`; `--reusa` re-puntúa
  con el vector guardado en `_val/postura.json`.
- **Medición**: 785/785 dominios con vector (678 con pistas de facts, 95 bases
  `_facts*`), `--en-vivo` 785/785 respuestas en 55,6 s (48 hilos); **55
  dominios outlier**. Revisión de los 50 primeros con segunda pasada en vivo:
  **32/50 (64 %) reconfirmados** por cabecera (aceptación >= 40 %), 14 solo
  con pistas de facts y 3 no revisables (404/503).
- Pruebas `tests/test_postura.py` 26 checks (vectores de cabecera, outliers,
  no-outlier por mejora, comunidad sin datos, cues de facts con sqlite sin
  tabla `blobs`); doc `docs/M21_POSTURA.md`.

## v5.0.0-dev · M20 parada adaptativa del crawl (2026-12-16)

- **`massjs.py --adaptativo`**: secciones en grupos de 2; se corta tras
  `MASSJS_M20_VACIOS` (defecto 2) grupos consecutivos sin señal nueva, donde
  la señal es un `<script src>` nuevo (clave `scheme://host/path`) o un
  endpoint nuevo de `surface.analiza_blob` / `synth.analiza_js`. Un grupo
  cuenta como vacío solo si trajo páginas válidas (`len > 300`). Por defecto
  cuentan también scripts de terceros (`MASSJS_M20_SRC=propio` restringe a
  first-party). Corregido `_pide()` con `urllib.parse.quote(camino)`:
  http.client solo acepta ASCII y las rutas con acento se perdían.
- **Medición** (`bench/urls_200.txt`, `--paginas 10 --js 8 --par 48 --batch
  300 --overlap 2`): OFF 1 671 peticiones / media 3,99 HTML / 173 246 facts /
  35 pares críticos; ON por defecto **1 494 peticiones (−10,6 %) / media 3,47
  HTML / 160 764 facts (92,8 %) / recall únicos 98,09 % / críticos 91,43 %**.
  Otros brazos: propio vacíos=2 1 446 (−13,5 %, recall 95,89 %), vacíos=3
  1 576, todos vacíos=3 1 594 (recall 99,03 %), propios vacíos=4 1 649 (críticos
  97,14 %). Se pierde una clave Google Maps muerta de accend.com.mx
  (`informacion-hospedaje-web`, candidato índice 6) y un FP conocido. La
  compuerta «≥40 % en dominios de un solo host» no se cumple (9,1 %); ver
  `docs/M20_ADAPTATIVO.md`.
- **`scanner/store.py`** (arreglo M16): conexión con `check_same_thread=False`
  y `threading.Lock` en `guarda()`/`stats()`; `pack_stream()` llama a
  `guarda()` desde hilos de trabajo y antes reventaba con `ProgrammingError`.
- Pruebas `tests/test_adaptativo.py` 14/14 (incluye señal de terceros con
  default y con `M20_SRC_TODOS=False`); doc `docs/M20_ADAPTATIVO.md`.

## v5.0.0-dev · M19 motor de diff entre pasadas (2026-12-16)

- **`scanner/estado.py`**: estado SQLite por hilo con `domain_state`
  (manifest_hash, ruleset_version, analysis_version, last_scan, last_change,
  home_etag, home_lm, home_sig, base_url, home_sha),
  `domain_blob(domain, sha, url, first_seen, last_seen)` y
  `domain_link(domain, url, first_seen, last_seen)`; migración in situ de
  `home_sha` con `ALTER TABLE`. `guarda()` hace UPSERT y `toca()` actualiza
  solo validadores/última pasada.
- **`massjs.py --diff [--estado PATH]`**: GET condicional con
  `If-None-Match`/`If-Modified-Since`; 304 o `home_sha` igual → `sin_cambios`
  (1 petición); `home_sig` = sha256 de los `<script src>` ordenados (medido
  estable 57/57 en 57 pares de portadas) → modo `solo_home` (escanea portada
  + enlaces nuevos, sin bajar JS); cambio real → pasada completa reutilizando
  el cuerpo ya bajado. Solo se escanea el delta de blobs por sha contra
  `domain_blob`; al final se guarda el estado nuevo. `ruleset_version` o
  `analysis_version` distintos → no comparable (pasada completa).
- **Medición** (`bench/urls_200.txt`, `--paginas 10 --js 8 --par 48 --batch 300
  --overlap 2`, 2026-12-16): pasada 1 1 663 peticiones / 198 filas / 172 124
  facts / 97 critical / 1 260 high; pasada 2 **246 peticiones** / 196 filas /
  121 `sin_cambios` / 71 ok / 12 333 facts / 0 critical / 24 high →
  **−85,2 % de peticiones (6,76×)**, por encima de la compuerta ≥80 %.
  Trayectoria v1 1 520→484 (−68,2 %), v2 1 494→482, v3 1 505→619 (corregido:
  `base_url` final tras redirección + `domain_link`), v4 1 663→246.
- Pruebas `tests/test_estado.py` (18/18) y `tests/test_diff.py` (36/36, con
  casos de 304, delta de portada, delta de JS, solo_home y enlace nuevo);
  doc `docs/M19_DIFF.md`.

## v5.0.0-dev · M10 sintetizador de endpoints JS/HTML (2026-12-16)

- **`scanner/synth.py`**: reconstruye llamadas de red declaradas en el código
  (fetch, axios.get/post/…, axios({url,method}), $.ajax/$.get/$.post, xhr.open,
  WebSocket, EventSource, sendBeacon, gql/graphql) sin red, con mini-evaluador
  estático de expresiones (literales, plantillas, concatenación, `const BASE`,
  `axios.create({baseURL})`, `encodeURIComponent`, `Number()`). Tabla
  `endpoints` con el mismo esquema que M9: `id=sha1(domain|method|path_norm)`,
  `params_json` tipados (`in=path|query|body`), `confidence` 0.95/0.8/0.5,
  `reconstructible`, `host`, `base_url`, `auth_hint`, `graphql_op`,
  `source_sha/url/kind`. `path` siempre sin esquema ni host; `path_norm`
  conserva versiones `v\d+`.
- Medición real: `cc/data*` 2 214 blobs / 98,8 MB en 3,5 s → 76 calls, 2
  endpoints, 100 % reconstructible. `_packs_bak/tvc-mx` 759 blobs / 29,7 MB →
  132 endpoints (129 conf 0.5 por `{url}` de chatwoot minificado, 3 con host).
- Corregidos: `path` con esquema/host y puerto normalizado (`_camino_de`);
  `type:` de jQuery; doble asignación de `e`; `${API}` con constante plegada;
  `wss://` en `_base_y_host`.
- Pruebas `tests/test_synth.py` (50/50); doc `docs/M10_ENDPOINTS.md`.

## v5.0.0-dev · M9 superficie HTML: formularios, params, endpoints (2026-12-16)

- **`scanner/surface.py`**: extractor offline sobre packs (cero red) de
  `<form>` (action/method/enctype, params tipados, has_csrf, has_password,
  confidence/reconstructible), `endpoints` fusionados por
  `sha1(domain|method|path_norm)`, `html_params` de `<a href>`, `flows` de
  handlers `on*=` (kind_hint html, reutiliza `flow._fuente`) y `postura` por
  dominio (scripts sin SRI, iframes cross, handlers…). Enmascara comentarios y
  cuerpos `<script>`. CLI `--manifiesto --db --json --limite`.
- Medición real: `secrets/packed` 90 728 blobs / 5,44 GB en 284,7 s → 94 825
  forms, 506 912 html_params, 61 111 handlers, 16 015 handler_sinks. Corpus
  `cc/data*` 17 dominios / 2 214 blobs en 3,83 s → 657 forms (255 con params,
  135 POST sin CSRF, 1 password), 215 endpoints (21 con params, 9 dominios =
  52,9 %), 1 277 html_params, scripts sin SRI 10 103/10 106 externos.
- Corregidos en la primera corrida: `fid` str+bytes; `F.abre_db` dejaba una
  conexión abierta (WinError 32); `href` con `?` solo en el fragmento.
- Pruebas `tests/test_surface.py` (44/44); doc `docs/M9_SUPERFICIE.md`.

## v5.0.0-dev · M8a flujo fuente→sink heurístico (2026-12-16)

- **`scanner/flow.py`**: `flow_conf` 0..3 por sink de `rules/packs/04-web.yaml`
  (11 reglas `sink-*`) sobre packs, con lexer de tokens, ventana ±4 KB y
  rastreo de asignaciones. Tabla `flows` del brief con `--db`.
- Precisión: se recorta el `|| location.href` final (valor por defecto, no
  fuente) y se enmascara el interior de cadenas/comentarios para que `url=`
  dentro de `"workspace.do?url="` no se lea como asignación.
- Medición: 90 728 blobs / 5,44 GB en 202,7 s; **47 002 hits**; conf
  {0: 42 138, 1: 4 849, 2: 14, 3: 1}; **innerHTML 13 638 → conf ≥ 2 = 0**
  (conf 0: 8 807, conf 1: 4 831). Las 15 muestras conf≥2 son
  `sink-location-assign` (13 `wp.receiveEmbedMessage`, 2 `location.search`);
  precisión manual 15/15.
- Pruebas `tests/test_flow.py` (22/22); doc `docs/M8_FLOW.md`.

## v5.0.0-dev · M17 procedencia, comunidades y supresión (2026-12-16)

- **`scanner/provenance.py`**: `df_sha` global, `es_first_party`, supresión
  `shared_library` (df≥25 y blob no first-party), `app_id`/`domains_per_app`
  (white-label), comunidades por Jaccard≥0,6 sobre sha first-party (union-find,
  índice invertido), índice SQLite (`sha_df`, `blob_origin`, `app`, `community`,
  `community_member`). CLI `--facts --out --json --df --jaccard`.
- Medición real (96 bases, 90 982 sha, 10 037 dominios, 15 045 646 facts):
  80 shas con df≥25; 17 011 facts suprimidos (0,11 % del total, 2,58 % de los
  third-party); 0 de 4 132 críticos suprimidos (3 472 first-party intactos);
  201 comunidades con 785 dominios (7,82 %); 145 apps white-label (601 dominios).
- Compuertas: ≥30 % dominios en comunidades **no** (7,82 %); ≥50 % de facts
  vendor suprimidos **no** (2,58 %); ≥95 % críticos first-party intactos **sí**.
  Causas: `blobs` viejos con PK `sha` (df subestimado; nuevo esquema ya en
  `2343e7d`), blobs compartidos servidos en first-party (plantillas white-label
  de fiservapps/onlinebank), corpus de 10k dominios y umbral relativo df≥25.
- Pruebas `tests/test_provenance.py` (21/21); doc `docs/M17_PROVENANCE.md`.

## v5.0.0-dev · M18 score compuesto (2026-12-15)

- **`scanner/score.py`**: `score = capability_weight(M3) × rareza × factor_validación`,
  con huecos para M8/M10/recencia a 1.0. `rareza = ln(N_prov/(df+1))/ln N_prov`;
  `N_prov` = valores distintos del proveedor en el lote; `df` = dominios del valor.
  `public_by_design` → 0 (nunca en top 100). CLI `--triage`, `--facts` (JOIN blobs),
  `--capacidades`, `--validaciones`, `--top`.
- Medición sobre `triage.json` (597 pares, 76 reales): sin M14 precision@top1 % = 0;
  **con factor de validación = 1,0 (6/6), cero públicos en top 100**, recall 7,9 %
  en el top 1 % (el ranking no descarta). Sobre `_facts/batch00000.db` (28 540 pares)
  el top sin validar lo copan FP de reglas genéricas: el score hereda errores de M3.
- Pruebas `tests/test_score.py` (10/10); doc `docs/M18_SCORE.md`.

## v5.0.0-dev · M14 despachador de validación con caché (2026-12-15)

- **`scanner/verify_dispatch.py`**: despacho sólo-lectura por familia (33 oráculos:
  GitHub, GitLab, Slack, Stripe, SendGrid, OpenAI, Anthropic, HF, npm, DigitalOcean,
  Cloudflare, Twilio, Postman, Notion, Figma, Airtable, Telegram, Supabase, Conekta,
  Vercel, Netlify, MercadoPago, Mailgun, Brevo, Replicate, Groq, xAI, Mapbox,
  Google API geocode, AWS existencia, PEM), estados valid/denied/closed/dead/
  public_by_design/pending, caché SQLite `validations` con TTL (vivo 1 d, muerto
  7 d, pending 1 h). 1 petición por valor, concurrencia ≤8, timeout 8 s.
- M3 ampliado: npm_, dop_v1_/doo_v1_, Cloudflare 37 hex, Twilio SK/AC, figd_, PMAK-,
  Airtable pat, sk-ant-, y **sk_test_ → public** (no se gasta petición).
- Medición: banco offline 14/14 (`tests/test_verify.py`); real 196 valores →
  valid 5 (MercadoPago) · denied 164 · pending 20 (12 AWS existe+sin secret, 4 PEM,
  2 Conekta 409, 2 basura) · public_by_design 7; segunda pasada 189/196 de caché.
  Concordancia con oráculo previo: 5/5 vivas, 80/80 muertas, 4/4 no existe;
  3 AWS que pasa de EXISTE a denied (reconsultadas, la clave ya no existe).
- Doc `docs/M14_VERIFY.md`.


## v5.0.0-dev · M3 capability classifier (2026-12-15)

- **`scanner/capability.py`**: nivel de capacidad (none < public < quota < read <
  write < billing < admin < signing) por **tipo** del secreto (formato + regla),
  con ajuste por contexto de M1 (comment/test_mock→none; config/env/Authorization
  →+1). `clasifica()` y `ajusta()`; `python -m scanner.capability <json>` resume.
- Medición sobre 2 712 críticos etiquetados: 229 altos (8,44 %) con 41 vivos →
  precisión 17,9 % frente a base 1,51 % (**11,8×**); `public`/`none` 0 vivos.
  Sobre `_facts_bb18` (1 750 449 facts): ≥write = 232 (0,013 %) → top 0,3 %.
- Pruebas `tests/test_capability.py` (33/33); doc `docs/M3_CAPACITY.md`.
- **`blobs` con PK (sha, dominio, url)**: antes `sha` era PK y un sha
  multi-origen se colapsaba al último dominio; ahora se conserva cada origen.


## v5.0.0-dev · Fase 0 (punto 5): cabeceras por dominio (2026-12-15)

- `baja_vivo(con_cab=True)` y `cab_slim()`; `vivo_paginas_cab()` devuelve las
  cabeceras de seguridad/stack/cache de HTML y JS, que van en la fila del
  dominio como `cab` (~55-2 000 B por dominio medidos en 6 sitios).

## v5.0.0-dev · M16 blob store content-addressed (2026-12-15)

- **`scanner/store.py`**: store por sha `<DIR>/blobs/<sha[:2]>/<sha>.z` (zlib 6)
  + índice `<DIR>/index.db` con `blobs_v2` y `blob_origin`; `--store DIR`
  (tope blando `--store-max`, def. 50 GB) integrado en `pack_stream()`.
  `_corre_csv.py` lo acepta por `STORE` / `STORE_MAX`.
- Medido en 6 dominios: 18 blobs, 625 535 → 171 577 B (3,65×). Re-escaneo
  offline del pack exportado: **472/472 facts idénticos**.
- Prueba `tests/test_store.py`; doc `docs/M16_STORE.md`.

## v5.0.0-dev · Fase 0: fixes de medicion (2026-12-15)

- **Sin tope de 40 criticos**: `reporta()` y `reporta_lote()` ya no recortan
  `criticos` (el SQL tenia `limit 40` y Python cortaba la lista en 40).
- **Contador del runner**: `_corre_csv.py` suma `sev.critical` en vez de
  `len(criticos)`.
- **`sella_tiempos()`**: `first_seen`, `last_seen`, `ruleset_version` (sha1 12
  hex de los YAML) y `analysis_version` (`MASSJS_ANALISIS` o `base`) en `facts`
  y `blobs`. Idempotente (ALTER TABLE + COALESCE).
- Prueba: `tests/test_fase0.py`. Doc: `docs/FASE0.md`.

## v5.0.0-dev · M1 contexto sobre `ctx` (2026-12-15)

- **M1 `scanner/context.py`**: clasificador heurístico de contexto (mini-lexer de estado
  sobre `ctx`, sin tocar el Rust). Etiqueta cada fact como `string_literal`, `comment`,
  `identifier`, `config`, `test_mock` o `unknown`. `--write` añade `facts.context`.
  Medición en el banco congelado (40 700 facts): supresión de todo lo que no sea
  `string_literal|config` → **−69,78 % de facts con `critical_recall` 1,000** (31/31);
  `−40 %` es la puerta del brief §5.1. Control en `_facts_bb18/batch00600.db`
  (772 127 facts): −84,56 % con recall 0,9633.
- Informe: `docs/M1_CONTEXTO.md` · pruebas: `tests/test_context.py` (8/8).

## v5.0.0-dev (import inicial del 2026-12-15)

Estado actual del `massjs.py` que funciona en producción (lote de 44 653 dominios bugbounty,
lote de 1 000 000 de dominios y 22 partes del CSV). Incluye:

- **M12 `--breadth`** (`scanner/breadth.py`): tras escanear cada tanda, verifica en vivo
  precondiciones de los facts con solo lectura: RTDB de Firebase `/.json`, sourcemap público,
  GraphQL introspection, Swagger/OpenAPI y Actuator.
  Medido sobre 96 bases: 3 691 checks → 1 711 hallazgos (1 669 sourcemaps con
  `sourcesContent`, 32 GraphQL introspection, 9 OpenAPI, 1 RTDB).
- Timeouts de red separados: `--to-con` (defecto 3 s) y `--to-read` (defecto 12 s), más
  `read1(65536)` con plazo propio (servidores que ignoran `Connection: close`).
- Prevuelo DNS en bloque con reintento (600 hilos por defecto, `--dns-hilos`) y prueba TCP
  tras DNS (`--tcp-hilos`, `--tcp-to`, `--sin-tcp`, `--sin-dns`).
- `MASSJS_FACTS`: directorio de facts configurable (para workers en paralelo / partes).
- Tabla `blobs(sha, dominio, url)` en cada base de facts: atribuye cualquier fact a su
  dominio/URL, no solo a los críticos.
- `reglas_motor()`: crea `_rules_all` desde `rules/packs` si falta o está viejo (sin esto
  el motor arrancaba con 0 reglas y devolvía 0 facts en silencio).
- `--home` / `--paginas` con defecto 1 (modo *masscanjs* solo portada). Con `--paginas N`
  se visitan la portada + N−1 secciones de primer nivel del mismo sitio.
- `vivo_paginas` acepta enlaces absolutos del mismo dominio y subdominios (antes solo `/…`;
  el 83 % de 12 482 dominios salía con `html=1`).
- `--breadth-dir`: carpeta del jsonl de breadth (defecto `WORK`).
- `.gitignore`: datos, corpus, `_exp`, `_partes`, `_rules_all`, `massjs/` y build de Rust
  (salvo el binario release incluido).

### Versiones anteriores (historial en el repo `uanl-recon`)

- **2026-12-06** · `0638f87`, `b3edf07`, `c6bf809` — fix de enlaces absolutos, `--home`
  por defecto, tabla `blobs`.
- **2026-12-06** · `1682908` (`OPT_MASSJS.md`) — `--overlap 2`, `--batch 300` y
  `--paginas 10` por defecto: A/B de 500 dominios, 1,26× más rápido con el doble de
  hallazgos.
- **2026-12-05** · `22af7d3`, `09a8380` — `--batch N` (un pack y un scan por tanda),
  `escanea()` borra la base antes de escanear (no acumula facts entre corridas),
  `reporta_lote()` atribuye cada fact a todos los dominios de origen; la copia congelada
  en `_estable/` encuentra `cc/`.
- **2026-12-05** · v1 — flujo corto: portada → secciones → snipe de `<script src>` →
  cosecha → pack → `uatools scan`; `--archivo` (Common Crawl) como fallback.

### Diseño (docs/)

- `docs/massjs-fusion-v2.md` — fusión v2: por qué HTTP puro + análisis estático.
- `docs/massjs-v3-diagnostico-real.md` — diagnóstico con métricas reales.
- `docs/massjs-v4-teoria.md` — eficiencia desde teoría de la información.
- `docs/MASSJS_V5_IMPLEMENTATION_BRIEF.md` — brief de implementación v5 (M1–M24, puertas
  de aceptación y presupuesto de peticiones).
- `docs/MASSJS_V5_M12_BREADTH.md` — informe de M12 (diseño, medición y resultados).
- `docs/OPT_MASSJS.md` — optimizaciones de massjs (overlap, batch, páginas).

### Deudas conocidas

- `reporta()` / `reporta_lote()` limitan `criticos[]` a 40 por dominio (cap del resumen);
  el conteo `sev.critical` es completo.
- `massjs.py` no persiste los bytes (el `.pack` se borra tras cada tanda): las reglas
  nuevas no se pueden re-aplicar sin volver a pedir; M16 (store content-addressed) está
  pendiente.
- `--breadth` está apagado por defecto; ver `docs/MASSJS_V5_M12_BREADTH.md`.
