# MASSJS v5 — SUPER PROMPT DE IMPLEMENTACIÓN

> **Para:** agente de código (siguiente sesión, sin contexto previo).
> **Objetivo:** implementar, en el orden indicado, las mejoras de eficiencia (hallazgos verificados por unidad de coste) en `massjs`.
> **Regla de lectura:** cada módulo declara `POR QUÉ` (teoría) antes de `QUÉ` (código). Si una hipótesis no se valida en el harness, se revierte; no se defiende.

---

## 0. Contexto verificado del sistema (baseline que NO se puede romper)

**MassJS** es un escáner masivo de superficies web: descarga HTML + JS de cientos de miles de dominios, empaqueta blobs con SHA-256, y ejecuta un motor de reglas Rust (`uatools scan`) con gate Aho-Corasick + regex en ventanas.

### 0.1 Números medidos (usar como baseline y como presupuesto)

| Métrica | Valor | Fuente |
|---|---|---|
| Entrada acumulada / con resultado | 1 789 999 / 337 019 dominios | barridos registrados |
| Facts acumulados | 258 427 407 (~767/dominio) | SQLite |
| 1M: entrada → DNS → TCP → HTML | 966 591 → 150 816 → 73 541 → 50 926 | `BARRIDO_1M.md` |
| 1M: JS bajados / críticos / únicos críticos | 108 583 / 6 390 / 1 022 | ídem |
| 1M: pack total / pared | 11,6 GB / 20 198 s | ídem |
| Ritmo: entrada / fase de escaneo | 47,8 dom/s / 4,9 dom/s (0,20 s/dom) | ídem |
| bb18 (18 pág): facts / críticos / pared | 9 870 248 / 3 862 / 2 979 s (0,37 s/dom) | `bb18_run.log` |
| Banco congelado 200 dom: 1→10 páginas | 0,45→0,48 s/dom; facts 39 597→91 783; codo en 10 | `OPT_MASSJS.md` |
| JS: listados / bajados | 26 998 / 12 229 = **45 %** | `bb` |
| Reparto de tiempo: HTML / JS / escaneo | 78 % / 18 % / **4 %** | banco 500 dom |
| t_scan por dominio | 0,14–0,32 s | JSON |
| Motor: gate AC (2 254 keywords) + ventanas | 22,3 MB/s/núcleo (vs 3,5 sin ventanas) | medición propia |
| Ruleset | 24 YAML, 1 836 reglas | `rules/packs` |
| Varianza: facts entre corridas idénticas | **±1,2 %** | `OPT_MASSJS.md` |
| Varianza: pared entre corridas | **±20 %** | ídem |
| Config de producción | `--batch 300`, `--overlap 2`, `--par 48..128`, 8 hilos internos por dominio, `Connection: close`, timeouts 3 s + 12 s, sin reintentos, máx 3 redirects | `massjs.py` |
| Prefiltro | DNS 600–900 hilos; TCP 443→80, 400 hilos, timeout 2 s | ídem |
| Dedupe | SHA-256 de blob **intra-lote** (batch); sin índice global | ídem |
| Cap de salida | `criticos[]` capado a **40/dominio**; `sev.critical` es el total real | ídem |

### 0.2 Archivos y rutas nombradas por el autor (verificar en repo antes de tocar)

- `massjs.py` — orquestador Python (DNS, TCP, fetch, `extrae()`, `baja_vivo`, `pack_stream`, `reporta_lote`, `procesa_fetch`)
- `uatools scan` — motor Rust (reglas espejo de `rules/packs`)
- `rules/packs/*.yaml` — 24 packs, 1 836 reglas
- SQLite: tablas `facts`, `rule_log`, `blobs(sha, dominio, url)`
- `informe\OPT_MASSJS.md`, `informe\BARRIDO_1M.md`, `informe\CORPUS_31095.md`
- crudos en `uanl-recon\_exp\` (`json_p000.log`, `m_html_b2.log`, `bb_p000-005.json`, `bb_w0.log`, `bb_w1.log`, `bb18_run.log`, `bb18_p000-004.json`, `todo.json`, `csv*.log`)

### 0.3 Lo que YA existe en el repo (leído el 2026-12-15; NO reimplementar)

| Pieza existente | Qué hace hoy | Implicación para este plan |
|---|---|---|
| `scanner/verify_keys.py` | 14 oráculos de solo lectura (`v_telegram`, `v_supabase_jwt`, `v_conekta`, `v_vercel`, `v_netlify`, `v_paypal_pair`, `v_aws`, `v_woocommerce`, `v_algolia`, `v_supabase_publishable`, `v_btc_*`, `evalua()`) | **Reutilizar**. M14 solo añade familias faltantes, caché y despachador |
| `scanner/validate.py` | Niveles de evidencia L0 static · L1 alive · L2 shape · L3 oracle-neg · L4 oracle-pos · L5 side-effect · L6 capability; `L4+ = confirmado`; 175 candidatos únicos → **16 L4+** (`informe/VALIDADOS.md`) | El contrato de "confirmado" ya está definido. **No inventar otro** |
| `scanner/triage.py` | Veredictos VIVO / DENEGADA / CERRADA / MUERTA / OTRA-FUNCION / PENDIENTE sobre `_exp/triage.jsonl`. `TRIAJE_CRITICOS.md`: **74 pares VIVO → 45 valores en 90 dominios**, 125 OTRA-FUNCION | Existe el clasificador de "no es secreto" (clave publishable, JWT de sesión, PII, nombre de variable). M3 lo **extiende** |
| `scanner/capacidades.py` | Tabla `(patrón → servicio, tipo, capacidad, oráculo)`; `CRITICOS_CAPACIDADES.md` (376 KB) | Base directa de `capability(provider, context)` (C1) |
| `scanner/score.py`, `report_vulns.py` | Ordenación y reporte | Punto de entrada del `score` v5 |
| `massjs/reanaliza.py` | Re-puntúa `massjs/_facts/*.db` (facts) + `_exp/*.json` (críticos con dominio) con 23 packs: 576 046 facts, 711 pares críticos, 69 VIVO/312 DENEGADA/246 MUERTA. Documenta que **374 reglas nuevas dieron 0 facts porque nunca corrieron sobre estos bytes** | Prueba el valor del corpus persistido *de facts* y su límite exacto: **sin blobs no se re-aplican reglas nuevas** |
| `uatools/src/scan.rs` | `facts(blob_hash,url_id,kind,value,fn_id,line,col,confidence,ctx,rule_id,rules_ver)`; `ctx` = **90 B antes + 30 B después** (`CTX_BEFORE=90`, `CTX_AFTER=30`) guardado como texto; `confidence=1.0` fijo; `blobs(sha TEXT PK, dominio, url)` creada por `reporta_lote` | El **snippet de contexto ya se guarda**: M1 puede empezar clasificando `ctx` y luego promoverse a lexer. `blobs` tiene PK `sha` (un solo origen por blob en el `.db` del lote) |
| `massjs.py::pack_stream()` | Un `.pack` por lote de 300 dom, dedupe SHA-256 intra-lote; el `.pack` **se borra** al terminar la tanda (`p.unlink()`) | El corpus bruto **no persiste** (C6) |
| `rules/packs/04-web.yaml` | Ya tiene ~reglas `sink-*` (`sink-innerhtml`, `sink-eval`, `sink-document-write`, `sink-settimeout-string`, `sink-location-assign`, `sink-jquery-html`…) con `kw` + `rx` + `unless` | Hay **presencia de sink**, no flujo fuente→sink. El salto es taint-lite + `flow_conf` |
| `informe/SECRETOS_VERIFICADOS.md` | 20 twins con casos reales: RTDB lectura/escritura públicas (`mensajesgb`), `client_secret` OAuth Frisa con oráculo `invalid_client`, SSRF `/api/envia2?endpoint=` con fuga de ruta Laravel | **Casos de calibración**: el pipeline v5 debe reproducirlos sin intervención manual |
| `scanner/facts.db` (3,6 GB) | Store del pipeline twin/dsc; **otro** store, no confundir con `massjs/_facts/*.db` | Fuente histórica adicional para E4/correlación |

**Consecuencia:** la deuda no es "no hay validación" — hay validación, con oráculos y niveles, y encontró casos reales. La deuda es que (a) la validación vive fuera del camino caliente y cubre 14 familias, (b) el corpus bruto se tira y por tanto las reglas nuevas cuestan red, (c) el ranking y el triaje no usan contexto de código ni de clúster, (d) 258M facts siguen siendo el cuello de botella de triaje. Las fases 1–4 cierran esa brecha.

---

## 1. TEORÍA — el porqué de todo (leer antes de programar)

### 1.1 Definiciones

- **Vulnerabilidad = testigo.** `vuln(P, φ) = ∃w : P(w) ⊭ φ`. Un fact sin `w` ejecutable es una *hipótesis*, no un hallazgo. El único output con valor es un **programa testigo** (request(s) + respuesta esperada).
- **Byte = información condicionada.** `I(byte; capacidad) = H(capacidad) − H(capacidad | byte)`. En un bundle, ~5 % de los bytes (literales junto a sinks de red, config, identificadores de auth) porta ~90 % de los bits.
- **Eficiencia.** `E = ΔH(hipótesis) / (α·peticiones + β·bytes + γ·min_humanos)`. En MassJS: α domina (96 % red), β ≈ 0 (4 %, con headroom medido), **γ es el término que mata** (cada falso positivo cuesta minutos humanos).
- **Corolario 1:** bajar γ 10× pagando 2× α es una mejora de 5×. Subir cobertura sin tocar γ es cosmético.
- **Corolario 2 (corregido tras leer el repo):** hoy se gastan 258M facts para llegar a unos cientos de pares críticos únicos; el triaje offline con oráculos confirmó **74 pares VIVO / 45 valores / 90 dominios** (TRIAJE_CRITICOS) y `validate.py` dio **16 L4+ sobre 175 candidatos únicos**. El cuello sigue siendo **compresión**: la verificación existe pero es offline, estrecha (14 familias) y no es etapa del pipeline. El funnel real es ~250 000 : 1 hasta un fact y ~10 000 000 : 1 hasta un confirmado.

### 1.2 Límites teóricos que se aceptan (no se combaten)

1. **Indecidibilidad (Rice):** la detección general no es decidible; todo escáner elige *qué error cometer*. Con 258M facts, el error caro es el FP (consume γ) y el FN barato es el **diferible**. → recall máximo en máquina, precisión diferida a un verificador.
2. **Capacidad del canal (oráculos):**

| Oráculo | Bits/petición | Latencia | Decisión |
|---|---|---|---|
| error-based | 10-100 | baja | preferido |
| UNION-based | 100-1000 | baja | preferido |
| callback OAST | 1 | **asíncrona** | convertir 1-bit en throughput |
| reflexión con canary | ~1 | baja | usar con dedupe |
| diferencial booleano | 1 | baja | solo si no hay mejor |
| time-based | 1 por intervalo (60 s) | **alta** | **prohibido en amplitud** |

3. **Atención humana = recurso escaso.** 258M facts no es información: es ruido con formato.

### 1.3 El corpus como activo — SOLO si se persiste el blob (corrección C6)

- El 1M **procesó 11,6 GB de pack**, pero `massjs.py` (`pack_stream` → `p.unlink()`) **borra el `.pack` al acabar la tanda**. Los `.db` de `massjs/_facts/*.db` conservan `facts`, `rule_log` y `blobs`, **no los bytes**. `reanaliza.py` lo dice explícitamente: con eso se re-puntúa lo extraído (576 046 facts), pero **374 reglas nuevas dieron cero facts porque nunca corrieron sobre esos bytes**.
- Por tanto "re-analizar sin red" **hoy no vale para reglas nuevas**; solo para *priorizar/clasificar* facts existentes. Para que la tesis del corpus revalorizable sea real hace falta un **store content-addressed de blobs** (`sha → bytes`, zstd) con dedupe global: el tamaño real será mucho menor que la suma de packs porque vendor y plantillas se comparten entre miles de dominios.
- Con store: 11,6 GB a 22,3 MB/s/núcleo ≈ **8,7 min/núcleo** de re-aplicar todo el ruleset sin red. Sin store: cada regla nueva cuesta una pasada completa (1M = 5 h 37 min).
- **Consecuencia operativa:** toda la inteligencia nueva será función pura de `(pack, ruleset_version, analysis_version)` y re-ejecutable offline. M16 implementa el store; M17–M19 lo explotan.

### 1.4 El monopolio de bytes (lo que nadie más puede hacer)

MassJS tiene el **código de cliente de 337k apps**. Las clases que viven solo ahí —y se detectan sin una petición— son: DOM XSS, postMessage sin verificación de origen (incluye bypass `indexOf/startsWith/endsWith`), prototype pollution, DOM clobbering, open redirect de router, client-side authz, secretos con capacidad, JSONP/callback, WebSocket URL poisoning, client-side SQL/XPath, service worker scope, Electron/Node en build web.

Referencia de taxonomía (fuentes/sinks): PortSwigger Web Security Academy, *DOM-based vulnerabilities* (verificado).

Nota de estado: `rules/packs/04-web.yaml` ya tiene regex de sinks (`sink-innerhtml`, `sink-eval`, `sink-document-write`, `sink-location-assign`…). Lo que **no** existe es flujo fuente→sink ni `flow_conf`; hoy un `innerHTML` con literal y uno alimentado por `location.hash` pesan igual.

---

## 2. CORRECCIONES A LA TEORÍA ANTERIOR (verificadas contra los datos)

> Estas correcciones son obligatorias: si el agente implementa la versión anterior sin corregir, el resultado se degrada.

### C1 · Rareza ≠ sensibilidad (el IDF solo no basta)

Una clave pública de Google Maps o Stripe `pk_` es **única por sitio** (df=1) pero pública por diseño. El IDF global la marcaría como "oro". → El prior debe ser **condicionado por tipo/proveedor**, no global:

```
score = capability(provider, context)
      × rarity_within_provider(value)
      × sink_confidence
      × recency
```

`capability` es una propiedad del *tipo* de credencial (read/write/billing/admin/signing), no de la rareza.

### C2 · El headroom de CPU es real pero acotado

"Per-byte es gratis" vale hasta ~**1× el tiempo de red** por etapa (≈0,4 s/dominio). Un analizador de taint a 100 KB/s/núcleo sobre 2-5 MB/dominio *no* es gratis. → Toda etapa nueva declara **presupuesto en s por MB** y hay un `analysis_budget` global (default: `t_analisis ≤ 0,5 × t_fetch`); si se excede, se **samplea** (se analiza el top X % por score), no se rompe el throughput.

### C3 · El taint estático no es gratis ni exacto

Un taint interprocedural sobre JS minificado es investigación. → cascada de confianza:
`0` sink presente · `1` argumento literal (benigno) · `2` fuente local en la misma función · `3` fuente cruzando módulo · `4` confirmado dinámicamente.
Solo `≥2` entra en ranking; `3` entra con peso menor; `4` es hallazgo.

### C4 · La verificación es una muestra, no un censo

No se puede verificar 258M. El objetivo no es "verificar todo" sino **maximizar clases de vulnerabilidad distintas descubiertas por petición** (cobertura de clases, no conteo de hallazgos). → estratificar por (framework, clúster de bundle, clase de ruta).

### C5 · El "cap de 40" y el conteo del runner sesgan las etiquetas un 37 %

`bb18`: lista 2 420 vs `sev.critical` 3 862. Cualquier modelo entrenado sobre la lista truncada aprende del sesgo. → **arreglar antes de cualquier ML** (Fase 0).

### C6 · El corpus bruto no se persiste (corrige §1.3)

`pack_stream()` escribe el `.pack` en `massjs/` y `_tanda()` hace `p.unlink()` al terminar. `massjs/_facts/batch*.db` guarda `facts`, `rule_log`, `blobs`, **no bytes**. `fact.blob_hash` apunta a un blob que ya no existe. → Cualquier módulo que prometa "re-analizar el corpus" (reglas nuevas, taint, shingles, diff) **falla hasta que exista M16**. M16 va en la Fase 4 en cuanto a lógica, pero la escritura del store es un cambio de ~30 líneas en `pack_stream` y debe programarse **ya en Fase 0/1** para que los datos de las corridas nuevas no se sigan tirando.

### C7 · La validación existe, pero fuera del pipeline y sesgada a lo que tiene oráculo

`scanner/verify_keys.py` (14 familias), `validate.py` (L0–L6), `triage.py` (veredictos), `capacidades.py` (servicio/tipo/capacidad). Corren **offline**, por lotes, sobre críticos únicos. De los "VIVO" la mayoría son claves de Google Maps: **son públicas por diseño**, el hallazgo no es "secreto expuesto" sino "cuota facturable de un tercero" (capability = `read:quota`, no `admin`). → M14 integra un despachador con caché (`validations`), añade familias faltantes y **etiqueta la capacidad**; el ranking no debe contar `AIza` vivo como vulnerabilidad.

### C8 · El 45 % de JS no bajado (corrige mi lectura anterior)

`js_listados 26 998` vs `js_bajados 12 229`: `extrae()` ya descarta `CDN −1000` y terceros (`third-party −300 → no pasa el filtro s > −100`); un subdominio propio (`cdn.example.com`) cuenta como first-party (+60), así que la penalización CDN solo afecta a CDNs públicos. El grueso de la brecha es el **tope `--js 8–20`** y descargas fallidas. → El tope no es un bug: es la política de presupuesto. Lo que sí es mejora: (a) `--js` debe repartirse por *origen* (first-party literal en el bundle inicial antes que terceros), (b) los no bajados se reintentan en la pasada de diff solo si el HTML cambió, (c) contar `js_bajados/js_listados` como métrica del harness.

---

## 3. PRINCIPIOS DE DISEÑO NO NEGOCIABLES

1. **No romper el throughput:** se conserva `Connection: close`, timeouts separados (3 s connect + 12 s read), sin reintentos, máx 3 redirects, `--overlap 2`, `--batch 300`. Keep-alive ya perdió (68 s vs 49 s en 100 dominios).
2. **No tocar el prefiltro DNS/TCP** (descartó 92,4 % del 1M en 88 min).
3. **No tocar el gate Aho-Corasick** (6,4×). Todo lo nuevo va *después* del gate.
4. **Nada de renderer masivo.** Renderer solo top 0,1 % con mayor incertidumbre (fase 5).
5. **Toda mejora es función pura** de `(pack, ruleset_version, analysis_version)` y reproducible offline.
6. **Cada etapa declara su clase de coste**: `per-byte` (gratis), `per-request-baro` (presupuestado), `async` (≈0 reloj), `prohibido en amplitud`.
7. **Medir con `facts` (±1,2 %), nunca con pared (±20 %)**; el banco congelado de 200 dominios es el árbitro.
8. **No añadir reglas para bajar ruido.** El ruido es un problema de *prior*, no de patrones.

---

## 4. FASE 0 — Verdad y medición (bloqueante para todo lo demás)

**Por qué primero:** sin etiquetas limpias y sin harness, cualquier mejora es fe.

### 4.1 Fixes obligatorios

- Eliminar el cap de 40 en `criticos[]` (o emitir `criticos_total` y `criticos_jsonl` completo); corregir el contador del runner (`sev.critical`, no `len(lista)`).
- Añadir `first_seen`, `last_seen` a facts y blobs.
- Dedupe canónico: `(rule_id, value_hash, sha)` — colapsa el corpus y permite `COUNT(DISTINCT dominio)`.
- Persistir **headers de respuesta** (0,5 KB/dominio) — hoy no se usan y son gratis.
- Persistir `ruleset_version` y `analysis_version` por fila.

### 4.2 Esquema SQLite propuesto (nombres orientativos; adaptar al repo)

```sql
CREATE TABLE IF NOT EXISTS facts_v2 (
  rule_id TEXT, value_hash TEXT, value_prefix TEXT,
  domain TEXT, url TEXT, sha TEXT,
  context TEXT,          -- string_literal|comment|identifier|config|test_mock|unknown
  sink TEXT,             -- fetch|axios|xhr|websocket|eval|innerHTML|... (o NULL)
  flow_conf INTEGER,     -- 0..4 (ver C3)
  capability TEXT,       -- read|write|billing|admin|signing|none
  severity TEXT, score REAL,
  first_seen INTEGER, last_seen INTEGER,
  ruleset_version TEXT, analysis_version TEXT,
  PRIMARY KEY (rule_id, value_hash, sha)
);
CREATE INDEX IF NOT EXISTS ix_f2_val ON facts_v2(value_hash);
CREATE INDEX IF NOT EXISTS ix_f2_dom ON facts_v2(domain);

CREATE TABLE IF NOT EXISTS blobs_v2 (sha TEXT PRIMARY KEY, size INTEGER, kind TEXT, first_seen INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS blob_origin (sha TEXT, domain TEXT, url TEXT, PRIMARY KEY (sha, domain, url));

CREATE TABLE IF NOT EXISTS token_df (token_hash TEXT PRIMARY KEY, df INTEGER, updated_at INTEGER);

CREATE TABLE IF NOT EXISTS secrets (
  value_hash TEXT PRIMARY KEY, provider TEXT, capability TEXT,
  state TEXT DEFAULT 'unknown',   -- unknown|valid|invalid|revoked
  n_domains INTEGER, first_seen INTEGER, last_seen INTEGER,
  validated_at INTEGER, validator TEXT
);

CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY, domain TEXT, method TEXT, path TEXT, params_json TEXT,
  auth_ref TEXT, source_sha TEXT, confidence REAL, reconstructible INTEGER,
  first_seen INTEGER, last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS communities (id INTEGER PRIMARY KEY, label TEXT);
CREATE TABLE IF NOT EXISTS community_member (community_id INTEGER, domain TEXT, jaccard REAL, PRIMARY KEY(community_id, domain));

CREATE TABLE IF NOT EXISTS posture (domain TEXT, feature TEXT, value TEXT, PRIMARY KEY(domain, feature));

CREATE TABLE IF NOT EXISTS validations (value_hash TEXT, provider TEXT, result TEXT, detail TEXT, checked_at INTEGER, PRIMARY KEY(value_hash, checked_at));

CREATE TABLE IF NOT EXISTS witnesses (id TEXT PRIMARY KEY, finding_ref TEXT, request_json TEXT, expect_json TEXT, verified_at INTEGER);
```

### 4.3 Harness de evaluación (obligatorio)

- **Banco congelado:** los 200 dominios fijos, `--paginas` parametrizable, 2 reps intercaladas.
- **Métricas por corrida:** `facts/dom`, `unique_values/dom`, `critical_recall` (vs baseline), `precision@100` (muestra manual), `verified/run`, `requests/verified`, `seconds/verified`, `wall`, `bytes`.
- **Golden set de validadores:** 100 claves vivas de prueba + 100 revocadas (propias) para medir precisión del validador.
- **Regla:** una mejora solo se acepta si `verified/run` sube **o** `facts/dom` baja ≥30 % con `critical_recall ≥ 0,85`.

---

## 5. FASE 1 — Prior aprendido y contexto (per-byte, 0 peticiones)

**Por qué:** el funnel 250 000:1 se comprime con *priors*, no con más reglas. M1–M3 corren en Rust después del gate AC; M4–M6 son offline sobre SQLite (se pueden lanzar en paralelo).

### 5.1 M1 · Clasificador de contexto
- **Qué:** etiquetar cada match del gate: `string_literal` / `comment` / `identifier` / `config` / `test_mock` / `unknown`.
- **Cómo:** lexer JS de estado (no AST) a ≥50 MB/s/núcleo; posición del match → estado del lexer. `test_mock` = path/nombre con `test|spec|mock|fixture|__mocks__|stories`.
- **Aceptación:** −40 % facts con `critical_recall ≥ 0,9`.

### 5.2 M2 · Detección de sink y flujo local
- **Sinks (lista cerrada ~80):** `innerHTML, outerHTML, insertAdjacentHTML, document.write, document.writeln, eval, Function, setTimeout(<string>), setInterval(<string>), location(.href/.assign/.replace), window.open, postMessage, srcdoc, setAttribute(href|src|on*), WebSocket, XMLHttpRequest.open, fetch, axios.*, $.html/append/prepend/globalEval, JSON.parse, localStorage/sessionStorage.setItem, document.cookie, document.domain, RegExp, executeSql, document.evaluate, importScripts, createContextualFragment, $.parseHTML`.
- **Fuentes:** `location.search/hash/href/pathname`, `document.URL/documentURI/document.referrer/document.cookie/domain`, `window.name`, `localStorage/sessionStorage`, `history.state`, `e.data` (message), `event.data`, `IndexedDB`, `BroadcastChannel`, `window.opener`, `currentScript.src`, `URLSearchParams`.
- **Sanitizers que cortan flujo:** `DOMPurify.sanitize`, `escapeHTML`, `textContent`, `createTextNode`, `encodeURIComponent` (solo contexto URL), `Number`, `parseInt`.
- **Flujo:** ventana ±4 KB alrededor del sink; buscar asignación/propagación de fuente → `flow_conf` (C3).
- **Aceptación:** sobre 50 muestras manuales de `innerHTML`, `flow_conf ≥ 2` debe tener precisión ≥ 60 %.

### 5.3 M3 · Capability classifier (por tipo, no por rareza — ver C1)

| Señal | capability |
|---|---|
| prefijo `sk_live`, `sk_test`, `rk_live`, `ghp_`, `github_pat_`, `xoxb-`, `AKIA`, `AIza`, `SG.`, `hf_`, `eyJ...` (JWT con scope admin), `Bearer` literal | según tabla por proveedor |
| clave junto a `Authorization:` / `fetch(..., {headers})` / `axios.create({headers})` | +1 nivel |
| clave en `config`/`env`/`window.__ENV__` | +1 nivel |
| clave en `test_mock` o comentario | `none` |

- **Aceptación:** el ranking por `score` debe poner ≥80 % de las claves de alta capacidad en el top 1 % del corpus.

### 5.4 M4 · Document frequency global (IDF) — una pasada offline

```sql
-- offline, una vez por corrida
INSERT OR REPLACE INTO token_df
SELECT token_hash, COUNT(DISTINCT domain), strftime('%s','now') FROM (
  SELECT value_hash AS token_hash, domain FROM facts_v2
  UNION SELECT substr(value,1,32), domain FROM ...  -- tokens de config, no solo secretos
) GROUP BY token_hash;
```
- `rarity(value) = log(N / (df(value)+1))`, **condicionado a `provider`** (C1).
- **Aceptación:** el top 1 % por `score` contiene ≥70 % de los hallazgos que un humano marcaría como reales (muestra 200).

### 5.5 M5 · Posture vector (0 peticiones, solo headers+HTML ya descargados)

Features: `csp`, `hsts`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy`, `coop/coep`, `acao`/`acac`, cookie `Secure`/`HttpOnly`/`SameSite`, `sri` en scripts, `sourcemap` expuesto, `server`/`x-powered-by` versión, directory listing, admin path en JS, meta CSRF, `form action` http, token en localStorage.

- **Uso:** vector por dominio; comparar con la distribución del **clúster** (M6) → outlier = misconfig candidate.
- **Aceptación:** sobre 50 outliers revisados, ≥40 % misconfig real.

### 5.6 M6 · Índice global de blobs + comunidades (offline, sobre SQLite existente)

- **Grafo:** por dominio, conjunto de `sha` de sus blobs. `Jaccard(A,B) = |A∩B|/|A∪B|`.
- **Clúster:** MinHash (k=5 shingles sobre tokens normalizados, 128 hashes) **o** Jaccard sobre conjuntos de chunk-hash (más simple y suficiente). Umbral 0,6 → misma comunidad.
- **Salida:** `community_id` por dominio + `n_domains` por `value_hash` (multiplicador cross-tenant).
- **Aceptación:** ≥30 % de dominios quedan en comunidades de tamaño ≥2; los `value_hash` con `n_domains ≥ 10` se marcan `shared` (probable clave de plataforma, no fuga).

> Nota de orden: M4–M6 son **offline** (SQLite, `massjs/_facts/*.db` + `_exp/*.json`). Se pueden programar y medir en paralelo a la Fase 2 sobre los datos ya existentes; no bloquean nada de red.

---

## 6. FASE 2 — Mina client-side: shingles, taint-lite, endpoints, chunks (0 peticiones)

**Por qué esta fase existe y va antes de tocar la red:** con `t_scan` 0,14–0,32 s/dom y 96 % del reloj en red, hay 20–25× de headroom de CPU. Los bytes ya descargados (HTML, inline, JS) contienen dos cosas que las 1 836 reglas regex no pueden ver: **(a) el flujo fuente→sink** (lo que separa un sink de un DOM XSS) y **(b) el grafo de solicitudes** (lo que separa un string de un endpoint ejecutable). Extraer ambas es per-byte y multiplica el valor de todo lo que venga después (verificación, diff, export).

**Regla de puerta:** todo lo de esta fase se ejecuta **después** del gate Aho-Corasick y **solo sobre blobs que tuvieron al menos un hit** (o que parsean como HTML/JS según `kind`). Nada de analizar 11 GB completos con un parser: el gate ya dijo dónde hay algo.

### 6.1 M7 · Identidad de código por shingles (dedupe semántico) — nuevo

- **Problema:** `sha256(blob)` solo detecta copias exactas. Dos builds del mismo framework/plantilla difieren en 1 byte y se analizan dos veces. Precio pagado hoy: 337k dominios × análisis completo.
- **Qué:** normalizar tokens del JS (identificadores → `I`, strings → `S`, números → `N`, puntuación intacta) y calcular un sketch de shingles k=25 con winnowing w=32 (o MinHash 128). Guardar `blob_fp(sha, fp, n_shingles)` y un índice LSH. Si un blob nuevo tiene ≥85 % de sus shingles ya presentes en el índice → `dup_of=<sha_canónico>`, se registra el origen y **se saltan M8–M11**.
- **Por qué (teoría):** el coste de análisis debe ser proporcional a la **entropía nueva**, no a los bytes que pasan. En un corpus de 337k apps la fracción única de código es mucho menor que 1. El dedupe por sha de `pack_stream` ya captura copias exactas; el de shingles captura versiones.
- **Dónde:** crate nuevo `uajs` (Rust, ver §11) o módulo Python offline sobre el blob store de M16. No en `uatools` (no tocar el gate).
- **Aceptación (banco congelado):** ≤50 % de los bytes analizados por M8–M11 por dominio, con pérdida ≤5 % de `value_hash` críticos nuevos.

### 6.2 M8 · Taint-lite fuente→sink (`flow_conf`) — extiende `04-web.yaml`

**Idea:** un sink (`innerHTML`, `eval`, `document.write`, `location=`, `setAttribute`, `postMessage`, `WebSocket`, `fetch`…) solo es candidato a bug si su argumento depende de una **fuente controlable** (`location.search/hash/href`, `document.referrer/URL/cookie`, `window.name`, `localStorage/sessionStorage`, `history.state`, `e.data` de `message`, `event.data`, `URLSearchParams`, `window.opener`, `BroadcastChannel`, `IndexedDB`). Un sanitizador interpuesto (`DOMPurify.sanitize`, `textContent`, `createTextNode`, `Number`, `parseInt`, `encodeURIComponent` en contexto URL) corta el flujo.

**Salida:** tabla `flows`:

```sql
CREATE TABLE IF NOT EXISTS flows (
  id TEXT PRIMARY KEY,            -- sha1(sha|sink|off)
  domain TEXT, sha TEXT, url TEXT, kind_hint TEXT, -- js|html|inline
  sink TEXT, sink_off INTEGER, sink_expr TEXT,     -- literal o identificador/expresión
  source TEXT, source_kind TEXT, sanitizer TEXT,
  flow_conf INTEGER,              -- 0..4 (C3)
  snippet TEXT,                   -- ±120 B alrededor del sink
  rule_id TEXT, first_seen INTEGER
);
```

**Cascada `flow_conf` (corrige C3 y es la definición operativa):**

| Nivel | Condición | Uso |
|---|---|---|
| 0 | sink presente; argumento literal / constante / fin de la ventana | no rankear (hoy se rankea igual) |
| 1 | argumento es un identificador cuya asignación más cercana en la ventana es un literal | suele ser benigno (`innerHTML = ""`) |
| 2 | fuente y sink en la misma función/bloque con propagación directa (`x = location.hash; el.innerHTML = x`) | **entra en ranking** |
| 3 | fuente en otra función/módulo, o vía helper (`getParam()`, `useSearchParams()`, route params, `decodeURIComponent`) | entra con peso 0,5 |
| 4 | confirmado en runtime (renderer de M22, o callback OAST) | hallazgo |

**Implementación en dos niveles (obligatoria por presupuesto):**

- **M8a · heurístico (Rust, barato):** por cada hit de una regla `sink-*` de `04-web.yaml`, ventana ±4 KB sobre el blob; tokenizar lo mínimo (identificadores, `.`, `=`, `(`, `)`, `;`, comillas); buscar asignaciones `id = <fuente>` y ver si el `id` del argumento aparece; buscar sanitizadores entre la asignación y el sink; asignar 0–3. **No** intentar resolver funciones. Se escribe en `flows` con `rule_id` de origen.
- **M8b · AST-lite (opcional, solo cuando M8a marque sink con argumento no literal y `flow_conf ≥ 1`):** parsear con `oxc_parser` (Rust, MIT; o `boa_parser`) el blob completo, obtener ámbito de función, hacer búsqueda hacia atrás de asignaciones y propagaciones de 1–3 saltos. Presupuesto: medir el throughput real de parseo en el banco; **tope `t_analisis ≤ 0,5 × t_fetch` (C2)**; si no cabe, encolar `deferred` y **no** romper la tanda. Lo que no entre se queda en `flow_conf` de M8a.

**Aceptación:** sobre 50 muestras manuales de `innerHTML`, precisión de `flow_conf ≥ 2` ≥ 60 %; y el ranking de `innerHTML` debe bajar ≥ 80 % en volumen sin perder los flujos reales conocidos (p. ej. `sink` con `location.hash` en los twins de calibración). Si no se cumple, M8a se queda como filtro de ranking y M8b no se activa por defecto.

### 6.3 M9 · HTML surface extractor (0 peticiones; usa los 11M de HTML ya bajados)

**Qué extraer de cada HTML guardado:**

| Elemento | Señal | Salida |
|---|---|---|
| `<form action method enctype>` + `<input name type hidden autocomplete>` | plantillas de solicitud con parámetros que el propio sitio declara | `forms` + `endpoints` (`method`, `path`, `params_json`) |
| `<meta name="csrf*" content>` y hidden `_token`/`csrf` | CSRF token presente/ausente | `csrf_state` (por dominio) en `posture` |
| `<a href>` con query | pares nombre=valor reales | `html_params` |
| atributos `on*=` inline | sinks DOM en HTML (fuente `location` en handler) | `flows` (kind `html`) |
| `<script>...</script>` inline (ya son blobs `inlineN`) | config (`window.__ENV__`, `__NEXT_DATA__`, `__NUXT__`), endpoints | pasan a M10 |
| `<iframe src>`, `<object>`, `integrity` ausente, `crossorigin` | postura / dependencias | `posture` |
| comentarios HTML `<!-- ... -->` | rutas, TODOs, credenciales de dev | `facts` tipo `comment` (contexto `comment`) |

**Por qué:** el problema nº 1 de un DAST es descubrir parámetros. El HTML **declara** parámetros con nombre, tipo y método en `<form>`; hoy se tira a la basura porque `extrae()` solo saca `<script src>` y `<a href>` sin query. Esto es superficie de entrada a coste 0.

**Aceptación:** ≥1 form extraído en los dominios con HTML; `endpoints` con `params` ≥25 % de los dominios con HTML; 0 peticiones.

### 6.4 M10 · Endpoint synthesizer (Request Graph desde JS y HTML)

**El activo real.** Cada fila debe ser una solicitud **ejecutable**:

```sql
CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,        -- sha1(domain|method|path_norm)
  domain TEXT, host TEXT, method TEXT, path TEXT, path_norm TEXT,
  params_json TEXT,           -- [{"n":"id","in":"path|query|body","type":"int|uuid|str|enum","src":"fetch"}]
  base_url TEXT, graphql_op TEXT,
  source_sha TEXT, source_url TEXT, source_kind TEXT, -- html_form|html_link|js_fetch|js_axios|js_xhr|js_ws|js_gql
  confidence REAL, reconstructible INTEGER,
  auth_hint TEXT,             -- Authorization|Bearer|cookie|none|unknown
  first_seen INTEGER, last_seen INTEGER
);
```

**Patrones de síntesis (en este orden):**

1. **Call sites:** `fetch("…")`, `fetch(\`…\`, {headers:{Authorization…}})`, `axios.get/post/put/delete/patch(url, …)`, `axios({url, method})`, `axios.create({baseURL})`, `$.ajax({url, method})`, `$.get/$.post`, `xhr.open("GET", url)`, `new WebSocket(url)`, `new EventSource(url)`, `navigator.sendBeacon(url)`, `gql\`…\`` / `graphql(…)`.
2. **Template literals → placeholders tipados:** `` `/api/orders/${id}` `` → `/api/orders/{id}`; `${Number(x)}`/`${+x}` → `type:int`; regex UUID/hex → `uuid`; `encodeURIComponent(x)` → `str`. `params` en query: `?page=${p}&sort=${s}` → `[{n:"page",in:"query"},{n:"sort",in:"query"}]`.
3. **Constant folding:** concatenaciones de literales y constantes de config en el mismo bundle (`const BASE="/api/v2"; fetch(BASE+"/users")`), `process.env.NEXT_PUBLIC_API` compilado a literal, `import.meta.env.VITE_*` ya es literal tras build.
4. **Base URL discovery:** `baseURL`, `API_URL`, `apiUrl`, `API_BASE`, `window.__ENV__`, `__NEXT_DATA__.runtimeConfig`, `<meta name="api-base">`. Si no se resuelve, `reconstructible=0` y `path` queda relativo; **no se ejecuta a ciegas**.
5. **GraphQL:** operaciones `query`/`mutation` en literales; guardar `graphql_op` y hash del texto; el endpoint suele ser `/graphql` o `baseURL/graphql`.
6. **Dedupe:** `id = sha1(domain|method|path_norm)`; se fusionan params y se queda `confidence = max`.
7. **Confianza:** ruta literal → 0,95; template con 1 placeholder → 0,8; con ≥2 placeholders o folding fallido → 0,5; `reconstructible` = 1 solo con host/base y ruta literales o placeholders sustituibles.

**Por qué es el núcleo:** sin M10 no hay replay autenticado, ni OAST sobre params reales, ni diff de endpoints, ni export a Burp/ZAP. Es el HAR que Bright/StackHawk necesitan de un humano, sintetizado a 44k. **Coste: 0 peticiones.**

**Aceptación (20 apps con HAR capturado por el twin):** recall ≥60 % de URLs XHR/fetch vs HAR; precisión ≥80 % sobre rutas literales; ≤10 % de endpoints con `reconstructible=0` sobre dominios con JS.

### 6.5 M11 · Grafo de chunks estático (cierra el punto ciego SPA sin navegador)

**Qué se busca en los bytes ya bajados:**

| Bundler | Pista en el bundle/HTML | Qué produce |
|---|---|---|
| Webpack 4/5 | `__webpack_require__.e(`, `__webpack_require__.u=`, tablas `{12:"a1b2",…}` con `"static/chunks/"+…+".js"`, `webpackChunk*` | lista de URLs de chunk (`publicPath + id→hash.js`) |
| Next.js | `_next/static/chunks/`, `__NEXT_DATA__.buildId`, `_buildManifest.js` | chunks por página + `_next/data/<buildId>/<route>.json` |
| Vite | `import("./x-AB12.js")`, `__vitePreload`, `assets/*.js` con hash literal | imports dinámicos resueltos |
| Angular | `loadChildren:()=>import("./x")`, `__webpack_require__.e` | módulos lazy |
| Nuxt | `__NUXT__` en inline script | payload + rutas API |
| Cualquiera | `//# sourceMappingURL=…` en el JS | URL del `.map` → **código fuente completo si está** |

**Regla de presupuesto:** solo se encola un chunk si la URL es **derivable literal** (sin ejecutar JS); máximo `--chunks 8` por dominio; cada chunk pasa por el mismo fetch con timeouts actuales y por el dedupe global; si el presupuesto de la tanda se llena, se encola para la siguiente pasada (M19).
**Source maps:** `sourceMappingURL` se detecta per-byte (gratis); el `.map` se pide en M12 solo si `sourceMappingURL` está presente y es same-origin/estático; si responde 200 con `sourcesContent`, es **L2+ de exposición de código** y alimenta M10 con nombres reales.

**Por qué:** el 30–60 % del código que un regex sobre HTML nunca ve vive en chunks lazy. Recuperarlos estáticamente es lo que hace un navegador, sin navegador. Coste: ~1 req por chunk descubierto, solo en dominios con bundler detectable.

**Aceptación:** +15–25 % de bytes JS únicos y ≥20 % de valores únicos/dom en población con bundler (SPA / React / Angular); aumento de pared ≤20 % en el banco congelado; 0 regresiones en dominios estáticos.

---

## 7. FASE 3 — Verificación barata, OAST y evidencia (per-request presupuestado + async)

**Por qué esta fase existe:** un fact no es un hallazgo. La validación ya existe en `scanner/` pero es offline y por lotes; aquí se convierte en **etapa del pipeline**, con presupuesto por dominio, precondiciones de precisión y evidencia reproducible. El coste se paga solo donde M10 ya dijo que hay una solicitud real: `requests → findings` en vez de `domains → requests`.

### 7.1 M12 · Breadth checker (catálogo cerrado de 1–4 peticiones, con precondición)

Solo se dispara si la precondición se cumple (endpoint sintetizado, header, config JS). Presupuesto: **máx. 6 checks por dominio**; todos GET idempotentes o POST de lectura; **cero escrituras**.

| Check | Precondición | Petición | Señal / evidencia | Coste |
|---|---|---|---|---|
| CORS con credenciales | cualquier endpoint `reconstructible` | GET con `Origin: https://<rand>.oast` + `Cookie` anónima | `ACAO` refleja el Origin **y** `ACAC: true`; comparar con baseline sin Origin | 1–2 req |
| Source map expuesto | `//# sourceMappingURL=` en JS bajado | GET del `.map` | 200 + `sourcesContent` | 1 req/JS |
| GraphQL introspection | endpoint `/graphql` sintetizado | POST `{query:"{__schema{types{name}}}"}` | 200 con `data.__schema` | 1 POST |
| OpenAPI/Swagger | host API o path `api` en endpoints | GET `/openapi.json`, `/swagger.json`, `/api-docs`, `/v3/api-docs` | 200 + parseo → **añade endpoints al grafo** | ≤4 req |
| `.env` / `.git/config` / `.DS_Store` | host no WAF y soft-404 calibrado con 2 rutas aleatorias | GET de 4 rutas clásicas | 200 con contenido esperado (no soft-404) | ≤4 req (solo top score) |
| Spring Actuator | header/cookie o `/actuator` en endpoints | GET `/actuator`, `/actuator/env` | 200 con `_links`/`activeProfiles` | 1–2 req |
| Firebase RTDB abierta | `databaseURL`/`projectId` en config JS | GET `<db>/.json?shallow=true` | 200 JSON → capability `read`; escritura solo L5 opt-in | 1 req |
| Next.js `_next/data` sin auth | `buildId` + ruta | GET `<buildId>/<route>.json` sin cookie | 200 con `pageProps` | 1–2 req |
| Soft-404 / WAF baseline | todo lo anterior | 2 GET a `<rand>` | calibra el resto | 2 req (una vez por dominio) |

**Por qué:** son bugs de **configuración** (no de lógica), densidad alta en long-tail y coste casi nulo. La precondición es lo que evita el `nikto-style` (6 700 tests/host): aquí cada check tiene un disparador que sale del corpus, no de una lista ciega.

**Aceptación:** ≥60 % de los checks disparados tienen precondición verdadera; 0 findings sin respuesta guardada (request+response hash); sobre 50 hallazgos, precisión ≥80 %; coste medio ≤4 req/dominio con HTML.

### 7.2 M13 · OAST dispatcher (async, coste de reloj ≈0)

- **Cliente:** Interactsh (`interactsh-client` o servidor self-hosted) + tabla `canaries(id, token, domain, endpoint_id, param, technique, created_at, got_callback)` y `interactions(token, protocol, remote_addr, raw, ts)`.
- **Técnicas:** param de query/path, campo JSON body (si M10 lo declara `in:body`), headers (`Referer`, `User-Agent`, `X-Forwarded-For`), cuerpo XML (XXE en endpoints que consumen XML), formularios HTML (`M9`).
- **Regla de precisión:** solo se inyecta en **parámetros que M10 extrajo** (`endpoints.params`), no fuzzing universal; 1 canario único por `(endpoint, param, técnica)` → un callback identifica el punto exacto.
- **Presupuesto:** máx. 10 canarios/dominio; solo dominios con `endpoints` no vacío y en el top-N por score (empezar por 5 % ≈ 2 200 dominios ⇒ ~22 000 req, ~3 min a 120 rps). Fire-and-forget: se envían y se continúa; `interactions` se cosecha cada 30 s y al final de la tanda.
- **Por qué:** 1 bit/petición pero **asíncrono**; convierte SSRF, XXE, RCE ciego, XSS ciego en confirmaciones con coste de reloj nulo. Es la técnica de mayor throughput de información por segundo del diseño.
- **Aceptación:** 0 falsos positivos por callbacks de resolver compartido (verificar `remote_addr`/ASN del OAST); cada callback = witness L4.

### 7.3 M14 · Despachador de validación de secretos (reutiliza `scanner/verify_keys.py` + `validate.py`)

**No reescribir lo que existe.** El trabajo es integrarlo y ampliarlo:

1. **Entrada:** `secrets(value_hash, provider, capability, state, n_domains, …)` — universo de valores críticos únicos (en 1M: 1 022; en el acumulado: unos pocos miles).
2. **Clasificación:** tabla de `scanner/capacidades.py` (patrón → servicio, tipo, capacidad). Si el tipo es público por diseño (`AIza` Maps, `pk_*`, `sb_publishable_*`, JWT anon con RLS) → `capability=read:quota` o `public`, **no** se reporta como secreto; se valida solo si se quiere medir cuota.
3. **Despacho:** cola async con concurrencia ≤8, timeout 5–10 s, **1 request por valor** al endpoint de validación del proveedor; **caché** en `validations(value_hash, provider, result, detail, checked_at)` con TTL (muerto 7 d, vivo 1 d). Reusar `v_*` existentes; **añadir familias** por orden de probabilidad en JS: GitHub PAT (`GET /user`), Slack (`auth.test`), Stripe (`GET /v1/balance`), SendGrid (`GET /v3/scopes`), OpenAI (`GET /v1/models`), HuggingFace (`GET /api/whoami-v2`), npm (`GET /-/whoami`), DigitalOcean (`GET /v2/account`), Cloudflare (`GET /client/v4/user/tokens/verify`), Twilio (`GET /2010-04-01/Accounts/{sid}.json`), Postman (`GET /me`), Notion (`GET /v1/users/me`), Figma (`GET /v1/me`), Airtable (`GET /v1/meta/bases` si aplica).
4. **Salida:** `state ∈ {valid, denied, closed, dead, public_by_design, pending}` + `capability` + evidencia literal de la respuesta (sanitizada). `valid` con capacidad de escritura/admin/firma → **L4+**; `valid` de solo lectura → L4 también, pero el score de impacto es menor.
5. **Por qué:** el coste es ~1 022 req ≈ 2 min para el 1M entero; convierte miles de hipótesis en decenas de capacidades confirmadas. Y evita el error de contar `AIza` vivo como vulnerabilidad (la mayoría de los 74 VIVO lo eran).

**Aceptación:** sobre el golden set de 100 vivas + 100 revocadas, precisión ≥95 %, recall ≥90 %; el 100 % de los `valid` tiene witness.

### 7.4 M15 · Witness builder (lo que colapsa γ)

Cada hallazgo L4+ o confirmado emite un **testigo** en `witnesses(id, finding_ref, kind, requests_json, expect_json, evidence_path, verified_at)` con:

- `requests`: método, URL, headers relevantes, body (si aplica), **sin secretos en claro** en el informe (se guarda `value_hash` + prefijo).
- `expect`: p. ej. `{status:200, json_path:"$.data.__schema.types|length>0"}` o `{status_diff:"401→200"}`.
- `replay`: comando curl equivalente y un script `witness replay <id>` que lo ejecuta y compara.
- **Por qué:** la atención humana es el recurso escaso (γ). Un witness convierte 30 min de investigación en 30 s de ejecución → 60× en el término dominante. Es formato, no investigación.
- **Aceptación:** 100 % de L4+ con witness; `witness replay` reproduce el estado en una máquina limpia.

---

## 8. FASE 4 — Corpus persistente, comunidades, prior y diff (offline)

**Por qué:** el corpus es el único activo que **no** se puede comprar. Sin él, cada regla nueva cuesta una corrida de red y no hay diff ni frecuencia cross-tenant. Con él, 11,6 GB se re-analizan en ~9 min/núcleo y el continuo pasa a O(cambios).

### 8.1 M16 · Blob store content-addressed (bloqueante para todo lo offline)

- **Escritura:** en `pack_stream()`, además del `.pack` de la tanda, escribir cada blob nuevo en `corpus/blobs/<sha[:2]>/<sha>.zst` (o `.blobpack` append-only + índice `sha → offset,len`). Si `sha` ya existe, no se reescribe. `blobs_v2(sha PK, size, zsize, kind, first_seen, last_seen)`; `blob_origin(sha, domain, url, first_seen, last_seen)`.
- **Presupuesto de disco:** 11,6 GB por 1M dominios a 1 página; zstd ≈ 3–5 GB; **GC** por `last_seen`/LRU con tope configurable (`--store-max 50GB`), nunca borrar blobs referenciados por un finding abierto.
- **Por qué:** sin esto, `reanaliza.py` solo puede re-puntuar facts (576k, 0 facts nuevos para 374 reglas nuevas); con esto, añadir una regla cuesta 9 min de CPU y **cero red**. Es la precondición de M7, M8b, M19 y del "aprender del corpus".
- **Aceptación:** tras una pasada de 200 dominios, re-aplicar el ruleset con `--store` y sin red produce los mismos facts; tiempo ≈ bytes/22,3 MB/s × núcleos.

### 8.2 M17 · Procedencia global, comunidades y supresión de FP por proveniencia

- `df_sha(sha) = COUNT(DISTINCT domain)`; `app_id(domain) = hash(sorted(first-party shas))`.
- **Supresión por proveniencia:** si un fact viene de un blob con `df_sha ≥ 25` y el blob no es first-party (URL de CDN/tercero), etiqueta `provenance=shared_library`; **excluido del ranking de críticos** (se conserva para consultas). Esto mata el ruido de vendor de forma estructural, no con reglas de exclusión. Como ya hay `blobs(sha, dominio, url)` por lote, la señal de first-party es `url` host == dominio.
- **Comunidades:** MinHash/LSH (o componentes conexas con Jaccard ≥0,6 sobre conjuntos de sha first-party); `community_member(community_id, domain, jaccard)`; `domains_per_app` detecta white-label (mismo app en N dominios → un bug verificado es N bugs, y un escaneo cubre N).
- **Aceptación:** ≥30 % de dominios en comunidades ≥2; la supresión quita ≥50 % de facts en blobs vendor sin tocar ≥95 % de críticos first-party.

### 8.3 M18 · Prior IDF condicionado por proveedor (extiende §5.4 y C1)

- `rarity_within_provider(v) = log(N_prov / (df_prov(v)+1))`, no IDF global: `AIza…` único por sitio es público por diseño (C1/C7).
- `n_domains` alto ⇒ `shared` ⇒ downrank; `n_domains` bajo + `capability` alta + `flow_conf` alto ⇒ top.
- **Fórmula de score (reemplaza la de §5):**

```
score = capability_weight(provider, context)   # read < write < billing < admin < signing ; public_by_design = 0
      * rarity_within_provider(value)          # 0..1 normalizado por proveedor
      * sink_or_flow_confidence                # 0.2..1 (M8)
      * (0.5 + 0.5 * endpoint_evidence)        # M10: hay endpoint ejecutable
      * recency_factor                         # first_seen / last_seen
```

- **Aceptación:** el top 1 % por score contiene ≥70 % de los hallazgos que un humano marcaría reales (muestra 200) y **cero** `public_by_design` en el top 100.

### 8.4 M19 · Diff engine (continuo O(cambios))

- `domain_state(domain, manifest_hash, ruleset_version, analysis_version, last_scan, last_change)`.
- `manifest_hash = sha256(sorted(shas de blobs first-party) + base_url)`. Siguiente pasada: si `manifest_hash` no cambia, **no se bajan JS** (se puede hacer un GET condicional a `/` con `If-None-Match`/`If-Modified-Since`); si cambia, solo se analiza/verifica el **delta** (endpoints nuevos, blobs nuevos, secretos nuevos).
- **Por qué:** sin diff, "continuo" = repetir 560k req por pasada; con diff, la pasada diaria tiende a O(cambios). Es lo que hace viable el escaneo continuo (lección Detectify).
- **Aceptación:** segunda pasada sobre los mismos 200 dominios con <5 % de cambios ⇒ reducción ≥80 % de peticiones y 0 pérdida de deltas.

### 8.5 M20 · Parada adaptativa del crawl (sustituye el codo fijo en 10 páginas)

Hoy: `--paginas 10` uniforme. Los datos: de 2 a 10 páginas +85 % facts / +117 % críticos / +6 % tiempo; 16 páginas ya no añaden críticos. Política adaptativa:

1. Empezar en 1 página; añadir secciones en grupos de 2 mientras `nuevos_script_src_first_party > 0` o `nuevos_endpoints > 0`.
2. Parar cuando 2 grupos consecutivos no aportan nada; **devolver** el presupuesto no gastado al scheduler para dominios con alto rendimiento (M0).
3. Con M11 (chunks) y M10 (endpoints) la señal "nuevos endpoints" es más informativa que "facts".
- **Aceptación:** en el banco de 200, igualar los facts de 10 páginas con media ≤6,5 páginas; los dominios de un solo host ahorran ≥40 % de peticiones.

### 8.6 M21 · Outlier de postura relativo al clúster (coste 0)

Vector de postura por dominio (§5.5) + comparación con la distribución de su comunidad (M17): CSP ausente donde el 95 % la tiene, cookie sin `HttpOnly`, SRI ausente, sourcemap expuesto, `server` viejo, etc. Se implementa como consulta SQL offline; se puntúa como `posture_outlier`.
**Aceptación:** sobre 50 outliers revisados, ≥40 % misconfig real.

### 8.7 M23 · Export router

- Formatos: `findings.jsonl` (con `tier: observed|inferred|confirmed`, witness, evidence), `witnesses/` con request+response, `endpoints.jsonl` para alimentar Burp/ZAP (`--export burp|zap|nuclei|sarif`), y `delta.md` por pasada.
- Regla: **sin request+response no se exporta**; `confirmed` solo con L4+ o witness verificado.

---

## 9. FASE 5 — Escalada: renderer acotado y bucle de aprendizaje

### 9.1 M22 · Renderer presupuestado (top 0,1 %)

No por defecto. Criterios para entrar: SPA sin endpoints reconstruibles (root vacío + bundle sin call sites literales) **o** `flow_conf=3` sin confirmación **o** score top. Límite: 44 dominios por pasada de 44k (0,1 %), 1–3 s por página con Playwright/Chromium, 2–4 en paralelo, captura **HAR + DOM + console/network**. Lo que sale alimenta M10 (endpoints reales) y M8/M15 (`flow_conf=4`). Coste: ~44 × 3 s / 4 ≈ 33 s. **Nunca** para todos los dominios: 1–3 s × 44k = 12–36 h.

### 9.2 M24 · Bucle de retroalimentación (etiquetas → priors)

- Etiquetas humanas (triage) y resultados de verificación se guardan por `rule_id`, `provider`, `flow_conf`.
- Ajuste: precisión empírica por regla → `score_rule(rule_id)`; regla con precisión <5 % sobre ≥100 pares triados se revisa o se retira; `flow_conf` thresholds se re-calibran con datos, no a mano.
- Sin ML caro: es un `GROUP BY` con shrinkage bayesiano `(TP+α)/(TP+FP+α+β)`.
- **Aceptación:** tras 2 pasadas con triaje, el top 100 del ranking contiene ≥50 % de confirmados.

---

## 10. Orden de implementación: qué primero, qué probar y qué compuerta pasa

**Ola 0 (días 1–2) — sin red nueva, ya:**
1. Fase 0: quitar cap de 40 y arreglar contador (`sev.critical`); añadir `first_seen`/`last_seen`; `ruleset_version`/`analysis_version` ya existe parcialmente (`rules_ver` en facts); harness con los 200 congelados y métricas (`facts/dom`, `unique_values`, `critical_recall`, `verified`, `bytes`, `wall`).
2. **M16 escritura del store** (~30 líneas en `pack_stream`): empezar a guardar blobs desde ya. Sin esto todo lo demás de Fase 4 es imposible retroactivamente.
3. **M1 contexto sobre `ctx`** (90 B antes + 30 después que `uatools` ya guarda): clasificador heurístico en SQL/Python; medir la caída de facts en el banco sin tocar el Rust.
**Compuerta Ola 0:** el harness corre y da números reproducibles; store tiene los blobs de la pasada de 200; diagnóstico de cuántos facts caen por `comment`/`test_mock`.

**Ola 1 (semana 1) — compresión per-byte:**
4. M1 lexer en Rust (estado, ≥50 MB/s/núcleo) detrás del gate; M2 `flow_conf` con M8a (sinks de `04-web.yaml`); M3 capability sobre `secrets` (reutiliza `capacidades.py`); M14 despachador de validación con caché y las familias nuevas de mayor rendimiento (GitHub, Slack, Stripe, SendGrid, OpenAI, HuggingFace, npm, DigitalOcean, Cloudflare, Twilio).
5. M17 supresión por proveniencia + comunidades (offline sobre `_facts` + store) y M18 score.
**Compuerta Ola 1:** `facts/dom` baja ≥40 % con `critical_recall` (sobre el baseline de reglas) ≥0,9; top 1 % de score contiene ≥70 % de reales; golden set de validadores ≥95 % precisión.

**Ola 2 (semana 2) — del string a la solicitud:**
6. M9 extractor HTML + M10 endpoint synthesizer (Python sobre blobs; sin red).
7. M19 diff + M20 parada adaptativa.
**Compuerta Ola 2:** recall ≥60 % vs HAR en 20 apps; parada adaptativa iguala facts de 10 páginas con ≤6,5 de media; diff ahorra ≥80 % en segunda pasada.

**Ola 3 (semana 3) — verificación de bajo coste:**
8. M12 breadth con precondiciones (empezar por CORS, source map, GraphQL introspection, OpenAPI, Firebase `/.json`, `_next/data`); M13 OAST sobre params de M10 (top 5 %); M15 witnesses.
**Compuerta Ola 3:** ≥4 req/dom de media; precisión ≥80 % en 50 hallazgos; todos los confirmados con witness replayable.

**Ola 4 (semana 4) — profundidad acotada:**
9. M11 chunk graph + `sourceMappingURL`; M7 shingles (si el coste de análisis lo justifica); M22 renderer en top 0,1 %; M24 feedback; export a Burp/ZAP.
**Compuerta Ola 4:** +15–25 % JS único; renderer ≤0,1 % dominios y sin impacto si está apagado; informe con `confirmed` exportable.

### Presupuesto de peticiones por pasada (44k dominios con HTML, estimado)

| Etapa | Peticiones | Tiempo a ~120 rps | Nota |
|---|---|---|---|
| M1 fetch actual (1 HTML + ~4 JS + secciones) | ~220 000 | ~30 min | ya medido en poblaciones rápidas |
| M11 chunks (20–30 % dominios, 1–8 c/u) | 50 000–100 000 | 7–14 min | solo bundler |
| M12 breadth (≤6 checks, con precondición) | 80 000–200 000 | 11–28 min | la precondición recorta |
| M14 validación (críticos únicos) | ~1 000–5 000 | <1 min | async |
| M13 OAST (5 % dominios × ≤10) | ~22 000 | ~3 min | fire & forget |
| **Total** | **~370 000–550 000** | **~50–75 min** | 1,5–2,5× el actual, no 20× |

Comparación honesta: el pipeline actual tarda ~30 min por 44k; la v5 completa tarda **~1,5 h** en amplitud + verificación. Se paga ~3× en reloj y se compran dos órdenes de magnitud en hallazgos confirmados por hora humana. **La pasada 2 con diff debe caer a <20 min.**

---

## 11. Contratos de integración (dónde tocar exactamente)

### 11.1 `massjs.py`

- `pack_stream()` → escribir blobs nuevos al store (M16) **antes** de `p.unlink()`; devolver además `sha_de` (ya lo hace).
- `procesa_fetch()` → capturar **headers y cookies** de la respuesta de portada/secciones (hoy `_pide` los descarta); llamar a M9 (extraer endpoints/forms/params del HTML) y devolver `endpoints`/`forms` en el dict de resultado junto a `piezas`. Coste: CPU, 0 req.
- `reporta_lote()` → quitar el `len(criticos) < 40`; emitir `criticos_total = sev.get("critical", 0)`; escribir también a las tablas nuevas (`flows`, `endpoints`, `secrets`) en una DB global `massjs/_facts/_index.db` (atada por `domain`, `sha`, `rule_id`, `value_hash`) para no perder la atribución que hoy solo existe en el `.db` del lote.
- `main()` → flags nuevos: `--store DIR`, `--analisis {off,ctx,taint,flow}`, `--verify {off,criticals,top:N}`, `--oast URL|off`, `--chunks N`, `--adaptativo`, `--export {jsonl,burp,zap,nuclei,sarif}`.
- **No tocar** `_pide`, timeouts, `Connection: close`, `probe_tcp`, `prevuelo`, `overlap`, `batch`.

### 11.2 `uatools` y `uajs`

- **No añadir** parser JS a `uatools/src/scan.rs`: su virtud es el gate AC a 22,3 MB/s/núcleo. `ctx` ya se guarda.
- Crear crate nuevo `uajs` (Rust) con: tokenizer JS (estados), M7 shingles, M8a/M8b taint-lite, M11 chunk-graph parser. Entrada: pack (mismo formato `<<<SHA:…>>>…<<<END>>>`), salida: SQLite `uajs.db` con `flows`, `endpoints_raw`, `chunks`, `shingles`. `UA_JOBS` reutilizado; presupuesto de tiempo por blob (p. ej. `UJ_BUDGET_MS=50`) y `deferred` si se excede.
- Si se usa `oxc_parser`, aislarlo en feature `ast` y **solo** para `flow_conf ≥ 1`; medir compile time y tamaño del binario.

### 11.3 `scanner/`

- `verify_keys.py` + `validate.py` + `triage.py` se quedan como están; añadir `verify_dispatch.py` (consumo de `secrets`, llamada a oráculos con caché y concurrencia, escritura de `validations`).
- `capacidades.py` se convierte en la tabla de `capability` del score.
- `reanaliza.py` se extiende a `facts_v2` + `flows` + `endpoints` y al store (re-aplicar reglas offline).

### 11.4 Esquema (añadidos a los de §4.2)

```sql
CREATE TABLE IF NOT EXISTS flows (...);        -- §6.2
CREATE TABLE IF NOT EXISTS endpoints (...);    -- §6.4
CREATE TABLE IF NOT EXISTS forms (id TEXT PRIMARY KEY, domain TEXT, action TEXT, method TEXT,
  enctype TEXT, inputs_json TEXT, csrf INTEGER, source_url TEXT, first_seen INTEGER);
CREATE TABLE IF NOT EXISTS chunks (id TEXT PRIMARY KEY, domain TEXT, parent_sha TEXT, url TEXT,
  status INTEGER, sha TEXT, origin_rule TEXT, fetched_at INTEGER);
CREATE TABLE IF NOT EXISTS blob_fp (sha TEXT PRIMARY KEY, fp TEXT, n_shingles INTEGER, dup_of TEXT);
CREATE TABLE IF NOT EXISTS canaries (id TEXT PRIMARY KEY, token TEXT, domain TEXT, endpoint_id TEXT,
  param TEXT, technique TEXT, created_at INTEGER, got_callback INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS interactions (id INTEGER PRIMARY KEY, token TEXT, protocol TEXT,
  remote_addr TEXT, raw TEXT, ts INTEGER);
```

---

## 12. Qué NO hacer (por teoría y por datos)

| Tentación | Por qué se rechaza |
|---|---|
| Reescribir validadores que ya existen (`verify_keys.py`) | Ya hay 14 familias y golden set empírico; duplicar crea dos verdades |
| Contar `AIza`/`pk_*`/`sb_publishable_*` vivos como vulnerabilidad | Son públicos por diseño; el triaje muestra que la mayoría de "VIVO" son cuota facturable, no acceso |
| Taint AST completo sobre todos los blobs | 4 % de CPU hoy, pero un parser a 100 KB/s sobre 11 GB son días; solo sobre hits del gate y con presupuesto |
| OAST a todos los dominios × todos los params | Multiplica tráfico ×4; solo top-N con endpoints de M10 |
| Renderer masivo | 1–3 s × 44k = 12–36 h; destruye la única ventaja |
| Perseguir "más dominios" | Ya hay 337k con resultado; el embudo es 250 000 : 1, el valor está en comprimir |
| Ranking por severidad de regla | La severidad es una etiqueta del autor; el score debe ser capacidad × rareza × evidencia |
| Borrar packs sin store | Ya está pasando: `reanaliza.py` no puede aplicar las 374 reglas nuevas a los bytes |
| Más reglas para bajar ruido | El ruido es un problema de prior/contexto/procedencia, no de patrones |
| Entrenar ML antes de arreglar el cap de 40 y el conteo | Etiquetas sesgadas 37 % en la clase crítica |
| Escribir en targets, enviar mensajes, gastar cuota | Los oráculos son solo lectura; L5 (escritura con reversión) solo con opt-in explícito y en un dominio autorizado |

---

## 13. Definición de "hecho" (DoD) por fase

Una fase está hecha cuando **todas** se cumplen:

1. **Código conmutable:** flag en CLI; `off` reproduce el comportamiento actual bit a bit (mismos `facts`, mismo `sev`).
2. **Prueba en el banco congelado:** 200 dominios, 2 reps intercaladas; números en `informe/` con la métrica de aceptación de la fase.
3. **Sin regresión de rendimiento:** pared no sube más del presupuesto declarado; `t_scan` no supera 0,5 × `t_fetch` (C2).
4. **Evidencia:** cada hallazgo nuevo con request+response y witness reproducible; cada métrica, con denominador y población.
5. **Documentación:** entrada en `informe/` explicando qué se midió, qué se rechazó y por qué (incluidas hipótesis que no sobrevivieron).

---

## 14. Riesgos y preguntas abiertas que el agente debe reportar (no resolver por fe)

1. **Dependencia `oxc_parser`/`boa_parser`:** tiempo de compilación y API; si no compila con la toolchain del repo, M8b queda apagado y M8a sigue siendo el filtro.
2. **Falsos positivos de OAST:** resolvers corporativos/escáneres de terceros pueden disparar callbacks; validar `remote_addr` y país/ASN antes de llamar L4.
3. **Oráculos con cuota/rate limit:** los de pago (Twilio, SendGrid, etc.) pueden limitar; usar solo 1 GET y caché TTL; si `unknown`, no reportar.
4. **Almacenamiento:** el store puede crecer a decenas de GB para 337k dominios; medir `zsize/size` real y fijar GC antes de activar por defecto.
5. **Calidad de M10:** rutas construidas en runtime (`/api/${type}/${id}`) quedan `reconstructible=0`; si la precisión de M10 cae por debajo de 80 %, limitar a rutas literales y **reportarlo** (no inflar el grafo).
6. **Sesgo de población:** el banco de 200 no representa al 1M (CDN vs long-tail). Reportar siempre ambas poblaciones: banco congelado (para comparar) y corrida real (para validez ecológica).
7. **La pregunta del 1000×:** el diseño no la promete como un solo cambio. La proyección defendible es el producto de palancas: ×2 cobertura JS ×10–50 auth/flow ×5–100 cross-tenant ×10–100 diff ×60 witnesses, **sujeto a solapamientos y a que cada compuerta pase**. Si una compuerta no pasa, se reporta el número real, no el esperado.

---

**Resumen en una línea para el agente:** implementa primero lo que no toca la red y hace que los datos dejen de morir al terminar cada tanda (fixes de Fase 0 + store de blobs + contexto sobre `ctx`), luego convierte los bytes en solicitudes (endpoints + taint-lite), después integra la verificación que ya existe y añade solo las 5–10 familias que faltan, y al final acota renderer y escaneo profundo al 0,1 % de mayor score. Todo lo demás se queda igual.
