# MassJS v2 — Arquitectura de fusión

**Premisa de partida (medida):** 44 000 dominios en 27-40 min desde un equipo personal.
Eso son ≈ **24 dominios/s** (≈1 460/min). Con ~1 HTML + 4 JS por dominio ≈ **120 req/s**.
Ese número es el que dicta toda la arquitectura: **es imposible renderizar un navegador** a ese ritmo (un Chromium cuesta 200-400 MB y 1-3 s por página). Por tanto MassJS es, y debe seguir siendo, un motor **HTTP puro + análisis estático**. Toda mejora tiene que respetar esa restricción.

---

## 1. Diagnóstico: qué se está desperdiciando hoy

| # | Desperdicio | Coste real | Consecuencia |
|---|---|---|---|
| 1 | **Regex sobre texto plano → strings, no solicitudes** | 0 (es gratis) | La fase de probing adivina rutas en vez de reproducir las que el JS ya declara. Se pierde el 60-80 % de los endpoints reales |
| 2 | **Sin verificación** | 0 | A 44k escala, un hallazgo sin validar es ruido: 60-90 % FP. El informe es inutilizable |
| 3 | **Sin dedupe por app/bundle hash** | 5-15 % del presupuesto | Un SaaS white-label con 4 000 dominios se escanea 4 000 veces y se reporta 4 000 veces el mismo bug |
| 4 | **Sin canal de callback (OAST)** | 0 | SSRF, XXE, RCE ciego y XSS ciego son invisibles. Y el callback es **el método de confirmación más barato a escala** (asíncrono, no bloquea el pipeline) |
| 5 | **Sin dimensión temporal** | 0 | No hay diff. Un chunk nuevo de JS = superficie nueva, y es la señal de mayor rendimiento en programas continuos |

Además, un riesgo técnico: **el regex puro es una liability de precisión**. Un secreto extraído de un comentario, de un mock, de un ejemplo de documentación o de un string de test genera el 40-60 % del ruido. Se arregla barato (clasificación de contexto, §4.2), no con más regex.

---

## 2. La tesis: el activo es N = 44 000, no la velocidad

Un escáner de un solo target no puede hacer nada de esto:

1. **Baselines estadísticos.** Con 44k muestras sabes cómo se ve el JS "normal" de cada framework/versión. Eso permite suprimir FP sin triage humano (el problema nº 1 del mercado, §17.11 del dossier).
2. **Correlación cruzada.** La misma clave, el mismo host interno, el mismo bundle, el mismo tenant. Un bug verificado pasa a ser *N bugs*.
3. **Long tail.** Miles de apps de tráfico bajo donde ningún comercial mira y el bug bounty no llega. Ahí la densidad de bugs es mayor, no menor.

**Mecánica central: la amplitud financia la profundidad.**
44k dominios ≈ 30 min. Si se destina el **2 % del presupuesto** (880 dominios) a verificación profunda con OAST + diferencial + credenciales, el coste añadido es ≈ 60-90 min. Resultado: misma cobertura de superficie, 880 targets verificados de verdad. Ninguna herramienta del mercado hace ese reparto porque ninguna tiene 44k delante.

---

## 3. El vector elegido (underexploited, pero no inexplorado)

**CSR — Credential-anchored Static-to-Dynamic Request Synthesis**
*Síntesis de solicitudes ancladas a credenciales.*

Tres piezas que ya existen por separado, fusionadas:

1. **Crawl estático del grafo de chunks** (lo que un navegador haría, sin navegador).
2. **Síntesis de solicitudes desde el JS** (lo que un HAR capturaría, sin humano).
3. **Anclaje en credencial** (la clave encontrada *es* la sesión; convierte 44k crawls anónimos en 44k tests autenticados).

Por qué este y no otro:

- Ataca los **dos fallos documentados** del mercado: el techo del crawl (§17.1) y la debilidad de autenticación (§17.7).
- Usa exactamente lo que MassJS **ya produce** (claves + endpoints). No requiere capacidad nueva, requiere *dejar de tirar* lo que ya se extrae.
- Es el único vector donde N=44k multiplica: un HAR sintetizado vale poco en 1 target, vale muchísimo en 44k porque permite dedupe, clustering y priorización estadística.

---

## 4. Arquitectura en 7 etapas

```
[1] Harvest HTTP puro            (~30 min / 44k)   ─┐
[2] Extracción contextual JS     (~+10 min)         ├─ pasada de amplitud
[3] Grafo de chunks (recursión)  (~+15 min)        ─┘
        ↓
[4] Construcción del Request Graph (host, path, method, params, auth, origen)
        ↓
[5] Clasificación + validación de secretos (async, por proveedor)
        ↓
[6] Asignador de presupuesto → 2 % a verificación profunda (OAST-first)
        ↓
[7] Diff engine: solo lo nuevo en la siguiente pasada
```

### 4.1 Etapa 3 — Grafo de chunks (el truco que sustituye al navegador)

Un regex sobre el HTML ve el bundle inicial. El 30-60 % del código vive en chunks lazy. Recuperarlos estáticamente:

| Stack | Pista a seguir | Recupera |
|---|---|---|
| Webpack | `__webpack_require__.e`, mapa de chunk ids, `webpackChunk*` | chunks por ruta |
| Vite | `manifest.json`, `import(` con template resuelto | módulos dinámicos |
| Next.js | `_next/static/chunks/*`, `_next/data/*.json` | páginas + props |
| Angular | `loadChildren: () => import('./x')` | módulos lazy |
| Nuxt | `__NUXT__` payload embebido | rutas y API |
| Cualquiera | `sourceMappingURL` + `.map` (si está expuesto) | **código fuente completo** |

Un `.map` expuesto no es un hallazgo menor: es la diferencia entre "tengo strings" y "tengo el árbol de módulos con nombres reales". A 44k, los source maps expuestos son frecuencia alta en long tail.

### 4.2 Etapa 2 — Extracción con contexto (arreglar el regex sin coste)

Pipeline de 3 niveles, cada uno filtra al anterior:

1. **Candidato** (regex barato, alta recall): patrones de proveedor + entropía.
2. **Contexto** (tokenizer ligero, no AST completa): ¿el match está en un string literal, en un comentario, en un identificador, en un mock/test? Descartar comentario/mock/test elimina la mayoría del ruido.
3. **Sink** (solo para los supervivientes): ¿la variable se usa en `fetch(`, `axios.`, `XMLHttpRequest`, `new WebSocket`, `Authorization:`? Ahí es donde un string pasa de "dato" a "credencial utilizable".

Regla: **nunca reportar un secreto sin `context: "usage"` o validación externa.** Es el principio proof-based de Invicti aplicado a secretos.

### 4.3 Etapa 4 — Request Graph (el activo real)

Cada nodo debe ser una solicitud *ejecutable*, no una URL:

```json
{
  "id": "sha1(host+method+path+paramset)",
  "host": "api.example.com",
  "method": "GET",
  "path": "/v2/users/{id}/billing",
  "params": [{"name":"id","in":"path","type":"uuid"}],
  "auth": {"kind":"bearer","secret_ref":"sec_91af"},
  "origin": {"domain":"app.example.com","file":"chunk-4f2a.js","bundle":"b_77c1"},
  "confidence": 0.82,
  "reconstructible": true
}
```

Cómo se sintetiza (sin navegador):

- **Call sites**: `fetch("...")`, `axios.get("...")`, `.post(url, ...)`, `$.ajax({url:...})`.
- **Template literals**: `\`/api/v1/orders/${id}\`` → path con placeholder tipado.
- **Constant folding**: concatenaciones de constantes (`BASE + "/users"`) resueltas en 1-2 pasos.
- **Base URL discovery**: `API_URL`, `NEXT_PUBLIC_*`, `VITE_*`, `window.__ENV__`.
- **GraphQL**: extraer queries/mutations embebidas (`gql\`...\``) → operaciones reales.

Esto es **sintetizar el HAR que StackHawk/Bright necesitan de un humano**. A escala 44k, nadie lo hace.

### 4.4 Etapa 6 — Presupuesto y OAST-first

| Nivel | % targets | Coste/target | Qué se hace |
|---|---|---|---|
| A. Amplitud | 100 % | ~1-6 req | headers, CORS, sourcemap, paths conocidos, secretos |
| B. Confirmación pasiva | ~10 % | ~10 req | replay anónimo vs autenticado, comparación de respuestas |
| C. Verificación profunda | ~2 % | 60-120 s | OAST (SSRF/XXE/blind), diferencial, time-based selectivo, fuzzing de params del grafo |
| D. Escalada | ~0.1 % | horas | exportar a Burp/ZAP/XBOW con request graph completo |

El OAST va en C porque es asíncrono: disparas 40 payloads ciegos y sigues; los callbacks se recogen al final. **Coste de reloj ≈ 0**, coste de información = máximo.

### 4.5 Etapa 7 — Diff engine

- Guardar `sha256(bundle)` por dominio y por chunk.
- Siguiente pasada: solo se procesan dominios con hash nuevo.
- Delta de endpoints → solo se testea el delta.
- Efecto: el coste marginal de la pasada N+1 tiende a O(cambios), no O(44k). Es lo que hace viable el escaneo continuo (lección de Detectify, ×1000 escala).

---

## 5. Scoring: cómo se ordena 44k sin mirar 44k

```
P(exploit) = 0.30·capability(secret)
           + 0.25·unauth_200(endpoint)
           + 0.15·sensitivity(path_tokens)      # admin, internal, billing, upload, graphql
           + 0.10·(1 - waf_present)
           + 0.10·framework_age_norm
           + 0.10·cross_tenant_frequency        # aparece en N dominios del corpus
```

`capability(secret)`: read < write < billing < admin < signing. Una clave de solo lectura no justifica verificación profunda; una de firma sí.

`cross_tenant_frequency` es el término que solo existe con N=44k: si un endpoint aparece en 3 000 dominios, un fallo ahí es sistémico.

---

## 6. Catálogo de checks compatibles con el throughput

Solo lo que cuesta 1-3 peticiones y tiene alta tasa de acierto en long tail:

| Check | Coste | Por qué rinde |
|---|---|---|
| CORS con credenciales | 1 req (Origin) | bug de configuración, no de lógica |
| GraphQL introspection abierta | 1 POST | expone todo el esquema |
| `/swagger.json`, `/openapi.json`, `/api-docs` | 3 req | convierte el target en contrato → cobertura 100 % |
| `sourceMappingURL` + `.map` | 1 HEAD | código fuente completo |
| `.env`, `.git/config`, `.DS_Store`, backups | 4 req | clásicos de long tail |
| Spring Actuator (`/actuator/env`, `/heapdump`) | 2 req | RCE/credenciales |
| Firebase rules abiertas (`/.json`) | 1 req | lectura/escritura de BD |
| Next.js `_next/data` sin auth | 2 req | bypass de auth por ruta de datos |
| Cookies/headers (pasivo) | 0 | gratis, siempre |
| Replay autenticado con la clave hallada | 1 req/endpoint | **el de mayor señal de toda la tabla** |
| OAST en params del grafo | async | SSRF/XXE/blind a coste de reloj 0 |

Todo lo demás (SQLi time-based masivo, nikto-style, crawl completo, DAST por dominio) **no cabe** y no debe caber: se enruta a la etapa D.

---

## 7. Tabla de fusión: qué se toma de cada herramienta y qué arregla

| Aportación | Origen (dossier) | Arregla en MassJS | Coste |
|---|---|---|---|
| Grafo de chunks + source maps | katana `-jc`, §55 | el techo del crawl | +15 min / 44k |
| Contexto de sink (tokenizer) | Dalfox/XSStrike (§78-79) | el FP de regex | CPU, barato |
| Proof-based | Invicti (§2) | "hallazgo" → "confirmado" | +req solo en el 2 % |
| OAST | Interactsh/Nuclei (§50) | ciegos invisibles | async, ~0 |
| Request synthesis desde spec | StackHawk/Bright (§14-15) | probing a ciegas | 0 (ya tienes el JS) |
| IAST conceptual (input→sink) | AcuSensor (§3) | atribución de secreto a endpoint | 0 |
| Dedupe por app hash | Detectify surface monitoring (§9) | 4 000 escaneos del mismo SaaS | -5-15 % presupuesto |
| Scan policies por perfil | ZAP Developer CI/CD (§39) | ruido en el informe | 0 |
| Priorización por riesgo | Qualys TruRisk / Tenable VPR (§6-7) | ordenar 44k | 0 |
| Validación por proveedor | (principio proof-based) | claves muertas reportadas | async |
| Diff engine | §17.5 (cache/temporalidad) | coste de la pasada N+1 | 0 |

---

## 8. Lo que NO se debe añadir (y por qué)

| Tentación | Por qué rompe el diseño |
|---|---|
| Crawl con navegador por dominio | 1-3 s × 44k = 12-36 h. Mata el producto |
| DAST completo por dominio | 40-120 min × 44k = imposible |
| SQLi time-based en amplitud | 60 s × N puntos; además el jitter lo hace inútil |
| Nikto-style (6 700 tests/host) | 300 M peticiones; baneo de IP garantizado |
| Agentes LLM por dominio | coste por token × 44k; no determinista |
| AST completa por bundle | CPU cuadrática con el tamaño del bundle; solo en el 2 % |

Regla: **MassJS no escanea, enruta y confirma.** El escaneo profundo se delega con contexto (request graph + credencial), que es más de lo que recibe cualquier DAST hoy.

---

## 9. Métricas para saber si funciona

| Métrica | Objetivo | Cómo se mide |
|---|---|---|
| Precision@verified | > 80 % | muestra manual de 100 hallazgos |
| Cobertura de endpoints vs HAR real | > 70 % | 20 apps instrumentadas |
| Coste por hallazgo confirmado | decreciente | hallazgos / (min CPU + min humano) |
| Delta de superficie por pasada | > 0 | nuevos endpoints tras diff |
| % targets con credencial utilizable | medir | secretos con `context: usage` + validados |
| Tiempo a primer hallazgo confirmado | < 45 min | cronómetro del pipeline |

---

## 10. Plan de implementación (4 fases)

1. **Fase 1 (1 semana):** contexto + sink filter + dedupe por bundle hash. Cero infraestructura nueva; el informe pasa de ruido a señal.
2. **Fase 2 (2 semanas):** grafo de chunks + request graph. Ya tienes endpoints ejecutables en vez de strings.
3. **Fase 3 (1 semana):** OAST asíncrono + validadores de proveedor + tiers de confianza (observed/inferred/confirmed).
4. **Fase 4 (2 semanas):** asignador de presupuesto + scoring + diff engine + exportador a Burp/ZAP (etapa D).

Con eso, MassJS deja de ser "el escáner más rápido" y pasa a ser **la única capa de descubrimiento y confirmación a escala de corpus**, que es una categoría que hoy nadie ocupa.

---

# PARTE III — Flujo de datos modular

## 11. Diagrama de flujo

```
                    ┌──────────────────────────────────────────────┐
                    │ M0  SCHEDULER / CORPUS PLANNER               │
                    │ in: 44k dominios · out: work units + tier     │
                    └───────────────────┬──────────────────────────┘
                                        ▼
   ┌────────────────────────────────────────────────────────────────────┐
   │ M1  EDGE FETCHER (HTTP puro, sin render)                           │
   │ in: work unit · out: HTML, JS, headers, cookies, TLS, manifest     │
   └───────┬──────────────────────────────┬─────────────────────────────┘
           ▼                              ▼
┌────────────────────────┐     ┌──────────────────────────────┐
│ M2 BUNDLE RECONCILER   │     │ M3 CONTEXT NORMALIZER        │
│ chunk graph + .map     │     │ token stream + contexto      │
└───────────┬────────────┘     └───────────┬──────────────────┘
            │                              ▼
            │                  ┌──────────────────────────────┐
            │                  │ M4 SECRET EXTRACTOR          │
            │                  │ capability + sink + lifecycle│
            │                  └───────────┬──────────────────┘
            ▼                              │
┌────────────────────────────────────────┐ │
│ M5 ENDPOINT SYNTHESIZER (request graph)│◄┘
└───────────┬────────────────────────────┘
            ▼
┌────────────────────────────────────────┐
│ M6 GRAPH CORRELATOR (dedupe / tenants) │
└───┬───────────┬────────────┬───────────┘
    ▼           ▼            ▼
┌────────┐ ┌─────────┐ ┌──────────────┐
│ M7 VAL │ │ M8 BREADTH│ │ M9 OAST     │
│ creds  │ │ checks   │ │ async canary│
└───┬────┘ └────┬─────┘ └──────┬───────┘
    └───────────┴──────────────┘
                 ▼
        ┌─────────────────┐
        │ M11 SCORER      │
        └────────┬────────┘
                 ▼   (solo el 2 %)
        ┌─────────────────┐
        │ M10 DEEP VERIFY │
        └────────┬────────┘
                 ▼
        ┌─────────────────┐      ┌──────────────┐
        │ M13 EVIDENCE    │◄────►│ M12 DIFF STORE│
        │ + EXPORT ROUTER │      └──────┬───────┘
        └────────┬────────┘             │
                 ▼                      ▼
        ┌─────────────────┐      ┌──────────────┐
        │ M14 LEARNER     │─────►│ priors/weights│
        └─────────────────┘      └──────────────┘
```

## 12. Cada módulo: contrato, propósito e invariante

### M0 · Scheduler / Corpus Planner
- **In:** lista de dominios (o semilla + expansión).
- **Out:** work units `{dominio, tier A/B/C/D, prioridad, ventana}`.
- **Propósito:** convertir una lista plana en una cola priorizada con presupuesto por tier. Es el módulo que implementa la regla *"la amplitud financia la profundidad"*.
- **Invariante:** ningún módulo de profundidad puede consumir más del presupuesto asignado; el rate global lo controla M0, no los módulos.
- **Por qué existe:** los escáneres actuales no tienen este concepto porque escanean un target. Sin él, 44k se convierte en una cola FIFO sin criterio y el 2 % valioso se pierde entre el ruido.

### M1 · Edge Fetcher
- **In:** work unit.
- **Out:** artefactos crudos (bytes): HTML, JS, cabeceras, cookies, cadena TLS, manifiestos.
- **Propósito:** único módulo que toca la red en volumen. Sin interpretación, sin render, sin decisiones.
- **Invariante:** *bytes in, bytes out*; determinista, reanudable, cacheado por hash de contenido.
- **Optimización clave:** dedupe por hash. jQuery/Bootstrap/analytics compartidos entre miles de dominios = una descarga. Ahorro estimado 15-30 % de peticiones.
- **Por qué existe:** a 24 dominios/s no hay espacio para un navegador. Este módulo define el techo físico del sistema y por eso todo lo demás es estático.

### M2 · Bundle Reconciler
- **In:** HTML + bundle inicial.
- **Out:** conjunto **completo** de bundles por app (inicial + chunks lazy + source maps).
- **Propósito:** recuperar el código que un navegador habría cargado, sin navegador (webpack chunk map, `import()`, `_next/`, `loadChildren`, `manifest.json`).
- **Invariante:** recursión acotada por profundidad y por presupuesto; solo se sigue una pista si el manifiesto es verificable.
- **Impacto:** sin él ves 40-70 % del código; con él, 85-95 %. Es la ruptura *estática* del techo del crawl.
- **Coste real:** +1 petición por chunk descubierto, y solo en dominios con bundler detectable (~20-30 % del corpus).

### M3 · Context Normalizer
- **In:** bytes del bundle.
- **Out:** stream de tokens con etiqueta de contexto (`string_literal`, `comment`, `identifier`, `test_mock`, `dead_code`, `config`).
- **Propósito:** hacer posible la precisión sin AST completa. El tokenizer ligero basta para eliminar el 40-60 % del ruido de regex.
- **Invariante:** cero interpretación semántica; solo léxico y heurísticas baratas. Si hay duda, se marca `unknown` y se deja pasar a M4 con score bajo.
- **Por qué existe:** es el módulo que convierte "grep + dump" en "inventario con confianza". Sin él, todo lo demás hereda el FP.

### M4 · Secret Extractor + Classifier
- **In:** tokens normalizados.
- **Out:** `SecretRecord {provider, value_hash, entropy, context, sink_bound, origin, capability, validation_state}`.
- **Propósito:** convertir coincidencias en **objetos de capacidad** con ciclo de vida (`unknown → valid → invalid → revoked`).
- **Invariante:** ningún secreto se reporta sin `context:usage` o validación externa. `capability ∈ {read, write, billing, admin, signing}`.
- **Por qué existe:** el valor de un secreto no es su rareza, es lo que permite hacer. Esa clasificación es lo que alimenta el scoring de M11 y el replay de M7.

### M5 · Endpoint Synthesizer (el núcleo)
- **In:** código de bundles + base URLs + `SecretRecord.sink_bound`.
- **Out:** `RequestNode {host, method, path_template, params[], auth_ref, origin{chunk,bundle}, confidence, reconstructible}`.
- **Propósito:** transformar código estático en **solicitudes ejecutables**. Es el HAR sintetizado.
- **Invariante:** todo nodo lleva `confidence` y `reconstructible`; los no reconstruibles se marcan pero no se ejecutan a ciegas.
- **Sub-pasos:** detección de call sites → resolución de template literals → constant folding → tipado de params → resolución de base URL → dedupe por path normalizado.
- **Por qué es el núcleo:** todo lo que sigue (replay autenticado, diff, OAST sobre params reales, export a Burp) depende de tener nodos ejecutables. Sin M5, MassJS es un buscador de strings.

### M6 · Graph Correlator
- **In:** `RequestNode[]` de todo el corpus.
- **Out:** grafo `dominio → app(bundle_hash) → backend(api_host) → cluster(endpoint)` + frecuencias.
- **Propósito:** dedupe, descubrimiento de backends compartidos, frecuencia cross-tenant, y **pivote** (una clave hallada en el dominio A puede autenticar el backend B).
- **Invariante:** el grafo es la única fuente de verdad para "ya escaneado"; un cluster se procesa una vez.
- **Por qué solo existe aquí:** requiere N grande. Con 1 target no hay correlación posible.

### M7 · Credential Validator
- **In:** `SecretRecord` + `RequestNode` del mismo backend.
- **Out:** credencial validada + aserciones de sesión + transiciones `401 → 200`.
- **Propósito:** proof-based en la capa de credenciales. Convierte cobertura anónima en cobertura autenticada, y la transición `401→200` es por sí misma un hallazgo (auth bypass / panel expuesto).
- **Invariante:** asíncrono, nunca bloquea M1; una petición por credencial; sin efectos de escritura.
- **Por qué es el mayor multiplicador de cobertura:** la mayoría de endpoints modernos solo existen autenticados. Un escáner sin credencial no los ve *nunca*.

### M8 · Breadth Checker
- **In:** `RequestNode` + host de origen.
- **Out:** `Observation {clase, evidencia(req/resp), confianza}`.
- **Propósito:** los checks de 1-3 peticiones que sí escalan: CORS con credenciales, introspección GraphQL, swagger/openapi, sourcemap, `.env`/`.git`/`.DS_Store`, Actuator, Firebase rules, `_next/data`, headers/cookies.
- **Invariante:** máximo K peticiones por dominio; cero métodos con efectos; cero fuerza bruta.
- **Por qué existe:** son bugs de **configuración**, no de lógica, y en long tail tienen densidad alta. Cuestan casi nada y convierten el 2 % en algo informado.

### M9 · OAST Dispatcher
- **In:** `RequestNode` con params inyectables (que M5 ya conoce).
- **Out:** canarios pendientes + `InteractionRecord` (DNS/HTTP/SMTP) recogidos al final.
- **Propósito:** confirmar clases ciegas (SSRF, XXE, RCE sin eco, XSS ciego) sin coste de reloj.
- **Invariante:** asíncrono puro: se dispara y se olvida; la verificación llega por callback.
- **Diferencial frente al mercado:** no se fuzzean *todos* los params, se fuzzean los params que el código demuestra que se usan. Eso reduce peticiones ×10 y sube la tasa de acierto.

### M10 · Deep Verifier (el 2 %)
- **In:** top-N por score + sus `RequestNode`.
- **Out:** hallazgos **confirmados** con PoC reproducible.
- **Propósito:** gastar la profundidad donde los priors son altos: familias de payload por tipo de param, diferencial, time-based solo sobre puntos ya marcados por boolean, second-order donde el grafo lo permita.
- **Invariante:** nada sale de aquí como "confirmado" sin evidencia (respuesta, callback o diff reproducible).
- **Por qué existe:** es el único módulo que se parece a un DAST clásico, y por eso es el único que puede ser lento: procesa 880 targets, no 44 000.

### M11 · Scorer / Prioritizer
- **In:** todos los registros.
- **Out:** cola rankeada + asignación de tier + claves de dedupe.
- **Propósito:** hacer tratable 44k. Online: el score se recalcula con cada observación nueva.
- **Término exclusivo:** `cross_tenant_frequency` — un endpoint en 3 000 dominios implica riesgo sistémico.
- **Invariante:** toda decisión de "profundizar o no" pasa por aquí; ningún módulo decide por su cuenta.

### M12 · Diff / State Store
- **In:** hashes de bundles, endpoints, hallazgos por dominio.
- **Out:** deltas → solo trabajo nuevo en la pasada N+1.
- **Propósito:** convertir el escaneo continuo de O(N) a O(cambios). Y dar dimensión temporal ("esto apareció hace 3 días" es señal de triage).
- **Invariante:** el estado es la memoria del sistema; un bundle idéntico nunca se re-analiza.
- **Por qué existe:** sin diff, "continuo" significa repetir 560k peticiones cada vez. Con diff, la pasada diaria cuesta minutos.

### M13 · Evidence + Export Router
- **In:** confirmados + observaciones.
- **Out:** informe con tiers (`observed / inferred / confirmed`) + exportaciones: request graph a Burp/ZAP/XBOW, SARIF, JSONL.
- **Propósito:** cerrar el bucle. MassJS no necesita ser el escáner profundo: **alimenta** al escáner profundo con lo que hoy ningún DAST recibe (grafo completo + credencial).
- **Invariante:** todo hallazgo lleva request/response; sin evidencia, no se exporta.

### M14 · Learner
- **In:** resultados de verificación + etiquetas humanas.
- **Out:** priors ajustados (pesos de regex, validadores por proveedor, sensibilidad de path tokens, tasas por check).
- **Propósito:** el corpus se convierte en conjunto de entrenamiento. La precisión mejora sin escribir reglas a mano.
- **Invariante:** solo se ajustan pesos; nunca se inventan checks.
- **Por qué solo es posible aquí:** necesitas volumen + etiquetas. Un escáner de un target nunca tiene masa crítica.

## 13. Contabilidad de peticiones (una pasada v2)

| Módulo | Peticiones | Tiempo (120 rps) |
|---|---|---|
| M1 HTML + JS inicial | 220 000 | ~30 min |
| M2 chunks (solo 20-30 % dominios) | ~53 000 | ~7 min |
| M8 breadth (6 checks × 44k) | 264 000 | ~37 min |
| M7 validación (solo secretos con sink) | ~20 000 | ~3 min (async) |
| M9 OAST (fire & forget) | ~15 000 | ~2 min (async) |
| **Total amplitud** | **~572 000** | **~45-80 min** |
| M10 profundidad (880 targets) | ~90 000 | ~90 min (10 concurrentes) |
| **Total v2** | **~660 000** | **~2-2,5 h** |

Comparación honesta: **v1 tarda 30 min y v2 tarda 2-2,5 h**. Se paga 4-5× en tiempo y se compra 10-50× en información. El coste por hallazgo confirmado cae en órdenes de magnitud porque el gasto humano es el que desaparece.

## 14. Por qué es estructuralmente distinto (no "más rápido")

| Dimensión | DAST incumbente | MassJS v1 | MassJS v2 |
|---|---|---|---|
| Coste por target | 40-120 min | ~40 ms | ~40 ms (amplitud) |
| 44k targets | años | 30 min | 2-2,5 h |
| Cobertura de endpoints | 30-60 % (crawl) | strings, no requests | 70-95 % (síntesis + chunks) |
| Autenticación | 1 identidad, login frágil | ninguna | N credenciales reales |
| Clases ciegas (SSRF/XXE) | solo con OAST | invisibles | OAST sobre params probados |
| Precisión | 5-25 % FP | 60-90 % FP | <20 % (tiers + validación) |
| Coste humano de triage | alto por hallazgo | brutal (miles de horas) | decenas de horas por pasada |
| Continuo | re-escaneo completo | re-escaneo completo | O(cambios) |
| Efecto corpus | inexistente | inexistente | dedupe, backends compartidos, riesgo sistémico |

## 15. Los cinco porqués

1. **Invierte la economía:** hoy se paga crawl por target; aquí se paga una vez por corpus (assets compartidos, dedupe por hash, diff).
2. **Convierte el secreto en sesión:** ataca el fallo de cobertura nº 1 de las apps modernas (todo está detrás de auth) usando lo que el propio JS filtra.
3. **Sustituye exploración por síntesis:** el crawl es un problema con estado e imposible de paralelizar bien; la síntesis estática es determinista, paralelizable y no necesita navegador.
4. **Hace la verificación asíncrona:** con OAST y validadores, el reloj deja de ser el recurso escaso. El recurso escaso pasa a ser la atención humana — y ahí es donde el sistema gana.
5. **Añade una dimensión nueva:** el corpus. Frecuencia cross-tenant, inmunidad de rebaño, dedupe y aprendizaje. Ninguna herramienta de un solo target puede tenerla, por definición.

## 16. Límites honestos del diseño

- La síntesis estática no reconstruye URLs construidas en runtime con datos del servidor (`confidence < 1`); se compensa con M2 y con replay.
- No resuelve lógica de negocio ni IDOR: para eso está M13 (escalada a razonamiento/humano).
- La validación de credenciales depende de que el proveedor exponga un endpoint de verificación barato; cuando no, el secreto queda `inferred`.
- El coste de 2-2,5 h por pasada exige que M12 (diff) funcione, o el continuo se vuelve inviable.

