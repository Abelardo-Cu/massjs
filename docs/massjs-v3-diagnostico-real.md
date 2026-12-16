# MassJS v3 — Diagnóstico con métricas reales

Basado en: `OPT_MASSJS.md`, `BARRIDO_1M.md`, `CORPUS_31095.md`, `bb18_run.log`, JSON de `_exp`, y el flujo de `massjs.py`.

---

## 1. Corrección del modelo anterior

| Lo que asumí | Lo que dicen tus datos | Consecuencia |
|---|---|---|
| 24 dom/s sostenidos con ~1 req/dominio | 0,20 s/dom en el 1M (1 página); 0,37-0,45 s/dom con 8-18 páginas; 2,6-5 dom/s efectivos | La velocidad es de **entrada**, no de escaneo. El prefiltro DNS/TCP es el verdadero motor de escala (92,4 % descartado en 88 min) |
| Regex plano sobre texto | Aho-Corasick (2 254 keywords) + regex en ventanas, 1 836 reglas, 22,3 MB/s/núcleo | El motor ya es bueno. El problema no es el motor, es el **ruleset (24 packs) y la ausencia de contexto** |
| Sin dedupe | SHA-256 por lote (300 dominios), blob repetido se escribe una vez | Correcto dentro del lote; **cero dedupe entre corridas y cero índice global** |
| 120 rps de techo | par 128 × 8 hilos = ~1 024 sockets por worker | El techo no es el motor ni los sockets: es el **orden de las peticiones** |
| El escaneo cuesta tiempo | 96 % red / 4 % escáner; `t_scan` 0,14-0,32 s/dom | **Hay 20-25× de headroom de CPU.** Todo análisis por byte es gratis |

**La ley económica que gobierna el diseño:** per-byte es gratis, per-request es caro. Cualquier mejora debe declarar en qué clase cae.

---

## 2. El embudo real (1M)

```
966 591 entrada
   150 816 resuelven DNS      (15,6 %)      3 697 s
    73 541 abren TCP          (7,6 %)       1 561 s
    50 926 dan HTML           (69,2 % de TCP)
   108 583 JS bajados
     6 390 facts críticos
     1 022 valores únicos críticos
         ?   verificados        ← 0
         ?   explotables        ← 0
```

Del total acumulado: **258 427 407 facts / 337 019 dominios con resultado**. Es decir **767 facts por dominio** y una relación señal/ruido que solo un humano puede romper a mano. El embudo 258M → 1 022 es de **250 000 : 1**.

**El cuello de botella ya no es la colección. Es la compresión.** MassJS ganó el problema que ningún comercial resuelve (ver la web a 0,2 s/dominio) y está perdiendo el que decide el valor: convertir 258M coincidencias en ~10 000 capacidades verificadas y ~100 explotables.

---

## 3. Fugas medidas

| # | Fuga | Dato | Clase de coste | Pérdida estimada |
|---|---|---|---|---|
| 1 | **45 % del JS nunca se baja** | 12 229 / 26 998 | per-request | El código propio de la app es la fuente de mayor densidad de endpoints y claves. El ranking penaliza `CDN −1000` y `vendor −400`: si la app se sirve por CDN, se descarta su propio bundle |
| 2 | **Sin grafo de chunks** | declarado en el docstring | per-byte (parseo) + 1 req/chunk | El 30-60 % del código lazy no se ve. Se arregla sin renderer: webpack chunk map, `import()`, `_next/`, `loadChildren` están **en el bundle ya descargado** |
| 3 | **Sin contexto ni sink** | 1 836 reglas planas | per-byte | Comentarios, mocks, tests y docs generan la mayor parte del ruido de los 258M |
| 4 | **Sin validación** | 1 022 valores únicos, 0 verificados | 1 req/valor | Coste ≈ 0,1 % de una corrida; valor = pasar de "creo" a "confirmado" |
| 5 | **Sin índice global de blobs** | dedupe solo intra-lote | per-byte | No hay diff entre corridas (los totales no se deduplican) ni frecuencia cross-tenant (el multiplicador más grande del corpus) |
| 6 | **Sin grafo de endpoints** | facts sueltos con `dominio\turl` | per-byte | El corpus no puede alimentar ningún DAST: es un callejón sin salida |
| 7 | **Cap de 40 críticos/dominio** | 2 420 en lista vs 3 862 reales | 0 | El runner subcuenta críticos un **37 %**: sesga todas las estadísticas y etiquetas |
| 8 | **Sin dimensión temporal** | first_seen inexistente | per-byte | No se distingue "nuevo" de "ya visto", que es lo único que importa en continuo |

---

## 4. Clasificación de módulos por clase de coste

| Clase | Módulos | Coste marginal | Decisión |
|---|---|---|---|
| **Per-byte (gratis)** | contexto, sink, capability, síntesis de endpoints, chunk-graph parse, índice sha global, diff, scoring, dedupe cross-run | ~0 (headroom 20×) | Añadir sin pensarlo |
| **Per-request barato** | `.map` (1), swagger/openapi (3), CORS (1), introspección GraphQL (1) | +3-6 req/dominio ≈ +10-20 % pared | Añadir con presupuesto |
| **Per-request caro** | chunks (+15-25 % JS), replay autenticado (1 req/endpoint), deep verify | +5-40 % | Solo sobre top-N |
| **Async (≈0 reloj)** | validación de credenciales, OAST | cola en background | Siempre activo |
| **Fuera de presupuesto** | renderer por dominio, AST completa, nikto-style, time-based masivo | 10-100× | Prohibido en amplitud |

---

## 5. Fusión priorizada por ROI

| Prioridad | Qué | De dónde (dossier) | Coste | Ganancia esperada |
|---|---|---|---|---|
| 1 | **Validador de credenciales** sobre los 1 022 únicos | Invicti §2 | 0,1 % | Convierte el corpus en hallazgos verificados |
| 2 | **Índice global sha → dominios[] + first_seen** | Detectify §9 | 0 | Dedupe, diff, frecuencia cross-tenant (multiplicador) |
| 3 | **Contexto + sink + capability** en el motor Rust | Dalfox/XSStrike §78-79 | 0 (per-byte) | −50 % facts con −10 % críticos → triage viable |
| 4 | **Ranking de JS por origen relativo** (no por CDN) | katana §55 | 0 | Recuperar 30-50 % del JS propio hoy descartado |
| 5 | **Grafo de chunks estático** | katana `-jc` §55 | 1 req/chunk | +15-25 % JS, cierra el punto ciego SPA |
| 6 | **Síntesis de endpoints** (path/method/params desde el JS ya bajado) | StackHawk/Bright §14-15 | 0 (per-byte) | El corpus pasa a ser alimentable a un DAST |
| 7 | **Breadth checks** sobre endpoints sintetizados | Corsy §83, 42Crunch §27 | +3-6 req/dom | Bugs de configuración con densidad alta en long tail |
| 8 | **Replay autenticado** | §17.7 (auth es el fallo nº 1) | 1 req/endpoint | Cobertura autenticada sin login flow |
| 9 | **OAST asíncrono** | Nuclei+Interactsh §50 | ≈0 reloj | Ciegos (SSRF/XXE/RCE) hoy invisibles |
| 10 | **Renderer solo top 0,1 %** | (el "twin" que ya prevén) | 1-3 s/dom × 44 | Cierra el resto de SPAs |

---

## 6. El vector revolucionario, redefinido con datos

No es "más rápido" ni "más reglas". Es esto:

**El corpus es un activo que se revaloriza.** 11,6 GB de packs re-escaneados a 22,3 MB/s/núcleo = **~9 min por núcleo**. Cada vez que se mejora el ruleset, se puede re-analizar **toda la historia** sin volver a tocar la red. Ningún escáner comercial puede hacer eso: tendría que re-descargar. Ahí está la ventaja estructural, y es independiente de la velocidad de red.

Tres consecuencias operativas:

1. **Iteración de reglas diaria** sobre el corpus congelado, medida con `facts` (varianza ±1,2 %) en el banco de 200 dominios, no con pared (±20 %).
2. **Frecuencia cross-tenant gratis:** `SELECT rule_id, value_hash, COUNT(DISTINCT dominio)`. Un valor en 4 000 dominios no es un hallazgo, es un incidente sistémico.
3. **Diff como producto:** lo único que un cliente no puede obtener de nadie más es "qué cambió en el JS de tus 44k dominios esta semana".

---

## 7. Plan de medición (usa tu propio banco congelado)

| Exp | Hipótesis | Métrica | Decisión |
|---|---|---|---|
| E1 | Validar 1 022 críticos da >20 % vivos | % verified | Si <10 %, el problema son las reglas, no los validadores |
| E2 | Contexto+sink recorta >50 % facts con <15 % críticos perdidos | delta facts/critical en 200 dom | Activar por defecto |
| E3 | Ranking por origen recupera >25 % JS | js_bajados/js_listados | Reemplazar el score CDN |
| E4 | Grafo de chunks añade >20 % valores únicos | unique values/dominio | Activar en poblaciones con bundler |
| E5 | Índice global revela >30 % de blobs compartidos | % dominios por sha | Convertir en multiplicador de hallazgos |
| E6 | Síntesis de endpoints >80 % precisas | 20 muestras manuales | Si <60 %, limitar a rutas literales |

---

## 8. Qué no tocar

- **Aho-Corasick**: es la mejor decisión de ingeniería del programa (6,4× sobre regex puro, gate 5-10 % del tiempo). Todo lo nuevo va **después** del gate.
- **`Connection: close` y timeouts separados**: keep-alive ya demostró ser peor (68 s vs 49 s) y el fallo rápido ahorró 8 492 s en 777 dominios.
- **`--overlap 2`**: máximo confirmado (1,53×); 3 y 5 empeoran.
- **Prefiltro DNS/TCP**: sin él, 1M es inviable.
