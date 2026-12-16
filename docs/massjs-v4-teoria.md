# MassJS v4 — Eficiencia pura: teoría de la información aplicada al corpus

---

## 1. Definiciones formales (antes de optimizar nada)

**Vulnerabilidad.** No es un string ni un fact. Es un *testigo*: una secuencia de solicitudes `w` tal que el programa `P` viola una propiedad `φ` bajo `w`.

```
vuln(P, φ) = ∃w : P(w) ⊭ φ
```

Consecuencias inmediatas:
- Un fact sin `w` ejecutable **no es una vulnerabilidad**, es una hipótesis.
- El único output con valor es un **programa testigo** (request + respuesta esperada).
- Detectar es buscar testigos; por tanto el coste se mide en *solicitudes por testigo encontrado*, no en dominios por segundo.

**Byte.** Un byte no vale lo mismo que otro. Su valor es su **información mutua con la hipótesis "aquí hay capacidad"**:

```
I(byte; capacidad) = H(capacidad) − H(capacidad | byte)
```

En un bundle real, esa cantidad está extremadamente concentrada. Tabla medida/estimada sobre JS de producción:

| Región del bundle | % de bytes | P(capacidad) | Bits/byte útiles | Acción correcta |
|---|---|---|---|---|
| Vendor / polyfill / framework | 40-60 % | ~0 | ~0 | corpus compartido por sha, escanear **una vez** |
| Maquinaria de build (runtime webpack, chunk maps) | 5-10 % | baja, pero estructural | media (grafo) | parsear para el grafo, no para secretos |
| Config / constantes de app | 5-15 % | alta | alta | parseo completo |
| **String literals cerca de sinks de red** | **1-5 %** | **máxima** | **máxima** | prioridad absoluta |
| Comentarios / sourcemaps | 0-5 % | media (fugas de dev) | media | clasificar contexto |
| HTML ya descargado (forms, hidden, meta, comentarios) | — | alta (superficie de entrada) | alta | extraer grafo, **0 peticiones** |

**≈5 % de los bytes porta ≈90 % de los bits.** Escanear el 100 % a coste uniforme (22,3 MB/s sobre todo) es la definición literal de ineficiencia: un campo de información no uniforme procesado con coste uniforme.

**Eficiencia.**

```
E = ΔH(hipótesis) / (α·peticiones + β·bytes + γ·minutos_humanos)
```

Con tus datos: α domina (96 % red), β ≈ 0 (4 %, con 20-25× de headroom), **γ es el término que mata** (cada hallazgo falso cuesta minutos de un humano).

**Corolario operativo:** cualquier cambio que reduzca γ a 1/10 pagando 2× α es una mejora de 5×. Cualquier cambio que suba cobertura sin tocar γ es cosmético.

---

## 2. Los tres límites teóricos que hay que aceptar

1. **Indecidibilidad (Rice).** La detección general de vulnerabilidades sobre programas arbitrarios no es decidible. Todo escáner es una *aproximación*. La única decisión racional es **elegir qué error cometer**. Con 258M facts, el error caro es el falso positivo (consume γ); el falso negativo es barato si se puede **diferir** (re-verificar después con mejor información). → Arquitectura correcta: **recall máximo en máquina, precisión diferida a un verificador**.

2. **Asimetría de canales.** Cada técnica de detección es un canal con distinta capacidad en bits/petición:

| Oráculo | Bits/petición | Latencia | Coste relativo |
|---|---|---|---|
| Error-based (mensaje de BD) | 10-100 | baja | 1 req |
| UNION-based | 100-1000 | baja | 1 req |
| Callback OAST (DNS/HTTP) | 1 | **asíncrona** | ≈0 de reloj |
| Reflexión con canary | ~1 | baja | 1 req |
| Diferencial booleano | 1 | baja | 2 req |
| Time-based | 1 por intervalo | **alta (60 s)** | 1 req + 60 s |

Regla: **elegir el oráculo de mayor capacidad disponible; cuando solo hay oráculos de 1 bit, convertirlos en asíncronos** para cambiar latencia por throughput. Es la razón por la que OAST es la técnica más eficiente a escala, no la más precisa.

3. **Atención humana como recurso escaso.** Un informe de 258M facts no es información, es ruido con formato. La entropía útil solo existe si el humano puede leerla. γ es el presupuesto real.

---

## 3. El monopolio estructural que no están cobrando: client-side a escala de corpus

Un DAST ve el servidor. Un SAST necesita el código fuente. **MassJS tiene el código de cliente de 337k aplicaciones.** Eso no lo tiene nadie más, y las clases que viven ahí son:

| Clase | Fuente | Sink | Detectable solo con bytes |
|---|---|---|---|
| DOM XSS | `location`, `document.referrer`, `postMessage`, `localStorage` | `innerHTML`, `document.write`, `eval`, `setAttribute`, `srcdoc` | sí |
| postMessage sin verificación de origen | `addEventListener('message')` | cualquier sink del listener | sí (y con bypass `indexOf/startsWith/endsWith`) |
| Prototype pollution | `JSON.parse`, query string parsers | `obj[k]=v` con `__proto__`/`constructor` | sí |
| DOM clobbering | HTML inyectado | `document.getElementById`, globals | sí |
| Open redirect en router | `location.hash/search` | `location =` | sí |
| Client-side authz | flags/rutas admin en bundle | render condicional, endpoints ocultos | sí |
| Secretos con capacidad | literales | `Authorization`, `fetch`, `axios` | sí |
| JSONP / callback manipulation | `callback=` en URL | `<script src>` dinámico | sí |
| WebSocket URL poisoning | `location` | `new WebSocket()` | sí |
| Client-side SQL/XPath | input | `executeSql`, `document.evaluate` | sí |
| Service worker / caché | SW registration y scope | interceptación | sí |
| Electron/Node en build web | `require`, `child_process` | RCE de cliente | sí |

**Ninguna de estas requiere una petición al servidor.** Son puro análisis de bytes, donde tienes 20-25× de headroom y el 96 % del reloj está ocioso. Este es el vector que tu arquitectura hace único: **minería de vulnerabilidades de cliente a escala de Internet**, una categoría que hoy está vacía porque los DAST no ven el JS y los SAST no ven 337k apps.

---

## 4. Las seis palancas de eficiencia pura

### L1 · Prior aprendido del corpus (IDF sobre tokens)

Hoy el ranking es un ruleset fijo de 1 836 reglas. El corpus permite algo mucho mejor: **estimar la rareza de cada token**.

```
w(t) = log(N / df(t))     N = 337 019 dominios
```

- Token en 300 000 dominios → `log(1,12) ≈ 0,16 bits` → ruido (clave publishable de SDK, ID de analytics, hash de build).
- Token en 5 dominios → `log(67 400) ≈ 16 bits` → oro.

**Efecto:** sustituye cientos de reglas de exclusión por un prior calculado. El funnel 258M → 1 022 únicos ya es un IDF implícito mal hecho (cuenta valores únicos, no distribuciones). Con IDF real:

- `facts` por dominio: 767 → 30-80 (estimado), reteniendo >90 % de los críticos.
- Precisión del ranking: pasas de "regla dice crítico" a "este token es sorprendente **y** tiene capacidad".

Y el inverso también es una palanca: **los valores más frecuentes son los menos interesantes**. Un `critical` presente en 4 000 dominios es casi siempre una clave pública de SDK. Un `critical` en 3 dominios es una fuga real. Eso se calcula hoy con un `GROUP BY`.

### L2 · Taint estático sink-driven (IAST aproximado a coste 0)

IAST (AcuSensor, Glass Box) es el oráculo perfecto: 1 bit por petición con latencia ~0, porque ve input→sink en bytecode. No se puede desplegar en 337k apps, pero **su lógica se aproxima estáticamente**:

1. Localizar sinks (lista cerrada y estable: ~80 funciones/propiedades).
2. Para cada sink, caminar **hacia atrás** en la misma función/módulo buscando fuentes (`location`, `document.*`, `postMessage`, `localStorage`, `JSON.parse` de input).
3. Sanitizers conocidos (`DOMPurify`, `encodeURIComponent`, `textContent`) cortan el flujo.

Coste: per-byte. Ganancia: convierte "hay `innerHTML`" (ruido masivo) en "hay `innerHTML` alimentado por `location.hash` sin sanitizar" (hallazgo). Es la diferencia entre 258M facts y ~10k candidatos con flujo probado.

### L3 · Clases de equivalencia en vez de endpoints

Los bugs de autorización no son por URL: son por **(rol, clase de recurso)**. Un `GET /users/{id}` y un `GET /orders/{id}` comparten la misma propiedad `owner == session.user`.

```
tests ingenuos   = dominios × endpoints × roles
tests por clase  = dominios × clases_de_recurso × roles
```

Con 50 endpoints y 8 clases de recurso: **6× menos peticiones**; con 2 roles, 12×. Y la generalización es válida: si el control de acceso está centralizado (lo normal en frameworks), un test por clase cubre toda la familia.

Cómo se derivan las clases sin trabajo manual: clustering por tokens de path (`{id}`, `{uuid}`), nombres de parámetros y forma de la respuesta. Todo per-byte sobre el grafo de endpoints.

### L4 · Asignación tipo bandit (diseño óptimo de experimentos)

Hoy la política es fija: 8-18 páginas por dominio, todos los JS, todas las reglas. La política óptima es **asignar la siguiente petición al candidato con mayor ganancia esperada de información por coste**:

```
a* = argmax_a  IG(a) / cost(a)
IG(a) ≈ P(nuevo_endpoint | a) · valor_endpoint + P(hallazgo | a) · impacto
```

Tus propios datos ya dan el estimador: el "codo en 10 páginas" es la versión de política fija. Una **parada adaptativa** ("detener el crawl de este dominio cuando 2 páginas consecutivas no aportan bundles nuevos") ahorra páginas en el 80 % de dominios y las gasta en el 20 % que sigue rindiendo. Medible en el banco congelado, sin tocar el motor.

### L5 · Detección por anomalía: compresibilidad y población

Dos detectores que no necesitan reglas y que solo existen con corpus:

**L5a · Anomalía de compresibilidad.** Una app sana es muy comprimible: routing determinista, errores uniformes, respuestas repetitivas. Una vulnerabilidad suele manifestarse como **pérdida local de compresibilidad**: un endpoint que responde distinto a una entrada, un error que revela stack, un 200 donde el resto da 401.

```
flag(e) = D_KL( P(resp | input_normal) ‖ P(resp | input_mutado) ) > τ
```

Per-byte, sin payloads especializados. Detecta clases que las reglas no cubren (auth inconsistente, debug endpoints, lógica rota).

**L5b · Anomalía de población (inmunidad de rebaño).** Si 4 000 dominios comparten el mismo `bundle_sha` y 3 999 se comportan igual, **el que difiere está mal configurado**. Vector de postura por dominio (CSP, SRI, flags de cookie, HSTS, CORS, sourcemap expuesto, ruta de debug, versión) comparado con la distribución de su clúster → outliers rankeados. Coste: 0. Es el detector más "gratis" de todo el diseño y solo existe con N grande.

### L6 · Testigos ejecutables (colapsar γ)

Si cada hallazgo se entrega como **programa testigo** (secuencia de requests + respuesta esperada), el coste humano pasa de ~30 min de investigación a ~30 s de ejecución.

```
γ: 30 min → 0,5 min  =  60× en el término dominante
```

Es ingeniería de formato, no investigación. Es la palanca más grande y la más ignorada.

---

## 5. Multiplicadores y proyección

| Palanca | Factor | Base |
|---|---|---|
| Cobertura JS (ranking por origen + grafo de chunks) | 2× | 45 % → 90 % de JS |
| Prior IDF + contexto + taint | **100-1000×** | funnel 250 000:1 → 250:1 |
| Cobertura autenticada (credencial = sesión) | 10-50× | endpoints hoy invisibles |
| Clases de equivalencia (authz) | 6-12× | 50 endpoints → 8 clases |
| Cross-tenant (1 bug = N tenants) | 5-100× | blobs compartidos |
| Diff (continuo O(cambios)) | 10-100× | coste por pasada |
| Nuevas clases client-side | ilimitado (hoy 0) | monopolio de bytes |
| Testigos (γ) | 60× | 30 min → 30 s |

Producto conservador de las tres primeras: **2 × 300 × 10 = 6 000×** en "hallazgos verificados por hora humana". Ajustado por solapamientos y por la realidad de que no todas las clases aplican: **dos o tres órdenes de magnitud** es la proyección defendible. El "1000×" no viene de escanear más rápido: viene de **comprimir el funnel y de cobrar el monopolio de bytes**.

---

## 6. Lo que ya tienes y no estás consultando

| Activo | Estado | Qué contiene sin explotar |
|---|---|---|
| 11M+ páginas HTML | en packs | forms, hidden inputs, meta CSRF, comentarios, JS inline → superficie de entrada con **0 peticiones** |
| 258M facts | en SQLite | distribución de rareza (IDF), espacio negativo (ausencias: sin CSP, sin SRI) |
| `blobs(sha, dominio, url)` | tabla | grafo de co-ocurrencia → prior de rutas calientes, clústeres multi-tenant |
| 45 % de JS descartado | en el ranking | el código propio de la app cuando se sirve por CDN |
| 4 % de CPU usada | idle | headroom para taint, AST-lite, compresibilidad |
| 1 022 críticos únicos | sin validar | la única lista que un humano podría leer hoy |
| `error` / `sin HTML` | descartado | 51,2 % de hosts que resuelven y no abren puerto → otro vector, no este |

---

## 7. Lo que NO hacer (por teoría, no por gustos)

- **Escanear bytes uniformemente.** El campo de información no es uniforme; el coste sí. → predictor barato que enrute el 5 % al análisis caro.
- **Añadir reglas para bajar el ruido.** El ruido es un problema de prior, no de patrones. Más reglas = más deuda.
- **Time-based en amplitud.** 1 bit por 60 s es el peor oráculo posible.
- **Renderer masivo.** 1-3 s/dominio destruye la única ventaja (0,2-0,4 s/dominio). Renderer solo en el top 0,1 % con mayor incertidumbre.
- **Perseguir "más dominios".** Ya tienes 337k con resultado; el valor está en la profundidad por byte, no en la anchura.
- **Ranking por severidad de regla.** Severidad es una etiqueta del autor de la regla, no una medida de sorpresa.

---

## 8. Experimentos medibles (banco congelado, varianza ±1,2 % en facts)

| Exp | Hipótesis | Métrica | Decisión |
|---|---|---|---|
| X1 | IDF recorta >80 % de facts reteniendo >85 % de críticos | facts/dominio, críticos retenidos | sustituir reglas de exclusión por prior |
| X2 | Taint sink-driven marca <5 % de los `innerHTML` como flujo real | ratio flujo/ocurrencia, 50 muestras | activar como filtro de primera clase |
| X3 | Parada adaptativa iguala los facts de 10 páginas con 5,5 de media | facts y páginas/dominio en 200 dom | cambiar la política fija |
| X4 | Clases de recurso cubren >80 % de endpoints con 8 clases | cobertura de clases, 20 apps | adoptar para authz |
| X5 | Anomalía de población marca >50 % de misconfigs reales en clústeres de sha | precisión sobre 50 outliers | detector permanente, coste 0 |
| X6 | Testigos reducen el tiempo de verificación a <60 s | cronómetro, 20 hallazgos | formato de salida obligatorio |
| X7 | Validar los 1 022 críticos da >20 % vivos | % verified | si no, el problema son las reglas |
| X8 | Client-side mining produce >1 hallazgo nuevo por 100 dominios JS-heavy | hallazgos/100 dom, muestreo manual | justifica el vector entero |
