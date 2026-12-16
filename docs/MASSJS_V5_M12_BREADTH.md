# MassJS v5 · M12 breadth checker con precondiciones derivadas de los facts

Fecha: 2026-12-15. Módulo: `uanl-recon/scanner/breadth.py` + `uanl-recon/massjs.py --breadth`.

## 1. Qué es

El brief v5 (§7.1) pide un **breadth checker**: tras el escaneo estático, verificar en vivo
la configuración de los objetivos visitando rutas conocidas (source map, GraphQL,
OpenAPI/Swagger, Spring Actuator, Firebase RTDB). Hacerlo a ciegas (los ~40 paths de
siempre contra cada dominio) cuesta 40 peticiones por dominio y produce sobre todo 404.

La versión implementada invierte el orden: **las reglas ya guardaron en `facts` el
precondicionante** (una URL de RTDB, un `sourceMappingURL=`, un `/graphql` visto en un
bundle). El módulo lee esos facts de la base de la tanda, resuelve el objetivo contra la
URL del blob que lo produjo y hace 1-4 peticiones solo donde hay evidencia de que la ruta
existe. Solo lectura, catálogo cerrado, tope de 6 comprobaciones por dominio.

## 2. Diseño

| familia | reglas `facts` | petición | señal de hallazgo |
|---|---|---|---|
| `rtdb` | `firebase-database-url`, `sec-firebase-database-url`, `amp-firebase-rtdb`, `x-firebase-rtdb-shallow` | GET `https://<db>.firebaseio.com/.json?shallow=true` | 200 y JSON objeto/array (no `null`, no `{"error"`) |
| `graphql` | `graphql-endpoint`, `u-graphql-endpoint`, `p2-graphql-endpoint` | POST `{__typename}` y luego `{__schema{...}}` | 200 y `data.__schema.types` no vacío |
| `swagger` | `u-swagger-ui`, `path-swagger`, `p2-swagger-json` | GET del path (o del propio blob si es `p2-swagger-json`) | 200 con `"openapi"`/`"swagger"` y `"paths"` |
| `actuator` | `path-actuator`, `u-actuator`, `p2-actuator-env` | GET `/actuator...` | 200 con `_links`/`propertySources`/`activeProfiles` |
| `sourcemap` | `sec-sourcemap-url`, `build-sourcemap-ref`, `p2-sourcemap-ref` | GET del `.map` resuelto contra la URL del blob | 200 con `"mappings"` (y `"sourcesContent"` como agravante) |

- Prioridad por familia: `rtdb` 0, `graphql` 1, `swagger` 2, `actuator` 3, `sourcemap` 4.
- Tope `MAX_CHECKS = 6` por dominio tras deduplicar por `(dominio, familia, url)`.
- Filtros para no gastar peticiones: `graphql` exige path `/...` con `graphql` o `gql` y
  descarta rutas de documentación (`docs`, `guide`, `static/`, `assets/`, `.js`...);
  `sourcemap` descarta `data:` y valores > 200 chars; URLs no http(s) se ignoran.
- Cada hallazgo escribe una línea JSON: `dominio`, `kind`, `pre`, `url`, `status`,
  `bytes`, `evidencia` (primeros 300 chars de la respuesta), `reqs` (todas las peticiones
  con método/URL/status/bytes) y `src` (URL del blob de donde salió la precondición).
- Red: socket con timeouts separados de conexión (3 s) y lectura (8 s), tope de lectura
  64 KiB, redirecciones hasta 2 (GET). Salida a `massjs/_breadth.jsonl` (o `--breadth-dir`).

## 3. Integración en massjs

- `massjs.py --breadth` (off por defecto): dentro de `_tanda()`, tras `reporta_lote()`,
  llama `breadth.run_db(db, out, workers=8, tc=a.to_con, tr=a.to_read)`.
- `--breadth-dir DIR` para dejar el JSONL donde se quiera.
- Al final imprime `breadth: N checks · M req · K hallazgos`.
- Con `--breadth` ausente el camino es idéntico al de antes (mismas funciones, mismo orden).

## 4. Medición · banco congelado `_t200.txt` (200 dominios, A/B intercalado)

Comando por brazo: `python massjs.py --lote _t200.txt [--breadth --breadth-dir _exp/br_on] --json _exp/ab_<arm>_<n>.json`
(por defecto del script: `--paginas 1 --js 16 --par 16 --batch 300 --overlap 2`).

| brazo | rep 1 | rep 2 | mediana | facts (rep1/rep2) | critical |
|---|---|---|---|---|---|
| off | 46,1 s | 40,8 s | 43,5 s | 42 582 / 41 402 | 33 / 33 |
| on  | 45,0 s | 45,4 s | 45,2 s | 42 602 / 42 619 | 33 / 33 |

- Coste de red del módulo: **97 checks · 93 peticiones · 81 hallazgos** por corrida.
  Sobre 200 dominios = **0,485 checks/dominio y 0,465 req/dominio** (límite del brief: 4).
- Wall: 43,5 → 45,2 s (**+1,7 s, +3,9 %**), dentro del orden de la varianza de red.
- Distribución por familia (2 corridas acumuladas): `sourcemap_public` 160 · `graphql_introspection` 2.
  **81/97 = 83,5 %** de los checks encontraron precondición verdadera (brief: ≥ 60 %).
- **Precisión**: muestra aleatoria de 32 hallazgos únicos (semilla 7) re-verificada con una
  petición nueva y validación estricta (JSON con `mappings` para source map; nueva
  introspección para GraphQL): **32/32 = 100 %** (brief: ≥ 80 % sobre 50; solo había 32
  hallazgos únicos en el banco).
- Los 160 sourcemap traen `sourcesContent` en 158 casos → es código fuente original expuesto,
  no solo el índice.

## 5. Corrida sobre el corpus completo de facts (96 bases, 0 errores)

`python _t_bcorpus.py` → `_exp/breadth_corpus.jsonl`, `_exp/breadth_corpus_tot.json`.

- **3 691 checks · 3 596 peticiones · 1 711 hallazgos** (0,97 req por check, ~0,2 req por dominio escaneado).
- Por familia (checks → hallazgo):

| familia | checks | hallazgos | tasa |
|---|---|---|---|
| `sourcemap` | 2 819 | `sourcemap_public` 1 669 | 59,2 % |
| `graphql` | 764 | `graphql_introspection` 32 | 4,2 % |
| `swagger` | 69 | `openapi_public` 9 | 13,0 % |
| `rtdb` | 38 | `rtdb_open` 1 | 2,6 % |
| `actuator` | 1 | 0 | 0 % |

- 1 669 sourcemaps, de los que **1 297 (77,7 %) traen `sourcesContent`** (código fuente original).
  511 dominios distintos con al menos un hallazgo, 1 276 URLs únicas.
- **El único `rtdb_open`**: `global.bitexen.com` → `https://bitexen-exchange-test.firebaseio.com/.json`
  devuelve `{"config":true}` y `/config.json` = `{"BASE_API_URL":"https://www.bitexen.com/p/v1",
  "BASE_RESEARCH_URL":"https://research.bitexen.com"}` — instancia de **test**, solo config pública.
- 32 introspecciones GraphQL: 26 son el mismo esquema de 491 tipos (bloques Shopify
  `/api/unstable/graphql`, comportamiento de plataforma), 3 de 424, 2 de 48 (`blockexplorer.electroneum.com`),
  1 de 158. Ninguna con dato sensible: es el esquema, no filas.
- 9 OpenAPI públicos: `api.paybox.sh`, `brave.com`, `render.com`, `dynapictures.com`,
  `api.tops.cbre.com.au`, `apidoc.planethoster.com` — documentación pública por diseño (rótulo low).
- Hallazgo colateral: **los sourcemaps no se ven con `--paginas 1`** en la mayoría de sitios:
  la precondición salió de bundles ya bajados en las corridas; a mayor `--js`, más breadth.

## 6. Reproducción

```
cd uanl-recon
python scanner/breadth.py --db <facts.db> --out _exp/b.jsonl --workers 8 -v
python massjs.py --lote _t200.txt --breadth --breadth-dir _exp/br_on --json _exp/ab_on_1.json
```
