# M8a — `flow_conf` heurístico fuente → sink

Fecha: 2026-12-16 · `scanner/flow.py` · `tests/test_flow.py` (22/22)

## Qué hace

Escrutinio posterior al escaneo (no toca el motor ni el presupuesto de red):
recorre los packs de blobs (`<<<SHA:…>>>` + cuerpo + `<<<END>>>`), aplica las
11 reglas `kind: sink` de `rules/packs/04-web.yaml` y asigna a cada
coincidencia un `flow_conf` de 0 a 3 según cuánto se acerca el flujo
fuente (atacante) → sink (DOM).

| conf | significado |
|------|-------------|
| 0 | literal/constante, sink en comentario o cadena, fin de ventana, sin fuente |
| 1 | identificador cuya asignación más cercana es un literal (o sanitizado) |
| 2 | fuente y sink en la misma función/bloque con propagación directa |
| 3 | fuente en otra función/módulo o vía helper (`getParam`, `URLSearchParams`, `decodeURIComponent`…) |

## Diseño (sin AST)

- **Reglas sink**: parser propio del YAML (`- id:` / `  campo: valor`), filtra
  `kind: sink` y prefijo `sink-` (descarta `tabnabbing-target-blank`, que
  declara `kind: sink` pero no es un sink JS). 11 reglas: innerhtml, outerhtml,
  insertadjacenthtml, document-write, eval, function-constructor,
  settimeout-string, location-assign, jquery-html, vhtml,
  dangerouslysetinnerhtml.
- **Lexer de tokens** (`RE_TOKEN`): `//`, `/* */`, `<!-- -->`, cadenas `"`, `'`,
  `` ` ``. `estado_por_pos` hace **un solo recorrido** por blob para todos los
  hits y marca `comment`/`string` (un `innerHTML = location.hash` dentro de un
  JSON-LD o de un literal no cuenta).
- **Ventana** ±4 KB antes del sink (`WIN=4096`). Se tokeniza `RE_ATRIB` para
  asignaciones `ident =` / `ident +=` y se encadena hacia atrás si es `+=`.
- **Fuentes** (`FUENTES`): `location.{search,hash,href,pathname}`,
  `document.{URL,documentURI,referrer,cookie,domain}`, `window.name`,
  `localStorage`/`sessionStorage`, `history.state`, `*.data` de mensajes,
  `URLSearchParams`, `opener`, `BroadcastChannel`, `indexedDB` y helpers.
- **Sanitizadores**: `DOMPurify.sanitize`, `sanitize(`, `escapeHtml(`,
  `encodeURIComponent`, `encodeURI`, `textContent`, `createTextNode`, `Number(`,
  `parseInt(`, `parseFloat(` → conf 1.
- **`sink-location-assign`**: solo cuenta si el texto previo (sin espacios)
  tiene `.href=`, `.assign(` o `.replace(`; si no, era una lectura
  (`location.href.indexOf(…)`).

### Correcciones de precisión encontradas midiendo

1. **`|| window.location.href` no es fuente**: `window.location.href =
   $event.detail.redirectUrl || window.location.href` marcaba conf 2/3; se
   recorta el `|| location.href` final (`_sin_fallback`). 87 → 20 muestras
   conf≥2 antes de la corrección siguiente.
2. **`url=` dentro de una cadena no es una asignación**: `"workspace.do?url=" +
   …` hacía que `_traza("url")` leyera `url=` del literal y enlazara con un
   `location.href` de la línea siguiente. `_enmascara` sustituye el interior de
   cadenas y comentarios por NUL (misma longitud, offsets alineados) solo para
   localizar asignaciones; el RHS se lee del texto original. 20 → 15 muestras.
3. Las copias del mismo handler de WordPress dentro de JSON-LD salen `string`
   (conf 0), que es lo correcto: ahí no se ejecuta.

## Uso

```bash
python scanner/flow.py <pack.bin|DIR> [--db flows.db] [--json out.json] \
       [--muestra 50 --muestra-out muestras.txt] [--solo sink-innerhtml]
```

`--db` escribe la tabla `flows` del brief (`id, domain, sha, url, kind_hint,
sink, sink_off, sink_expr, source, source_kind, sanitizer, flow_conf, snippet,
rule_id, first_seen`).

## Medición real (2026-12-16)

Corpus: `uanl-recon/secrets/packed` (30 packs), **90 728 blobs / 5 443 339 146 B
en 202,7 s** (≈ 26,8 MB/s, un hilo, bytes bajados una vez y ya en caché).

```
python scanner/flow.py <packs> --json _t_flow/corpus3.json \
       --muestra 300 --muestra-out _t_flow/corpus_muestra3.txt
```

| sink | hits | | conf | hits |
|------|-----:|-|------|-----:|
| `sink-jquery-html` | 18 404 | | 0 | 42 138 |
| `sink-location-assign` | 14 119 | | 1 | 4 849 |
| `sink-innerhtml` | 13 638 | | 2 | 14 |
| `sink-document-write` | 683 | | 3 | 1 |
| `sink-function-constructor` | 90 | | **total** | **47 002** |
| `sink-insertadjacenthtml` | 59 | | | |
| `sink-settimeout-string` | 5 | | | |
| `sink-eval` | 4 | | | |

`source_kind`: literal 25 493 · unknown 14 948 · '' (conf 1) 4 849 · string 1 401
· comment 296 · message 13 · location.search 2.

**`sink-innerhtml`: 13 638 hits → conf 0 = 8 807, conf 1 = 4 831, conf ≥ 2 = 0**
(conserva 0 %, baja 100 % si se filtra por conf ≥ 2).

### Revisión manual de las muestras conf≥2

Las **15** muestras conf≥2 del corpus son todas `sink-location-assign`:

- **13** son el mismo handler `wp.receiveEmbedMessage` de WordPress
  (`document.addEventListener("message", …)` → `t.value` → `top.location.href`),
  fuente `message.data`; flujo real (con guardas de protocolo y host en el
  propio código). Son 13 copias del mismo patrón en distintos blobs.
- **1** `location.replace(strLocation)` con `strLocation` armado desde
  `location.search` (conf 2).
- **1** `window.location.assign(contextPath + "/inicio?" + parametros.toString())`
  con `parametros` = `URLSearchParams(location.search)` rastreado en la ventana
  (conf 3).

**Precisión manual: 15/15 (100 %)** sobre las muestras y 3/3 sobre patrones
únicos. El criterio del brief («sobre 50 muestras manuales de innerHTML,
flow_conf ≥ 2 con precisión ≥ 60 %») no se puede aplicar a innerHTML en este
corpus porque **no hay ningún innerHTML con conf ≥ 2**: el resultado honesto
es que el sumidero innerHTML de este corpus es literales y plantillas de bucle
(conf 0/1) y ningún flujo rastreado por la ventana llega a él.

## Limitaciones (por diseño)

- No resuelve parámetros de función, objetos ni `fetch`/AJAX: un flujo que
  entra por parámetro queda en conf 0/1. Es conservador en las dos direcciones.
- El rastreo por nombre de identificador dentro de ±4 KB puede colisionar
  entre funciones; por eso **no se usa para borrar facts**, solo para ordenar
  (`score`/postura).
- La ventana de 4 KB y el tope de 400 B por RHS (`MAX_TOPE_RHS`) son el
  compromiso medido; ampliarlos multiplica el coste sin mejora evidente.
