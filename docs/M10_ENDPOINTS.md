# M10 — sintetizador de endpoints (`scanner/synth.py`)

Fecha: 2026-12-16 · `tests/test_synth.py` (50/50)

## Qué hace

Sin hacer ninguna petición, lee packs (`\n<<<SHA:…>>>` + cuerpo + `\n<<<END>>>\n`),
directorios de packs o directorios con `manifest.tsv` + `blobs/<sha>`, y
reconstruye las llamadas de red que el código declara (lo que el brief llama
*Request Graph*):

| patrón | método |
|--------|--------|
| `fetch(url)` · `fetch(url, {method})` | arg |
| `axios.get/post/put/delete/patch/head/options(url)` | del nombre |
| `axios({url, method})` | `method` o GET |
| `$.ajax({url, method|type})` · `$.get` · `$.post` · `$.getJSON` | `method`/`type` o GET |
| `xhr.open('PUT', url)` | primer literal |
| `new WebSocket(url)` · `new EventSource(url)` | CONNECT / GET |
| `navigator.sendBeacon(url)` | POST |
| ``gql`…` `` / `graphql(…)` | POST + `graphql_op` (query/mutation/subscription) |

La resolución de la URL pasa por un mini-evaluador de expresiones estáticas
(`BlobJS`): literales `'…'`, `"…"`, plantillas `` `…${x}…` ``, concatenación con
`+`, `encodeURIComponent(x)`, `Number(x)`/`parseInt`, constantes `const BASE = …`
plegadas, y `baseURL` de `axios.create({...})` o `axios.defaults.baseURL`.
Cualquier expresión opaca se convierte en placeholder `{n}` (cuenta como
variable dependiente del runtime).

Tabla `endpoints` (mismo esquema que M9, se fusiona con `insert or replace`):

- `id = sha1(domain | method | path_norm)`; `path_norm` normaliza UUID → `{uuid}`,
  hex ≥16 → `{hex}`, dígitos → `{n}`; placeholders `${x}` → `{n}`; los segmentos
  de versión `v\d+(\.\d+)?` se conservan (`/api/v2/users` no se colapsa con v1).
- `path` es siempre la ruta: de una URL absoluta se quita esquema, host y query
  (`https://api.site.com:8443/v1/users/42?x=1` → `/v1/users/42`).
- `params_json`: `[{"n","in","type","src"}]` con `in = path | query | body`,
  tipos inferidos (int/uuid/hex/str) y `src` (`const` u otros).
- `confidence`: `0.95` literal · `0.8` un placeholder · `0.5` ≥2 placeholders o
  URL sin resolver; se topa a `0.5` si no es `reconstructible`.
- `reconstructible = 1` solo si hay host (URL absoluta o dominio del manifiesto)
  y una ruta resuelta; `host`, `base_url`, `auth_hint` (`Bearer`,
  `Authorization`, `cookies`, `unknown`), `source_sha`, `source_url`,
  `source_kind` (`js_fetch`, `js_axios`, `js_xhr`, `js_jq`, `js_ws`, `js_beacon`,
  `js_gql`), `first_seen`, `last_seen`.

Disparadores baratos en bytes (C-level) antes de gastar regexes: `fetch(`,
`axios`, `XMLHttpRequest`, `.open(`, `WebSocket`, `EventSource`, `sendBeacon`,
`$.ajax`, `$.post`, `$.get`, `jQuery.ajax`, `` gql` ``, `graphql`.

## Uso

```bash
python scanner/synth.py PACK_O_DIR [--manifiesto man.tsv|manifest.jsonl] \
       [--db out.db] [--json out.json] [--limite N]
```

`--manifiesto` acepta tsv (`sha<TAB>size<TAB>url`), jsonl `{sha,url}` o dict; si
el directorio trae su propio `manifest.tsv`/`manifest.jsonl` se carga solo.

## Medición real (2026-12-16)

| corpus | blobs | bytes | seg | disparadores | calls | endpoints | recon |
|--------|------:|------:|----:|----:|----:|----:|----:|
| `cc/data` + `cc/data_wb` (17 dom) | 2 214 | 98,8 MB | 3,5 s | 101 | 76 | 2 | 100 % |
| `_packs_bak/tvc-mx` (sin URL en manifest) | 759 | 29,7 MB | 3,9 s | 125 | 190 | 132 | 4,7 % |

- `cc/data`: los 76 `fetch`/`$.ajax` son los del widget del clima
  (`https://api.openweathermap.org/data/2.5/weather`, conf 0.95) repetidos en
  muchas páginas de juarez.gob.mx → 2 endpoints únicos (con y sin `www`).
  `path_norm` `/data/{n}.{n}/weather` no puede evitar que `2.5` sea `{n}.{n}`.
- `tvc-mx`: 132 endpoints (`js_axios` 128, `js_fetch` 3, `js_xhr` 1), 129 con
  conf 0.5 por usar `{url}` (chatwoot minificado: `axios.defaults.baseURL` se
  asigna al vuelo y no es plegable estáticamente), 3 reconstructibles con host
  (`POST chatwoot.tvc.mx/auth/check-identity`, `HEAD formbricks.tvc.mx/api/packages/app`,
  `http://localhost:1442/check-if-local-dev-server`). El manifest de ese backup
  no trae URL, así que el 4,7 % de `reconstructible` es un límite de los datos,
  no del extractor.
- Coste: ~28 MB/s sobre blobs no densos y ~7,7 MB/s con JS de chatwoot, un hilo.

## Pruebas

`tests/test_synth.py` — 50 comprobaciones: fetch literal, plantilla `${id}`,
query mixta, `const BASE` plegada, plantilla con constante absoluta, method
POST + Bearer, DELETE, `axios.get` dígitos→`{n}`, `axios.post`,
`axios({url, method})`, `axios.create({baseURL})`, `$.ajax({type:'POST'})`,
`$.post`, `xhr.open('PUT')`, WebSocket, EventSource, `sendBeacon`, gql op,
identificador sin const (recon 0, conf 0.5), uuid literal, `Number(uid)` → int,
sin disparadores → 0 endpoints, ternario opaco no revienta, sin dominio → recon
0, mismo id entre dos blobs, integración `corre()` con pack+manifest+sqlite,
URL absoluta con puerto (`path` limpio, `host`/`base_url` con puerto).

## Bugs encontrados y corregidos

1. **`path` con esquema/host y puerto normalizado**: `_normaliza` corría sobre
   la URL completa, así que `https://formbricks.tvc.mx/api/packages/app` se
   guardaba entero como `path` con `path_norm = "/https:/formbricks.tvc.mx/…"` y
   `http://localhost:1442/…` se convertía en `/http:/localhost:{n}/…`.
   Corregido con `_camino_de(url_tpl)` (corta `?`/`#`, usa `urlsplit` si la URL
   es absoluta o `//`) y `_normaliza(camino)` ya solo sobre la ruta.
2. **`RE_METHOD_OPT` no reconocía `type: 'POST'`** de jQuery → extendido a
   `(?:method|type)`.
3. **Doble asignación de `e`** en los bloques de `axios({...})` y `$.ajax({...})`
   (el segundo `e =` sobrescribía la posición): eliminada.
4. **`${API}` con constante**: `const API = 'https://api.site.com'` se trataba
   como placeholder y la URL absoluta quedaba como `{n}/v1/ping`; ahora
   `BlobJS.composicion` pliega el identificador si está en constantes.
5. **`_base_y_host` no aceptaba `wss://`**.

## Limitaciones (por diseño)

- Evaluador estático, no ejecuta JS: `baseURL` asignado en runtime
  (`axios.defaults.baseURL = this.baseURL`), URLs construidas en funciones o
  pasadas como parámetro quedan en `{n}` con conf 0.5.
- Sin HAR ni DOM renderizado: no hay verdad de campo para medir *recall* en
  este corpus (los twins no conservan capturas XHR).
- `path_norm` puede fusionar rutas distintas que solo difieran en un número
  (`/v1/data/2.5/...` → `/data/{n}.{n}/...` es el mismo endpoint igualmente).
- Topes por expresión de 4 000 caracteres para no perder tiempo en minificados
  gigantes; un bundle mayor se procesa entero pero cada cadena se trunca.

## Integración en massjs (`--synth`)

`--synth` ejecuta `synth.corre([pack], man=…, db=ANDB)` en el mismo punto que
`--surface` (tras escanear cada tanda) y vuelca los endpoints JS/HTML a la
tabla `endpoints` de `--analisis-db` (defecto `WORK/_endpoints.db`). Se puede
usar sólo o junto a `--surface` (misma sqlite, ids compartidos). Al final
imprime `analisis: … · K llamadas js · Xs`.
