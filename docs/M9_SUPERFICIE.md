# M9 — extractor de superficie HTML (`scanner/surface.py`)

Fecha: 2026-12-16 · `tests/test_surface.py` (44/44)

## Qué hace

Lee packs (`\n<<<SHA:…>>>` + cuerpo + `\n<<<END>>>\n`), directorios de packs o
directorios con `manifest.tsv` + `blobs/<sha>` (se auto-detecta el manifiesto
de cada subproyecto) y **sin hacer ni una petición** extrae la superficie de
interacción de cada documento HTML:

| tabla | contenido |
|-------|-----------|
| `forms` | `<form>` con `action`, `host`, `path_norm`, método, `enctype`, `params_json`, `has_csrf`, `has_password`, `confidence`, `reconstructible` |
| `endpoints` | el `action` como solicitud ejecutable; se fusionan por `id = sha1(domain\|method\|path_norm)` y se unen los parámetros de todas las páginas que apuntan al mismo endpoint |
| `html_params` | pares `nombre=valor` reales de `<a href="…?…">` |
| `flows` | atributos `on*=` con sink DOM y fuente (mismo esquema que M8a; `kind_hint='html'`) |
| `posture` | contadores por dominio: formularios, CSRF, passwords, scripts externos y sin SRI, iframes cross-origin, frames, handlers |

El enmascarado (`enmascara`) sustituye por espacios los comentarios `<!-- -->` y
los cuerpos de `<script>`: un `<form>` dentro de un comentario o de un literal JS
no cuenta, pero las etiquetas `<script src>` siguen visibles para la postura.

## Diseño de los campos

- **Tipos de input**: `hidden · str · email · password · int · tel · url · date ·
  datetime · bool · enum · file · submit · button`, con `in: query` para GET y
  `in: body` para POST; `hidden:1`, `req:1` (required), `ac` (autocomplete),
  `max` (maxlength). Tope `MAX_PARAMS=200`.
- **CSRF**: `es_csrf()` reconoce `_token`, `__RequestVerificationToken`,
  `authenticity_token`, `csrfmiddlewaretoken`, `_csrf`, `_xsrf`, más cualquier
  nombre que contenga `csrf` o `xsrf`; también `<meta name="csrf…">`
  (`feats.csrf_meta`).
- **Normalización de ruta** (`normaliza_path`): segmento UUID → `{uuid}`,
  hex ≥16 → `{hex}`, dígitos → `{n}`.
- **Confianza de la acción** (`confidence` / `reconstructible`):
  - `0.95` literal (action del propio dominio) · `0.9` sin `action` (self) o
    cross-domain · `0.5` con plantilla `{{ }}`, `${ }`, `<% %>` o `<?` y
    `reconstructible=0`.
  - `action="javascript:…"` o `#` se descartan y cuentan `forms_descartados`.
- **Flujos inline**: `onclick="el.innerHTML = location.hash"` → `flows` con
  `flow_conf = 2` (fuente reconocida por `F._fuente`, sin sanitizador);
  `this.innerHTML='hola'` → `flow_conf = 0`. Reutiliza `scanner/flow.py`
  (`_fuente`, `_sanitizador`, `abre_db`) para no duplicar el léxico.
- **Fusiones**: los `<form>` repetidos en muchas páginas del mismo sitio se
  insertan con `id = sha1(domain|method|pn|nombres-de-params)` y `insert or
  replace`, de modo que la tabla guarda formas distintas y no apariciones; los
  parámetros de endpoints se unen con `_merge_params`.

## Uso

```bash
python scanner/surface.py PACK_O_DIR [--manifiesto man.tsv|manifest.jsonl] \
       [--db out.db] [--json out.json] [--limite N]
```

`--manifiesto` acepta tsv (`sha<TAB>size<TAB>url`), jsonl `{sha,url}` o dict;
si el directorio trae su propio `manifest.tsv` se carga automáticamente. El
manifiesto de `uanl-recon/secrets/packed` solo trae `sha/pack/size` (sin URL),
por eso sobre ese corpus los dominios salen vacíos y los endpoints se funden
en 310 — es un límite de los datos, no del extractor.

## Medición real (2026-12-16)

Corpus A: `uanl-recon/secrets/packed` (30 packs, **90 728 blobs / 5 443 339 146 B**),
sin URLs:

```
blobs 90 728 · seg 284,7 s (≈ 19,1 MB/s, un hilo) · html 90 693
forms 94 825 · endpoints 310 (sin dominio, todos fusionados)
html_params 506 912 · handlers 61 111 · handler_sinks 16 015
```

Corpus B: `uanl-recon/cc/data` + `cc/data_wb` (17 dominios, manifests con URL):

```
blobs 2 214 · 98,8 MB · 3,83 s · html 2 142 · domains_html 17
forms 657 (255 con params · 1 password · 135 POST sin CSRF)
endpoints 215 · con params 21 · dominios con endpoint+params 9/17 = 52,9 %
html_params 1 277 · handlers 3 071 · links 21 825 (1 668 con query)
feats: scripts 15 975 (ext 10 106, sin SRI 10 103) · iframes 221 (cross 212)
postura por dominio: forms, csrf_meta, scripts_ext_nosri, ...
```

Coste: **~25,8 MB/s** sobre HTML real con URL; el corpus de 5,4 GB tarda 4,7 min
en un hilo. Es una pasada offline sobre el pack ya descargado: no añade red.

## Pruebas

`tests/test_surface.py` — 44 comprobaciones: GET con CSRF hidden, POST
multipart con password/file, form self (sin action), `javascript:` descartado,
form en comentario y en `<script>` (enmascarado), `<a href>` con query,
handler inline conf 2 y conf 0, meta CSRF, SRI, iframe cross-origin,
`normaliza_path`, `es_csrf`, manifiesto + `corre()` sobre directorio temporal
con sqlite, plantilla conf 0.5, form cross-domain, query del action fusionada,
form sin params.

## Bugs encontrados y corregidos en la primera corrida

1. `fid` concatenaba `str` con `bytes` (`TypeError`): el `.encode()` caía del
   lado equivocado de la suma.
2. `F.abre_db(path)` devolvía una segunda conexión que nadie cerraba; en
   Windows bloqueaba el borrado del sqlite temporal (`WinError 32`). Se cierra
   explícitamente (`F.abre_db(path).close()`).
3. `href` con `?` solo dentro del fragmento (`"/x#?a=b"`) reventaba en
   `split("?",1)[1]`; se comprueba ya sin el `#` y solo entonces cuenta
   `links_query`.

## Limitaciones (por diseño)

- No es un parser DOM (ni `html.parser` ni `lxml`): regex con topes de 4 000 B
  por etiqueta, suficiente para formularios y atributos reales y ~4× más rápido
  que un parser; no sirve para HTML mal formado anidado profundo.
- No ejecuta JS: los formularios creados en runtime no existen aquí (los cubre
  el render o M10).
- `path_norm` puede fusionar endpoints distintos que solo difieran en un número
  (p. ej. `/p/1` y `/p/2`); el `id` del endpoint usa la ruta normalizada, que es
  lo deseado para agrupar, y `params_json` conserva la información de entrada.

## Integración en massjs (`--surface`)

Con `--surface` (y/o `--synth`) massjs ejecuta `surface.corre([pack], man=…,
db=ANDB)` sobre el pack de cada tanda justo después de escanearlo (0 peticiones
de red, sólo CPU) y acumula los resultados en la sqlite común
`--analisis-db` (defecto `WORK/_endpoints.db`): tablas `forms`, `endpoints`,
`html_params`, `posture`, `flows`. El manifiesto es el `sha_de` de massjs
(`sha -> [dominio\turl]`); se toma la primera URL atribuida a cada blob.

- `--surface` → M9; `--synth` → M10 sobre el mismo pack y la misma sqlite.
- Al final imprime `analisis: N forms · M endpoints · K llamadas js · Xs`.
- Coste: ~4 s por 100 MB de pack (25,8 MB/s medido en M9).
- Prueba offline con pack sintético: 1 form, 2 endpoints, 1 llamada JS.
