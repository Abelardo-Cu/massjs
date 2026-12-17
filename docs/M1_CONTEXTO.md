# M1 · Clasificador de contexto sobre `ctx` (Ola 0)

**Estado:** implementado y medido (heurístico, sin tocar Rust).
**Fichero:** `scanner/context.py` · **pruebas:** `tests/test_context.py` (8/8).

## Qué hace

Etiqueta cada `fact` con el contexto sintáctico aproximado de su match:
`string_literal`, `comment`, `identifier`, `config`, `test_mock`, `unknown`.

`uatools` guarda `ctx` = 90 B antes + valor + 30 B después. Como no hay bytes del blob
(el pack se borra), el clasificador es un **mini-lexer de estado sobre la ventana**:

- El estado se reinicia en el último `\n` anterior al valor (los literales JS no suelen
  cruzar líneas) y se ancla en la comilla adyacente al valor.
- Estados: `code`, `line` (`//`, ignorando `//` de URLs `https://`), `block` (`/* … */`),
  `htmlc` (`<!-- … -->`), `str` (comilla `'`, `"` o `` ` `` con escapes).
- `identifier` si el valor (empieza o termina en `[A-Za-z0-9_$]`) toca un carácter de
  identificador por su pre o su sufijo → es un trozo de un token más largo.
- `config` si dentro de `str`/`code` y el contexto lleva marcador de configuración
  (`__NEXT_DATA__`, `__NUXT__`, `__ENV__`, `import.meta.env`, `process.env`,
  `application/json`, `application/ld+json`, `__INITIAL_STATE__`, `window.config`,
  `__APOLLO_STATE__`).
- `test_mock` si la URL del blob (tabla `blobs`) casa
  `(^|/)(tests?|specs?|__tests__|__mocks__|mocks?|fixtures?|stories)(/|$)` o
  `.(test|spec).ext`.
- `unknown` si no se pudo determinar.

## Aceptación (brief §5.1)

`−40 % facts con critical_recall ≥ 0,9`. Se mide la **política de supresión**: un fact se
descarta del ranking si su etiqueta no está en `KEEP = {string_literal, config}`.

### Banco congelado (200 dominios, `bench/urls_200.txt`) — `massjs/_facts/batch00000.db`

40 700 facts · 170 dominios · 666 blobs con facts · 31 facts críticos (2 claves Google).

| etiqueta | facts | % | críticos |
|---|---:|---:|---:|
| string_literal | 12 081 | 29,7 % | 31 |
| config | 219 | 0,5 % | 0 |
| comment | 1 705 | 4,2 % | 0 |
| identifier | 11 534 | 28,3 % | 0 |
| unknown | 15 161 | 37,3 % | 0 |
| **drop con KEEP** | **28 400** | **69,78 %** | **recall 1,000** |

Cumple: drop ≥ 40 % y recall ≥ 0,9.

### Segunda base de control (`_facts_bb18/batch00600.db`, 772 127 facts)

| etiqueta | facts | críticos |
|---|---:|---:|
| string_literal | 118 233 | 210 |
| config | 953 | 0 |
| comment | 4 032 | 1 |
| identifier | 326 302 | 0 |
| test_mock | 88 | 0 |
| unknown | 322 519 | 7 |
| **drop con KEEP** | **84,56 %** | **recall 0,9633** (210/218) |

Los 8 críticos perdidos en bb18 son 2 valores: `A3TQHL4SWRW048HWZYYO` (id de imagen de
Squarespace en CDN, 2 facts), `/media/…ashx?` (ruta), `AIzaSyB5TFXhaE7gN94etnCpGoDObz2zQbigNC4`
(clave de Maps dentro de un `<!-- … -->`) y `AKIAS6FNSMY2XLZULJPI` (credencial temporal de
una URL prefirmada S3, 4 facts). 7 de 8 son falsos positivos de regla; 1 es una clave real
comentada (el brief §5.3 dice que comentario ⇒ capability none).

### Variantes de política (para comparar)

| política | banco: drop / recall | bb18: drop / recall |
|---|---|---|
| A: comment + test_mock | 4,19 % / 1,000 | 0,53 % / 0,995 |
| B: A + identifier | 32,53 % / 1,000 | 42,79 % / 0,995 |
| **C (KEEP): B + unknown** | **69,78 % / 1,000** | **84,56 % / 0,963** |

A coincide con §5.3 del brief (comentario/test_mock ⇒ capability none) pero se queda en
4 % de caída. B no llega al 40 % en el banco. **C es la que pasa la puerta.**

## Dónde caen los `unknown` (banco)

`p2-mx-phone` 9 153 (coordenadas SVG `10.5556 17.2`), `csp-absent-inline` 1 153,
`sri-missing` 973, `exp-c013` 925, `sink-jquery-html` 548, `tabnabbing-target-blank` 453,
`sink-innerhtml` 344, `u-dom-sink-innerhtml` 199, `exp-b001` 195, `p2-csp-missing` 169.
Son todo ruido estructural o números dentro de atributos HTML (sin comilla en la ventana
de 90 B); `unknown` funciona como «no es un literal de código».

## Uso

```bash
python scanner/context.py <facts.db> [<facts.db> ...] [--detalle] [--json salida.json]
python scanner/context.py <facts.db> --write   # añade facts.context y lo rellena (idempotente)
```

Coste medido: 40 700 facts ≈ 1,7 s; 772 127 facts ≈ 24 s (Python, offline).

## Límites conocidos

- Ventana de 90 B: un literal que empiece antes de la ventana se ve como `unknown` (p. ej.
  los atributos `d="…"` de SVG). Un lexer real sobre el blob (Ola 1, Rust ≥50 MB/s/núcleo)
  elimina esa ceguera.
- `//` dentro de una cadena o de una URL protocolo-relativa se filtra por el `:` anterior y
  por el estado `str`, pero puede haber falsos `comment` si el texto tiene `//` suelto.
- `config` depende de marcadores textuales; un `{apiKey: "…"}` normal se queda en
  `string_literal` (no es un error: solo se pierde el +1 de capability de §5.3).
- `unknown` se suprime en la política C; al no venir de un literal de código es donde se
  concentra el ruido, pero también se pierden claves en contextos raros (1 en bb18).

## Integración en massjs (`--ctx`)

Bandera `--ctx` (apagada por defecto): tras cada `escanea()` se ejecuta
`context.etiqueta_db(db, escribir=True)` sobre la base de la tanda y
`reporta()`/`reporta_lote()` cuentan solo los facts cuya etiqueta sobrevive a
la política de supresión (`KEEP = string_literal, config`). La columna
`facts.context` queda escrita en la base (idempotente), de modo que cualquier
análisis posterior puede re-filtrar por etiqueta sin recalcular.

Medición sobre la base almacenada de `_val/_m14int` (2 dominios, 207 facts):

| | facts | critical | high | medium | low | info |
|---|---|---|---|---|---|---|
| sin `--ctx` | 207 | 8 | 8 | 77 | 108 | 6 |
| con `--ctx` | 89 | 8 | 7 | 44 | 25 | 5 |

−57,0 % de facts con `critical_recall = 1,000` en esa base (en los bancos
congelados de arriba: −69,78 % y −84,56 %). Coste: `etiqueta_db` offline,
≈1,7 s por 40 700 facts. Con la bandera apagada no se ejecuta nada nuevo.
