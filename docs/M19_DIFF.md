# M19 · Motor de diff entre pasadas (`scanner/estado.py` + `massjs.py`)

Objetivo de la compuerta Ola 2: **la segunda pasada sobre los mismos dominios
con menos del 5 % de cambios debe reducir ≥80 % las peticiones con 0 pérdida
de deltas**. Se apaga por defecto (`--diff` lo enciende, `--estado PATH`
elige la base SQLite; por defecto `massjs/_estado.db`).

## Estado (`scanner/estado.py`)

SQLite con conexión por hilo (`threading.local`) y WAL:

- `domain_state(domain, manifest_hash, ruleset_version, analysis_version,
  last_scan, last_change, home_etag, home_lm, home_sig, base_url, home_sha)`.
  `home_sha` se añade con `ALTER TABLE` si falta (migración in situ).
- `domain_blob(domain, sha, url, first_seen, last_seen)`: shas de la última
  pasada; `PRIMARY KEY(domain, sha)`.
- `domain_link(domain, url, first_seen, last_seen)`: enlaces de la portada y
  secciones vistas; sirve para descubrir solo secciones nuevas.

`manifest_hash = sha256(sorted(shas de blobs first-party) + base_url)`. Los
first-party son páginas HTML y JS servidos por el dominio (o subdominio); los
inline y los terceros no entran. `shas` guarda **todos** los blobs de la
pasada (también inline y terceros) para calcular el delta.

API: `carga(domain)`, `shas(domain)`, `guarda(domain, manifest_hash,
ruleset_version, analysis_version, base_url, shas, home_etag=, home_lm=,
home_sig=, home_sha=, ts=) -> bool cambio`, `toca(domain, ...)`,
`links(domain)`, `guarda_links(domain, urls)`. `guarda` usa `UPSERT` y
`coalesce` para no borrar validadores con `NULL`.

## Decisión por dominio (`_diff_preparar`)

Solo aplica si hay estado comparable (`ruleset_version` de `version_reglas()`
y `analysis_version` de `ANALISIS` coinciden).

1. GET condicional a `base_url` con `If-None-Match` / `If-Modified-Since`.
2. **304** → `sin_cambios` (0 peticiones más, 0 escaneo).
3. **200** → se calculan `_firma_home(body)` (sha256 de los `<script src>`
   ordenados), `home_sha` (sha256 del cuerpo) y se compara con `home_sig` /
   `home_sha` guardados:
   - `mismo_sha` y sin ETag nuevo → `sin_cambios` (servidor que ignora el
     condicional).
   - `cambio_por_etag` y `mismo_sha` → pasada completa (pudo cambiar solo JS).
   - `mismo_sig` (mismos script src, bytes distintos: nonce, contador,
     carrusel) → **`solo_home`**: se escanea solo la portada nueva y las
     secciones cuyo enlace sea nuevo; **sin bajar JS**.
   - en otro caso → pasada completa reutilizando el cuerpo ya bajado.
4. `force` (`analisis reglas`) distinto → no comparable, pasada completa.

La firma de portada usa solo los src porque, medido en 57 pares de portadas
consecutivas: `srcs` fue estable 57/57; la longitud del cuerpo cambió en 13 de
57 y los hrefs rotan en carruseles/listados de noticias. Los hrefs se siguen
aparte en `domain_link`.

## Delta

Tras la pasada se calcula `estado_meta` (`_meta_estado`). Si `comparable`:

- `manifest_hash` igual → `toca()` y `sin_cambios`.
- si no, `piezas = [p for p in piezas if sha256(b) not in ESTADO.shas(dominio)]`.
  Solo se escanea el delta; los facts del delta son la salida de la pasada.
  Si el delta queda vacío → `sin_cambios`.
- al terminar se guarda el estado nuevo (`_guarda_estado`).

`solo_home` descarta los elegidos JS (`elegidos = []`) y añade a `htmls` solo
las secciones cuyo enlace no está en `domain_link`.

## Integración

- Bandera `--diff`, `--estado PATH` (por defecto `massjs/_estado.db`). No hay
  variable de entorno equivalente: el modo se enciende solo con `--diff`.
- `procesa()` (sin `--batch`) y `procesa_fetch()` + `_tanda()` (con `--batch`)
  aplican la misma lógica.
- `_corre_csv.py` (barrido por partes) todavía no añade `--diff`: para usarlo
  en barrido hay que pasárselo al comando `massjs.py`.

## Medición (banco `bench/urls_200.txt`, 2026-12-16)

Comando:

```bash
python massjs.py --lote bench/urls_200.txt --paginas 10 --js 8 --par 48 \
  --batch 300 --overlap 2 --diff --estado bench/_m19_estado.db \
  --json bench/_m19_v4_p1.json
# (segunda pasada con el mismo estado y --json bench/_m19_v4_p2.json)
```

| pasada | peticiones | filas | sin_cambios | ok | error | html | js bajados | facts | crit | high |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 663 | 198 | 0 | 196 | 2 | 778 | 322 | 172 124 | 97 | 1 260 |
| 2 | **246** | 196 | 121 | 71 | 4 | 83 | 8 | 12 333 | 0 | 24 |

**Reducción: 1 663 → 246 peticiones = −85,2 %** (6,76×), por encima del
≥80 % de la compuerta. La pasada 2 deja 121 dominios sin cambios con una
sola petición cada uno (el GET condicional) y solo escanea el delta de 71
dominios (83 HTML y 8 JS cambiados). Del listado de 200, el prevuelo descartó
2 en la pasada 1 (`ace-engineering.com.mx`, `acerosfrontera.com.mx`); la
pasada 2 descartó otros 2 por DNS/TCP transitorio (`abril.com.mx`,
`ace.com.mx`) y 4 dominios dieron error en la pasada 2 frente a 2 en la 1.

Trayectoria: v1 1 520 → 484 (−68,2 %, objetivo aún lejos); v2 1 494 → 482;
v3 1 505 → 619 (regresión corregida: la URL final tras redirección debe
fijar `base_url` y alimentar `domain_link`, si no cada pasada veía secciones
"nuevas" por cambiar el host `www.`/sin `www.`); v4 1 663 → 246.

## Pruebas

`python tests/test_estado.py` (18/18): alta, UPSERT, shas, links,
migración de `home_sha`.

`python tests/test_diff.py` (36/36): servidor falso en proceso con
`_pide` suplantado. Casos: primera pasada, 304, 200 que ignora el
condicional, cambio real de portada (delta de 2 blobs), solo JS cambia
(delta de 1 blob), reglas/analisis distintos, manifiesto, firma de portada,
solo_home (1 petición), solo_home con sección nueva (2 peticiones, sin JS).

## Límites conocidos

- Si un dominio no da 304 ni 200 con cuerpo, se trata como no comparable y se
  hace pasada completa (más seguro).
- El delta se calcula por sha de blob: un JS que cambia de contenido entra
  completo; un blob sin cambios no se re-escanea.
- El estado crece con `domain_blob` (filas = dominios × blobs), no con historia:
  `guarda()` reemplaza los shas del dominio.
