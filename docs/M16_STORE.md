# M16 · blob store content-addressed (Ola 0)

`pack_stream()` borra el pack al terminar la tanda (hoy se pierde todo el
contenido). Con `--store DIR` cada blob nuevo se guarda comprimido de forma
permanente, de modo que una regla nueva se re-aplica **sin red**.

## Diseño

* `scanner/store.py`: clase `Store`, sin dependencias fuera de la stdlib.
* Ficheros: `<DIR>/blobs/<sha[:2]>/<sha>.z` (zlib nivel 6; no hay `zstandard`
  instalado). Si el sha ya existe no se reescribe.
* Índice `<DIR>/index.db` (SQLite):
  * `blobs_v2(sha PK, size, zsize, kind, first_seen, last_seen)`
  * `blob_origin(sha, domain, url, first_seen, last_seen)` — `upsert` por
    `last_seen`, con `origin_dom` para consultas por dominio.
* `kind` se deduce de la etiqueta: `inline`, `js`, `map` o `html`.
* Tope blando `--store-max GB` (defecto 50): al superarlo se omite la escritura
  de blobs nuevos (`omitidos` en `stats`). La eviction por `last_seen`/LRU
  queda pendiente.
* Integración: `massjs.py --store DIR [--store-max GB]` crea el `Store` en
  `main()`, y `pack_stream()` llama `STORE.guarda(sha_de, cuerpos)` al fin.
  `_corre_csv.py` lo acepta por variable de entorno `STORE` (y `STORE_MAX`).
* CLI de sólo lectura: `python -m scanner.store stats DIR`,
  `... get DIR SHA`, `... export DIR pack.bin` (reconstruye un pack).
* Prueba: `tests/test_store.py`.

## Medición (6 dominios de `_t200.txt`, `--batch 6 --paginas 1 --js 4`)

| | valor |
|---|---|
| blobs guardados | 18 |
| bytes crudos / comprimidos | 625 535 / 171 577 B |
| ratio | **3,65×** |
| orígenes (sha, dominio, url) | 21 |
| costo de comprimir (zlib 6) | 20,8 MB/s (zlib 1: 36,9 MB/s, ratio 3,2) |
| tiempo total con store vs sin | 5,3 s vs 5,9 s (un solo par, dentro del ruido de red) |

Aceptación (`brief §8.1`): se exportó el pack del store y se re-escaneó offline
con `uatools scan` contra el mismo ruleset → **472 de 472 facts idénticos**
(y `diff = 0`), sin red.

## Pendiente

* Eviction LRU/`last_seen` con tope real (`--store-max`) sin borrar blobs con
  findings abiertos.
* Sustituir zlib por zstd si se instala (`pip install zstandard`) y medir.
* Cabeceras de respuesta por dominio (resto de Fase 0, punto 5).
