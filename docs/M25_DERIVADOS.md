# M25 · derivados: recursos cloud deducidos de los facts

## Qué hace

massjs ya guarda en los facts los nombres de recursos cloud que aparecen en el
HTML/JS de cada dominio (buckets S3 y GCS, Firebase Storage, project id de
Firebase). Este módulo los convierte en **una comprobación de sólo lectura por
recurso**: pide el listado público con `max-keys`/`maxResults` = 5 y, si el
servicio responde 200 con elementos, registra el hallazgo con la evidencia de
los primeros nombres.

Catálogo **cerrado**: nada de fuerza bruta de nombres. Sólo se prueba lo que ya
estaba escrito en el sitio escaneado.

## Reglas de precondición → petición

| Regla del fact | `kind` | Petición (una por valor único) |
|---|---|---|
| `s3-bucket-url`, `u-s3-bucket-host` | `s3` | `GET https://<bucket>.s3.amazonaws.com/?max-keys=5` |
| `gcs-bucket-url`, `u-gcs-bucket-host` | `gcs` | `GET https://storage.googleapis.com/<bucket>?max-keys=5` |
| `firebase-storage-bucket`, `x-firebase-storage-list` | `fb` | `GET https://firebasestorage.googleapis.com/v0/b/<bucket>/o?maxResults=5` |
| `firebase-project-id`, `x-firebase-config-js` | `rtdb` | `GET https://<pid>-default-rtdb.firebaseio.com/.json?shallow=true` y `GET https://<pid>.firebaseio.com/.json?shallow=true` |

Normalización: se quita el prefijo `2F` de los valores URL-encoded y se
resuelve una URL a su primer segmento. `project_id` descarta UUIDs y toma el
subdominio de `<pid>.firebaseapp.com`. Se deduplica por `(kind, destino)`
**entre dominios** dentro de cada base: un recurso compartido por varios
dominios se pide una sola vez.

## Interpretación de respuestas (sólo lo positivo es hallazgo)

| Sonda | Condición de hallazgo | Evidencia |
|---|---|---|
| S3 / GCS | `200` + `<ListBucketResult` + algún `<Key>` | `N[+] keys: k1, k2, k3` con `<IsTruncated>` |
| Firebase Storage | `200` + JSON con `items` o `prefixes` | `N items: nombre…` |
| RTDB | `200` + cuerpo `{…}`/`[…]` sin `"error"` | `open-dict {"stores":true}` |

Un 403/404/412, HTML de error o lista vacía no se registran como hallazgo, pero
los `reqs` de cada trabajo están disponibles en `run_db` para métricas. La
sonda se detiene en `max-keys=5`/`maxResults=5`: no se enumeran objetos ni se
descargan ficheros. No se escribe nada en ningún servicio.

## Uso

```powershell
# sobre las bases de una corrida de massjs
python scanner/derivados.py --dir _val\_e2e\facts --out _val\_e2e\derivados.jsonl -v

# dentro de massjs (justo después del escaneo de cada tanda)
python massjs.py --lote dominios.txt --paginas 3 --js 8 --derivados --derivados-dir out
```

`run_db(db, out, workers, tc, tr)` devuelve
`{checks, requests, findings, by_kind, by_hit, seg, dominios}` y agregado al
resumen de massjs se imprime como línea `derivados:`.

El JSONL tiene la misma forma que el de breadth:
`{ts, dominio, kind, pre, url, status, bytes, evidencia, reqs, src}` donde
`kind` es `bucket_s3 | bucket_gcs | bucket_firebase | rtdb_open` y `src` es el
valor original del fact.

## Medición (16 dic 2026)

Corpus de prueba `_val\_e2e\facts` (24 archivos de facts del barrido de 3 000
dominios; 686 771 facts):

| | |
|---|---|
| dominios evaluados | 2 146 (los que tienen facts con precondición) |
| trabajos / peticiones | **47 / 47** (1 petición por bucket; 2 por project id de RTDB) |
| hallazgos | **9** (tasa de acierto **19,1 %**) |
| por familia | s3 27→4 · gcs 7→3 · fb 3→1 · rtdb 10→1 |
| tiempo | ~0,5–1,9 s por base (telemetría en 0,8–8 s total, en paralelo) |

Hallazgos (todos verificados manualmente):

- **S3** (`bucket_s3`): `artbrokerage` (fonts/Inter-Bold.woff…),
  `eventos-npro` (amib-23/…), `o7-assets` (2025/COData.csv…),
  `snake-images` (Agenda_Town_Hall_2023.pdf…) — 4 de 27 buckets.
- **GCS** (`bucket_gcs`): `gmw` (dataismo/…/slide/…), `aserta_cdn_public_wp`
  (aserta-timeline/…), `perflay-storage-test` (payment_receipt/…) — 3 de 7.
- **Firebase Storage** (`bucket_firebase`): `prueba-9fa4f.appspot.com`
  (`MaterialPrueba/NewMaterial/…`) — 1 de 3.
- **RTDB** (`rtdb_open`): `perflay-mobile-default-rtdb` (`{"stores":true}`)
  — 1 de 10.

`snake-images` no estaba en la sonda manual previa (se pasó por alto) y sale
al deduplicar por prefijo de host: el barrido de prueba demuestra que además
de los 8 recursos ya conocidos se añadió uno nuevo.

Coste: 47 peticiones frente a las ~1 500 de la corrida de 3 000 dominios
(≈3 %) y **9 hallazgos nuevos** en recursos de almacenamiento con listado
público. No usa concurrencia extra: corre después del escaneo de la tanda,
en el mismo hilo del runner.

## Pruebas

`tests/test_derivados.py` (28 checks, sin red): derivación (`bucket`,
`project_id`, `deriva`), sondas con `D._get` simulado (200/403/vacío/error),
`plan_db` sobre sqlite temporal (5 trabajos esperados: 1 s3 + 1 gcs + 1 fb + 2
rtdb; UUID descartado; duplicado deduplicado), `run_db` con `SONDA` simulada y
verificación del JSONL. Correr:

```powershell
python tests/test_derivados.py
```
