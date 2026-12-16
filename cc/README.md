# ccscan — escaneo de vulnerabilidades sobre Common Crawl

Herramienta mínima para sacar facts de un dominio **sin tocar el dominio**: se baja el
HTML ya archivado de Common Crawl por *byte ranges* y se pasa el motor de reglas de
`uatools`.

## Por qué esta base y no otras

| Fuente | Ancho | Velocidad | Trae subrecursos (`.js`) | Sirve para |
|---|---|---|---|---|
| **Common Crawl** (`data.commoncrawl.org`) | ~3 M dominios/crawl, 100+ crawls | 40-47 URLs/s con 24 hilos | **no** | HTML, configs inline, endpoints |
| Wayback (`id_`) | lo que alguien archivó | ~1-3 req/s (429) | **sí** | bundles borrados, secretos en JS |
| urlscan.io | lo que alguien escaneó | API con cuota | **sí** (log de red completo) | DOM + JS + cabeceras |
| twin propio | lo enlazado | 40 capt/s | **sí** | todo, incluso POST |

La conclusión del experimento (ver `informe/CC_EXPERIMENTO.md`) es que **Common Crawl
no archiva subrecursos**: de 9 512 URLs que el índice tiene de `actinver.com` en 6
crawls, **cero** son `.js`. Para secretos en bundles hace falta Wayback o urlscan.

## Arquitectura

```
cluster.idx (113-169 MB, 1 descarga por crawl, cubre TODOS los dominios)
   │  índice DISPERSO: cada línea marca el inicio de un tramo del cdx-*.gz
   ├─ bisect_right(keys, "mx,gob,juarez") - 1  → tramo candidato (+2 siguientes)
   ▼
cdx-NNNNN.gz  ── Range(offset,length) ──►  registros CDXJ
   │  {"url":…,"mime":…,"status":…,"filename":…,"offset":…,"length":…}
   ▼
crawl-data/…/warc/….warc.gz ── Range(offset,length) ──► miembro gzip suelto
   │  zlib.decompressobj(16+MAX_WBITS) → WARC/1.0 + HTTP/1.1 + body
   ▼
blobs/<sha256> + manifest.tsv
   ▼
pack.bin (formato del motor: "\n<<<SHA:…>>>\n" body "\n<<<END>>>\n")
   ▼
uatools scan <slug> <pack> facts base rules   (Rust, 22 MB/s/núcleo)
```

### Decisiones y su motivo

- **HTTP/1.1 con keep-alive por hilo** (`http.client`, `threading.local`). Cada blob son
  **2 round-trips** (WARC + CDX ya resuelto antes); con TLS nuevo por blob se pagaría
  handshake en cada uno. HTTP/2 no aporta aquí: no hay multiplexado útil porque cada
  petición es un rango distinto del mismo fichero y el servidor (CloudFront) ya sirve
  rangos en paralelo por conexión.
- **Rust sólo para el escaneo.** La descarga está dominada por la red (42-47 URLs/s con
  24 hilos = ~20 ms por blob, que es RTT + transferencia, no CPU); el escaneo está
  dominado por regex sobre 1 294 reglas, donde Rust da 22 MB/s por núcleo frente a
  131 KB/s de Python.
- **`cluster.idx` como puerta de entrada** en vez de la API de `index.commoncrawl.org`
  porque esa API **no responde desde este entorno** (TLS 1.3 completa y el servidor
  cierra sin respuesta; el proxy `r.jina.ai` da 403). El layout clásico de S3 sí.
- **El índice es disperso**: cada línea de `cluster.idx` cubre hasta la siguiente, así
  que un dominio sin marca propia vive en el tramo anterior. `mx,gob,juarez` no existe
  como clave pero sus 1 962 URLs están repartidas en los tramos vecinos. De ahí
  `bisect_right - 1` y leer 3 tramos.
- **Prioridad `.js` primero** en la selección: aunque CC casi nunca los tenga, cuando
  los tiene es donde están los secretos.
- **Una descarga de índice sirve para todos los dominios**: por eso el bucle exterior es
  el crawl y el interior el dominio (con 6 crawls son 6 descargas de ~150 MB, no 6 por
  dominio).

### Escalabilidad

- Coste fijo: `n_crawls × (150 MB + 8 s de parseo)`. Con 6 crawls ≈ 900 MB y 50 s, para
  **cualquier** número de dominios.
- Coste variable: `n_dominios × n_blobs × (RTT + tamaño)`. Medido 42-47 blobs/s con 24
  hilos ⇒ **~2 700 blobs/min**.
- 10 000 dominios × 220 blobs = 2,2 M blobs ≈ **13 h** a 24 hilos, ~3 h a 100.
- El techo real no es el código sino CloudFront: cada blob es un rango distinto de un
  `.warc.gz` de ~1 GB, así que no hay caché posible.

## Uso

```bash
python cc/ccscan.py index actinver.com --crawl CC-MAIN-2025-05     # ver candidatos
python cc/ccscan.py pull  actinver.com --max 220 --workers 24      # bajar blobs
python cc/ccscan.py scan  actinver.com                             # empaquetar + escanear
python cc/ccscan.py run   a.com b.com --crawl CC-MAIN-2025-05,CC-MAIN-2021-04
```

Salida en `cc/data/<slug>/{blobs,manifest.tsv,pack.bin,facts/<slug>.db}`.
```

## Límites conocidos

1. **Sin subrecursos**: nada de `.js`, CSS ni imágenes. Los hallazgos de tipo «secreto
   en bundle» son inalcanzables por esta vía.
2. **Sin POST, sin cabeceras vivas, sin rutas no enlazadas**: `/.env`, `/php/`, backups
   y endpoints que no estén en un HTML archivado no aparecen.
3. **Estados muertos**: un endpoint archivado puede llevar años caído; el hallazgo es
   histórico, no explotable hoy.
4. **Basura en el índice**: los crawls guardan variantes con `ctrl-state=` y `_gl=` de
   Analytics; hay que deduplicar por prefijo de URL sin query.
5. **Cobertura desigual por crawl**: `CC-MAIN-2021-04` tiene 7 525 URLs de `actinver.com`
   y `CC-MAIN-2024-33` sólo 85. Elegir crawls pesa más que cualquier optimización.
