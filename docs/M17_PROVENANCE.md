# M17 · Procedencia global, comunidades y supresión por proveniencia (Ola 1)

> §8.2 del brief v5. `massjs/scanner/provenance.py`. Offline, 0 peticiones.

## Qué hace

1. **`df_sha(sha)`** = dominios distintos en los que aparece ese blob, leídos de
   la tabla `blobs(sha, dominio, url)` de todas las bases del corpus.
2. **First-party** = `host(url) == dominio` o subdominio en cualquiera de las
   dos direcciones (`es_first_party(dominio, url)`).
3. **Supresión por proveniencia**: un fact es `shared_library` si su blob tiene
   `df_sha >= 25` **y** el blob no es first-party en el dominio que lo reporta.
   Se conserva para consultas; se excluye del ranking de críticos.
4. **`app_id(domain)`** = sha1 de la lista ordenada de sha first-party del
   dominio → `domains_per_app` detecta white-label (mismo conjunto exacto de
   blobs en N dominios).
5. **Comunidades**: unión de dominios con Jaccard >= 0,6 sobre los conjuntos de
   sha first-party (candidatos por índice invertido sha→dominios, posting lists
   > 400 ignoradas). Representante = el de mayor Jaccard medio; `jaccard` por
   miembro = Jaccard contra el representante.
6. Escribe en un SQLite índice: `sha_df(sha,df,shared)`, `blob_origin(sha,dominio,
   first_party,provenance)`, `app(domain,app_id,n_shas,domains_per_app)`,
   `community(community_id,n_domains)`, `community_member(community_id,domain,jaccard)`.

```
python -m scanner.provenance --facts "../uanl-recon/massjs/_facts*" \
    --out _val/index_all.db --json _val/prov_all.json [--df 25] [--jaccard 0.6]
```

Detalle de plomería: SQLite URI con rutas que tienen espacios (`Path.as_uri()`),
y los globs se expanden a `*.db` si el patrón cae en un directorio.

## Medición

### Pruebas

`tests/test_provenance.py` **21/21** — fixture sintético con dos bases:
`es_first_party` (igual, subdominio, CDN, vacío); `df_sha` entre bases; 3 shas
compartidos de 4; supresión de 2 de 5 facts (los no first-party); críticos: 1
suprimido y 1 first-party conservado; comunidad e/f con Jaccard 1 (2 dominios de
3); white-label e/f = 1 app / 2 dominios; umbral 25 ⇒ 0 shared; tablas del
índice.

### Corpus real (`uanl-recon/massjs/_facts*`)

| métrica | valor |
|---|---|
| bases / sha / dominios con sha first-party | **96 / 90 982 / 10 037** |
| facts totales | **15 045 646** |
| first-party / third-party | 14 386 761 (95,6 %) / 658 885 (4,4 %) |
| `df_sha >= 25` | 80 shas |
| facts `shared_library` | **17 011** (0,11 % del total; **2,58 %** de los third-party) |
| críticos totales / en shared_library / first-party | 4 132 / **0** / 3 472 (84,0 %) |
| comunidades (≥2 dominios) | 201, cubren **785 dominios (7,82 %)** |
| pares unidos | 4 426 |
| apps white-label | 145 apps / 601 dominios |
| tiempo | 105 s |

### Compuertas del brief

| compuerta | resultado |
|---|---|
| ≥30 % de dominios en comunidades ≥2 | **NO** — 7,82 % |
| supresión quita ≥50 % de facts de blobs vendor | **NO** — 2,58 % de los third-party |
| no toca ≥95 % de críticos first-party | **SÍ** — 0 de 3 472 críticos suprimidos |

## Por qué no se cierran las compuertas (hallazgos)

1. **Las tablas `blobs` antiguas tienen PK `sha`**, así que dentro de un lote
   (300 dominios) un sha compartido se colapsa al último dominio: `df_sha` está
   **subestimado**. El nuevo esquema `(sha, dominio, url)` (commit `2343e7d`)
   lo corrige; la medición habrá que repetirla con corridas nuevas.
2. **Los blobs compartidos de este corpus son plantillas white-label servidas
   en first-party**, no solo CDNs: los 13 shas con df≥25 en `_facts_bb18*` son
   páginas idénticas en 28 dominios (`*.fiservapps.com`, `*.onlinebank.com`,
   `www.ariacoustics.com`/`www.equifax.com`/`www.tork.mx`). El criterio
   "no first-party" los deja pasar, y son justo los que el propio M17 quiere
   etiquetar vía `app_id`/comunidades (145 apps white-label detectadas).
3. El corpus es una rebanada (10 037 dominios), no los 44k del presupuesto:
   `df >= 25` es un umbral relativo y aquí corta demasiado.
4. `frac_critical_first_party` 84 % no significa fallo: los 660 críticos
   restantes son de blobs third-party con df<25 (no suprimidos); de los 3 472
   first-party no se quitó ninguno.

## Pendiente natural

- Re-medir M17 sobre una corrida nueva con `blobs` de PK compuesta (y con los
  44k dominios) — las cifras de df y supresión cambiarán.
- La supresión por `app_id` (conjunto exacto de sha first-party) y la
  similitud por shingles (M7) son los capturadores de las plantillas
  white-label que aquí quedan fuera.
