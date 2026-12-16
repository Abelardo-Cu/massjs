# M20 · Parada adaptativa del crawl (`massjs.py --adaptativo`)

Objetivo del brief (§8.5): sustituir el codo fijo `--paginas 10` por un
presupuesto de secciones que se corta cuando las páginas dejan de aportar
señales nuevas. Brief: empezar en 1 página; añadir secciones en grupos de 2
mientras `nuevos_script_src_first_party > 0` o `nuevos_endpoints > 0`; parar
tras 2 grupos consecutivos sin aportar. Compuerta Ola 2: «en el banco de 200,
igualar los facts de 10 páginas con media ≤6,5 páginas; los dominios de un
solo host ahorran ≥40 % peticiones».

## Implementación

- Bandera `--adaptativo` (por defecto off: `ADAPTATIVO=False`). En
  `vivo_paginas_cab()` las secciones candidatas (`_candidatos`: enlaces
  same-site de la portada, en orden de aparición) se bajan en **grupos de 2**.
- `_senales_pagina(body, url, dominio, vistos_src, vistos_eps) -> bool`:
  - `<script src>` nuevos: clave `scheme://host/path` (sin query) en
    `vistos_src`. Por defecto cuentan también los de **terceros**
    (`M20_SRC_TODOS=True`); `MASSJS_M20_SRC=propio` restaura la letra del
    brief (solo host del dominio o subdominio).
  - endpoints nuevos de `scanner.surface.analiza_blob` (formularios/enlaces) y
    de `scanner.synth.analiza_js` sobre los `<script>` inline (fetch/axios…),
    por `id`.
- `MASSJS_M20_VACIOS` (defecto 2): número de grupos consecutivos sin señal que
  se toleran antes de cortar. Un grupo cuenta como vacío **solo si trajo
  páginas válidas** (`len(b) > 300`); un grupo entero de 404 no corta el crawl
  (corregido: antes dos grupos de enlaces muertos paraban en la portada en
  `academiaidh.org.mx`; `academix.mx` bajaba 5 en vez de 10).
- La portada fija las señales iniciales (`vistos_src`, `vistos_eps`) y no
  cuenta como grupo.
- Se corrigió `_pide()` para hacer `urllib.parse.quote(camino, safe="/?&=:+,;@!$'()*[]~%.-_")`:
  http.client exige ASCII y rutas con acento (`/español-1`, español-1…) daban
  error de codificación y se perdía la sección.

## Medición (banco `bench/urls_200.txt`, 2026-12-16)

Comando base (un `MASSJS_FACTS` fresco por brazo, sin reutilizar bases):

```bash
MASSJS_FACTS=bench/_m20v2_off_facts python massjs.py --lote bench/urls_200.txt \
  --paginas 10 --js 8 --par 48 --batch 300 --overlap 2 --json bench/_m20v2_off.json
# ON: añade --adaptativo y env MASSJS_M20_VACIOS / MASSJS_M20_SRC
```

OFF = `--paginas 10` sin `--adaptativo` (197 dominios válidos): **1 671
peticiones**, media 3,99 páginas HTML, 173 246 facts, 57 790 pares únicos
(regla, valor), 35 pares críticos.

| brazo | peticiones | ahorro | media HTML | facts | recall únicos | recall críticos |
|---|---:|---:|---:|---:|---:|---:|
| OFF (10 págs) | 1 671 | — | 3,99 | 173 246 | 1,000 | 1,000 |
| ON propio, vacíos=2 | 1 446 | −13,5 % | 3,31 | 135 832 (78,4 %) | 0,9589 | 0,9143 |
| ON propio, vacíos=3 | 1 576 | −5,7 % | 3,72 | 166 033 (95,8 %) | 0,9797 | 0,9143 |
| ON propio, vacíos=4 | 1 649 | −1,3 % | 3,91 | 170 168 (98,2 %) | 0,9840 | 0,9714 |
| **ON todos, vacíos=2 (defecto)** | **1 494** | **−10,6 %** | **3,47** | **160 764 (92,8 %)** | **0,9809** | **0,9143** |
| ON todos, vacíos=3 | 1 594 | −4,6 % | 3,82 | 168 500 (97,3 %) | 0,9903 | 0,9143 |

`recall_unicos` = pares (regla, valor) recuperados respecto al OFF por dominio;
`recall_criticos` idem solo con reglas de severidad `critical`.

- **Decisión (defecto)**: `MASSJS_M20_SRC` por defecto `todos` y
  `M20_VACIOS=2`. Contar scripts de terceros cuesta 48 peticiones sobre 1 494
  y sube `recall_unicos` de 95,9 % a 98,1 % — mejor relación que subir vacíos a
  3 (+82 peticiones, 97,97 %). Deja 242 pares únicos nuevos que el OFF de 10
  páginas no tenía (cambios de enlaces/CSS por fecha).
- **Compuerta**: media 3,47 ≤ 6,5 ✔; facts 92,8 % del OFF (no llega a
  «igualar»); los dominios de un solo host ahorran 9,1 % de páginas HTML (no
  ≥40 %). En este banco el OFF ya tiene media 3,99 páginas HTML, así que el
  margen de ahorro máximo es pequeño. Se documenta el resultado real.
- **Lo que se pierde**: dos pares críticos (mismo blob en `accend.mx` y
  `accend.com.mx`): `gl-gcp-api-key`/`amp-gcp-key` `AIzaSyBf1QM_TzSFBxVDnfrTZ-mQTP7MEUJef4c`
  en `https://www.accend.com.mx/informacion-hospedaje-web` (clave de Google
  Maps, `REQUEST_DENIED` al validarla; muerta). Con vacíos=4 se recupera.
  También se pierde `w-wif-private-key` de `accessmedia.com.mx` (falso
  positivo conocido). Causa de accend: «informacion-hospedaje-web» es el
  candidato índice 6 (tras 4 grupos) y con vacíos=2 se corta en el grupo 2.
- Los nuevos `ia-*` (pack 24-ia) no se ven afectados en este banco.

## Pruebas

`python tests/test_adaptativo.py` → 14/14: corte tras 2 grupos vacíos, que un
grupo con señal reinicia el contador, `n<=1`, `_espropio`, y los dos casos
nuevos de señal de terceros (con default cuenta → 7 páginas; con
`M20_SRC_TODOS=False` → 5 páginas).

## Reproducción y límites

- Los JSON/logs están en `bench/_m20v2_*.{json,log}` (ignorados por git);
  las bases de facts se pueden borrar (`bench/_m20v2_*_facts` ~110 MB c/u).
- `_t_m20sum.py` compara un brazo contra OFF (facts, únicos, recall).
- El orden de candidatos es el de aparición de los enlaces en la portada: un
  dominio cuya sección valiosa está más allá del punto de corte la pierde
  (accend). Un modelo con presupuesto por dominio/scheduler (M0) queda
  pendiente del brief.
- La señal mira `<script src>` sin query y endpoints de `surface`/`synth`;
  una API key en query de un script ya visto no cuenta como nueva por sí sola.
