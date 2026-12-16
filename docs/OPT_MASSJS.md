# Escáner masivo: de 3 fases en serie a solapadas, y 10 páginas en vez de 2

Banco: 200 y 500 dominios congelados de `_lote_html_a.txt`, `--par 48`, 2 repeticiones
intercaladas (A, B, A, B). Mediana y tiempo de pared.

## Qué se midió primero (500 dominios, 2 páginas)

| Fase | Thread-segundos | % |
|---|---|---|
| HTML (portada + 1 enlace) | 3 477 s | 78 % |
| JS bajados | 796 s | 18 % |
| Escaneo (uatools) | 175 s | 4 % |

p50 por dominio 6,7 s · p90 18,4 s · máx 27,4 s. El 10 % más lento concentra el 24 %
del tiempo de red. **El escaneo nunca fue el cuello**: el 96 % es red, y la red es
latencia del servidor remoto, no nuestra.

## Palanca 1: solapar el escaneo con la descarga

El camino por tandas era estrictamente en serie: bajar 60 → empaquetar → escanear →
siguiente tanda. Mientras el motor trabajaba, las 48 conexiones estaban ociosas, y
cada tanda esperaba a su dominio más lento.

`--overlap N` añade N hilos que consumen tandas terminadas mientras el hilo principal
sigue bajando la siguiente. Banco de 200 dominios, `--batch 60`:

| overlap | pared | facts | críticos |
|---|---|---|---|
| 0 (antes) | 162,6 s | 49 767 | 18 |
| 1 | 139,3 s | 49 477 | 18 |
| 2 | 106,1 s | 49 891 | 18 |
| 3 | 109,0 s | 49 326 | 18 |
| 5 | 118,7 s | 49 475 | 18 |

Mismos críticos en las cinco. El codo está en 2.

## Palanca 2: menos tandas

`--batch` 60 → 150 → 300 → 500 con overlap 2, 500 dominios: 211,9 · 181,9 · 184,0 s.
Codo en **300**; 500 no aporta y son 130 MB de pack en memoria.

## Palanca 3 (la que más rinde): más páginas por dominio

La intuición decía que recortar páginas ahorraría tiempo. Se midió y es al revés.
200 dominios, overlap 2, batch 100:

| páginas | pared | facts | críticos | high | JS listados |
|---|---|---|---|---|---|
| 1 | 89,1 s | 39 597 | 13,5 | — | 458 |
| 2 | 87,1 s | 49 490 | 18 | — | 460 |
| 3 | 86,3 s | 56 724 | 21,5 | 352 | 472 |
| 6 | 87,8 s | 72 284 | 33 | 385 | 485 |
| **10** | **95,0 s** | **91 783** | **39** | **403** | **484** |
| 16 | 112,7 s | 120 115 | 38 | 412 | 507 |

De 2 a 10 páginas: **+85 % de facts y +117 % de críticos por +6 % de tiempo**. La
página extra casi no cuesta porque las descargas van en el mismo hilo del dominio y
el tiempo de pared lo fija el más lento de la tanda, no la suma. A 16 páginas el
tiempo sube 19 % y los críticos ya no crecen: el codo es **10**.

## Configuración final, verificada a 500 dominios

| | A (antes) | B (ahora) |
|---|---|---|
| batch / overlap / páginas | 60 / 0 / 2 | 300 / 2 / 10 |
| pared (2 reps) | 355,6 · 369,5 s | 273,8 · 302,5 s |
| facts | 100 058 · 99 892 | **189 730 · 191 046** |
| críticos | 44 · 44 | **89 · 90** |
| high | 805 · 803 | 903 · 920 |

**1,26× más rápido con el doble de hallazgos.** Es dominancia estricta: no se cambió
ninguna regla, no se recortó cobertura, no se perdió un solo crítico.

Verificación con los defaults nuevos y sin banderas, 100 dominios: 75 s (0,75 s por
dominio), 68 756 facts, 31 críticos.

## Ronda 2: tres hipótesis medidas y refutadas

Se probaron tres ideas más con la misma metodología (500 dominios congelados, repeticiones
intercaladas, mediana). Ninguna gana, así que **el código se quedó como estaba**:

**1. Plazo por dominio (`--limite`, cortar lo que tarde más de 8-15 s).** Trimear la cola
de `t_html` (p90 37 s, máx 71 s) parecía la palanca obvia. Puesto el plazo solo en la ola
de páginas y protegiendo el JS:

| límite | pared (3 reps) | facts | críticos |
|---|---|---|---|
| 0 | 314,0 · 319,8 · 303,2 | 196 041 / 198 964 / 193 709 | 93 / 97 / 95 |
| 8 s | 323,5 · 303,3 · — | 201 708 / 194 924 / 193 450 | 97 / 95 / 96 |

Sin diferencia. Con tandas de 300 el dominio lento se diluye: la cola solo duele cuando
la tanda es pequeña.

**2. Sin barreras de tanda (`--stream`, volcar a escanear en cuanto hay 300 listos).**
La eficiencia era solo del 40 % del paralelismo teórico (129 s de suma/48 contra 315 s de
pared), así que la barrera parecía culpable. Reps válidas: 332,1 y 329,3 s frente a
324,7 / 307,6 / 315,7 del modo por tandas. **Ligeramente peor.** Con 500 dominios solo hay
dos barreras y no explican la brecha; el resto es la cola de dominios lentos y la red.

**3. Elegir páginas por ruta completa en vez de por primera sección (`--anchos`).**
Daba 1 068 páginas frente a 1 050, y cifras idénticas (195 251 / 195 832 facts, 97
críticos, 311,7 / 308,5 s frente a 311,9 / 302,2). El cupo de 10 páginas se llena igual
desde la portada; lo que rinde es **tener más cupo**, no elegir mejor entre los candidatos.

También se midió `--par` 48 / 96 / 192 con 10 páginas: 125,2 · 122,3 · 114,1 s y
114,6 · 134,6 s. Ruido; 48 se queda.

## Dónde está el techo

Con la configuración actual cada dominio cuesta 0,62 s de pared y la suma de red es
6 200 s de hilo, es decir **129 s si el paralelismo fuera perfecto contra 315 reales**. Ese
factor 2,4 no es código: es la cola de dominios lentos (p90 37 s) y la varianza del enlace
de salida del sandbox, que entre dos corridas idénticas separadas 20 minutos oscila entre
109 y 216 s. Para seguir bajando haría falta o más ancho de banda, o dejar de visitar
dominios lentos — que es justo lo que conserva los hallazgos.
