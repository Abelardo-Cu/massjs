# M21 · Outlier de postura relativo al clúster

**Coste:** 0 en fase offline (solo facts + índice M17) · ~56 s y 785 GET a `/`
(una cabecera por dominio) con `--en-vivo` para el vector de cabeceras.

## Idea

Cada dominio tiene un **vector de postura** (cabeceras HTTP + pistas de
exposición ya detectadas por el escáner). La referencia no es el mundo entero
sino **su comunidad de plantilla** (M17, Jaccard de shas ≥ 0,6): si el 95 % de
los dominios hermanos pone HSTS y uno no, ese uno es candidato a misconfig.
Se cuenta solo la desviación **en la dirección peor**:

- falta un control bueno (`h_csp`, `h_hsts`, `h_xfo`, `h_xcto`,
  `h_referrer_policy`, `h_permissions_policy`, `h_coop`, `h_coep`, `h_corp`)
  con ≥ 90 % de los vecinos teniéndolo;
- sobra una exposición mala (`h_csp_unsafe`, `h_csp_report_only`,
  `h_hsts_short`, cookie sin `Secure`/`HttpOnly`/`SameSite`, `server` con
  versión, `X-Powered-By`; y las pistas `f_*` de facts: `f_csp_missing`,
  `f_inline_script`, `f_csp_unsafe`, `f_sri_missing`, `f_unpinned`,
  `f_tabnabbing`, `f_sourcemap`, `f_samesite_none`,
  `f_cookie_no_httponly`, `f_cookie_no_secure`, `f_debug_console`,
  `f_admin_path`, `f_graphql`, `f_dir_listing`, `f_framework_debug`,
  `f_form_no_csrf`, `f_localstorage_token`) con ≤ 10 % de los vecinos
  teniéndola.

`score = Σ peso`, `peso = P(valor observado en el vecindario)` (1,0 si todos
los vecinos coinciden en lo contrario). Desempate por tamaño de comunidad.

## Uso

```bash
python scanner/postura.py                   # solo facts (0 red, ~1,3 s)
python scanner/postura.py --en-vivo --top 50   # + cabeceras de cada miembro
python scanner/postura.py --reusa          # re-puntúa con el vector guardado
```

Salida en `_val/postura.json`: `vec` (dominio → features), `estado` (200/404/…),
`top` con `score`, `n`, `community` y `detalle` por feature (`peer_rate`,
`global_rate`, `peso`).

## Medición (2026-12-16)

- Índice M17: **201 comunidades · 785 dominios** (183 con ≥ 2 dominios con datos).
- Facts: **785/785 dominios con vector** (678 con pistas `f_*`, leídas de 95
  bases `_facts*` por `blob_hash`, ~1,3 s).
- `--en-vivo`: **785/785 respuestas**, 55,6 s, 48 hilos.
- **55 dominios outlier** (score 1–6).

### Revisión de los 50 primeros (aceptación ≥ 40 % misconfig real)

Segunda pasada en vivo de los 50 (misma hora):

| resultado | n |
|---|---|
| 200 y desviación **reconfirmada** por cabecera (sigue faltando el control / sigue la cookie mala) | **32** |
| 200 y solo pistas de facts (no reconfirmadas por cabecera) | 14 |
| no revisable: 404 (1), 503 (2) | 3 |

**32/50 = 64 % ≥ 40 % → compuerta cumplida.** Ejemplos:

| dominio | n | desviación (peer_rate) |
|---|---|---|
| dovetail-peoples-cert.fiservapps.com | 2 | sin CSP/HSTS/XCTO/XFO y cookie sin Secure |
| uat.nonprodtops.cbre.com.sg | 4 | cookies sin HttpOnly/Secure/SameSite=None |
| gwsmaximo-uat.cbre.com | 2 | cookie sin HttpOnly/SameSite, CSP y HSTS corto |
| qa-east-miam.businesstrack.com | 3 | cookie sin HttpOnly/Secure/SameSite |
| support.caci.com | 2 | CSP solo report-only, sin COEP |
| minerva.robinhood.com | 5 | sin HSTS ni XFO |
| api.chainabuse-staging.com | 4 | cookie SameSite=None y CSP con `unsafe` |
| boarding.ignitepayments.co.uk | 2 | sin HSTS/XCTO/XFO |
| ctbcbankcert.olbanking.com | 7 | cookie SameSite=None |
| api.zmo.com | 2 | cookie sin `Secure` |

## Límites

- Las pistas `f_*` vienen de los datos del escáner (pueden ser de otra ruta del
  dominio); el vector de cabeceras es la respuesta real de `/` en ese momento.
- Las comunidades pequeñas (n = 2: 109 de 183) dan outliers de score 1: la
  evidencia es débil y así se ordena.
- `--en-vivo` sigue redirecciones (el vector es de la URL final) y no lee el
  cuerpo: HTML-level checks vienen solo de facts.
- No prueba explotabilidad: es un ranking de **candidatos a misconfig**, no un
  veredicto de seguridad.
