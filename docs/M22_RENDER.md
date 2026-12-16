# M22 · Renderer dirigido

**Qué hace.** Selecciona un presupuesto mínimo de dominios —**0,1 %** del
total con tope **44**— y los abre con Chromium (Playwright) capturando DOM,
red y consola. El resto no se renderiza.

**Prioridad** (`prioridad(f)`):
1. `flow_conf ≥ 3` (puntuación 2);
2. SPA (`spa`/`es_spe`) sin endpoints o `endpoints` nulo/0 (puntuación 1);
3. resto (0; no se selecciona salvo que sobre cupo).

Se ordena por `(prioridad, score)` descendente y se corta en
`presupuesto(total, frac=0.001, minimo=1, maximo=44)`.

**API** (`scanner/render.py`)
- `presupuesto(total, frac=0.001, minimo=1, maximo=44) -> int`
- `selecciona(filas, total=None, frac=0.001, maximo=44) -> list`
- `renderiza(url, timeout_ms=3000, extra_ms=300) -> {url, final_url, dom, network[], console[], errors[]}`
  (requiere `playwright`; si falta lanza `RuntimeError("playwright no disponible: …")`)
- CLI: `python scanner/render.py --plan filas.jsonl --salida _val/render.jsonl --max 44`
  o `--url https://t.mx/app` para una sola página.

**Por qué.** El render masivo no escala (530 procesos / 20 GB) y aporta poco
(el 94 % de los críticos salen de capturas HTTP). Un presupuesto de 44 páginas
captura justo los casos donde el HTML estático no ve nada.

**Tests.** `tests/test_render.py` 15/15: presupuesto (44 000→44, tope, mínimo),
prioridades, cupo, sin candidatos; si no hay Playwright valida el error claro.
