# M15 · Witness builder: testigos reproducibles

**Qué hace.** Guarda la petición que demuestra un hallazgo (método, URL,
cabeceras, cuerpo — **saneada**: cabeceras sensibles y tokens de query se
sustituyen por `<redactado sha256:… prefijo:…>`), la expectativa
(`status`, `status_in`, `contains`, `json_path` con `|length>0`), la evidencia
y el resultado del último `replay` (fecha + `replay_ok`).

**Comandos**
```
python scanner/witness.py --db _val/witnesses.db replay [--id N]
python scanner/witness.py --db _val/witnesses.db curl <id>
python scanner/witness.py --db _val/witnesses.db lista
```
`replay` re-ejecuta la última petición de cada testigo y compara: un `OK` es
una reproducción viva en segundos, sin abrir el navegador.

**API** (`scanner/witness.py`)
- `abre(dbp)`, `crea(con, finding_ref, kind, requests, expect, evidence_path) -> id`
- `verifica(w, fetch=None, timeout=8.0) -> {ok, status, why}`
- `replay(con, wid=None, fetch=None, timeout=8.0) -> list`
- `curl_de(w) -> str`; `desde_breadth(con, fila) -> id`

**Reglas.** Un witness sin peticiones lanza `ValueError`. En el `curl` y en el
informe nunca aparece el secreto (solo `sha256[:12]` + prefijo). `expect`
vacío acepta 2xx/3xx; con `status` exige ese código.

**Tests.** `tests/test_witness.py` 21/21: redacción de query y cabeceras, `contains`,
`json_path`, replay persistente, `curl`, `desde_breadth`, expect vacío.

**Integración.** `export_router.carga_witnesses()` promueve a `confirmed` los
witness con `replay_ok=1`; `oast.a_witness()` produce el dict de entrada.
