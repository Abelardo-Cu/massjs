# M13 · OAST: canarios out-of-band

**Qué hace.** Sobre los endpoints/parámetros del top de M10 (≤10 canarios por
dominio), registra un token único `oc<18 hex>` y construye la petición que lo
envía por una de seis técnicas: `query`, `path`, `json`, `header` (User-Agent,
Referer, X-Forwarded-For, Origin, X-Forwarded-Host), `xml`, `form`. Si el
servidor llama al canario (HTTP o DNS), la interacción se cosecha y se
convierte en witness reproducible (`a_witness`).

**Por qué.** SSRF, XSS ciego, logging de cabeceras y SSRF por webhook no se
ven en la respuesta; el canario los convierte en señal determinista y
atribuible a un parámetro concreto.

**API** (`scanner/oast.py`)
- `token_nuevo() -> str`; `canario(base, token) -> str` (`http://<tok>.<base>/` o `base/tok`)
- `construye(endpoint, param, tecnica, can_url) -> {method,url,headers,body}`
- `registra_canario(con, dominio, endpoint, param, tecnica, base) -> {id,token,canario,req}`
- `plan(con, filas, base, maximo=10) -> list`
- `dispara(req, timeout=8.0, fetch=None) -> (status, bytes)`
- `cosecha(con, interacciones) -> list[golpeados]` (extrae `oc…` del crudo si no viene `token`)
- `a_witness(con_can, golpe) -> dict` para `witness.crea`
- `_sirve(con, host, port)` servidor HTTP local de ingesta (pruebas)

**Tablas** `canaries(token UNIQUE, dominio, endpoint, param, tecnica, canario, creado, golpeado, golpeado_ts)`
e `interactions(token, protocolo, remoto, crudo, ts)`.

**Tests.** `tests/test_oast.py` 29/29: construcción por técnica, urlencoded, tokens
únicos, cosecha solo de canarios propios, extracción del token del crudo, witness, tope `--max`.

**Límites.** El canario solo prueba que el servidor *hizo la petición*; para
evidencia de lectura (SSRF interno) hace falta el witness con la respuesta.
