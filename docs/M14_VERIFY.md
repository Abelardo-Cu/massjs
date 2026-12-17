# M14 · Despachador de validación de secretos con caché (Ola 1)

> §7.3 del brief v5. `massjs/scanner/verify_dispatch.py`. Sólo lectura: 1 petición
> GET por valor (Google: geocode), concurrencia ≤ 8, timeout 8 s, sin reintentos.

## Qué hace

Recibe candidatos `{valor, regla, extra}` (o un JSON tipo `capacidades.json`) y
devuelve por valor un estado y evidencia:

| state | significado |
|---|---|
| `valid` | el proveedor acepta el secreto (200 y cuerpo coherente) |
| `denied` | 401/403: no lo reconoce o venció |
| `closed` | existe pero la API está apagada/limitada en esa cuenta (not activated, billing, referer) |
| `dead` | artefacto de código o placeholder (no se gasta petición si M3 lo marca `none`) |
| `public_by_design` | nivel `public`/`none` de M3; no se gasta petición |
| `pending` | sin oráculo, timeout, red caída o respuesta rara |

Clasifica con **M3 (`scanner/capability.py`)** antes de despachar: los niveles
`public`/`none` nunca generan petición (y tampoco se arrastran de la caché).
`extra` permite pares cuando el oráculo los necesita (`sid`+`token` de Twilio).

## Caché

SQLite `validations(value_hash TEXT PRIMARY KEY, provider, result, detail, checked_at)`
con `value_hash = sha256(valor)[:32]`. TTL por estado:

| estado | TTL |
|---|---|
| valid | 1 día |
| denied / closed / dead | 7 días |
| pending | 1 hora |
| public_by_design | 30 días (se recalcula igual, sin red) |

## Oráculos (33 familias)

`github` (`/user`), `gitlab` (`/api/v4/user`), `slack` (`auth.test`), `stripe`
(`/v1/balance`), `sendgrid` (`/v3/scopes`), `openai` (`/v1/models`), `anthropic`
(`/v1/models`), `huggingface` (`/api/whoami-v2`), `npm` (`/-/whoami`),
`digitalocean` (`/v2/account`), `cloudflare` (`/user/tokens/verify`), `twilio`
(`/Accounts/{sid}.json`, requiere par), `postman` (`/me`), `notion`
(`/v1/users/me`), `figma` (`/v1/me`), `airtable` (`/v0/meta/bases`), `telegram`
(`getMe`), `supabase` (`/rest/v1/`), `conekta` (`/customers?limit=1`), `vercel`
(`/v2/user`), `netlify` (`/api/v1/user`), `mercadopago` (`/users/me`), `mailgun`
(`/v3/domains`), `brevo` (`/v3/account`), `replicate` (`/v1/account`), `groq`
(`/openai/v1/models`), `xai` (`/v1/models`), `mapbox` (`/tokens/v2`),
`google_api` (`geocode`, interpreta el campo `status` del JSON), `aws`
(existencia por `SignatureDoesNotMatch` vs `InvalidClientTokenId` con firma
falsa), `pem` (sin oráculo genérico).

M3 se amplió con los formatos de estas familias: `npm_…`, `dop_v1_…`/`doo_v1_…`,
`[0-9a-f]{37}` (Cloudflare global), `SK…`/`AC…` (Twilio SID: público),
`figd_…`, `PMAK-…`, `pat…` (Airtable), `sk-ant-…` (Anthropic) y **`sk_test_…`
(Stripe de prueba → `public`, no se gasta petición)**.

## Medición

- **Banco offline** (`tests/test_verify.py`, servidor HTTP local): **14/14** —
  good/bad de GitHub, Stripe, Slack y Google API (including `closed` por API
  apagada), `public_by_design` sin petición, caché (segunda pasada con las
  mismas 9 peticiones), TTL vencido fuerza re-consulta.
- **Corrida real** sobre las 196 familias con oráculo de `capacidades.json`
  (`--solo github,stripe,openai,gitlab,slack,mailgun,telegram,huggingface,
  netlify,conekta,mercadopago,aws,pem`): **valid 5 · denied 164 · pending 20 ·
  public_by_design 7**. Segunda pasada: **189/196 desde caché** (sólo los 7
  públicos se recalculan, sin red).
- **Concordancia con el oráculo previo** (mismo `capacidades.json`):
  - 5/5 `VIVO` (MercadoPago) → `valid`
  - 80/80 `MUERTA`/`MUERTO` → `denied` (incluye 47 Telegram, 10 Stripe, 8 OpenAI, 5 Slack, 2 GitHub…)
  - 4/4 `NO EXISTE` (AWS) → `denied`
  - 12 `EXISTE` (AWS) → `pending` con `la clave existe; falta el secret`
  - **3 discrepancias** `EXISTE`→`denied`: AKIA3RKAWGFBIQ34VJSI, AKIAXM7JMGXUAE47VFMA,
    AKIAJMTSAJEQM62K7DEQ. Reconsultadas: AWS responde `InvalidClientTokenId` de
    forma consistente → etiqueta vieja (la clave dejó de existir entre pasadas),
    no fallo del despachador.
  - 7 `public_by_design` = 6 `ASIA…` (credencial temporal sin secret) + 1
    `sk_test_` de Stripe que el oráculo viejo marcaba `valid` (test mode).
- **Compuerta del brief** (golden set 100 vivas + 100 revocadas, ≥95 % precisión,
  ≥90 % recall): no existe ese golden set etiquetado a mano; la medida honesta
  es la concordancia anterior (5/5 vivas, 84/84 revocadas o inexistentes) más
  los estados nuevos que el validador anterior no distinguía (`closed`,
  `public_by_design`, `pending` con motivo).

## Límites

- Se requieren pares (`sid`+`token` de Twilio, `client_id` de PayPal/LWA,
  `secret` de AWS) para convertir `pending` en `valid`; el despachador no los
  busca en el corpus todavía (va en `secrets`/M17).
- `google_api` hace 1 petición de geocode; Places (32 USD/1 000) no se llama.
- `valid` de una clave de nivel `read`/`write` es L4; la capacidad real
  (escritura/admin) la da M3.
- No se persistió `request/response` completo: sólo `detail` saneado (sin el
  valor). El witness reproducible (M15) es otra etapa.

## Integración en massjs (`--verify`)

Al terminar una corrida se pueden validar contra su oráculo los valores únicos
de los facts `critical` de esa tanda:

    python massjs.py --lote lote.txt --home --verify

- `items_de_facts(dbs, dominios, sevs=("critical",))` (en
  `scanner/verify_dispatch.py`) recorre las bases de `MASSJS_FACTS`, cruza
  `facts` con `rule_log.sev` y con `blobs` (dominio/url de procedencia) y
  deduplica por `(regla, valor)`. Sólo se verifican los dominios de la tanda.
- Banderas: `--verify`, `--verify-db` (caché sqlite, defecto
  `WORK/validations.db`), `--verify-dir` (carpeta de `_verify.jsonl` y de la
  caché por defecto), `--verify-hilos` (defecto 8).
- Apagado por defecto (puede hacer peticiones a servicios de terceros). Los
  oráculos son de sólo lectura y respetan la caché/TTL de `validations.db`.
- Medición de integración (2 dominios, 1 corrida): `verify: 6 valores ·
  {'closed': 4, 'valid': 2}` en 0,2 s (dos claves Google compartidas).
- Tests sin red: `tests/test_verify_items.py` (8/8).
