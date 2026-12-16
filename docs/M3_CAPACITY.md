# M3 · Capability classifier (por tipo, no por rareza)

> Ola 1 del brief v5 (§5.3). `massjs/scanner/capability.py`. Offline, 0 peticiones.

## Qué hace

Asigna a cada valor de un fact **proveedor, tipo y nivel de capacidad** con un
peso 0..1 para el score de M18. La señal es el *tipo del secreto* (formato +
regla que lo cazó), no su rareza: una clave `sk_live_` de Stripe es `billing`
aunque aparezca en 10 000 sitios, y un `d41d8cd9…` es `none` aunque aparezca
una sola vez (C1 del brief: rareza sin capacidad es ruido).

```
nivel:  none < public < quota < read < write < billing < admin < signing
peso :   0      0.14     0.29    0.43   0.57    0.71    0.86    1.0
```

`clasifica(valor, regla)` devuelve `{proveedor, tipo, nivel, peso, origen}`:
1. **Por formato** (`REGLAS`, ~60 patrones): `AIza…`→google_api/quota,
   `sk_live_`/`rk_live_`→stripe/billing, `whsec_`→signing, `ghp_`/`github_pat_`/
   `glpat-`→write, `AKIA`→aws/read, `ASIA`→none (temporal sin par),
   `sk-proj-`/`sk-`→openai/billing, `hf_`→write, `xai-`/`gsk_`/`r8_`/`pplx-`/
   `pcsk_`→billing, `SG.`→sendgrid/write, `key-[0-9a-f]{32}`→mailgun/write,
   `xox[bpas]-`→slack/admin, webhooks slack/discord→write, `123456789:AAH…`
   →telegram/admin, `sq0atp-`→billing, `sq0idp-`→public, `rzp_live_` 14→public
   y 24→billing, `APP_USR-`→billing, `TEST-`→public, `ck_`→read, `cs_`→billing,
   `shpat_`→write, `shpss_`→signing, `ntn_`/`secret_`→write, `ya29.`→read,
   `1//`→admin, `GOCSPX-`→signing, `amzn1.oa2-cs`→signing, JWT→read,
   `sb_secret_`→admin, `sb_publishable_`→public, pk.→public, sk.→billing,
   cadenas Azure→admin, hex 32/40/64→none, URL con credenciales→write,
   URI de BD→admin, bcrypt→none, base64 43→unknown.
2. **Por la regla** (`POR_REGLA`): cuando el formato no reconoce el valor, el
   `rule_id` suele nombrar el servicio (`gcp`→quota, `aws`→read,
   `github`/`gitlab`→write, `stripe`/`openai`/`mercadopago`/`conekta`→billing,
   `slack`/`telegram`/`supabase`→admin, `pem`/`pkcs12`→signing, `curp`/`phone`
   →none, …).
3. Si nada coincide: `unknown` (peso 0.3), nunca se descarta.

`ajusta(clase, etiqueta, ctx)` aplica el contexto de M1:
- etiqueta `comment` o `test_mock` → `none`;
- etiqueta `config`, o `ctx` con `__NEXT_DATA__|__NUXT__|__ENV__|import.meta.env|
  process.env|window.config` → **+1 nivel**;
- `ctx` con `Authorization|Bearer|axios.create|{headers|fetch(...headers)` →
  **+1 nivel** (tope `signing`).

## Medición

### Sobre la verdad etiquetada (`uanl-recon/_exp/capacidades.json`, 2 712 valores críticos únicos)

| nivel | n | vivos* | precisión |
|---|---:|---:|---:|
| signing | 7 | 5 | 71,4 % |
| admin | 68 | 6 | 8,8 % |
| billing | 30 | 5 | 16,7 % |
| write | 124 | 25 | 20,2 % |
| read | 33 | 15 | 45,5 % |
| quota | 1 925 | 319 | 16,6 % |
| public | 13 | 0 | 0 % |
| none | 93 | 0 | 0 % |
| unknown | 419 | 0 | 0 % |

\* vivos = veredicto del oráculo de sólo lectura `VIVO | EXISTE | POR FORMATO |
POR CONTEXTO`.

- Altos (≥write): **229 = 8,44 %** del corpus etiquetado, con **41 vivos**.
- Base rate de "vivo y alto" = 41/2 712 = **1,51 %** → precisión de la capa alta
  **17,9 % = 11,8× de elevación** sobre el azar. Ningún valor `public`/`none`
  está vivo (0 falsos).
- Origen: formato 2 177 · regla 118 · desconocido 417 (+2 `unknown` por formato
  base64).
- Top 1 % (27 casillas) por nivel con empate aleatorio dentro del nivel:
  ~6,7/41 vivos altos = 16,4 %. **La compuerta del brief ("≥80 % de las claves
  de alta capacidad en el top 1 %") no se puede cerrar con M3 solo en este
  conjunto**: sólo hay 27 casillas para 41 claves altas vivas; se cierra con la
  compuesta de M18 (capability × rareza × veredicto M14) sobre el corpus real.

### Sobre el corpus bb18 (4 bases, 1 750 449 facts, 497 511 pares únicos regla:valor)

- Niveles por fact: none 1 476 098 · unknown 269 131 · quota 4 202 · read 779 ·
  write 193 · billing 28 · signing 11 · public 7 · admin 0.
- **≥write = 232 facts = 0,013 % del corpus** → si el score ordena por nivel,
  las claves de alta capacidad entran todas en el **top 0,3 %**, holgado frente
  al 1 % de la compuerta.

## Límites conocidos

- El formato no distingue una clave real de una de ejemplo: `AIza…` de
  plantilla es `quota` igual que una viva. La separación real la da M14
  (validador).
- `unknown` es grande sobre los críticos etiquetados (419/2 712) porque lo
  dominan `w-wif-private-key` (232: base58 de largos raros), reglas de **paths**
  (`path-shell-upload`, `path-git-dir`) y `oauth-client-secret-generic`.
  No hay nivel razonable para un path; se dejan en `unknown`.
- La capa `quota` (Google Maps, 71 % de los críticos) está inflada por la
  regla `amp-gcp-key`/`gl-gcp-api-key`; su valor real es de facturación, que es
  exactamente lo que `quota` quiere decir (coste evitado), no acceso a datos.
