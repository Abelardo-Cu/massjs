# M26 · postscan: subproductos ya guardados → comprobaciones baratas

## Qué hace

massjs deja en disco dos artefactos que nadie estaba verificando:

1. La cabecera `X-Pingback` de cada página, guardada en `run.json` (`cab`).
   Indica la URL de XML-RPC del sitio; si responde `system.listMethods`, el
   servidor expone XML-RPC de WordPress con `system.multicall`,
   `pingback.ping` y `wp.getUsersBlogs` (superficie de fuerza bruta
   amplificada y SSRF por pingback).
2. Enlaces `domain_link` no visitados de `estado.db` (con `--diff`) cuyo path
   parece panel/login/admin. Un GET confirma si hay formulario de contraseña
   o título de login.

No hay descubrimiento nuevo (cero diccionarios, cero fuerza bruta): sólo se
comprueba lo que ya estaba escrito en las cabeceras o en los enlaces.

## Derivación de trabajos

| Familia | Fuente | Trabajo | Hallazgo |
|---|---|---|---|
| `xmlrpc` | `rows[*].cab[url][x-pingback]` (case-insensitive) | 1 POST por URL única | `xmlrpc_abierto` si 200 + `<methodResponse>` sin `<fault>` y ≥3 métodos en `<string>` |
| `panel` | `domain_link` sin `domain_blob` con `RX_PANEL` en el path | 1 GET (máx. 8 por dominio) | `panel_login` si 200 + (`<input type=password>` o título de login) y baseline no es soft-404 |

`RX_PANEL` exige segmento exacto (`/admin`, `/login`, `/wp-admin`, `/cpanel`,
`/dashboard`, `/backup`, `/acceso`, `/ingresar`, `/intranet`, …) seguido de
`/`, `.php` o fin de path: `accesorios` no entra. `RX_LOGIN_T` es estricto
(`login`, `iniciar sesión`, `entrar`, `ingresar`, `panel de control`, …).

Filtros de falsos positivos: las redirecciones que salen del dominio
registrable se descartan (`mismo_sitio`, con sufijos `com.mx`, `gob.mx`,
`org.mx`, `edu.mx`, `net.mx`, …); el soft-404 se descarta pidiendo un path
aleatorio determinista `__nx_<sha1>__` en el mismo directorio y comparando
tamaño (±2 % con mínimo 64 B).

## Uso

```powershell
# suelto sobre los artefactos de una corrida
python -m scanner.postscan --run-json _val\_e2e\run.json ^
  --estado _val\_e2e\estado.db --out _val\_e2e\postscan.jsonl --workers 16

# dentro de massjs (una vez al terminar; necesita --diff para estado.db)
python massjs.py --lote dominios.txt --home --diff --postscan --postscan-dir out
```

`run(rows, estado, out, workers, tc, tr, solo, verbose, limite, max_panel)`
devuelve `{checks, requests, findings, by_kind, by_hit, seg, dominios}`. El
JSONL tiene la forma de breadth/derivados:
`{ts, dominio, kind, pre, url, status, bytes, evidencia, reqs, src}` con
`kind` en `xmlrpc_abierto | panel_login`, `pre` en `xmlrpc | panel`.

## Medición (2026-12-16)

Sobre `_val\_e2e` (2 146 dominios escaneados, `estado.db` de 22 128 enlaces
no visitados):

| Checks | Peticiones | Hallazgos | `xmlrpc_abierto` | `panel_login` |
|---|---|---|---|---|
| 92 | 115 | 37 | 14 | 23 |

Los 14 XML-RPC responden 79–97 métodos (`system.multicall`, `pingback.ping`,
`wp.getUsersBlogs`, `wp.uploadFile`, `wp.getPosts` en la mayoría;
`arconstrucciones.com.mx` 79 sin pingback). Primera pasada con regex laxa:
220 checks / 107 hallazgos, pero arrastraba falsos positivos de contenido
(`accesorios`, `accesos comerciales`) → se endurecieron `RX_PANEL` y
`RX_LOGIN_T`.

Integración real: `massjs.py --lote 3 dominios --home --diff --postscan` →
`postscan: 6 checks · 8 req · 4 hallazgos (3.8s)`; JSONL con 2
`xmlrpc_abierto` (abogadoenunclic.mx, atenea.edu.mx) y 2 `panel_login`
(academiagauss.mx, `/login/` y `/login/index.php`).

## Límites

- Sólo lectura: no se invoca `system.multicall` ni `pingback.ping`, no se
  prueban credenciales.
- Sin `--diff` sólo corre la familia `xmlrpc` (no hay `estado.db`).
- El JSONL se abre en modo append; si se relanza la misma corrida se
  duplican filas (mismo comportamiento que breadth/derivados).
- `panel_login` es inventario de superficie, no una vulnerabilidad por sí
  mismo.
