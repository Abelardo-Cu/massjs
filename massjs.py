#!/usr/bin/env python3
"""MassJS - el flujo mas corto para encontrar vulnerabilidades en JS, en masa.

Medido en este proyecto: crawlear para descubrir JS es absurdo. En
monterrey.gob.mx hacen falta 38 669 paginas para ver los 1 024 bundles, y 100
paginas dan el 15%. Pero el JS esta **listado en el HTML**: la portada actual ya
trae los `<script src>` de la plantilla. Asi que el flujo corto es:

  1. PORTADA   GET al dominio (1 peticion). Si falla, `--archivo` cae a Common
               Crawl y saca el HTML del WARC por Range.
  2. SECCIONES hasta N-1 enlaces de primer nivel del propio HTML (~0,3 s).
  3. SNIPE     extraer `<script src>` + `<script>` inline y ordenar por
               probabilidad: first-party, nombre sospechoso (config/env/auth/
               main/bundle...), menos vendor (jquery, bootstrap) y CDNs.
  4. COSECHA   bajar esos 16 en vivo (son ~300 KB, no una web entera).
  5. SCAN      pack en memoria -> uatools scan (Rust, 22 MB/s/nucleo, gate de
               keywords) -> facts, criticos y altos.

Coste por dominio: 2-4 s. Cien dominios en ~5 minutos.

Uso:
    python massjs.py dominios.txt --par 16
    python massjs.py actinver.com juarez.gob.mx --paginas 8 --js 20
    python massjs.py --lote ejemplo.txt --json out.json
    python massjs.py muerto.gob.mx --archivo      # usar el archivo como fuente

Supuestos declarados: se pierde el JS que solo carga tras ejecutar JS (chunks
dinamicos de SPA) y el que cuelga de rutas que no estan en la portada. Es el
precio de la velocidad; para eso queda el twin vivo con render.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import http.client
import shutil
import socket
import struct
import urllib.parse
import queue
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# MassJS vive en la raiz del proyecto, pero su copia congelada vive en _estable/:
# hay que aceptar las dos ubicaciones de cc/ o la version congelada no arranca.
for _cand in (Path(__file__).resolve().parent / "cc",
              Path(__file__).resolve().parent.parent / "cc"):
    if (_cand / "ccscan.py").exists():
        sys.path.insert(0, str(_cand))
        break
import ccscan as C  # rango(), cluster_path(), carga_cluster(), candidatos(), cuerpo_warc()

HERE = Path(__file__).resolve().parent
WORK = Path(os.environ.get("MASSJS_WORK") or (HERE / "massjs"))
FACTS = __import__("pathlib").Path(os.environ.get("MASSJS_FACTS") or (WORK / "_facts"))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

VENDOR = ("jquery", "bootstrap", "moment", "lodash", "underscore", "modernizr",
          "swiper", "revslider", "chart", "highcharts", "datatables", "popper",
          "select2", "ckeditor", "tinymce", "fontawesome", "gsap", "animate",
          "owl.carousel", "slick", "isotope", "magnific", "fancybox", "polyfill",
          "zone.js", "rxjs", "core-js", "regenerator", "whatwg-fetch", "respond",
          "html5shiv", "placeholders", "scrollmagic")
CDN = ("googleapis.com", "gstatic.com", "cloudflare.com", "jsdelivr.net",
       "unpkg.com", "cdnjs.cloudflare.com", "bootstrapcdn.com", "jquery.com",
       "addthis.com", "facebook.net", "googletagmanager.com", "google-analytics",
       "hotjar.com", "doubleclick.net", "youtube.com", "vimeo.com", "bunny.net")
CALIENTE = ("config", "env", "setting", "firebase", "auth", "login", "api",
            "key", "secret", "token", "credential", "main", "app", "runtime",
            "bundle", "index", "client", "init", "admin")

RX_SRC = re.compile(r"(?is)<script[^>]+src\s*=\s*[\"']([^\"'>\s]+)[\"']")
RX_INL = re.compile(r"(?is)<script(?![^>]*\bsrc\b)[^>]*>(.{60,}?)</script>")
RX_A = re.compile(r"(?is)<a[^>]+href\s*=\s*[\"']([^\"'#?]+)[\"']")
RX_JS = re.compile(r"(?i)\.(m?js)(?:$|[?#])")

CACHE = {}
CACHE_LOCK = __import__("threading").Lock()
CONN = __import__("threading").local()


TO_CON = 3.0
TO_READ = 12.0
# Identificador del analisis aplicado a los facts que se guardan. El motor
# escribe los facts en crudo; cualquier etapa posterior (contexto, flujo...)
# sube este numero y queda sellado en facts.analysis_version (Fase 0).
ANALISIS = os.environ.get("MASSJS_ANALISIS") or "base"
# M16: store content-addressed (None = apagado). Se crea en main() con --store.
STORE = None
SURFACE = False
SYNTH = False
ANDB = None
AN = {"forms": 0, "endpoints": 0, "calls": 0, "seg": 0.0}
ALOCK = __import__("threading").Lock()
CHUNKS = 0
CHUNK_ROWS = []
CHAN = {"docs": 0, "chunks": 0, "maps": 0, "data": 0}
CLOCK = __import__("threading").Lock()
# M19: estado por dominio entre pasadas (None = apagado). Se crea con --diff.
ESTADO = None
DIFF = False
CTX_ON = False  # M1: no llamarlo CTX; CTX es el contexto SSL de _pide
# M20: corte adaptativo del presupuesto de secciones (off por defecto).
ADAPTATIVO = False
# M20: grupos seguidos sin senal nueva que se toleran antes de parar.
M20_VACIOS = int(os.environ.get("MASSJS_M20_VACIOS") or "2")
# M20: contar tambien un <script src> de terceros como senal de pagina nueva.
# Medido en el banco de 200 (ver docs/M20_ADAPTATIVO.md): contar terceros sube
# el recall de valores unicos de 95.9 % a 98.1 % y solo cuesta 48 peticiones
# mas (1 494 vs 1 446) sobre 1 671 del crawl completo. Por defecto cuentan
# todos; MASSJS_M20_SRC=propio restaura la letra del brief (solo first-party).
M20_SRC_TODOS = os.environ.get("MASSJS_M20_SRC", "todos") != "propio"
# Contador de peticiones HTTP de esta corrida (para medir M19/M20 en el banco).
PET = {"n": 0}
_PET_LOCK = __import__("threading").Lock()
_RV_CACHE = [0.0, ""]

# Egress opcional via SOCKS5 (prototipo VPN): MASSJS_SOCKS=127.0.0.1:25354
# Resuelve el host LOCALMENTE y manda IPv4 al proxy (wireproxy no enruta IPv6).
SOCKS = (os.environ.get("MASSJS_SOCKS") or "").strip()


def _socks_con(host, port, to):
    ph, pp = SOCKS.rsplit(":", 1)
    ph, pp = ph or "127.0.0.1", int(pp)
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    ultimo = None
    for _af, _st, _pr, _cn, sa in infos:
        ip = sa[0]
        s = None
        try:
            s = socket.create_connection((ph, pp), timeout=to)
            s.settimeout(to)
            s.sendall(b"\x05\x01\x00")
            r = s.recv(2)
            if len(r) < 2 or r[0] != 5 or r[1] != 0:
                raise OSError("socks5 greeting failed")
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack(">H", port))
            h = s.recv(4)
            if len(h) < 4 or h[0] != 5:
                raise OSError("socks5 bad reply")
            if h[3] == 1:
                s.recv(6)
            elif h[3] == 4:
                s.recv(18)
            elif h[3] == 3:
                l = s.recv(1)[0]
                s.recv(l + 2)
            if h[1] != 0:
                raise OSError("socks5 refused %d" % h[1])
            return s
        except Exception as e:
            ultimo = e
            try:
                if s:
                    s.close()
            except Exception:
                pass
    raise OSError("socks5 connect failed: %r" % (ultimo,))


def _pide(esq, host, camino, tope, to_conn, to_read, extra=None):
    """Una peticion con timeout de CONEXION y de LECTURA separados.

    urllib mezcla los dos en un solo `timeout`: un dominio que acepta el SYN y
    nunca responde cuesta lo mismo que uno que no existe. Medido en el lote de
    2 500: 777 dominios sin HTML gastaban 8 492 s (mediana 16,13 s cada uno).
    """
    c = None
    try:
        with _PET_LOCK:
            PET["n"] += 1
        if SOCKS:
            s = _socks_con(host, 443 if esq == "https" else 80, to_conn)
        else:
            s = socket.create_connection((host, 443 if esq == "https" else 80), timeout=to_conn)
        s.settimeout(to_read)
        if esq == "https":
            s = CTX.wrap_socket(s, server_hostname=host)
        c = (http.client.HTTPSConnection(host, 443) if esq == "https"
             else http.client.HTTPConnection(host, 80))
        c.sock = s
        hdrs = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity",
                "Connection": "close"}
        if extra:
            hdrs.update({k: str(v) for k, v in extra.items() if v})
        # Rutas con acentos o espacios (p.ej. /espanol-1 escrito /español-1):
        # http.client exige ASCII en la linea de peticion y `_pide` devolvia
        # None, de modo que `vivo_paginas_cab` no llegaba a esas secciones.
        # Se codifica solo lo que no es ASCII dejando intactos los %XX previos.
        camino = urllib.parse.quote(camino, safe="/?&=:+,;@!$'()*[]~%.-_")
        c.request("GET", camino, headers=hdrs)
        r = c.getresponse()
        cuerpo = b""
        if r.status == 200:
            # tope por LEIDURA, no solo por tamano: hay servidores que aceptan
            # `Connection: close` y siguen mandando trozos, y `read(tope)` se
            # queda esperando hasta agotar el timeout. Medido: 1,6 s -> 40 s.
            trozos, n, t = [], 0, time.time()
            while n < tope:
                if time.time() - t > to_read:
                    break
                b = r.read1(65536)
                if not b:
                    break
                trozos.append(b)
                n += len(b)
            cuerpo = b"".join(trozos)
        return r.status, dict(r.getheaders()), cuerpo
    except Exception:
        return None
    finally:
        try:
            if c:
                c.close()
        except Exception:
            pass


def baja_vivo(url: str, tope: int = 3_000_000, to_conn=None, to_read=None, saltos: int = 3,
              con_cab: bool = False, con_final: bool = False):
    """GET directo al objetivo. Sin reintentos: si falla, se pierde y ya.

    Probado y refutado (rama exp/massjs-batch): reutilizar la conexion por host
    con http.client keep-alive dio 68 s frente a 49 s en los mismos 100
    dominios, y perdio 2 dominios. La latencia la pone el proxy del sandbox, no
    el handshake; `urllib` con conexion nueva es mas rapido y mas robusto.
    """
    to_conn = TO_CON if to_conn is None else to_conn
    to_read = TO_READ if to_read is None else to_read
    u = url
    for _ in range(saltos + 1):
        esq, _, resto = u.partition("://")
        if esq not in ("http", "https"):
            return None
        host, _, camino = resto.partition("/")
        host = host.split(":")[0].split("@")[-1]
        r = _pide(esq, host, "/" + (camino or ""), tope, to_conn, to_read)
        if not r:
            return None
        st, cab, cuerpo = r
        if st == 200:
            if con_final:
                return (cuerpo, cab, u) if con_cab else (cuerpo, u)
            if con_cab:
                return cuerpo, cab
            return cuerpo
        if st in (301, 302, 303, 307, 308):
            loc = cab.get("Location") or cab.get("location")
            if not loc:
                return None
            u = urllib.parse.urljoin(u, loc)
            continue
        return None
    return None


def baja_estado(url: str, tope: int = 3_000_000, to_conn=None, to_read=None,
                saltos: int = 3, extra=None):
    """GET que devuelve tambien 304 y la URL final (M19).

    Devuelve (status, cabeceras, cuerpo, url_final) o None si no hubo respuesta.
    Las cabeceras condicionales (`extra`) solo se mandan en el primer salto.
    """
    to_conn = TO_CON if to_conn is None else to_conn
    to_read = TO_READ if to_read is None else to_read
    u = url
    for i in range(saltos + 1):
        esq, _, resto = u.partition("://")
        if esq not in ("http", "https"):
            return None
        host, _, camino = resto.partition("/")
        host = host.split(":")[0].split("@")[-1]
        r = _pide(esq, host, "/" + (camino or ""), tope, to_conn, to_read,
                  extra=(extra if i == 0 else None))
        if not r:
            return None
        st, cab, cuerpo = r
        if st in (200, 304):
            return st, cab, cuerpo, u
        if st in (301, 302, 303, 307, 308):
            loc = cab.get("Location") or cab.get("location")
            if not loc:
                return st, cab, cuerpo, u
            u = urllib.parse.urljoin(u, loc)
            continue
        return st, cab, cuerpo, u
    return None


CAB_RE = re.compile(
    r"^(server|via|x-powered-by|content-type|content-security-policy|"
    r"content-security-policy-report-only|strict-transport-security|x-frame-options|"
    r"x-content-type-options|referrer-policy|permissions-policy|cross-origin-opener-policy|"
    r"cross-origin-embedder-policy|cross-origin-resource-policy|access-control-allow-origin|"
    r"access-control-allow-credentials|access-control-allow-methods|access-control-allow-headers|"
    r"x-xss-protection|www-authenticate|location|x-generator|x-aspnet-version|x-aspnetmvc-version|"
    r"x-drupal-cache|x-cache|x-cache-hits|x-served-by|cf-cache-status|cf-ray|x-vercel-id|"
    r"x-nextjs-cache|report-to|x-xss-protection|etag|last-modified)$", re.I)


def cab_slim(cab: dict) -> dict:
    """Cabeceras relevantes (Fase 0): las de seguridad/stack/cache, recortadas.

    ~0.3-0.5 KB por dominio. Se guardan en la fila del dominio (campo `cab`)
    para el mapa de servidores/cabeceras (M5/M11) sin volver a pedir nada.
    """
    out = {}
    for k, v in (cab or {}).items():
        kl = k.lower()
        if CAB_RE.match(kl) or kl.startswith("x-"):
            out[kl] = (v or "")[:300]
    return out


def _espropio(host: str, dom: str) -> bool:
    host = (host or "").lower()
    dom = (dom or "").lower()
    return bool(host and dom) and (
        host == dom or host.endswith("." + dom) or dom.endswith("." + host))


def _senales_pagina(body: bytes, url: str, dominio: str, vistos_src: set,
                    vistos_eps: set) -> bool:
    """M20: True si la pagina aporta un script src nuevo o un endpoint nuevo.

    La senal mira el HTML con `surface.analiza_blob` (formularios/enlaces) y los
    `<script>` inline con `synth.analiza_js` (fetch/axios/plantillas). Por
    defecto cuenta tambien un `<script src>` de terceros como senal (medido:
    +2,2 pp de recall de valores unicos); `MASSJS_M20_SRC=propio` lo limita a
    first-party.
    """
    try:
        txt = body.decode("utf-8", "replace")
    except Exception:
        return False
    aporte = False
    for m in RX_SRC.finditer(txt):
        src = m.group(1).strip()
        if not src or src.startswith(("data:", "javascript:", "#")):
            continue
        if src.startswith("//"):
            src = "https:" + src
        try:
            pu = urllib.parse.urlparse(urllib.parse.urljoin(url, src))
        except Exception:
            continue
        if pu.scheme not in ("http", "https"):
            continue
        if not M20_SRC_TODOS and not _espropio(pu.netloc, dominio):
            continue
        clave = f"{pu.scheme}://{pu.netloc.lower()}{pu.path}"
        if clave not in vistos_src:
            vistos_src.add(clave)
            aporte = True
    try:
        from scanner import surface as _sf
        from scanner import synth as _sy
    except Exception:
        return aporte
    sha = hashlib.sha256(body).hexdigest()
    ts = int(time.time())
    try:
        r = _sf.analiza_blob(body, sha, url, dominio, ts)
        for e in (r.get("endpoints") or ()):
            eid = e.get("id")
            if eid and eid not in vistos_eps:
                vistos_eps.add(eid)
                aporte = True
    except Exception:
        pass
    for m in RX_INL.finditer(txt):
        trozo = m.group(1)
        if len(trozo) <= 120:
            continue
        if len(trozo) > 80000:
            trozo = trozo[:80000]
        try:
            r2 = _sy.analiza_js(trozo, sha, url, dominio, ts)
        except Exception:
            continue
        for e in (r2.get("endpoints") or ()):
            eid = e.get("id")
            if eid and eid not in vistos_eps:
                vistos_eps.add(eid)
                aporte = True
    return aporte


EXCLUIR_SEC = ("css", "js", "img", "images", "fonts", "assets", "media",
               "wp-content", "wp-includes", "static", "uploads", "build")


def _hrefs_home(base: str, body: bytes) -> set[str]:
    """Enlaces same-site de una pagina, normalizados a scheme://host/path."""
    txt = body.decode("utf-8", "replace")
    host0 = urllib.parse.urlparse(base).netloc.lower()
    out = set()
    for m in RX_A.finditer(txt):
        h = m.group(1).strip()
        if not h or h.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
            continue
        if h.startswith("//"):
            h = "https:" + h
        u = urllib.parse.urljoin(base, h)
        try:
            pu = urllib.parse.urlparse(u)
        except Exception:
            continue
        host = (pu.netloc or "").lower()
        if pu.scheme not in ("http", "https"):
            continue
        if not (host == host0 or host.endswith("." + host0) or host0.endswith("." + host)):
            continue
        out.add(f"{pu.scheme}://{host}{pu.path or '/'}")
    return out


def _candidatos(base: str, cuerpo: bytes, k: int,
                vistos_links: set | None = None) -> list[str]:
    """Hasta k secciones de primer nivel a partir de los enlaces de `cuerpo`.

    Si `vistos_links` viene dado, solo devuelve secciones cuya URL no este en
    ese conjunto (las ya vistas en portadas anteriores o ya visitadas).
    """
    if k <= 0:
        return []
    txt = cuerpo.decode("utf-8", "replace")
    host0 = urllib.parse.urlparse(base).netloc.lower()
    cand, vistos = [], set()
    for m in RX_A.finditer(txt):
        h = m.group(1).strip()
        if not h or h.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
            continue
        if h.startswith("//"):
            h = "https:" + h
        u = urllib.parse.urljoin(base, h)
        try:
            pu = urllib.parse.urlparse(u)
        except Exception:
            continue
        if pu.scheme not in ("http", "https"):
            continue
        host = (pu.netloc or "").lower()
        if not (host == host0 or host.endswith("." + host0) or host0.endswith("." + host)):
            continue
        seg = (pu.path or "/").strip("/").split("/")[0]
        if not seg or seg in vistos or seg in EXCLUIR_SEC:
            continue
        cu = f"{pu.scheme}://{host}/{seg}"
        if vistos_links is not None and cu in vistos_links:
            continue
        vistos.add(seg)
        cand.append(cu)
        if len(cand) >= k:
            break
    return cand


def _guarda_links(dominio: str, base: str, home_body: bytes, urls=()) -> None:
    """Registra en `domain_link` los enlaces de la portada, las secciones
    candidatas (todas, no solo las bajadas: una seccion de primer nivel ya
    conocida no es "nueva" en la pasada siguiente) y las URLs bajadas."""
    if not (DIFF and ESTADO is not None) or not home_body:
        return
    try:
        s = _hrefs_home(base, home_body)
        s.update(_candidatos(base, home_body, 500))
        s.update(u for u in urls if u)
        ESTADO.guarda_links(dominio, s)
    except Exception:
        pass


def vivo_paginas_cab(dominio: str, n: int, procs: int = 8, previo=None,
                     adaptativo=None):
    """Portada + hasta n-1 secciones de primer nivel, con sus cabeceras.

    `previo` = (base, cuerpo, cabeceras) ya bajado por el motor de diff (M19).
    `adaptativo` (M20): secciones en grupos de 2, parando tras dos grupos
    seguidos sin script src first-party ni endpoint nuevos.
    """
    if adaptativo is None:
        adaptativo = ADAPTATIVO
    cabs = {}
    if previo:
        base, home, hcab = previo
        cabs[base] = cab_slim(hcab or {})
    else:
        base = f"https://{dominio}/"
        r = (baja_vivo(base, con_cab=True, con_final=True)
             or baja_vivo(f"http://{dominio}/", con_cab=True, con_final=True))
        if not r:
            return [], {}
        home, hcab, base_fin = r
        if base_fin:
            base = base_fin
        cabs[base] = cab_slim(hcab)
    out = [(base, home)]
    if n <= 1:
        return out, cabs
    # Acepta rutas relativas Y URLs absolutas del mismo sitio: antes solo
    # entraban las que empiezan por "/", asi que cualquier CMS que publique
    # enlaces absolutos se quedaba en la portada (83 % de 12 482 dominios del
    # corpus salieron con html=1; uanl.mx entre ellos).
    cand = _candidatos(base, home, n - 1)
    def _baja(u):
        r = baja_vivo(u, con_cab=True)
        return (u, r[0], r[1]) if r else (u, None, None)
    if not adaptativo:
        with ThreadPoolExecutor(max_workers=procs) as ex:
            for u, b, hc in ex.map(_baja, cand):
                if b and len(b) > 300:
                    out.append((u, b))
                    cabs[u] = cab_slim(hc)
        return out, cabs
    # M20: grupos de 2; la portada cuenta como senal inicial.
    vistos_src, vistos_eps = set(), set()
    _senales_pagina(home, base, dominio, vistos_src, vistos_eps)
    vacios = 0
    for i in range(0, len(cand), 2):
        grupo = cand[i:i + 2]
        with ThreadPoolExecutor(max_workers=max(1, min(procs, 2))) as ex:
            res = list(ex.map(_baja, grupo))
        aporte = False
        validos = 0
        for u, b, hc in res:
            if b and len(b) > 300:
                validos += 1
                out.append((u, b))
                cabs[u] = cab_slim(hc)
                if _senales_pagina(b, u, dominio, vistos_src, vistos_eps):
                    aporte = True
        if aporte:
            vacios = 0
        elif validos:
            # Solo un grupo con paginas que si se bajaron puede contar como
            # vacio: un grupo entero de enlaces muertos (404) no dice nada
            # de la senal y hacia que dos grupos fallidos cortaran el crawl
            # en la portada (academiaidh.org.mx, academix.mx).
            vacios += 1
            if vacios >= M20_VACIOS:
                break
    return out, cabs


def vivo_paginas(dominio: str, n: int, procs: int = 8) -> list[tuple[str, bytes]]:
    """Portada + hasta n-1 secciones de primer nivel, en vivo."""
    return vivo_paginas_cab(dominio, n, procs)[0]


def puntua(url: str, host_dom: str) -> int:
    u = url.split("?")[0].split("#")[0]
    bajo = u.lower()
    try:
        h = urllib.parse.urlparse(u).netloc.lower()
    except Exception:
        h = ""
    if not h:
        return -1000
    if any(c in h for c in CDN):
        return -1000
    tercero = not (h == host_dom or h.endswith("." + host_dom))
    s = -300 if tercero else 60
    nombre = bajo.rsplit("/", 1)[-1]
    if nombre.endswith(".min.js"):
        s -= 40
    if any(v in bajo for v in VENDOR):
        s -= 400
    for k in CALIENTE:
        if k in nombre:
            s += 25
    if nombre.endswith((".js", ".mjs")):
        s += 15
    return s


def extrae(htmls: list[tuple[str, bytes]], dominio: str):
    """Devuelve (urls_js_rankeadas, blobs_inline)."""
    host = dominio.lower()
    js, inline = {}, []
    for url, body in htmls:
        try:
            txt = body.decode("utf-8", "replace")
        except Exception:
            continue
        for m in RX_INL.finditer(txt):
            trozo = m.group(1)
            if len(trozo) > 120:
                inline.append(trozo.encode("utf-8", "replace"))
        for m in RX_SRC.finditer(txt):
            src = m.group(1).strip()
            if src.startswith("//"):
                src = "https:" + src
            elif src.startswith("/"):
                src = f"https://{host}{src}"
            elif not src.startswith("http"):
                base = url.rsplit("/", 1)[0]
                src = f"{base}/{src}"
            if not RX_JS.search(src):
                continue
            src = src.split("#")[0]
            js[src] = puntua(src, host)
    orden = sorted(js.items(), key=lambda t: -t[1])
    return [(u, s) for u, s in orden if s > -100], inline


def cand_html(dominio: str, crawl: str, keys, rows, paginas: int) -> list[dict]:
    regs = [r for r in C.candidatos(dominio, crawl, keys, rows, 20000)
            if str(r.get("status")) == "200"
            and str(r.get("mime", "")).startswith("text/html")]

    def peso(r):
        p = re.sub(r"^[a-z]+://[^/]+", "", r["url"]).split("?")[0].strip("/")
        return (p.count("/"), len(p), r["url"])

    vistos, out = set(), []
    for r in sorted(regs, key=peso):
        if r["url"] in vistos:
            continue
        vistos.add(r["url"])
        out.append(r)
        if len(out) >= paginas:
            break
    return out


def cosecha_html(regs: list[dict], procs: int) -> list[tuple[str, bytes]]:
    out = []

    def uno(r):
        try:
            st, body = C.cuerpo_warc(r["filename"], int(r["offset"]), int(r["length"]))
        except Exception:
            return None
        if st != 200 or not body or len(body) < 300:
            return None
        return (r["url"], body)

    with ThreadPoolExecutor(max_workers=procs) as ex:
        for x in ex.map(uno, regs):
            if x:
                out.append(x)
    return out


def carga_cache(crawl: str):
    with CACHE_LOCK:
        if crawl in CACHE:
            return CACHE[crawl]
    keys, rows = C.carga_cluster(C.cluster_path(crawl))
    with CACHE_LOCK:
        CACHE[crawl] = (keys, rows)
    return keys, rows


def pack(slug: str, piezas: list[tuple[str, bytes]]) -> tuple[Path, dict]:
    WORK.mkdir(exist_ok=True)
    p = WORK / f"{slug}.pack"
    sha_de, vistos = {}, set()
    with p.open("wb") as f:
        for etiqueta, body in piezas:
            if not body:
                continue
            sha = hashlib.sha256(body).hexdigest()
            if sha in vistos:
                continue
            vistos.add(sha)
            f.write(b"\n<<<SHA:" + sha.encode() + b">>>\n")
            f.write(body)
            f.write(b"\n<<<END>>>\n")
            sha_de[sha] = etiqueta
    return p, sha_de


def reglas_motor() -> Path:
    """Ruta de reglas para el motor. `_rules_all` es un espejo de `rules/packs`:
    lo construye m07_scan en el pipeline del twin, así que massjs no puede darlo
    por hecho. Sin esto el motor arranca con 0 reglas y devuelve 0 facts en
    silencio (pasó en la corrida de 2 493 dominios del 2026-12-06)."""
    src = HERE / "rules" / "packs"
    dst = C.RULES
    quiero = {p.name: p for p in src.glob("*.yaml")}
    if dst.is_dir():
        tengo = {p.name for p in dst.glob("*.yaml")}
        if set(quiero) == tengo and all(
                (dst / n).stat().st_mtime >= f.stat().st_mtime for n, f in quiero.items()):
            return dst
    dst.mkdir(parents=True, exist_ok=True)
    for n, f in quiero.items():
        shutil.copy2(f, dst / n)
    return dst


def version_reglas() -> str:
    """Huella corta (12 hex) del ruleset que se pasa al motor.

    El motor sella `rules_ver` con una constante de compilacion (`rust-e2`)
    que no cambia cuando cambian los YAML. Esta huella si: sha1 de
    nombre+contenido de los packs que entrega reglas_motor().
    """
    t = time.time()
    if _RV_CACHE[1] and (t - _RV_CACHE[0]) < 2.0:
        return _RV_CACHE[1]
    h = hashlib.sha1()
    for f in sorted(Path(reglas_motor()).glob("*.yaml")):
        h.update(f.name.encode())
        h.update(f.read_bytes())
    _RV_CACHE[0], _RV_CACHE[1] = t, h.hexdigest()[:12]
    return _RV_CACHE[1]


def _firma_home(body: bytes) -> str:
    """Firma de portada (M19): solo los scripts src del HTML.

    Medido en 57 pares de portada: `srcs` fue estable 57/57; la longitud
    cambia en 13 de 57 (nonces, contadores) y los hrefs rotan en carruseles
    y listados de noticias. Los hrefs se siguen aparte en `domain_link` para
    detectar solo las secciones nuevas.
    """
    txt = body.decode("utf-8", "replace")
    srcs = sorted({m.group(1).strip() for m in RX_SRC.finditer(txt)})
    return hashlib.sha256("\n".join(srcs).encode("utf-8", "replace")).hexdigest()


def _sin_cambios(dominio: str, t0: float) -> dict:
    return {"dominio": dominio, "sin_cambios": True, "facts": 0, "sev": {},
            "criticos": [], "cab": {}, "html": 0, "js_listados": 0,
            "js_bajados": 0, "inline": 0, "mb": 0.0, "t_idx": 0.0,
            "t_html": round(time.time() - t0, 2), "t_js": 0.0,
            "t_scan": 0.0, "seg": round(time.time() - t0, 2)}


def _diff_preparar(dominio: str, t0: float):
    """M19: mira el estado y decide si se puede saltar el dominio.

    Devuelve (res_sin_cambios | None, previo | None, est | None, comparable,
    solo_home).
    - res_sin_cambios: devolverlo tal cual (304 o portada con firma igual).
    - previo: portada ya bajada en la comprobacion (200 con cambio) para no
      pedirla otra vez.
    - comparable: hay estado valido del mismo ruleset/analysis y se puede
      escanear solo el delta y guardar el nuevo estado.
    - solo_home: la portada cambio de bytes (sha distinto) pero su estructura
      (scripts/links) es la misma -> se escanea solo la portada nueva, sin
      bajar secciones ni JS.
    """
    if not (DIFF and ESTADO is not None):
        return None, None, None, False, False
    try:
        est = ESTADO.carga(dominio)
    except Exception:
        return None, None, None, False, False
    if not est:
        return None, None, None, False, False
    try:
        rv = version_reglas()
    except Exception:
        rv = ""
    if est.get("ruleset_version") != rv or est.get("analysis_version") != ANALISIS:
        return None, None, None, False, False
    base_url = est.get("base_url") or f"https://{dominio}/"
    extra = {}
    if est.get("home_etag"):
        extra["If-None-Match"] = est["home_etag"]
    if est.get("home_lm"):
        extra["If-Modified-Since"] = est["home_lm"]
    r = baja_estado(base_url, extra=extra or None)
    if not r:
        return None, None, est, True, False
    st, cab, cuerpo, _final = r
    if st == 304:
        try:
            ESTADO.toca(dominio)
        except Exception:
            pass
        return _sin_cambios(dominio, t0), None, est, True, False
    if st == 200 and cuerpo:
        sig = _firma_home(cuerpo)
        hdr = cab_slim(cab)
        base_final = _final or base_url
        sha = hashlib.sha256(cuerpo).hexdigest()
        mismo_sig = bool(est.get("home_sig") and sig == est.get("home_sig"))
        mismo_sha = bool(est.get("home_sha") and sha == est.get("home_sha"))
        # Si habia validadores y el servidor responde 200 (no 304):
        # - sin ETag nuevo -> lo tomamos por no cambiado si la firma coincide
        # - ETag igual -> el servidor ignora el condicional; firma manda
        # - ETag distinto -> cambio real aunque la firma coincida
        etag_nuevo = hdr.get("etag")
        etag_viejo = est.get("home_etag")
        cambio_por_etag = bool(etag_viejo and etag_nuevo and etag_nuevo != etag_viejo)
        if mismo_sha and not cambio_por_etag:
            try:
                ESTADO.toca(dominio, home_etag=hdr.get("etag"),
                            home_lm=hdr.get("last-modified"), home_sig=sig,
                            home_sha=sha)
            except Exception:
                pass
            return _sin_cambios(dominio, t0), None, est, True, False
        if cambio_por_etag and mismo_sha:
            # Mismo cuerpo pero ETag nuevo: pudo cambiar solo el JS -> full.
            return None, (base_final, cuerpo, hdr), est, True, False
        if mismo_sig:
            # Mismos scripts src, bytes distintos (nonce, contador, carrusel):
            # solo la portada nueva + secciones que aparezcan como enlace
            # nuevo, sin volver a bajar JS.
            return None, (base_final, cuerpo, hdr), est, True, True
        # La portada cambio de verdad: se reutiliza el cuerpo ya bajado.
        return None, (base_final, cuerpo, hdr), est, True, False
    return None, None, est, True, False


def _manifiesto(dominio: str, piezas, base_url: str):
    """M19: (manifest_hash, [(sha, url)]).

    manifest_hash = sha256(sorted(shas de blobs first-party) + base_url).
    First-party = URL servida por el dominio o un subdominio; los inline y los
    terceros no entran en el hash del manifest (los inline ya van dentro del
    HTML). `shas` guarda TODOS los blobs de la pasada para calcular deltas.
    """
    dom = dominio.lower()
    shas, vistos, fp = [], set(), []
    for et, b in piezas:
        if not b:
            continue
        sha = hashlib.sha256(b).hexdigest()
        if sha in vistos:
            continue
        vistos.add(sha)
        lab = et.partition("\t")[2] if "\t" in et else et
        shas.append((sha, lab[:2000]))
        if not lab or lab.startswith("inline"):
            continue
        try:
            pu = urllib.parse.urlparse(lab)
        except Exception:
            continue
        if _espropio(pu.netloc, dom):
            fp.append(sha)
    manifest = hashlib.sha256(
        ("".join(sorted(fp)) + (base_url or "")).encode("utf-8")).hexdigest()
    return manifest, shas


def _meta_estado(dominio: str, piezas, base_url: str, home_body: bytes,
                 home_cab: dict) -> dict:
    manifest, shas = _manifiesto(dominio, piezas, base_url)
    return {"manifest_hash": manifest, "base_url": base_url, "shas": shas,
            "home_etag": (home_cab or {}).get("etag"),
            "home_lm": (home_cab or {}).get("last-modified"),
            "home_sig": _firma_home(home_body) if home_body else None,
            "home_sha": hashlib.sha256(home_body).hexdigest() if home_body else None}


def _guarda_estado(dominio: str, es: dict) -> None:
    if not (DIFF and ESTADO is not None and es):
        return
    try:
        ESTADO.guarda(dominio, es["manifest_hash"], version_reglas(), ANALISIS,
                      es.get("base_url") or "", es.get("shas") or [],
                      home_etag=es.get("home_etag"), home_lm=es.get("home_lm"),
                      home_sig=es.get("home_sig"), home_sha=es.get("home_sha"))
    except Exception:
        pass


def sella_tiempos(db: Path, ts: int | None = None, analisis: str = "") -> None:
    """first_seen/last_seen + ruleset_version/analysis_version en facts y blobs.

    El motor no escribe marcas de tiempo ni version del ruleset; sin ellas no
    se puede comparar dos barridos fila a fila. Idempotente: ALTER TABLE solo
    si falta la columna y COALESCE conserva las marcas ya puestas.
    """
    import sqlite3
    ts = int(time.time() if ts is None else ts)
    rv = version_reglas()
    an = analisis or ANALISIS
    c = sqlite3.connect(str(db), timeout=30)
    try:
        for tabla in ("facts", "blobs"):
            cols = {r[1] for r in c.execute(f"pragma table_info({tabla})")}
            if not cols:
                continue
            for col, ddl in (("first_seen", "integer"), ("last_seen", "integer"),
                             ("ruleset_version", "text"), ("analysis_version", "text")):
                if col not in cols:
                    c.execute(f"alter table {tabla} add column {col} {ddl}")
            c.execute(
                f"update {tabla} set first_seen=coalesce(first_seen, ?), "
                f"last_seen=coalesce(last_seen, ?), "
                f"ruleset_version=coalesce(ruleset_version, ?), "
                f"analysis_version=coalesce(analysis_version, ?) "
                f"where first_seen is null or last_seen is null "
                f"or ruleset_version is null or analysis_version is null",
                (ts, ts, rv, an))
        c.commit()
    finally:
        c.close()


def escanea(slug: str, p: Path) -> tuple[Path, float]:
    FACTS.mkdir(parents=True, exist_ok=True)
    db = FACTS / f"{slug}.db"
    # El motor escribe en la base si ya existe: sin borrarla, dos corridas
    # seguidas del mismo slug suman sus facts y las cifras dejan de compararse.
    for suf in ("", "-wal", "-shm"):
        try:
            (FACTS / f"{slug}.db{suf}").unlink()
        except FileNotFoundError:
            pass
    env = dict(os.environ, UA_JOBS="2")
    t0 = time.time()
    subprocess.run([str(C.UA_BIN), "scan", slug, str(p), str(FACTS),
                    str(WORK), str(reglas_motor())],
                   capture_output=True, text=True, env=env, timeout=600)
    return db, time.time() - t0


def reporta(db: Path, sha_de: dict, ctx=None) -> dict:
    import sqlite3
    from scanner import context as _cx
    if ctx is None:
        ctx = CTX_ON
    sev, crit = {}, []
    if not db.exists():
        return {"facts": 0, "sev": {}, "criticos": []}
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        cols = {r[1] for r in c.execute("pragma table_info(facts)")}
        cond_sev, cond_crit, pars = "", "where lower(r.sev)='critical'", []
        if ctx and "context" in cols:
            marks = ",".join("?" * len(_cx.KEEP))
            cond_sev = f" where coalesce(f.context,'unknown') in ({marks})"
            cond_crit += f" and coalesce(f.context,'unknown') in ({marks})"
            pars = list(_cx.KEEP)
        sev = dict(c.execute(
            "select lower(coalesce(r.sev,'none')), count(*) from facts f "
            "left join rule_log r on r.rule_id=f.rule_id" + cond_sev + " group by 1",
            pars))
        for rid, val, sha in c.execute(
                "select f.rule_id, f.value, f.blob_hash from facts f "
                "join rule_log r on r.rule_id=f.rule_id " + cond_crit, pars):
            crit.append((rid, (val or "")[:100], sha_de.get(sha, "?")[:110]))
    finally:
        c.close()
    return {"facts": sum(sev.values()), "sev": sev, "criticos": crit}


def prevuelo(doms, hilos: int = 600):
    """Resuelve DNS en bloque. Devuelve (vivos, muertos).

    El tope de 64 hilos que habia aqui era el cuello real: medido, 400 hilos
    dan 47 dominios/s y 900 hilos 98/s con el MISMO resultado (636 vivos de
    1200), asi que subir la concurrencia no inventa ni pierde vivos.
    """
    def uno(d):
        try:
            socket.getaddrinfo(d, 443, proto=socket.IPPROTO_TCP)
            return d
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=max(1, hilos)) as ex:
        vivos = [d for d in ex.map(uno, doms, chunksize=32) if d]
    # Segundo intento para los que fallaron, con menos concurrencia: es la red
    # contra los falsos negativos del resolver del sandbox.
    # El reintento solo compensa con pocos hilos: medido, 400 y 900 hilos dan
    # exactamente los mismos vivos, asi que por encima de 200 no aporta y
    # duplica el coste (los fallos pagan su timeout dos veces).
    if hilos < 200:
        vistos = set(vivos)
        faltan = [d for d in doms if d not in vistos]
        if faltan:
            time.sleep(0.3)
            with ThreadPoolExecutor(max_workers=max(1, hilos // 3)) as ex:
                vivos += [d for d in ex.map(uno, faltan, chunksize=32) if d]
    return vivos, None


def probe_tcp(doms, hilos: int = 400, to: float = 2.0):
    """Descarta hosts que resuelven pero no aceptan conexion en 443 ni 80.

    Un dominio puede resolver y no servir nada (parqueado, filtrado, apagado).
    Aqui se cae en <= 2 s por puerto, que es mas barato que esperar el
    timeout de lectura del HTTP.
    """
    def uno(d):
        for p in (443, 80):
            try:
                s = socket.create_connection((d, p), timeout=to)
                s.close()
                return d
            except Exception:
                continue
        return None
    with ThreadPoolExecutor(max_workers=max(1, hilos)) as ex:
        return [d for d in ex.map(uno, doms, chunksize=16) if d]


def procesa(dominio: str, crawls: list[str], paginas: int, njs: int, procs: int,
            archivo: bool = False):
    t0 = time.time()
    slug = dominio.replace(".", "-")
    res_sc, previo, est, comparable, solo_home = _diff_preparar(dominio, t0)
    if res_sc is not None:
        return res_sc

    t_a = time.time()
    htmls, cabs = vivo_paginas_cab(dominio, 1 if solo_home else paginas, procs,
                                   previo=previo)
    if solo_home and paginas > 1 and htmls:
        try:
            vistos_l = ESTADO.links(dominio) if (DIFF and ESTADO is not None) else set()
        except Exception:
            vistos_l = set()
        cand = _candidatos(htmls[0][0], htmls[0][1], paginas - 1, vistos_l)
        if cand:
            def _baja_sec(u):
                r = baja_vivo(u, con_cab=True)
                return (u, r[0], r[1]) if r else (u, None, None)
            with ThreadPoolExecutor(max_workers=procs) as ex:
                for u, b, hc in ex.map(_baja_sec, cand):
                    if b and len(b) > 300:
                        htmls.append((u, b))
                        cabs[u] = cab_slim(hc)
    t_red = time.time() - t_a
    t_idx = 0.0
    if not htmls and archivo:
        regs = []
        for cr in crawls:
            try:
                keys, rows = carga_cache(cr)
                regs += cand_html(dominio, cr, keys, rows, paginas)
            except Exception:
                continue
            if regs:
                break
        if regs:
            htmls = cosecha_html(regs[:paginas], procs)
        t_idx = time.time() - t0
    t_html = t_red + t_idx
    if not htmls:
        return {"dominio": dominio, "error": "sin HTML", "seg": round(time.time() - t0, 2)}
    _guarda_links(dominio, htmls[0][0], htmls[0][1], [u for u, _ in htmls])

    ranking, inline = extrae(htmls, dominio)
    elegidos = [] if solo_home else [u for u, s in ranking[:njs]]
    cuerpos = []
    t_b = time.time()
    if elegidos:
        def _baja_js(u):
            r = baja_vivo(u, con_cab=True)
            return (u, r[0], r[1]) if r else (u, None, None)
        with ThreadPoolExecutor(max_workers=min(procs, 12)) as ex:
            for u, b, hc in ex.map(_baja_js, elegidos):
                if b:
                    cuerpos.append((u, b))
                    cabs[u] = cab_slim(hc)
    t_js = time.time() - t_b
    piezas = list(htmls) + cuerpos + [("inline", b) for b in inline[:8]]
    estado_meta = None
    if DIFF and ESTADO is not None and htmls:
        hcab = cabs.get(htmls[0][0], {})
        estado_meta = _meta_estado(dominio, piezas, htmls[0][0], htmls[0][1], hcab)
        if comparable and est is not None:
            if est.get("manifest_hash") == estado_meta["manifest_hash"]:
                try:
                    ESTADO.toca(dominio, home_etag=estado_meta.get("home_etag"),
                                home_lm=estado_meta.get("home_lm"),
                                home_sig=estado_meta.get("home_sig"),
                                home_sha=estado_meta.get("home_sha"))
                except Exception:
                    pass
                return _sin_cambios(dominio, t0)
            try:
                viejos = ESTADO.shas(dominio)
            except Exception:
                viejos = set()
            if viejos:
                delta = []
                for et, b in piezas:
                    if not b:
                        continue
                    if hashlib.sha256(b).hexdigest() in viejos:
                        continue
                    delta.append((et, b))
                if not delta:
                    try:
                        ESTADO.toca(dominio, home_etag=estado_meta.get("home_etag"),
                                    home_lm=estado_meta.get("home_lm"),
                                    home_sig=estado_meta.get("home_sig"),
                                    home_sha=estado_meta.get("home_sha"))
                    except Exception:
                        pass
                    return _sin_cambios(dominio, t0)
                piezas = delta
    p, sha_de = pack(slug, piezas)
    if not sha_de:
        return {"dominio": dominio, "error": "sin piezas", "seg": round(time.time() - t0, 2)}
    db, t_scan = escanea(slug, p)
    if SURFACE or SYNTH or CHUNKS:
        _an = analiza_offline(p, sha_de)
        with ALOCK:
            for k in ("forms", "endpoints", "calls", "seg"):
                AN[k] += _an.get(k, 0)
    if CTX_ON:
        from scanner import context as _cx
        _cx.etiqueta_db(str(db), escribir=True)
    r = reporta(db, sha_de)
    sella_tiempos(db)
    if estado_meta is not None:
        _guarda_estado(dominio, estado_meta)
    r.update({"dominio": dominio, "cab": cabs, "html": len(htmls), "js_listados": len(ranking),
              "js_bajados": len(cuerpos), "inline": len(inline),
              "mb": round(p.stat().st_size / 1e6, 2),
              "t_idx": round(t_idx, 2), "t_html": round(t_html, 2),
              "t_js": round(t_js, 2), "t_scan": round(t_scan, 2),
              "seg": round(time.time() - t0, 2)})
    try:
        p.unlink()
    except Exception:
        pass
    return r


def procesa_fetch(dominio: str, paginas: int, njs: int, procs: int):
    """Solo la mitad de red: devuelve las piezas etiquetadas con su dominio.

    El empaquetado y el escaneo se posponen para poder amortizar el motor entre
    muchos dominios. La etiqueta va como "<dominio>\t<url>" para poder atribuir
    despues cada fact a su origen.
    """
    t0 = time.time()
    res_sc, previo, est, comparable, solo_home = _diff_preparar(dominio, t0)
    if res_sc is not None:
        return res_sc
    htmls, cabs = vivo_paginas_cab(dominio, 1 if solo_home else paginas, procs,
                                   previo=previo)
    if solo_home and paginas > 1 and htmls:
        try:
            vistos_l = ESTADO.links(dominio) if (DIFF and ESTADO is not None) else set()
        except Exception:
            vistos_l = set()
        cand = _candidatos(htmls[0][0], htmls[0][1], paginas - 1, vistos_l)
        if cand:
            def _baja_sec(u):
                r = baja_vivo(u, con_cab=True)
                return (u, r[0], r[1]) if r else (u, None, None)
            with ThreadPoolExecutor(max_workers=procs) as ex:
                for u, b, hc in ex.map(_baja_sec, cand):
                    if b and len(b) > 300:
                        htmls.append((u, b))
                        cabs[u] = cab_slim(hc)
    if not htmls:
        return {"dominio": dominio, "error": "sin HTML", "seg": round(time.time() - t0, 2)}
    _guarda_links(dominio, htmls[0][0], htmls[0][1], [u for u, _ in htmls])
    t_h = time.time() - t0
    ranking, inline = extrae(htmls, dominio)
    elegidos = [] if solo_home else [u for u, s in ranking[:njs]]
    cuerpos = []
    t_j0 = time.time()
    if elegidos:
        def _baja_js(u):
            r = baja_vivo(u, con_cab=True)
            return (u, r[0], r[1]) if r else (u, None, None)
        with ThreadPoolExecutor(max_workers=min(procs, 12)) as ex:
            for u, b, hc in ex.map(_baja_js, elegidos):
                if b:
                    cuerpos.append((u, b))
                    cabs[u] = cab_slim(hc)
    piezas = [(f"{dominio}\t{u}", b) for u, b in list(htmls) + cuerpos]
    piezas += [(f"{dominio}\tinline{i}", b) for i, b in enumerate(inline[:8])]
    out = {"dominio": dominio, "piezas": piezas, "cab": cabs, "html": len(htmls),
            "js_listados": len(ranking), "js_bajados": len(cuerpos),
            "inline": len(inline), "t_html": round(t_h, 2),
            "t_js": round(time.time() - t_j0, 2), "seg": round(time.time() - t0, 2)}
    if DIFF and ESTADO is not None:
        hcab = cabs.get(htmls[0][0], {})
        estado_meta = _meta_estado(dominio, piezas, htmls[0][0], htmls[0][1], hcab)
        if comparable and est is not None:
            if est.get("manifest_hash") == estado_meta["manifest_hash"]:
                try:
                    ESTADO.toca(dominio, home_etag=estado_meta.get("home_etag"),
                                home_lm=estado_meta.get("home_lm"),
                                home_sig=estado_meta.get("home_sig"),
                                home_sha=estado_meta.get("home_sha"))
                except Exception:
                    pass
                return _sin_cambios(dominio, t0)
            try:
                viejos = ESTADO.shas(dominio)
            except Exception:
                viejos = set()
            if viejos:
                delta = []
                for et, b in piezas:
                    if not b:
                        continue
                    if hashlib.sha256(b).hexdigest() in viejos:
                        continue
                    delta.append((et, b))
                if not delta:
                    try:
                        ESTADO.toca(dominio, home_etag=estado_meta.get("home_etag"),
                                    home_lm=estado_meta.get("home_lm"),
                                    home_sig=estado_meta.get("home_sig"),
                                    home_sha=estado_meta.get("home_sha"))
                    except Exception:
                        pass
                    return _sin_cambios(dominio, t0)
                out["piezas"] = delta
        out["estado"] = estado_meta
    return out


def pack_stream(path: Path, lotes: list[dict]) -> tuple[dict, int]:
    """Escribe UN pack con las piezas de muchos dominios.

    Devuelve sha -> [etiquetas]. Un mismo blob (un bundle compartido por varios
    dominios) se escribe UNA vez pero se atribuye a todos sus origenes, para que
    los facts por dominio sigan siendo comparables con el modo aislado.
    """
    sha_de, vistos, n = {}, set(), 0
    cuerpos = {}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        for r in lotes:
            for etiqueta, body in r.get("piezas", []):
                if not body:
                    continue
                sha = hashlib.sha256(body).hexdigest()
                if sha in vistos:
                    if etiqueta not in sha_de[sha]:
                        sha_de[sha].append(etiqueta)
                    continue
                vistos.add(sha)
                cuerpos[sha] = body
                f.write(b"\n<<<SHA:" + sha.encode() + b">>>\n")
                f.write(body)
                f.write(b"\n<<<END>>>\n")
                sha_de[sha] = [etiqueta]
                n += 1
    if STORE is not None:
        STORE.guarda(sha_de, cuerpos)
    return sha_de, n


def reporta_lote(db: Path, sha_de: dict, dominios: list[str],
                 ctx=None) -> dict:
    """Reparte los facts del pack unico por dominio, usando las etiquetas.

    ctx=True (M1) cuenta solo los facts cuya etiqueta de contexto sobrevive a
    la politica de supresion (KEEP: string_literal/config); exige haber
    ejecutado antes ``context.etiqueta_db(db, escribir=True)``.
    """
    import sqlite3
    from scanner import context as _cx
    if ctx is None:
        ctx = CTX_ON
    por = {d: {"facts": 0, "sev": {}, "criticos": []} for d in dominios}
    if not db.exists():
        return por
    # Tabla de atribucion: el motor escribe facts por hash de blob y sin URL.
    # Esto permite llevar CUALQUIER regla (no solo las criticas) a su dominio.
    try:
        w = sqlite3.connect(str(db), timeout=30)
        w.execute("create table if not exists blobs(sha text not null, dominio text not null, "
                  "url text not null, primary key(sha, dominio, url))")
        w.executemany(
            "insert or replace into blobs(sha,dominio,url) values(?,?,?)",
            [(sha, et.partition("	")[0], et.partition("	")[2])
             for sha, ets in sha_de.items() for et in ets])
        w.commit()
        w.close()
    except Exception:
        pass
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        cols = {r[1] for r in c.execute("pragma table_info(facts)")}
        col_ctx = ", coalesce(f.context,'unknown')" if (ctx and "context" in cols) else ", ''"
        for rid, val, sha, sev, etq in c.execute(
                "select f.rule_id, f.value, f.blob_hash, lower(coalesce(r.sev,'none'))"
                + col_ctx +
                " from facts f left join rule_log r on r.rule_id=f.rule_id"):
            if ctx and etq not in _cx.KEEP:
                continue
            for et in sha_de.get(sha, []):
                d, _, url = et.partition("\t")
                if d not in por:
                    continue
                por[d]["facts"] += 1
                por[d]["sev"][sev] = por[d]["sev"].get(sev, 0) + 1
                if sev == "critical":
                    por[d]["criticos"].append((rid, (val or "")[:400], url[:110]))
    finally:
        c.close()
    return por


def analiza_offline(p: Path, sha_de: dict) -> dict:
    """M9/M10 sobre el pack recien escaneado (0 peticiones, CPU).

    Ejecuta `surface.corre` (formularios, endpoints, params, flujos) y/o
    `synth.corre` (endpoints JS sintetizados) y los vuelca a la sqlite comun
    `ANDB` (`_endpoints.db`).  El manifiesto es `sha_de` de massjs: se toma
    la primera URL atribuida a cada blob.
    """
    r = {}
    if not (SURFACE or SYNTH or CHUNKS):
        return r
    from scanner import surface as _sf
    from scanner import synth as _sy
    man = {sha: ets[0].partition("\t")[2] for sha, ets in sha_de.items() if ets}
    with ALOCK:
        if SURFACE:
            a = _sf.corre([p], man=man, db=str(ANDB))
            r["forms"] = a.get("forms", 0)
            r["endpoints"] = r.get("endpoints", 0) + a.get("endpoints", 0)
            r["html_params"] = a.get("html_params", 0)
            r["seg"] = r.get("seg", 0.0) + a.get("seg", 0.0)
        if SYNTH:
            b = _sy.corre([p], man=man, db=str(ANDB))
            r["endpoints"] = r.get("endpoints", 0) + b.get("endpoints", 0)
            r["calls"] = b.get("calls", 0)
            r["reconstructible"] = b.get("reconstructible", 0)
            r["seg"] = r.get("seg", 0.0) + b.get("seg", 0.0)
    if CHUNKS:
        from scanner import chunks as _ch
        filas = []
        docs = 0
        for sha, blob in _sf.itera_pack(p):
            url = man.get(sha, "")
            if not url:
                continue
            txt = blob.decode("utf-8", "replace")
            try:
                a = _ch.analiza(txt, url, CHUNKS)
            except Exception:
                continue
            docs += 1
            if a.get("chunks") or a.get("sourcemaps") or a.get("data"):
                filas.append({
                    "sha": sha, "url": url,
                    "dominio": (sha_de.get(sha) or [""])[0].partition("\t")[0],
                    "bundler": a.get("bundler"), "build_id": a.get("build_id"),
                    "chunks": a.get("chunks"), "sourcemaps": a.get("sourcemaps"),
                    "data": a.get("data")})
        with CLOCK:
            CHUNK_ROWS.extend(filas)
            CHAN["docs"] += docs
            for f in filas:
                CHAN["chunks"] += len(f["chunks"])
                CHAN["maps"] += len(f["sourcemaps"])
                CHAN["data"] += len(f["data"])
        r["chunks"] = sum(len(f["chunks"]) for f in filas)
        r["maps"] = sum(len(f["sourcemaps"]) for f in filas)
        r["chunk_docs"] = len(filas)
    return r


def main():
    ap = argparse.ArgumentParser(description="MassJS: JS primero, crawl nunca")
    ap.add_argument("dominios", nargs="*")
    ap.add_argument("--lote", help="fichero con un dominio por linea")
    ap.add_argument("--crawl", default="CC-MAIN-2025-05")
    ap.add_argument("--home", action="store_true",
                    help="modo masscanjs: solo la portada. Es el comportamiento "
                         "por defecto; --paginas N lo desactiva")
    ap.add_argument("--paginas", type=int, default=1,
                    help="secciones de primer nivel a visitar ademas de la portada "
                         "(1 = solo portada, el defecto)")
    ap.add_argument("--js", type=int, default=16)
    ap.add_argument("--par", type=int, default=16)
    ap.add_argument("--archivo", action="store_true",
                    help="si el sitio no responde, sacar el HTML de Common Crawl")
    ap.add_argument("--batch", type=int, default=300,
                    help="0 = un pack y un scan por dominio (lento pero aislado). "
                         "N = un solo pack y un solo scan por cada N dominios "
                         "(amortiza el build de 540 reglas, ~1,85 s cada vez)")
    ap.add_argument("--overlap", type=int, default=2,
                    help="hilos que escanean mientras se sigue bajando (0 = serie)")
    ap.add_argument("--fases", action="store_true", help="imprime red/pack/scan por tanda")
    ap.add_argument("--to-con", type=float, default=3.0, help="timeout de conexion TCP (s)")
    ap.add_argument("--to-read", type=float, default=12.0, help="timeout de lectura (s)")
    ap.add_argument("--sin-dns", action="store_true", help="no hacer prevuelo DNS en bloque")
    ap.add_argument("--dns-hilos", type=int, default=600, help="hilos del prevuelo DNS")
    ap.add_argument("--sin-tcp", action="store_true", help="no probar conexion TCP tras el DNS")
    ap.add_argument("--tcp-hilos", type=int, default=400, help="hilos de la prueba TCP")
    ap.add_argument("--tcp-to", type=float, default=2.0, help="timeout de la prueba TCP (s)")
    ap.add_argument("--breadth", action="store_true",
                    help="M12: tras escanear cada tanda, verifica en vivo las "
                         "precondiciones de los facts (RTDB, sourcemap, GraphQL, "
                         "Swagger, Actuator). Solo lectura; off por defecto")
    ap.add_argument("--breadth-dir", default="",
                    help="carpeta del jsonl de hallazgos (defecto WORK)")
    ap.add_argument("--derivados", action="store_true",
                    help="M25: tras escanear cada tanda, prueba en vivo los "
                         "recursos cloud deducidos de los facts (buckets S3/GCS/"
                         "Firebase Storage y RTDB por project id). Solo lectura")
    ap.add_argument("--derivados-dir", default="",
                    help="carpeta del jsonl de derivados (defecto WORK)")
    ap.add_argument("--postscan", action="store_true",
                    help="M26: al terminar, comprueba en vivo los subproductos ya "
                         "guardados: X-Pingback (XML-RPC system.listMethods) de las "
                         "cabeceras de run.json y paneles login/admin no visitados de "
                         "estado.db (necesita --diff). Solo lectura; off por defecto")
    ap.add_argument("--postscan-dir", default="",
                    help="carpeta del jsonl de postscan (defecto WORK)")
    ap.add_argument("--verify", action="store_true",
                    help="M14: al terminar, valida con oráculos (sólo lectura, con "
                         "caché) los valores únicos de facts critical contra el "
                         "servicio de su proveedor. Off por defecto")
    ap.add_argument("--verify-db", default="",
                    help="M14: sqlite de caché de validaciones (defecto WORK/validations.db)")
    ap.add_argument("--verify-dir", default="",
                    help="M14: carpeta del jsonl _verify.jsonl (defecto WORK)")
    ap.add_argument("--verify-hilos", type=int, default=8,
                    help="M14: concurrencia de oráculos (máx 8)")
    ap.add_argument("--ctx", action="store_true",
                    help="M1: etiqueta cada fact por contexto sobre ctx y cuenta "
                         "sólo los de string_literal/config (supresión de ruido, "
                         "~70%% menos facts; la columna context queda en la base)")
    ap.add_argument("--surface", action="store_true",
                    help="M9: tras escanear cada tanda, extrae la superficie HTML del "
                         "pack (forms/endpoints/params/flujos) a una sqlite común "
                         "(--analisis-db, defecto WORK/_endpoints.db)")
    ap.add_argument("--synth", action="store_true",
                    help="M10: tras escanear cada tanda, sintetiza endpoints desde JS/HTML "
                         "(se suma a la misma sqlite de --analisis-db)")
    ap.add_argument("--analisis-db", default="",
                    help="sqlite de salida de M9/M10 (defecto WORK/_endpoints.db)")
    ap.add_argument("--chunks", type=int, default=0, metavar="N",
                    help="M11: tras escanear cada tanda analiza los JS del pack "
                         "(chunks dinámicos, sourcemaps, _next/data) con tope N por "
                         "documento; N>0 activa, 0 apaga")
    ap.add_argument("--chunks-out", default="",
                    help="jsonl de salida de M11 (defecto WORK/_chunks.jsonl)")
    ap.add_argument("--store", default="",
                    help="M16: directorio del blob store content-addressed; "
                         "guarda los bytes de cada tanda para re-analizar sin red")
    ap.add_argument("--store-max", type=float, default=50.0,
                    help="tope blando del store en GB (por defecto 50)")
    ap.add_argument("--diff", action="store_true",
                    help="M19: estado por dominio entre pasadas; con 304 o firma "
                         "de portada igual no se bajan secciones ni JS, y si "
                         "cambia solo se escanea el delta de blobs")
    ap.add_argument("--estado", default="",
                    help="M19: sqlite de estado (defecto WORK/_estado.db)")
    ap.add_argument("--adaptativo", action="store_true",
                    help="M20: secciones en grupos de 2 y parar tras 2 grupos "
                         "sin script src first-party ni endpoints nuevos")
    ap.add_argument("--json", help="escribir el resumen aqui")
    a = ap.parse_args()
    global STORE, ESTADO, DIFF, ADAPTATIVO, CTX_ON, SURFACE, SYNTH, ANDB, CHUNKS
    DIFF = bool(a.diff)
    ADAPTATIVO = bool(a.adaptativo)
    CTX_ON = bool(a.ctx)
    CHUNKS = max(0, int(a.chunks or 0))
    SURFACE = bool(a.surface)
    SYNTH = bool(a.synth)
    ANDB = Path(a.analisis_db) if a.analisis_db else WORK / "_endpoints.db"
    if SURFACE or SYNTH or CHUNKS:
        ANDB.parent.mkdir(parents=True, exist_ok=True)
    PET["n"] = 0
    if a.store:
        from scanner import store as _st
        STORE = _st.Store(a.store, max_bytes=int(a.store_max * (1 << 30)))
    if DIFF:
        from scanner import estado as _es
        ESTADO = _es.Estado(a.estado or (WORK / "_estado.db"))

    doms = list(a.dominios)
    if a.lote:
        doms += [l.strip() for l in Path(a.lote).read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.startswith("#")]
    doms = list(dict.fromkeys(
        d.strip().lower().replace("https://", "").replace("http://", "").strip("/")
        for d in doms if d.strip()))
    if not doms:
        ap.error("sin dominios")
    global TO_CON, TO_READ
    TO_CON, TO_READ = a.to_con, a.to_read
    if a.home:
        a.paginas = 1
    a.paginas = max(1, a.paginas)
    if not a.sin_dns and not a.archivo:
        t_d = time.time()
        antes = len(doms)
        doms, _ = prevuelo(doms, a.dns_hilos)
        print(f"prevuelo DNS: {antes - len(doms)} sin resolver de {antes} "
              f"({time.time() - t_d:.1f} s)", flush=True)
        if not a.sin_tcp and doms:
            t_t = time.time()
            antes = len(doms)
            doms = probe_tcp(doms, a.tcp_hilos, a.tcp_to)
            print(f"prueba TCP: {antes - len(doms)} sin puerto abierto de {antes} "
                  f"({time.time() - t_t:.1f} s)", flush=True)
    crawls = [c.strip() for c in a.crawl.split(",") if c.strip()]

    print(f"MassJS: {len(doms)} dominios · {"portada" if a.paginas == 1 else str(a.paginas) + " paginas"} · "
          f"{a.js} JS · par={a.par}", flush=True)
    t0 = time.time()
    if a.archivo:
        for cr in crawls:
            try:
                keys, _ = carga_cache(cr)
                print(f"  indice {cr}: {len(keys):,} claves", flush=True)
            except Exception as e:
                print(f"  indice {cr}: {type(e).__name__}", flush=True)

    res = []
    DV = {"checks": 0, "requests": 0, "findings": 0}
    if a.batch > 0:
        import threading
        pend = queue.Queue()
        lock = threading.Lock()
        cont = {"n": 0}
        BR = {"checks": 0, "requests": 0, "findings": 0}

        def _fila(h, por, nbytes, nb, t_scan):
            d = h["dominio"]
            r = dict(por.get(d, {"facts": 0, "sev": {}, "criticos": []}))
            r.update({"dominio": d, "cab": h.get("cab", {}), "html": h["html"], "js_listados": h["js_listados"],
                      "js_bajados": h["js_bajados"], "inline": h["inline"],
                      "mb": round(nbytes / 1e6 / max(nb, 1), 2),
                      "t_idx": 0.0, "t_html": h.get("t_html", 0.0),
                      "t_js": h.get("t_js", 0.0), "t_scan": round(t_scan / max(nb, 1), 2),
                      "seg": round(h["seg"] + t_scan / max(nb, 1), 2)})
            return r

        def _tanda(ini, hechos, buenos, t_red):
            slug = f"batch{ini:05d}"
            p = WORK / f"{slug}.pack"
            t0 = time.time()
            sha_de, nblobs = pack_stream(p, buenos)
            t_pack = time.time() - t0
            db, t_scan = escanea(slug, p)
            t0 = time.time()
            t_an = 0.0
            if SURFACE or SYNTH or CHUNKS:
                _an = analiza_offline(p, sha_de)
                t_an = time.time() - t0
                with ALOCK:
                    for k in ("forms", "endpoints", "calls", "seg"):
                        AN[k] += _an.get(k, 0)
                if a.fases:
                    print(f"  analisis {slug}: {_an.get('endpoints', 0)} endpoints "
                          f"{_an.get('forms', 0)} forms {_an.get('seg', 0):.1f}s", flush=True)
            t0c = time.time()
            if CTX_ON:
                from scanner import context as _cx
                _cx.etiqueta_db(str(db), escribir=True)
            t_ctx = time.time() - t0c
            t0r = time.time()
            por = reporta_lote(db, sha_de, [h["dominio"] for h in buenos])
            t_rl = time.time() - t0r
            t0s = time.time()
            sella_tiempos(db)
            t_st = time.time() - t0s
            t0e = time.time()
            if DIFF and ESTADO is not None:
                for h in buenos:
                    if h.get("estado"):
                        _guarda_estado(h["dominio"], h["estado"])
            t_est = time.time() - t0e
            t_rep = time.time() - t0
            if a.breadth and db.exists():
                try:
                    from scanner import breadth as _br
                except Exception:
                    _br = None
                if _br is not None:
                    t0b = time.time()
                    bdir = Path(a.breadth_dir) if a.breadth_dir else WORK
                    bdir.mkdir(parents=True, exist_ok=True)
                    r_br = _br.run_db(db, str(bdir / "_breadth.jsonl"), 8,
                                      a.to_con, a.to_read)
                    with lock:
                        for k in ("checks", "requests", "findings"):
                            BR[k] += r_br.get(k, 0)
                    if a.fases:
                        print(f"  breadth {slug}: {r_br.get('checks')} checks "
                              f"{r_br.get('findings')} hit {time.time() - t0b:.1f}s",
                              flush=True)
            if a.derivados and db.exists():
                try:
                    from scanner import derivados as _dv
                except Exception:
                    _dv = None
                if _dv is not None:
                    t0d = time.time()
                    ddir = Path(a.derivados_dir) if a.derivados_dir else WORK
                    ddir.mkdir(parents=True, exist_ok=True)
                    r_dv = _dv.run_db(db, str(ddir / "_derivados.jsonl"), 8,
                                      a.to_con, a.to_read)
                    with lock:
                        for k in ("checks", "requests", "findings"):
                            DV[k] += r_dv.get(k, 0)
                    if a.fases:
                        print(f"  derivados {slug}: {r_dv.get('checks')} checks "
                              f"{r_dv.get('findings')} hit {time.time() - t0d:.1f}s",
                              flush=True)
            if a.fases:
                print(f"  fases {slug}: red {t_red:6.1f}s pack {t_pack:5.2f}s "
                      f"scan {t_scan:6.1f}s reporte {t_rep:5.2f}s "
                      f"(analisis {t_an:.1f}s ctx {t_ctx:.1f}s reporta {t_rl:.2f}s "
                      f"sella {t_st:.2f}s estado {t_est:.2f}s) blobs {nblobs}", flush=True)
            nb = len(buenos)
            try:
                nbytes = p.stat().st_size
            except Exception:
                nbytes = 0
            out = [_fila(h, por, nbytes, nb, t_scan) for h in buenos]
            out += [h for h in hechos if "piezas" not in h]
            try:
                p.unlink()
            except Exception:
                pass
            return out

        def _imprime(out):
            for r in out:
                if "dominio" not in r:
                    continue
                with lock:
                    cont["n"] += 1
                    k = cont["n"]
                sev = r.get("sev", {})
                print(f"[{k:3}/{len(doms)}] {r['dominio']:30} {r.get('seg', 0):6.2f}s "
                      f"{r.get('html', 0):2}h {r.get('js_bajados', 0):2}/{r.get('js_listados', 0):3}js "
                      f"{r.get('facts', 0):6}f crit={sev.get('critical', 0)} high={sev.get('high', 0)}",
                      flush=True)

        def _hilo():
            while True:
                it = pend.get()
                try:
                    if it is None:
                        return
                    try:
                        out = _tanda(*it)
                    except Exception as e:
                        ini, hechos, buenos, _ = it
                        out = [{"dominio": h["dominio"],
                                "error": f"{type(e).__name__}: {str(e)[:80]}"}
                               for h in buenos]
                        print(f"  ERROR tanda {ini}: {type(e).__name__}: {e}", flush=True)
                    with lock:
                        res.extend(out)
                    _imprime(out)
                finally:
                    pend.task_done()

        hilos = []
        if a.overlap > 0:
            for _ in range(max(1, a.overlap)):
                t = threading.Thread(target=_hilo, daemon=True)
                t.start()
                hilos.append(t)

        for ini in range(0, len(doms), a.batch):
            tanda = doms[ini:ini + a.batch]
            t_b = time.time()
            hechos = []
            with ThreadPoolExecutor(max_workers=max(1, a.par)) as ex:
                futs = {ex.submit(procesa_fetch, d, a.paginas, a.js, 8): d for d in tanda}
                for f in as_completed(futs):
                    try:
                        hechos.append(f.result())
                    except Exception as e:
                        hechos.append({"dominio": futs[f], "error": f"{type(e).__name__}"})
            t_red = time.time() - t_b
            buenos = [h for h in hechos if "piezas" in h]
            if not buenos:
                with lock:
                    res.extend(hechos)
                continue
            if a.overlap > 0:
                pend.put((ini, hechos, buenos, t_red))
            else:
                out = _tanda(ini, hechos, buenos, t_red)
                res.extend(out)
                _imprime(out)

        if a.overlap > 0:
            for _ in hilos:
                pend.put(None)
            pend.join()
    else:
        with ThreadPoolExecutor(max_workers=max(1, a.par)) as ex:
            futs = {ex.submit(procesa, d, crawls, a.paginas, a.js, 8, a.archivo): d
                    for d in doms}
            for i, f in enumerate(as_completed(futs), 1):
                try:
                    r = f.result()
                except Exception as e:
                    r = {"dominio": futs[f], "error": f"{type(e).__name__}: {str(e)[:60]}"}
                res.append(r)
                if "error" in r:
                    print(f"[{i:3}/{len(doms)}] {r['dominio']:30} ERROR {r['error']}", flush=True)
                else:
                    sev = r["sev"]
                    print(f"[{i:3}/{len(doms)}] {r['dominio']:30} {r['seg']:6.2f}s "
                          f"{r['html']:2}h {r['js_bajados']:2}/{r['js_listados']:3}js "
                          f"{r['mb']:5.2f}MB {r['facts']:6}f "
                          f"crit={sev.get('critical',0)} high={sev.get('high',0)}", flush=True)

    tot = time.time() - t0
    ok = [r for r in res if "error" not in r]
    print(f"\n== {len(ok)}/{len(doms)} dominios en {tot:.1f}s "
          f"({tot / max(len(doms),1):.2f}s/dominio)", flush=True)
    if ok:
        print(f"   facts {sum(r['facts'] for r in ok)} · "
              f"critical {sum(r['sev'].get('critical',0) for r in ok)} · "
              f"high {sum(r['sev'].get('high',0) for r in ok)} · "
              f"js {sum(r['js_bajados'] for r in ok)}", flush=True)
        for k in ("t_html", "t_js", "t_scan"):
            print(f"   {k}: {sum(r[k] for r in ok) / len(ok):.2f}s/dominio", flush=True)
        for r in ok:
            for rid, val, url in r["criticos"]:
                print(f"   [crit] {rid:22} {val[:58]:60} {url[:66]}", flush=True)
    if a.breadth:
        print(f"   breadth: {BR['checks']} checks · {BR['requests']} req · "
              f"{BR['findings']} hallazgos", flush=True)
    if a.derivados:
        print(f"   derivados: {DV['checks']} checks · {DV['requests']} req · "
              f"{DV['findings']} hallazgos", flush=True)
    if a.surface or a.synth:
        print(f"   analisis: {AN['forms']} forms · {AN['endpoints']} endpoints · "
              f"{AN['calls']} llamadas js · {AN['seg']:.1f}s", flush=True)
    if CHUNKS:
        cout = Path(a.chunks_out) if a.chunks_out else WORK / "_chunks.jsonl"
        cout.parent.mkdir(parents=True, exist_ok=True)
        with open(cout, "w", encoding="utf-8") as fh:
            for f in CHUNK_ROWS:
                fh.write(json.dumps(f, ensure_ascii=False) + "\n")
        print(f"   chunks: {CHAN['docs']} docs · {CHAN['chunks']} chunks · "
              f"{CHAN['maps']} maps · {CHAN['data']} data · "
              f"{len(CHUNK_ROWS)} filas -> {cout}", flush=True)
    if a.verify:
        from scanner import verify_dispatch as _vd
        vdir = Path(a.verify_dir) if a.verify_dir else WORK
        vdir.mkdir(parents=True, exist_ok=True)
        vdb = a.verify_db or str(vdir / "validations.db")
        dbs = sorted(Path(FACTS).glob("*.db"))
        t_v = time.time()
        items = _vd.items_de_facts(dbs, dominios={r["dominio"] for r in ok})
        r_v = _vd.procesa(items, db=vdb, hilos=a.verify_hilos)
        with open(vdir / "_verify.jsonl", "w", encoding="utf-8") as fh:
            json.dump(r_v, fh, ensure_ascii=False, indent=1)
        est = {}
        for row in r_v:
            est[row["state"]] = est.get(row["state"], 0) + 1
        print(f"   verify: {len(r_v)} valores · {est} ({time.time() - t_v:.1f}s)",
              flush=True)
    if a.postscan:
        from scanner import postscan as _ps
        psdir = Path(a.postscan_dir) if a.postscan_dir else WORK
        psdir.mkdir(parents=True, exist_ok=True)
        est_p = ESTADO.path if ESTADO is not None else str(
            Path(a.estado) if a.estado else (WORK / "_estado.db"))
        t_ps = time.time()
        r_ps = _ps.run(rows=ok, estado=est_p, out=str(psdir / "_postscan.jsonl"),
                       workers=8, tc=a.to_con, tr=a.to_read)
        print(f"   postscan: {r_ps['checks']} checks · {r_ps['requests']} req · "
              f"{r_ps['findings']} hallazgos ({time.time() - t_ps:.1f}s)", flush=True)
    print(f"   peticiones: {PET['n']}", flush=True)
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"   resumen en {a.json}", flush=True)


if __name__ == "__main__":
    main()
