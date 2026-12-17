"""MassJS instrumentado con MagataGraph.

Corre una tanda real y pequeña (4 dominios) de massjs: DNS, TCP, portada,
extracción de scripts, bundles, pack, motor uatools y atribución de hechos.
Cada etapa es un bloque decorado; el anidamiento real produce los electrones.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

AQUI = Path(__file__).resolve().parent
MASSJS = AQUI.parent
sys.path.insert(0, str(AQUI))
sys.path.insert(0, str(MASSJS))
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

RUN = AQUI / "_run"
shutil.rmtree(RUN, ignore_errors=True)
(RUN / "work").mkdir(parents=True, exist_ok=True)
(RUN / "facts").mkdir(parents=True, exist_ok=True)
os.environ["MASSJS_WORK"] = str(RUN / "work")
os.environ["MASSJS_FACTS"] = str(RUN / "facts")
os.environ["MASSJS_ANALISIS"] = "base"
os.environ["MASSJS_CTX"] = "0"
os.environ["PYTHONIOENCODING"] = "utf-8"
os.environ.pop("MASSJS_SOCKS", None)

from magatagraph.runtime import MagataGraph  # noqa: E402
import massjs as M  # noqa: E402

M.TO_CON = 3.0
M.TO_READ = 8.0

TRAZA = AQUI / "grabaciones" / "demo.jsonl"
TRAZA.parent.mkdir(parents=True, exist_ok=True)
TRAZA.unlink(missing_ok=True)
rt = MagataGraph(TRAZA)

LOTE = ["abv.com.mx", "acad.com.mx", "abogadosmonterrey.com.mx", "abraxas.mx"]
NJS = 5


@rt.bloque("lote.entrada")
def cargar_lote():
    p = RUN / "lote.txt"
    p.write_text("\n".join(LOTE) + "\n", encoding="utf-8")
    vistos, out = set(), []
    for linea in p.read_text(encoding="utf-8").splitlines():
        d = linea.strip().lower().lstrip(".")
        if d and d not in vistos:
            vistos.add(d)
            out.append(d)
    return out


@rt.bloque("dns.prevuelo")
def resolver(doms):
    vivos, _ = M.prevuelo(doms, 64)
    return vivos


@rt.bloque("tcp.sonda")
def sondear_tcp(doms):
    vivos = set(M.probe_tcp(doms, 64, 2.0))
    return [d for d in doms if d in vivos]


@rt.bloque("red.portada")
def traer_portada(dominio):
    for esq in ("https", "http"):
        r = M.baja_vivo(f"{esq}://{dominio}/", tope=3_000_000,
                        to_conn=M.TO_CON, to_read=M.TO_READ, con_cab=True)
        if r:
            return r
    return None


@rt.bloque("html.extraer")
def extraer_html(dominio, htmls):
    return M.extrae(htmls, dominio)


@rt.bloque("red.bundles")
def bajar_js(url):
    return M.baja_vivo(url, tope=3_000_000, to_conn=M.TO_CON, to_read=M.TO_READ)


@rt.bloque("tanda.procesar")
def procesar_dominio(dominio):
    r = traer_portada(dominio)
    if not r:
        return {"dominio": dominio, "piezas": [], "error": "sin portada"}
    cuerpo, _cab = r
    url = f"https://{dominio}/"
    htmls = [(url, cuerpo)]
    ranking, inline = extraer_html(dominio, htmls)
    piezas = [(f"{dominio}\t{url}", cuerpo)]
    for i, trozo in enumerate(inline[:6]):
        piezas.append((f"{dominio}\thttps://{dominio}/#inline{i}", trozo))
    n_js = 0
    for u, _s in ranking[:NJS]:
        b = bajar_js(u)
        if b:
            piezas.append((f"{dominio}\t{u}", b))
            n_js += 1
    return {"dominio": dominio, "piezas": piezas, "js_listados": len(ranking),
            "js_bajados": n_js, "inline": len(inline)}


@rt.bloque("pack.empaquetar")
def empaquetar(lotes, ruta):
    return M.pack_stream(ruta, lotes)


@rt.bloque("motor.escanear")
def escanear(pack, slug):
    return M.escanea(slug, pack)


@rt.bloque("facts.reportar")
def reportar(db, sha_de, dominios):
    r = M.reporta_lote(db, sha_de, dominios)
    try:
        M.sella_tiempos(db)
    except Exception:
        pass
    return r


@rt.bloque("lote.orquestar")
def ejecutar():
    doms = cargar_lote()
    vivos = resolver(doms)
    if vivos:
        vivos = sondear_tcp(list(vivos))
    lotes = []
    for d in vivos:
        r = procesar_dominio(d)
        if r.get("piezas"):
            lotes.append(r)
    pack = RUN / "tanda.pack"
    sha_de, n = empaquetar(lotes, pack)
    db, seg_scan = escanear(pack, "massjs_graph")
    reporta = reportar(db, sha_de, [l["dominio"] for l in lotes])
    total = sum(x.get("facts", 0) for x in reporta.values())
    crit = sum(len(x.get("criticos", [])) for x in reporta.values())
    resumen = {
        "dominios": [l["dominio"] for l in lotes],
        "piezas": sum(len(l["piezas"]) for l in lotes),
        "blobs_unicos": n,
        "pack_bytes": pack.stat().st_size if pack.exists() else 0,
        "facts": total,
        "criticos": crit,
        "seg_scan": round(seg_scan, 2),
        "por_dominio": {k: v.get("facts", 0) for k, v in reporta.items()},
    }
    (AQUI / "resumen.json").write_text(json.dumps(resumen, ensure_ascii=False, indent=2),
                                       encoding="utf-8")
    print(json.dumps(resumen, ensure_ascii=False, indent=2))
    return resumen


if __name__ == "__main__":
    t0 = time.time()
    ejecutar()
    print(f"traza: {TRAZA} ({TRAZA.stat().st_size} B) en {time.time()-t0:.1f}s")
