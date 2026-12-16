"""Barrido por partes con profundidad configurable (home + N-1 secciones).

Igual que _corre_1m.py pero con --paginas en vez de --home, para poder aplicar
una profundidad minima util sin pagar el precio de la portada sola.

Entorno:
  FUENTE     lista de dominios (defecto ../dominios-intl/_csv_pend.txt)
  PREFIJO    nombre de los JSON y del log (defecto csv)
  POR_PARTE  dominios por parte (defecto 20000)
  PAGINAS    home + PAGINAS-1 secciones (defecto 8)
  PAR / JS / BATCH / TCP_HILOS
"""
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FUENTE = os.environ.get("FUENTE") or os.path.join(HERE, "..", "dominios-intl", "_csv_pend.txt")
PREFIJO = os.environ.get("PREFIJO", "csv")
PARTES = os.path.join(HERE, "_partes")
EXP = os.path.join(HERE, "_exp")
POR_PARTE = int(os.environ.get("POR_PARTE", "20000"))
PAR = os.environ.get("PAR", "128")
JS = os.environ.get("JS", "20")
BATCH = os.environ.get("BATCH", "300")
PAGINAS = os.environ.get("PAGINAS", "8")
TCP_HILOS = os.environ.get("TCP_HILOS", "400")
WORKER = int(os.environ.get("WORKER", "0"))
PARALELO = int(os.environ.get("PARALELO", "1"))


def limpia(parte=None):
    # Solo se borra el directorio de facts de ESTE worker: con PARALELO>1 los
    # workers comparten disco y borrar el de todos los mata entre si.
    if PARALELO == 1:
        try:
            subprocess.run(["taskkill", "/F", "/IM", "python3.13.exe"],
                           capture_output=True, timeout=30)
        except Exception:
            pass
    d = os.environ["MASSJS_FACTS"]
    if os.path.isdir(d):
        # Se conserva cada parte en su propio directorio: sin payloads no hay
        # forma de re-escanear, pero los facts y los ctx si sirven para validar.
        fuera = d + ("_p%03d" % parte if parte is not None else "_viejo")
        shutil.rmtree(fuera, ignore_errors=True)
        try:
            os.rename(d, fuera)
        except OSError:
            shutil.rmtree(d, ignore_errors=True)


def main():
    os.environ.setdefault("MASSJS_FACTS", os.path.join(HERE, "massjs", f"_facts_w{WORKER}"))
    os.makedirs(PARTES, exist_ok=True)
    os.makedirs(EXP, exist_ok=True)
    with open(FUENTE, encoding="utf-8") as f:
        doms = [l.strip() for l in f if l.strip()]
    total = len(doms)
    n_partes = -(-total // POR_PARTE)
    print(f"{total:,} dominios en {n_partes} partes de {POR_PARTE:,} · paginas={PAGINAS} par={PAR}", flush=True)
    t0 = time.time()
    for i in range(WORKER, n_partes, PARALELO):
        destino = os.path.join(EXP, f"{PREFIJO}_p{i:03d}.json")
        if os.path.exists(destino):
            try:
                if len(json.load(open(destino, encoding="utf-8"))) > 0:
                    print(f"parte {i:03d} ya hecha, salto", flush=True)
                    continue
            except Exception:
                pass
        trozo = doms[i * POR_PARTE:(i + 1) * POR_PARTE]
        ruta = os.path.join(PARTES, f"{PREFIJO}_p{i:03d}.txt")
        with open(ruta, "w", encoding="utf-8") as f:
            f.write("\n".join(trozo) + "\n")
        limpia(i)
        t = time.time()
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "massjs.py"), "--lote", ruta,
             "--paginas", PAGINAS,
             "--js", JS, "--par", PAR, "--batch", BATCH, "--overlap", "2",
             "--to-con", os.environ.get("TO_CON","2"), "--to-read", os.environ.get("TO_READ","8"),
             "--dns-hilos", "900", "--tcp-hilos", TCP_HILOS,
             "--json", destino]
            + (["--store", os.environ["STORE"]] if os.environ.get("STORE") else [])
            + (["--store-max", os.environ["STORE_MAX"]] if os.environ.get("STORE_MAX") else []),
            cwd=HERE, capture_output=True, text=True, encoding="utf-8", errors="replace",
            env={**os.environ, "PYTHONIOENCODING": "utf-8",
                 "MASSJS_FACTS": os.environ["MASSJS_FACTS"]},
        )
        seg = time.time() - t
        try:
            filas = [x for x in json.load(open(destino, encoding="utf-8"))
                     if isinstance(x, dict) and "dominio" in x]
        except Exception:
            filas = []
        html = sum(1 for x in filas if x.get("html"))
        facts = sum(x.get("facts", 0) for x in filas)
        crit = sum(int((x.get("sev") or {}).get("critical", 0)) for x in filas)
        linea = (f"parte {i:03d}/{n_partes} rc={r.returncode} {seg:.0f}s "
                 f"doms={len(filas)} html={html} facts={facts:,} crit={crit} "
                 f"acum={time.time()-t0:.0f}s")
        print(linea, flush=True)
        with open(os.path.join(EXP, f"{PREFIJO}.log"), "a", encoding="utf-8") as f:
            f.write(linea + "\n")
        if r.returncode != 0:
            with open(os.path.join(EXP, f"{PREFIJO}.log"), "a", encoding="utf-8") as f:
                f.write(f"  stderr: {(r.stderr or '')[-400:]}\n")
    print("FIN", flush=True)


if __name__ == "__main__":
    main()
