#!/usr/bin/env python3
"""M22 · Renderer dirigido: solo los ~44 dominios (0.1 % de 44k) que lo merecen.

Criterios de selección: flow_conf ≥ 3 (prioridad 2) > SPA sin endpoints o con
score alto (prioridad 1). Presupuesto = 0.1 % del total con tope 44. Cada
render (1-3 s) devuelve DOM + red + consola para completar el mapa que el HTML
estático no ve.

    python scanner/render.py --plan filas.jsonl --salida _val/render.jsonl --max 44
    python scanner/render.py --url https://t.mx/app
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"


def presupuesto(total: int, frac: float = 0.001, minimo: int = 1, maximo: int = 44) -> int:
    if total <= 0:
        return 0
    return max(minimo, min(maximo, int(round(total * frac))))


def prioridad(f: dict) -> tuple:
    p = 0
    if (f.get("flow_conf") or 0) >= 3:
        p = 2
    elif f.get("spa") or f.get("es_spe") or (f.get("endpoints") in (0, None)):
        p = 1
    return (p, float(f.get("score") or 0))


def selecciona(filas: list[dict], total: int = None, frac: float = 0.001, maximo: int = 44) -> list[dict]:
    total = total if total is not None else len(filas)
    cupo = presupuesto(total, frac, 1, maximo)
    if cupo <= 0:
        return []
    ranks = sorted(filas, key=prioridad, reverse=True)
    elegidos = [f for f in ranks if prioridad(f)[0] > 0][:cupo]
    return elegidos


def renderiza(url: str, timeout_ms: int = 3000, extra_ms: int = 300) -> dict:
    """Devuelve {url, final_url, dom, network[], console[]}. Requiere playwright."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"playwright no disponible: {e}") from e
    net, cons, errs = [], [], []
    with sync_playwright() as pw:
        br = pw.chromium.launch(headless=True)
        try:
            page = br.new_page(user_agent=UA, viewport={"width": 1280, "height": 800})

            def on_resp(r):
                try:
                    net.append({"url": r.url[:400], "status": r.status,
                                "method": r.request.method, "type": r.request.resource_type})
                except Exception:  # noqa: BLE001
                    pass

            page.on("response", on_resp)
            page.on("console", lambda m: cons.append({"type": m.type, "text": str(m.text)[:300]}))
            page.on("pageerror", lambda e: errs.append(str(e)[:300]))
            try:
                page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            except Exception as e:  # noqa: BLE001
                errs.append(f"goto: {type(e).__name__}: {str(e)[:160]}")
            try:
                page.wait_for_timeout(extra_ms)
            except Exception:  # noqa: BLE001
                pass
            try:
                dom = page.content()
                final = page.url
            except Exception:  # noqa: BLE001
                dom, final = "", url
        finally:
            br.close()
    return {"url": url, "final_url": final, "dom": dom, "network": net, "console": cons, "errors": errs}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="M22 renderer dirigido")
    ap.add_argument("--plan", default=None, help="jsonl de filas con dominio/url/score/flow_conf")
    ap.add_argument("--salida", default=str(ROOT / "_val" / "render.jsonl"))
    ap.add_argument("--max", type=int, default=44)
    ap.add_argument("--url", default=None)
    ap.add_argument("--timeout-ms", type=int, default=3000)
    a = ap.parse_args(argv)
    if a.url:
        r = renderiza(a.url, a.timeout_ms)
        print(json.dumps({"url": r["url"], "final_url": r["final_url"], "dom": len(r["dom"]),
                          "network": len(r["network"]), "console": len(r["console"]), "errors": r["errors"]}))
        return 0
    if not a.plan:
        ap.print_help()
        return 2
    filas = [json.loads(x) for x in Path(a.plan).read_text(encoding="utf-8").splitlines() if x.strip()]
    sel = selecciona(filas, len(filas), 0.001, a.max)
    out = Path(a.salida)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "w", encoding="utf-8") as fh:
        for f in sel:
            u = f.get("url") or (("https://" + f["dominio"]) if f.get("dominio") else "")
            if not u:
                continue
            try:
                r = renderiza(u, a.timeout_ms)
                r["dominio"] = f.get("dominio", "")
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
                n += 1
            except Exception as e:  # noqa: BLE001
                fh.write(json.dumps({"url": u, "error": str(e)[:200]}, ensure_ascii=False) + "\n")
    print(json.dumps({"seleccionados": len(sel), "renderizados": n, "total": len(filas)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
