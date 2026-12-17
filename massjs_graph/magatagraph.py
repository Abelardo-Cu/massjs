#!/usr/bin/env python3
"""MagataGraph — CLI sin dependencias externas."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from magatagraph.constructor import ErrorGrabacion, construir, crear_proyecto
from magatagraph.modelo import ErrorMapa, cargar_manifiesto
from magatagraph.servidor import servir


def _consola() -> None:
    for flujo in (sys.stdout, sys.stderr):
        try:
            flujo.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    _consola()
    p = argparse.ArgumentParser(
        prog="magatagraph.py",
        description="Convierte un manifiesto Markdown en un mapa semántico animado.",
    )
    sub = p.add_subparsers(dest="comando", required=True)

    c = sub.add_parser("construir", help="genera el HTML autocontenido")
    c.add_argument("--entrada", default="sistema.md")
    c.add_argument("--salida", default="dist/index.html")
    c.add_argument("--demo", default="grabaciones/demo.jsonl")

    v = sub.add_parser("validar", help="revisa el manifiesto sin generar nada")
    v.add_argument("--entrada", default="sistema.md")

    s = sub.add_parser("servir", help="sirve el mapa y transmite actividad nueva por SSE")
    s.add_argument("--entrada", default="sistema.md")
    s.add_argument("--puerto", type=int, default=8765)
    s.add_argument("--demo", default="grabaciones/demo.jsonl")
    s.add_argument("--vivo", default="grabaciones/vivo.jsonl")
    s.add_argument("--salida", default="dist/index.html")
    s.add_argument("--abrir", action="store_true", help="abre el navegador al arrancar")

    n = sub.add_parser("iniciar", help="crea un proyecto nuevo con el esqueleto")
    n.add_argument("destino", help="carpeta nueva, por ejemplo ../mi-sistema")

    args = p.parse_args(argv)
    try:
        if args.comando == "construir":
            r = construir(args.entrada, args.salida, args.demo)
            print(
                f"MagataGraph construido: {r['salida']} | {r['bloques']} bloques, "
                f"{r['flujos']} flujos, {r['tramos']} ejecuciones grabadas."
            )
        elif args.comando == "validar":
            g = cargar_manifiesto(args.entrada)
            print(f"Manifiesto válido: {g.titulo} | {len(g.bloques)} bloques, {len(g.flujos)} flujos.")
        elif args.comando == "servir":
            servir(
                entrada=args.entrada,
                puerto=args.puerto,
                demo=args.demo,
                vivo=args.vivo,
                salida=args.salida,
                abrir=args.abrir,
            )
        elif args.comando == "iniciar":
            destino = crear_proyecto(args.destino)
            print(f"Proyecto creado en: {destino}")
            print("Siguientes pasos:")
            print(f"  cd {destino}")
            print("  python magatagraph.py servir --abrir")
            print("  python app.py   # en otra terminal")
        return 0
    except (ErrorMapa, ErrorGrabacion, FileExistsError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
