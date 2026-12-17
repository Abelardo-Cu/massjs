"""Compila el manifiesto y una grabación en un único HTML autocontenido."""

from __future__ import annotations

import json
from pathlib import Path
import shutil

from . import __version__
from .modelo import cargar_manifiesto, dimensiones


class ErrorGrabacion(ValueError):
    pass


def leer_grabacion(ruta: str | Path | None) -> list[dict]:
    """Empareja eventos inicio/fin y devuelve ejecuciones completas.

    Las ejecuciones que aún no terminan se omiten en una grabación estática.
    El servidor en vivo consume los eventos crudos, no este resultado.
    """
    if not ruta:
        return []
    ruta = Path(ruta)
    if not ruta.exists():
        return []

    inicios: dict[str, dict] = {}
    ejecuciones: list[dict] = []
    for numero, linea in enumerate(ruta.read_text(encoding="utf-8").splitlines(), 1):
        if not linea.strip():
            continue
        try:
            evento = json.loads(linea)
        except json.JSONDecodeError as exc:
            raise ErrorGrabacion(f"{ruta.name}, línea {numero}: JSON incompleto ({exc.msg})") from None
        tipo = evento.get("tipo")
        id_ = evento.get("id")
        if tipo == "inicio" and id_:
            inicios[id_] = dict(evento)
        elif tipo == "fin" and id_ in inicios:
            span = inicios.pop(id_)
            span["fin"] = evento.get("fin", span.get("inicio"))
            span["ok"] = bool(evento.get("ok", True))
            span["error"] = evento.get("error")
            span["duracion"] = max(0.0, float(span["fin"]) - float(span["inicio"]))
            ejecuciones.append(span)
    return sorted(ejecuciones, key=lambda s: (s["inicio"], s["id"]))


def construir(
    entrada: str | Path = "sistema.md",
    salida: str | Path = "dist/index.html",
    demo: str | Path | None = "grabaciones/demo.jsonl",
) -> dict:
    grafo = cargar_manifiesto(entrada)
    spans = leer_grabacion(demo)
    ancho, alto = dimensiones(grafo)
    datos = {
        **grafo.como_dict(),
        "demo": spans,
        "dimensiones": {"ancho": ancho, "alto": alto},
        "version": __version__,
    }

    activos = Path(__file__).resolve().parent / "activos"
    plantilla = (activos / "plantilla.html").read_text(encoding="utf-8")
    css = "\n".join(
        (activos / nombre).read_text(encoding="utf-8")
        for nombre in ("estilos.css", "tema-ide.css")
    )
    js = (activos / "visor.js").read_text(encoding="utf-8")
    datos_json = json.dumps(datos, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

    html = (
        plantilla.replace("%%ESTILOS%%", css)
        .replace("%%DATOS%%", datos_json)
        .replace("%%VISOR%%", js)
    )
    salida = Path(salida)
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text(html, encoding="utf-8", newline="\n")
    return {"salida": salida, "bloques": len(grafo.bloques), "flujos": len(grafo.flujos), "tramos": len(spans)}


def crear_proyecto(destino: str | Path) -> Path:
    """Crea un proyecto nuevo a partir del esqueleto sin dependencias."""
    destino = Path(destino).resolve()
    if destino.exists() and any(destino.iterdir()):
        raise FileExistsError(f"el destino ya existe y tiene contenido: {destino}")
    origen = Path(__file__).resolve().parent.parent
    plantillas = Path(__file__).resolve().parent / "plantillas"
    destino.mkdir(parents=True, exist_ok=True)

    shutil.copy2(origen / "magatagraph.py", destino / "magatagraph.py")
    shutil.copytree(
        origen / "magatagraph",
        destino / "magatagraph",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "plantillas"),
    )
    (destino / "grabaciones").mkdir(exist_ok=True)
    shutil.copy2(plantillas / "sistema-inicial.md", destino / "sistema.md")
    shutil.copy2(plantillas / "app-inicial.py", destino / "app.py")
    (destino / ".gitignore").write_text("__pycache__/\ndist/\ngrabaciones/*.jsonl\n", encoding="utf-8")
    (destino / "LEEME.md").write_text(
        "# Mi sistema, visto por dentro\n\n"
        "1. Edita `sistema.md`: cada `##` es un bloque y cada flujo va en `# Flujos`.\n"
        "2. Decora las funciones de `app.py` con `@rt.bloque(\"id.del.bloque\")`.\n"
        "3. Ejecuta `python magatagraph.py servir --abrir` y deja el visor escuchando.\n"
        "4. En otra terminal, ejecuta `python app.py` y mira cómo llega la actividad nueva.\n\n"
        "Para una película repetible: ejecuta `python app.py`, luego `python magatagraph.py construir "
        "--demo grabaciones/vivo.jsonl` y abre `dist/index.html`.\n",
        encoding="utf-8",
    )
    return destino
