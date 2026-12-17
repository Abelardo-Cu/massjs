"""Lectura y validación de un mapa semántico escrito en Markdown."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re


class ErrorMapa(ValueError):
    """Error de formato o de coherencia del manifiesto."""


@dataclass
class Bloque:
    id: str
    etiqueta: str
    rol: str = "bloque"
    explica: str = ""
    hace: str = ""
    recibe: str = ""
    devuelve: str = ""
    fuente: str = ""
    color: str = "#0f766e"
    x: float | None = None
    y: float | None = None
    extra: dict[str, str] = field(default_factory=dict)

    def como_dict(self) -> dict:
        return asdict(self)


@dataclass
class Flujo:
    id: str
    desde: str
    hasta: str
    tipo: str = "flujo"
    etiqueta: str = "flujo"
    explica: str = ""
    dato: str = ""
    ms: int | None = None
    extra: dict[str, str] = field(default_factory=dict)

    def como_dict(self) -> dict:
        return asdict(self)


@dataclass
class Grafo:
    titulo: str
    resumen: str
    bloques: list[Bloque]
    flujos: list[Flujo]

    def bloque(self, id_: str) -> Bloque | None:
        return next((b for b in self.bloques if b.id == id_), None)

    def flujo_entre(self, desde: str, hasta: str, tipo: str | None = None) -> Flujo | None:
        return next((f for f in self.flujos if f.desde == desde and f.hasta == hasta and (tipo is None or f.tipo == tipo)), None)

    def como_dict(self) -> dict:
        return {
            "titulo": self.titulo,
            "resumen": self.resumen,
            "bloques": [b.como_dict() for b in self.bloques],
            "flujos": [f.como_dict() for f in self.flujos],
        }


_ID = r"[A-Za-z0-9_.-]+"
_RE_FLUJO = re.compile(rf"^\s*({_ID})\s*(?:->|→)\s*({_ID})\s*(?:[·|]\s*(.+?))?\s*$")
_RE_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")

_CAMPOS_BLOQUE = {
    "rol",
    "etiqueta",
    "explica",
    "hace",
    "recibe",
    "devuelve",
    "fuente",
    "color",
    "pos",
    "x",
    "y",
}


def _error(linea: int, mensaje: str) -> ErrorMapa:
    return ErrorMapa(f"línea {linea}: {mensaje}")


def parsear(texto: str) -> Grafo:
    """Convierte el manifiesto en un grafo. La sintaxis es deliberadamente mínima."""
    titulo: str | None = None
    resumen: list[str] = []
    bloques: list[Bloque] = []
    flujos: list[Flujo] = []
    seccion: str | None = None
    actual: Bloque | Flujo | None = None

    for numero, original in enumerate(texto.replace("\r\n", "\n").splitlines(), 1):
        linea = original.strip()
        if not linea or linea.startswith("<!--"):
            continue

        if linea.startswith("# "):
            valor = linea[2:].strip()
            if titulo is None and seccion is None:
                titulo = valor
            elif valor.casefold() in {"bloques", "flujos"}:
                seccion = valor.casefold()
                actual = None
            else:
                raise _error(numero, f"sección desconocida «{valor}» (usa «# Bloques» y «# Flujos»)")
            continue

        if linea.startswith("## "):
            if seccion == "bloques":
                cabecera = linea[3:].strip()
                partes = re.split(r"\s+[·|]\s+", cabecera, maxsplit=1)
                id_ = partes[0].strip()
                if not re.fullmatch(_ID, id_):
                    raise _error(numero, f"id de bloque no válido «{id_}»")
                etiqueta = partes[1].strip() if len(partes) > 1 else id_
                if not etiqueta:
                    raise _error(numero, "el bloque necesita una etiqueta después de «·»")
                actual = Bloque(id=id_, etiqueta=etiqueta)
                bloques.append(actual)
            elif seccion == "flujos":
                m = _RE_FLUJO.match(linea[3:])
                if not m:
                    raise _error(numero, "flujo mal escrito; usa «## origen -> destino · etiqueta»")
                actual = Flujo(
                    id=f"flujo-{len(flujos) + 1}",
                    desde=m.group(1),
                    hasta=m.group(2),
                    etiqueta=(m.group(3) or "flujo").strip(),
                )
                flujos.append(actual)
            else:
                raise _error(numero, "aparece un bloque «##» antes de «# Bloques» o «# Flujos»")
            continue

        if linea.startswith(">"):
            if seccion is None:
                valor = linea[1:].strip()
                if valor:
                    resumen.append(valor)
            continue

        if linea.startswith("- "):
            if actual is None:
                raise _error(numero, "propiedad fuera de un bloque o flujo")
            cuerpo = linea[2:].strip()
            if ":" not in cuerpo:
                raise _error(numero, "cada propiedad usa «- clave: valor»")
            clave, valor = (x.strip() for x in cuerpo.split(":", 1))
            clave = clave.casefold()
            if isinstance(actual, Bloque):
                if clave == "pos":
                    try:
                        px, py = (float(v.strip()) for v in valor.split(",", 1))
                    except (ValueError, TypeError):
                        raise _error(numero, "«pos» usa dos números: «- pos: 120,240»") from None
                    actual.x, actual.y = px, py
                elif clave in {"x", "y"}:
                    try:
                        setattr(actual, clave, float(valor))
                    except ValueError:
                        raise _error(numero, f"«{clave}» debe ser numérico") from None
                elif clave in _CAMPOS_BLOQUE:
                    setattr(actual, clave, valor)
                else:
                    actual.extra[clave] = valor
            else:
                if clave == "ms":
                    try:
                        actual.ms = int(valor)
                    except ValueError:
                        raise _error(numero, "«ms» debe ser un entero positivo") from None
                elif clave in {"etiqueta", "explica", "dato"}:
                    setattr(actual, clave, valor)
                elif clave == "tipo":
                    actual.tipo = valor.casefold()
                else:
                    actual.extra[clave] = valor
            continue

        raise _error(numero, f"no reconozco la línea «{linea[:60]}»")

    if titulo is None:
        raise ErrorMapa("falta el título: empieza con «# Nombre del sistema»")
    grafo = Grafo(titulo=titulo, resumen=" ".join(resumen), bloques=bloques, flujos=flujos)
    validar(grafo)
    asignar_layout(grafo)
    return grafo


def validar(grafo: Grafo) -> None:
    if not grafo.bloques:
        raise ErrorMapa("el mapa necesita al menos un bloque en «# Bloques»")
    vistos: set[str] = set()
    for bloque in grafo.bloques:
        if bloque.id in vistos:
            raise ErrorMapa(f"bloque duplicado: «{bloque.id}»")
        vistos.add(bloque.id)
        if not _RE_COLOR.fullmatch(bloque.color):
            raise ErrorMapa(f"color no válido en «{bloque.id}»: usa #RRGGBB")
        if (bloque.x is None) != (bloque.y is None):
            raise ErrorMapa(f"«{bloque.id}» necesita x e y, o simplemente «- pos: x,y»")

    conexiones: set[tuple[str, str, str, str]] = set()
    for flujo in grafo.flujos:
        if flujo.desde not in vistos:
            raise ErrorMapa(f"el flujo «{flujo.id}» sale de un bloque inexistente: «{flujo.desde}»")
        if flujo.hasta not in vistos:
            raise ErrorMapa(f"el flujo «{flujo.id}» llega a un bloque inexistente: «{flujo.hasta}»")
        par = (flujo.desde, flujo.hasta, flujo.tipo, flujo.etiqueta.casefold())
        if par in conexiones:
            raise ErrorMapa(f"flujo duplicado: {flujo.desde} -> {flujo.hasta} ({flujo.tipo} · {flujo.etiqueta})")
        conexiones.add(par)
        if flujo.ms is not None and flujo.ms <= 0:
            raise ErrorMapa(f"«ms» debe ser positivo en el flujo «{flujo.id}»")


ANCHO_NODO = 170
ALTO_NODO = 96
SEPARACION_COLUMNAS = 112
SEPARACION_FILAS = 64
MARGEN_X = 44
MARGEN_Y = 56


def _rectangulos_se_tocan(x: float, y: float, otro_x: float, otro_y: float,
                         holgura_x: int = 56, holgura_y: int = 48) -> bool:
    """True si dos tarjetas (o sus halos) se pisan. Tocar el borde también cuenta."""
    return (abs(x - otro_x) < ANCHO_NODO + holgura_x
            and abs(y - otro_y) < ALTO_NODO + holgura_y)


def _componentes_fuertemente_conectados(ids: list[str], salientes: dict[str, list[str]],
                                        entrantes: dict[str, list[str]]) -> list[list[str]]:
    """Kosaraju iterativo: los ciclos se condensan sin recursión ni bucles infinitos."""
    visitados: set[str] = set()
    orden: list[str] = []
    for inicio in ids:
        if inicio in visitados:
            continue
        pila: list[tuple[str, bool]] = [(inicio, False)]
        while pila:
            actual, saliendo = pila.pop()
            if saliendo:
                orden.append(actual)
                continue
            if actual in visitados:
                continue
            visitados.add(actual)
            pila.append((actual, True))
            for vecino in reversed(salientes[actual]):
                if vecino not in visitados:
                    pila.append((vecino, False))
    componentes: list[list[str]] = []
    visitados.clear()
    for inicio in reversed(orden):
        if inicio in visitados:
            continue
        miembros: list[str] = []
        pila = [inicio]
        visitados.add(inicio)
        while pila:
            actual = pila.pop()
            miembros.append(actual)
            for vecino in reversed(entrantes[actual]):
                if vecino not in visitados:
                    visitados.add(vecino)
                    pila.append(vecino)
        componentes.append(miembros)
    return componentes


def asignar_layout(grafo: Grafo) -> None:
    """Distribuye las tarjetas automáticamente; nunca exige coordenadas al autor.

    Es un layout por capas con separación garantizada:

    * colapsa los ciclos (SCC) para que ``a -> b -> a`` no cuelgue el cálculo;
    * ordena raíces, ramas y convergencias de izquierda a derecha;
    * barre vecinos varias veces para reducir cruces de cables;
    * reparte las columnas y aparta por «repulsión» vertical toda tarjeta que
      pudiera tocar a otra, incluidas las que tengan una posición manual fija.

    El resultado cumple ``|dx| >= 170 + 56`` o ``|dy| >= 96 + 48`` para cada
    pareja de bloques. Las posiciones explícitas se respetan como obstáculos.
    """
    if all(b.x is not None and b.y is not None for b in grafo.bloques):
        return

    ids = [b.id for b in grafo.bloques]
    indice = {id_: i for i, id_ in enumerate(ids)}
    salientes: dict[str, list[str]] = {i: [] for i in ids}
    entrantes: dict[str, list[str]] = {i: [] for i in ids}
    for flujo in grafo.flujos:
        if flujo.desde == flujo.hasta or flujo.hasta in salientes[flujo.desde]:
            continue
        salientes[flujo.desde].append(flujo.hasta)
        entrantes[flujo.hasta].append(flujo.desde)

    componentes = _componentes_fuertemente_conectados(ids, salientes, entrantes)
    comp_de = {nodo: c for c, miembros in enumerate(componentes) for nodo in miembros}
    aristas_comp: set[tuple[int, int]] = set()
    for origen in ids:
        for destino in salientes[origen]:
            if comp_de[origen] != comp_de[destino]:
                aristas_comp.add((comp_de[origen], comp_de[destino]))
    siguientes: dict[int, list[int]] = {c: [] for c in range(len(componentes))}
    grado_entrada = {c: 0 for c in siguientes}
    for origen, destino in aristas_comp:
        siguientes[origen].append(destino)
        grado_entrada[destino] += 1

    # Condensación es un DAG: la capa más lejana desde una raíz decide la columna.
    rango = {c: 0 for c in siguientes}
    cola = sorted((c for c, grado in grado_entrada.items() if grado == 0),
                  key=lambda c: min(indice[n] for n in componentes[c]))
    while cola:
        actual = cola.pop(0)
        for destino in sorted(siguientes[actual], key=lambda c: min(indice[n] for n in componentes[c])):
            rango[destino] = max(rango[destino], rango[actual] + 1)
            grado_entrada[destino] -= 1
            if grado_entrada[destino] == 0:
                cola.append(destino)

    capas: dict[int, list[str]] = {}
    for id_ in ids:
        capas.setdefault(rango[comp_de[id_]], []).append(id_)
    orden = {c: list(miembros) for c, miembros in capas.items()}
    numeros = sorted(orden)

    # Barrido de barycenter: acerca cada tarjeta a sus vecinas para cruzar menos cables.
    def posiciones(capa: int) -> dict[str, int]:
        return {nodo: i for i, nodo in enumerate(orden[capa])}

    for _ in range(3):
        for c in numeros[1:]:
            previas = posiciones(c - 1)
            actuales = posiciones(c)
            orden[c].sort(key=lambda n: (
                sum(previas.get(p, len(previas)) for p in entrantes[n]) / len(entrantes[n])
                if any(p in previas for p in entrantes[n]) else actuales[n], actuales[n]))
        for c in reversed(numeros[:-1]):
            siguientes_pos = posiciones(c + 1)
            actuales = posiciones(c)
            orden[c].sort(key=lambda n: (
                sum(siguientes_pos.get(s, 0) for s in salientes[n] if s in siguientes_pos)
                / len([s for s in salientes[n] if s in siguientes_pos])
                if any(s in siguientes_pos for s in salientes[n]) else actuales[n], actuales[n]))

    paso_x, paso_y = ANCHO_NODO + SEPARACION_COLUMNAS, ALTO_NODO + SEPARACION_FILAS
    mayor_columna = max((len(miembros) for miembros in orden.values()), default=1)
    alto_maximo = (mayor_columna - 1) * paso_y
    # Cada capa se centra respecto de la más alta; luego la repulsión resuelve obstáculos fijos.
    propuestas: list[tuple[Bloque, float, float]] = []
    for c in numeros:
        miembros = orden[c]
        alto_capa = (len(miembros) - 1) * paso_y
        for fila, id_ in enumerate(miembros):
            bloque = grafo.bloque(id_)
            assert bloque is not None
            if bloque.x is None or bloque.y is None:
                propuestas.append((bloque,
                                   MARGEN_X + c * paso_x,
                                   MARGEN_Y + (alto_maximo - alto_capa) / 2 + fila * paso_y))

    colocados = [b for b in grafo.bloques if b.x is not None and b.y is not None]
    for bloque, x, y in propuestas:
        # Repulsión determinista: baja una fila completa hasta dejar aire con todas las tarjetas.
        while any(_rectangulos_se_tocan(x, y, otro.x, otro.y) for otro in colocados):
            y += paso_y
        bloque.x, bloque.y = x, y
        colocados.append(bloque)


def cargar_manifiesto(ruta: str | Path) -> Grafo:
    ruta = Path(ruta)
    if not ruta.exists():
        raise ErrorMapa(f"no existe el manifiesto: {ruta}")
    return parsear(ruta.read_text(encoding="utf-8"))


def dimensiones(grafo: Grafo) -> tuple[int, int]:
    derecha = max((b.x or 0) for b in grafo.bloques) + 170 + 28
    abajo = max((b.y or 0) for b in grafo.bloques) + 96 + 48
    # Los autoenlaces y las aristas paralelas se dibujan fuera del rectángulo.
    if any(f.desde == f.hasta for f in grafo.flujos):
        derecha += 105
        abajo += 70
    return int(max(1100, derecha)), int(max(540, abajo))
