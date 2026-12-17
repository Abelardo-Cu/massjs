"""Instrumentación mínima: un decorador, un contexto y un JSONL legible.

No pretende sustituir OpenTelemetry. Su contrato es pequeño a propósito:
dos eventos por ejecución (inicio y fin), con un id y el id del padre.
Así se puede cambiar el motor por OTel sin cambiar el mapa.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import inspect
import json
import os
from pathlib import Path
import threading
import time
import uuid


class MagataGraph:
    def __init__(self, archivo: str | os.PathLike[str] | None = None) -> None:
        self.archivo = Path(archivo or os.environ.get("MAGATAGRAPH_TRAZA", "grabaciones/vivo.jsonl"))
        self._lock = threading.Lock()
        self._padre: contextvars.ContextVar[str | None] = contextvars.ContextVar(
            f"magatagraph_padre_{id(self)}", default=None
        )

    def en_hilo(self, funcion, *args, nombre: str | None = None, **kwargs) -> threading.Thread:
        """Lanza un hilo que hereda el bloque actual como padre.

        Devuelve el Thread normal de Python: puedes hacer ``join()`` o esperar
        en grupo. Úsalo dentro de un bloque; cada hijo aparecerá anidado y los
        hijos concurrentes se reconocen como flujos paralelos.
        """
        contexto = contextvars.copy_context()
        hilo = threading.Thread(
            target=contexto.run,
            args=(funcion, *args),
            kwargs=kwargs,
            name=nombre,
            daemon=True,
        )
        hilo.start()
        return hilo

    def _escribir(self, evento: dict) -> None:
        self.archivo.parent.mkdir(parents=True, exist_ok=True)
        linea = json.dumps(evento, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            with self.archivo.open("a", encoding="utf-8", newline="\n") as salida:
                salida.write(linea + "\n")
                salida.flush()

    @contextlib.contextmanager
    def paso(self, bloque: str, nombre: str | None = None):
        """Marca un bloque de código como una unidad observable."""
        id_ = uuid.uuid4().hex[:16]
        padre = self._padre.get()
        inicio = time.time_ns() / 1_000_000
        self._escribir(
            {
                "tipo": "inicio",
                "id": id_,
                "padre": padre,
                "bloque": bloque,
                "nombre": nombre or bloque,
                "inicio": round(inicio, 3),
                "hilo": threading.current_thread().name,
            }
        )
        token = self._padre.set(id_)
        ok = True
        error: str | None = None
        try:
            yield id_
        except BaseException as exc:
            ok = False
            error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            self._padre.reset(token)
            fin = time.time_ns() / 1_000_000
            self._escribir(
                {
                    "tipo": "fin",
                    "id": id_,
                    "bloque": bloque,
                    "fin": round(fin, 3),
                    "ok": ok,
                    "error": error,
                }
            )

    def bloque(self, id_: str, nombre: str | None = None):
        """Decorador para funciones, corrutinas y generadores."""

        def decorador(funcion):
            etiqueta = nombre or funcion.__name__
            if inspect.isgeneratorfunction(funcion):
                @functools.wraps(funcion)
                def envuelta_generador(*args, **kwargs):
                    generador = funcion(*args, **kwargs)
                    span = uuid.uuid4().hex[:16]
                    padre = self._padre.get()
                    self._escribir({"tipo": "inicio", "id": span, "padre": padre,
                                    "bloque": id_, "nombre": etiqueta,
                                    "hilo": threading.current_thread().name,
                                    "inicio": round(time.time_ns() / 1_000_000, 3)})
                    agotado, ok, error, token = False, True, None, None
                    try:
                        while True:
                            token = self._padre.set(span)
                            try:
                                valor = next(generador)
                            except StopIteration as exc:
                                agotado = True
                                return exc.value
                            except BaseException as exc:
                                agotado, ok, error = True, False, f"{type(exc).__name__}: {exc}"
                                raise
                            finally:
                                self._padre.reset(token)
                                token = None
                            # El contexto del llamador queda limpio mientras el
                            # generador está suspendido en ``yield``.
                            yield valor
                    except GeneratorExit:
                        raise
                    except BaseException as exc:
                        if ok:
                            ok, error = False, f"{type(exc).__name__}: {exc}"
                        raise
                    finally:
                        if token is not None:
                            self._padre.reset(token)
                        if not agotado:
                            try:
                                generador.close()
                            except BaseException:
                                pass
                        self._escribir({"tipo": "fin", "id": span, "bloque": id_,
                                        "fin": round(time.time_ns() / 1_000_000, 3),
                                        "ok": ok, "error": error})
                return envuelta_generador

            if inspect.isasyncgenfunction(funcion):
                @functools.wraps(funcion)
                async def envuelta_generador_async(*args, **kwargs):
                    generador = funcion(*args, **kwargs)
                    span = uuid.uuid4().hex[:16]
                    padre = self._padre.get()
                    self._escribir({"tipo": "inicio", "id": span, "padre": padre,
                                    "bloque": id_, "nombre": etiqueta,
                                    "hilo": threading.current_thread().name,
                                    "inicio": round(time.time_ns() / 1_000_000, 3)})
                    agotado, ok, error, token = False, True, None, None
                    try:
                        while True:
                            token = self._padre.set(span)
                            try:
                                valor = await generador.__anext__()
                            except StopAsyncIteration:
                                agotado = True
                                return
                            except BaseException as exc:
                                agotado, ok, error = True, False, f"{type(exc).__name__}: {exc}"
                                raise
                            finally:
                                self._padre.reset(token)
                                token = None
                            yield valor
                    except GeneratorExit:
                        raise
                    except BaseException as exc:
                        if ok:
                            ok, error = False, f"{type(exc).__name__}: {exc}"
                        raise
                    finally:
                        if token is not None:
                            self._padre.reset(token)
                        if not agotado:
                            try:
                                await generador.aclose()
                            except BaseException:
                                pass
                        self._escribir({"tipo": "fin", "id": span, "bloque": id_,
                                        "fin": round(time.time_ns() / 1_000_000, 3),
                                        "ok": ok, "error": error})
                return envuelta_generador_async

            if inspect.iscoroutinefunction(funcion):
                @functools.wraps(funcion)
                async def envuelta_async(*args, **kwargs):
                    with self.paso(id_, etiqueta):
                        return await funcion(*args, **kwargs)

                return envuelta_async

            @functools.wraps(funcion)
            def envuelta(*args, **kwargs):
                with self.paso(id_, etiqueta):
                    return funcion(*args, **kwargs)

            return envuelta

        return decorador
