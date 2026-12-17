"""Servidor local mínimo: HTML del mapa + eventos SSE desde un JSONL."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
import webbrowser

from .constructor import construir


class _Servidor(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def crear_servidor(
    entrada: str | Path = "sistema.md",
    puerto: int = 8765,
    demo: str | Path = "grabaciones/demo.jsonl",
    vivo: str | Path = "grabaciones/vivo.jsonl",
    salida: str | Path = "dist/index.html",
):
    resultado = construir(entrada, salida, demo)
    html = resultado["salida"].read_bytes()
    ruta_vivo = Path(vivo).resolve()
    parar = threading.Event()

    class Manejador(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, formato, *args):  # silencio útil en una herramienta local
            return

        def _responder(self, estado: int, cuerpo: bytes, tipo: str) -> None:
            self.send_response(estado)
            self.send_header("Content-Type", tipo)
            self.send_header("Content-Length", str(len(cuerpo)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(cuerpo)

        def do_GET(self):
            ruta = self.path.split("?", 1)[0]
            if ruta in {"/", "/index.html"}:
                self._responder(200, html, "text/html; charset=utf-8")
            elif ruta == "/api/estado":
                datos = json.dumps({"ok": True, "vivo": str(ruta_vivo), "version": 1}).encode("utf-8")
                self._responder(200, datos, "application/json; charset=utf-8")
            elif ruta == "/api/eventos":
                self._eventos()
            else:
                self._responder(404, b"no encontrado", "text/plain; charset=utf-8")

        def _eventos(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            try:
                self.wfile.write(b": conectado\n\n")
                self.wfile.flush()
                # Lo que ya existía es historia; el visor recibe solo lo nuevo.
                posicion = ruta_vivo.stat().st_size if ruta_vivo.exists() else 0
                pendiente = b""
                while not parar.wait(0.08):
                    if not ruta_vivo.exists():
                        posicion, pendiente = 0, b""
                        continue
                    tamano = ruta_vivo.stat().st_size
                    if tamano < posicion:
                        posicion, pendiente = 0, b""
                    if tamano > posicion:
                        with ruta_vivo.open("rb") as archivo:
                            archivo.seek(posicion)
                            trozo = archivo.read(tamano - posicion)
                            posicion = archivo.tell()
                        pendiente += trozo
                        while b"\n" in pendiente:
                            linea, pendiente = pendiente.split(b"\n", 1)
                            linea = linea.strip()
                            if not linea:
                                continue
                            try:
                                evento = json.loads(linea.decode("utf-8"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                continue
                            datos = json.dumps(evento, ensure_ascii=False, separators=(",", ":"))
                            self.wfile.write(f"data: {datos}\n\n".encode("utf-8"))
                            self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                return

    servidor = _Servidor(("127.0.0.1", puerto), Manejador)
    servidor.magatagraph_parar = parar  # type: ignore[attr-defined]
    servidor.magatagraph_vivo = ruta_vivo  # type: ignore[attr-defined]
    return servidor


def servir(
    entrada: str | Path = "sistema.md",
    puerto: int = 8765,
    demo: str | Path = "grabaciones/demo.jsonl",
    vivo: str | Path = "grabaciones/vivo.jsonl",
    salida: str | Path = "dist/index.html",
    abrir: bool = False,
) -> None:
    servidor = crear_servidor(entrada, puerto, demo, vivo, salida)
    real = servidor.server_address[1]
    url = f"http://127.0.0.1:{real}/"
    print(f"MagataGraph en {url}")
    print(f"Escuchando actividad nueva en: {Path(vivo).resolve()}")
    print("Pulsa Ctrl+C para detener el servidor.")
    if abrir:
        threading.Timer(0.45, lambda: webbrowser.open(url)).start()
    try:
        servidor.serve_forever(poll_interval=0.15)
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        servidor.magatagraph_parar.set()  # type: ignore[attr-defined]
        servidor.server_close()
