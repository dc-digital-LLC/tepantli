"""Control de una llamada del conector MCP: cancelación y tiempo máximo (R19.17).

El servidor crea un `Control` por cada `tools/call`. El escáner lo consulta después de cada archivo
(`detener()`); si el cliente manda `notifications/cancelled` o se acaba el tiempo, el escaneo para ahí.
"""
from __future__ import annotations

import threading
import time


class Cancelada(Exception):
    """El cliente canceló la llamada: se para sin mandar respuesta (así lo pide la especificación MCP)."""


class Control:
    def __init__(self, tiempo_max: float | None = None) -> None:
        self.cancelado = threading.Event()
        self.tiempo_max = tiempo_max
        self.inicio = time.monotonic()

    def cancelar(self) -> None:
        self.cancelado.set()

    def detener(self) -> str | None:
        """None si sigue; "cancelado" o "tiempo" si debe parar."""
        if self.cancelado.is_set():
            return "cancelado"
        if self.tiempo_max is not None and time.monotonic() - self.inicio > self.tiempo_max:
            return "tiempo"
        return None
