"""Ayudante de pruebas (R33, O-039): entorno reducido para lanzar subprocesos de Python.

Con un `env` armado a mano, Python en Windows no arranca sin SYSTEMROOT ("Fatal Python error: _Py_HashRandomization_Init":
no puede pedir números al azar al sistema). Por eso se heredan SYSTEMROOT y las carpetas temporales cuando existen.
"""
import os

_HEREDAR = ("SYSTEMROOT", "SystemDrive", "TEMP", "TMP")


def entorno_minimo(**extra: str) -> dict[str, str]:
    env = {k: os.environ[k] for k in _HEREDAR if k in os.environ}
    env.update(extra)
    return env
