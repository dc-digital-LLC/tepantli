"""Datos locales de TLS de esta computadora (sin red): versión de OpenSSL y si Python puede fijar un grupo.

Vive en `red/` porque es la única carpeta que puede importar `ssl` (regla de privacidad); `pqc-scan doctor` lo usa.
No abre conexiones.
"""
from __future__ import annotations

import ssl

GRUPO = "X25519MLKEM768"


def version_ssl() -> tuple[tuple, str]:
    return tuple(ssl.OPENSSL_VERSION_INFO[:3]), ssl.OPENSSL_VERSION


def puede_fijar_grupo(grupo: str = GRUPO) -> bool | None:
    """True/False si esta versión de Python deja fijar el grupo; None si la API no existe."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    fijar = getattr(ctx, "set_groups", None)
    if fijar is None:
        return None
    try:
        fijar(grupo)
        return True
    except (ssl.SSLError, ValueError):
        return False
