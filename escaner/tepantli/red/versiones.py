"""Enumera qué versiones TLS acepta un servidor (opción --versiones).

Intenta cada versión (1.0, 1.1, 1.2, 1.3) por separado, con una conexión
corta por versión (4 conexiones por objetivo). Se usa el módulo `ssl` local
con SECLEVEL=0. Si el OpenSSL de esta computadora no puede ofrecer una
versión, se dice "no_comprobado": nunca se inventa un resultado.
No se envían datos ni se valida la cadena.
"""
from __future__ import annotations

import socket
import ssl
import warnings

from ..modelo import Hallazgo
from . import starttls as _st

VERSIONES = (("1.0", "TLSv1", "TLSv1"), ("1.1", "TLSv1.1", "TLSv1_1"),
             ("1.2", "TLSv1.2", "TLSv1_2"), ("1.3", "TLSv1.3", "TLSv1_3"))
OBSOLETAS = ("1.0", "1.1")

# Errores que significan "el servidor dijo que no" (no un límite local).
_RECHAZO = ("ALERT_PROTOCOL_VERSION", "ALERT_HANDSHAKE_FAILURE", "WRONG_VERSION_NUMBER",
            "UNSUPPORTED_PROTOCOL", "NO_PROTOCOLS_AVAILABLE_BY_SERVER", "ALERT_INTERNAL_ERROR",
            "ALERT_ILLEGAL_PARAMETER", "NO_SHARED_CIPHER", "TLSV1_ALERT", "SSLV3_ALERT",
            "UNEXPECTED_EOF", "EOF occurred", "PEER_DID_NOT_RETURN_A_CERTIFICATE")


def _es_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            pass
    return False


def probar_version(host: str, puerto: int, nombre: str, timeout: float = 5.0,
                   starttls: str | None = None) -> dict:
    """Intenta SOLO una versión. Devuelve {"estado": "si"|"no"|"no_comprobado", "motivo"}."""
    with warnings.catch_warnings():       # TLSv1/TLSv1_1 salen «deprecated» en Python: son justo lo que se prueba
        warnings.simplefilter("ignore", DeprecationWarning)
        enum = getattr(ssl.TLSVersion, dict((n, e) for _, n, e in VERSIONES)[nombre], None)
    if enum is None:
        return {"estado": "no_comprobado", "motivo": "esta versión de Python no la conoce"}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = enum
            ctx.maximum_version = enum
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError) as e:
        return {"estado": "no_comprobado", "motivo": f"el OpenSSL local no permite ofrecerla ({e})"}
    try:
        with socket.create_connection((host, puerto), timeout=timeout) as raw:
            raw.settimeout(timeout)
            if starttls:
                _st.negociar(raw, starttls)
            with ctx.wrap_socket(raw, server_hostname=host if not _es_ip(host) else None) as s:
                if s.version() == nombre:
                    return {"estado": "si", "motivo": f"negoció {s.version()}"}
                return {"estado": "no_comprobado", "motivo": f"negoció {s.version()}, no lo esperado"}
    except ssl.SSLError as e:
        texto = f"{getattr(e, 'reason', '')} {e}"
        if any(m in texto for m in _RECHAZO):
            return {"estado": "no", "motivo": "el servidor la rechazó"}
        return {"estado": "no_comprobado", "motivo": f"el OpenSSL local no pudo probarla ({e})"}
    except (OSError, ConnectionError) as e:
        return {"estado": "no_comprobado", "motivo": f"{type(e).__name__}: {e}"}


def enumerar(host: str, puerto: int = 443, timeout: float = 5.0, starttls: str | None = None) -> dict:
    return {v: probar_version(host, puerto, n, timeout, starttls) for v, n, _ in VERSIONES}


def hallazgos(host: str, puerto: int, timeout: float = 5.0, starttls: str | None = None) -> list[Hallazgo]:
    objetivo = f"{host}:{puerto}"
    res = enumerar(host, puerto, timeout, starttls)
    ev = {"versiones": {v: r["estado"] for v, r in res.items()}}
    out: list[Hallazgo] = []
    for v in OBSOLETAS:
        r = res[v]
        if r["estado"] == "si":
            out.append(Hallazgo(
                regla="PQC-TLS-VER-003", nivel="rojo", categoria="tls", algoritmo=f"TLS {v} aceptado",
                explicacion_es=(f"El servidor acepta TLS {v}, una versión obsoleta y rota hoy, aunque un "
                                "cliente moderno negocie algo mejor (un atacante puede forzar la versión vieja)."),
                arreglo_es="Desactiva TLS 1.0 y 1.1 en el servidor; deja TLS 1.2 y 1.3.",
                explicacion_en=(f"The server accepts TLS {v}, an obsolete and broken version, even if modern "
                                "clients negotiate something better (an attacker can force the old one)."),
                arreglo_en="Disable TLS 1.0 and 1.1 on the server; keep TLS 1.2 and 1.3.",
                objetivo=objetivo, evidencia=dict(ev, version=v)))
        elif r["estado"] == "no_comprobado":
            out.append(Hallazgo(
                regla="PQC-TLS-VER-004", nivel="amarillo", categoria="tls", algoritmo=f"TLS {v} no comprobado",
                explicacion_es=f"No se pudo comprobar si el servidor acepta TLS {v}: {r['motivo']}.",
                arreglo_es=f"Compruébalo con `openssl s_client -tls1{'' if v == '1.0' else '_1'}` o con otra herramienta.",
                explicacion_en=f"Could not check whether the server accepts TLS {v}: {r['motivo']}.",
                arreglo_en="Check it with `openssl s_client` or another tool.",
                objetivo=objetivo, evidencia=dict(ev, version=v, motivo=r["motivo"])))
    if all(res[v]["estado"] == "no" for v in OBSOLETAS):
        out.append(Hallazgo(
            regla="PQC-TLS-VER-005", nivel="verde", categoria="tls", algoritmo="sin TLS 1.0/1.1",
            explicacion_es="El servidor rechaza TLS 1.0 y 1.1.", arreglo_es="Nada que hacer.",
            explicacion_en="The server rejects TLS 1.0 and 1.1.", arreglo_en="Nothing to do.",
            objetivo=objetivo, evidencia=ev))
    return out
