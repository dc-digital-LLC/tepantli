"""Licencia sin conexión de la app de paga / Offline license for the paid app (O-054, R34).

ES: la licencia es un archivo JSON con una firma Ed25519. Se verifica en la computadora de la empresa,
con la llave pública, SIN abrir ninguna conexión. Una licencia ausente, vencida, alterada o ilegible solo
apaga las funciones de paga; el escáner gratis NO importa este módulo y nunca depende de él.
EN: the license is a JSON file with an Ed25519 signature, verified locally with the public key, with no
network access. A missing, expired, tampered or unreadable license only turns off the paid features; the
free scanner does NOT import this module and never depends on it.

Formato / Format (versión 1):
    {"licencia": {"formato": 1, "id": "...", "para": "...", "funciones": ["panel", ...],
                  "emitida": "AAAA-MM-DD", "vence": "AAAA-MM-DD"},
     "algoritmo": "Ed25519", "firma": "<base64>"}
La firma cubre los bytes canónicos de "licencia" (JSON, llaves ordenadas, sin espacios, UTF-8).
Sin datos del escaneo, sin rutas, sin llaves de la empresa. Sin precios.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import json
import os
from ..seguro import abrir_sin_enlaces, cargar_json_texto
import stat
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FORMATO = 1
ALGORITMO = "Ed25519"
TAMANO_MAXIMO = 16 * 1024  # bytes; una licencia real pesa menos de 1 KiB
MAX_FUNCIONES = 64
MAX_TEXTO = 200

# Llave pública de producción: por definir con el titular del proyecto (no se inventa ni se genera aquí).
# Production public key: to be defined with el titular del proyecto.
LLAVE_PUBLICA_PRODUCCION: bytes | None = None

VALIDA, AUSENTE, VENCIDA, ALTERADA, INVALIDA = "valida", "ausente", "vencida", "alterada", "invalida"

MENSAJES = {
    VALIDA: ("Licencia válida: funciones de paga activas.", "Valid license: paid features are on."),
    AUSENTE: ("No hay licencia: las funciones de paga están apagadas. El escáner gratis sigue funcionando.",
              "No license: paid features are off. The free scanner keeps working."),
    VENCIDA: ("La licencia venció: las funciones de paga están apagadas. El escáner gratis sigue funcionando.",
              "The license has expired: paid features are off. The free scanner keeps working."),
    ALTERADA: ("La firma de la licencia no coincide (archivo alterado o de otra llave): funciones de paga apagadas. "
               "El escáner gratis sigue funcionando.",
               "The license signature does not match (tampered file or another key): paid features are off. "
               "The free scanner keeps working."),
    INVALIDA: ("El archivo de licencia no tiene un formato válido: funciones de paga apagadas. "
               "El escáner gratis sigue funcionando.",
               "The license file has an invalid format: paid features are off. The free scanner keeps working."),
}


@dataclass(frozen=True)
class Resultado:
    estado: str
    para: str = ""
    funciones: frozenset = field(default_factory=frozenset)
    vence: str = ""

    @property
    def activa(self) -> bool:
        return self.estado == VALIDA

    def permite(self, funcion: str) -> bool:
        return self.activa and funcion in self.funciones

    @property
    def mensaje_es(self) -> str:
        return MENSAJES[self.estado][0]

    @property
    def mensaje_en(self) -> str:
        return MENSAJES[self.estado][1]


def bytes_canonicos(datos: dict) -> bytes:
    return json.dumps(datos, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _fecha(valor) -> _dt.date:
    if not isinstance(valor, str) or len(valor) != 10:
        raise ValueError("fecha")
    return _dt.date.fromisoformat(valor)


def _validar_datos(d) -> tuple[str, frozenset, _dt.date, _dt.date]:
    if not isinstance(d, dict) or d.get("formato") != FORMATO or isinstance(d.get("formato"), bool):
        raise ValueError("formato")
    if set(d) != {"formato", "id", "para", "funciones", "emitida", "vence"}:
        raise ValueError("campos")
    for k in ("id", "para"):
        if not isinstance(d[k], str) or not d[k] or len(d[k]) > MAX_TEXTO:
            raise ValueError(k)
    f = d["funciones"]
    if (not isinstance(f, list) or len(f) > MAX_FUNCIONES
            or not all(isinstance(x, str) and 0 < len(x) <= MAX_TEXTO for x in f)):
        raise ValueError("funciones")
    emitida, vence = _fecha(d["emitida"]), _fecha(d["vence"])
    if vence < emitida:
        raise ValueError("fechas")
    return d["para"], frozenset(f), emitida, vence


def verificar_bytes(contenido, llave_publica: bytes | None, hoy: _dt.date | None = None) -> Resultado:
    """Verifica el contenido de un archivo de licencia. Nunca lanza, nunca usa red. `hoy` es inyectable."""
    if contenido is None:
        return Resultado(AUSENTE)
    try:
        if not isinstance(contenido, (bytes, bytearray)) or not contenido or len(contenido) > TAMANO_MAXIMO:
            return Resultado(INVALIDA)
        if llave_publica is None:
            return Resultado(INVALIDA)  # llave de producción aún por definir
        doc = cargar_json_texto(bytes(contenido), "licencia")
        if (not isinstance(doc, dict) or set(doc) != {"licencia", "algoritmo", "firma"}
                or doc["algoritmo"] != ALGORITMO or not isinstance(doc["firma"], str)):
            return Resultado(INVALIDA)
        firma = base64.b64decode(doc["firma"], validate=True)
        try:
            Ed25519PublicKey.from_public_bytes(bytes(llave_publica)).verify(firma, bytes_canonicos(doc["licencia"]))
        except InvalidSignature:
            return Resultado(ALTERADA)
        para, funciones, _emitida, vence = _validar_datos(doc["licencia"])
        hoy = hoy or _dt.date.today()
        if hoy > vence:  # el día de vencimiento todavía vale
            return Resultado(VENCIDA, para, funciones, vence.isoformat())
        return Resultado(VALIDA, para, funciones, vence.isoformat())
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeDecodeError, RecursionError, OverflowError):
        return Resultado(INVALIDA)


def verificar_archivo(ruta, llave_publica: bytes | None = LLAVE_PUBLICA_PRODUCCION, hoy: _dt.date | None = None) -> Resultado:
    """Lee el archivo (tope de tamaño, sin seguir enlaces simbólicos) y lo verifica."""
    try:
        # R41 (F41-01): O_NONBLOCK + S_ISREG: una FIFO en lugar del archivo no deja esperando
        fd = abrir_sin_enlaces(os.fspath(ruta), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))   # R45: también sin O_NOFOLLOW
    except FileNotFoundError:
        return Resultado(AUSENTE)
    except OSError:
        return Resultado(INVALIDA)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return Resultado(INVALIDA)
        with os.fdopen(fd, "rb") as f:
            contenido = f.read(TAMANO_MAXIMO + 1)
    except OSError:
        return Resultado(INVALIDA)
    return verificar_bytes(contenido, llave_publica, hoy)
