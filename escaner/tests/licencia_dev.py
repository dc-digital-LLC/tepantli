"""Emisor de licencias SOLO para pruebas / License issuer for tests ONLY (O-054, R36). Vive en tests/, FUERA del paquete instalable.

ES: no es un comando de pqc-scan. Las llaves de prueba se generan en memoria o en una carpeta temporal;
NUNCA se guarda una llave privada en el repo. La llave de producción se guarda fuera del repo (por definir con el titular del proyecto).
EN: not a pqc-scan command. Test keys live in memory or a temp folder; a private key is NEVER stored in the repo.
"""
from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tepantli.app.licencia import ALGORITMO, FORMATO, bytes_canonicos


def generar_llaves() -> tuple[Ed25519PrivateKey, bytes]:
    """Devuelve (llave privada, llave pública en 32 bytes crudos)."""
    privada = Ed25519PrivateKey.generate()
    publica = privada.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return privada, publica


def emitir(privada: Ed25519PrivateKey, *, id: str, para: str, funciones: list[str], emitida: str, vence: str) -> bytes:
    datos = {"formato": FORMATO, "id": id, "para": para, "funciones": sorted(funciones),
             "emitida": emitida, "vence": vence}
    firma = base64.b64encode(privada.sign(bytes_canonicos(datos))).decode("ascii")
    doc = {"licencia": datos, "algoritmo": ALGORITMO, "firma": firma}
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
