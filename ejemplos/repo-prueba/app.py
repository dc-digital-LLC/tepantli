"""Archivo limpio para probar la GitHub Action de pqc-scan.

Este archivo no tiene criptografía vieja: el escaneo debe salir en verde.
Cómo probar el bloqueo de un PR: ver la sección "Probar la Action" en
escaner/README.md.
"""
import hashlib


def huella(datos: bytes) -> str:
    """Huella SHA-256 de un texto (SHA-256 no está roto)."""
    return hashlib.sha256(datos).hexdigest()


if __name__ == "__main__":
    print(huella(b"hola"))
