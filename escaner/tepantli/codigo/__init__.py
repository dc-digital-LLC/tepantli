"""Escáner de código de Tepantli.

Busca criptografía vieja (RSA, curvas elípticas, DH, DSA, SHA-1, MD5, TLS
viejo) y uso postcuántico (ML-KEM, ML-DSA, SLH-DSA, híbridos) en el código,
en archivos de configuración y en las dependencias del proyecto.

Todo corre en la computadora del usuario: no se sube nada a ningún servidor.
"""
from .escaner import escanear_ruta  # noqa: F401
