"""Recibos de la tiendita (EJEMPLO a medio migrar: la huella ya es SHA-256; la llave RSA sigue pendiente)."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa


def crear_llave_de_la_tienda():
    # Pendiente: sigue siendo RSA de 2048 bits (tiene arreglo guiado en Tepantli).
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def huella_del_recibo(texto: str) -> str:
    # Ya migrado: SHA-256 en lugar de SHA-1.
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()
