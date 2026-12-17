"""Firma de recibos de la tiendita (EJEMPLO: criptografía vieja a propósito)."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa


def crear_llave_de_la_tienda():
    # RSA de 2048 bits: lo rompe una computadora cuántica (Shor).
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def huella_del_recibo(texto: str) -> str:
    # SHA-1: ya está roto hoy, aunque no haya computadora cuántica.
    return hashlib.sha1(texto.encode("utf-8")).hexdigest()
