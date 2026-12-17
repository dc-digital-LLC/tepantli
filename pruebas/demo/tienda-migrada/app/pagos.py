"""Recibos de la tiendita (EJEMPLO ya migrado: firma ML-DSA-65 y huella SHA-256)."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import mldsa


def crear_llave_de_la_tienda():
    # Migrado: la llave que firma los recibos es ML-DSA-65 (firma postcuántica de NIST, FIPS 204), ya no RSA-2048.
    return mldsa.MLDSA65PrivateKey.generate()


def firmar_recibo(llave, texto: str) -> bytes:
    return llave.sign(texto.encode("utf-8"))


def huella_del_recibo(texto: str) -> str:
    # Ya migrado desde la demo «a medio migrar»: SHA-256 en lugar de SHA-1.
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()
