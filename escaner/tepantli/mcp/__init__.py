"""Conector MCP de pqc-scan: servidor local por stdio para la IA del programador.

Ver `LEEME.md`. Todo corre en la computadora; nada usa la red.
"""
from .herramientas import DEFINICIONES, Conector, RutaNoPermitida
from .protocolo import Servidor

__all__ = ["Conector", "DEFINICIONES", "RutaNoPermitida", "Servidor", "crear_servidor"]


def crear_servidor(raiz: str, solo_lectura: bool = False) -> Servidor:
    from .herramientas import AVISO_SOLO_LECTURA, INSTRUCCIONES, definiciones_solo_lectura
    conector = Conector(raiz, solo_lectura=solo_lectura)
    if solo_lectura:
        return Servidor(definiciones_solo_lectura(), conector.llamar, INSTRUCCIONES + AVISO_SOLO_LECTURA,
                        recursos=conector, solo_lectura=True)
    return Servidor(DEFINICIONES, conector.llamar, INSTRUCCIONES, recursos=conector)
