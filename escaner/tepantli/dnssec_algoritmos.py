"""Tabla ÚNICA de algoritmos DNSSEC: la usan `red/dns.py` (consulta en vivo) y `codigo/dnssec.py` (archivos).

Un número, un nombre, una familia, un nivel y una fuente. Si dos partes de la herramienta necesitan saber qué
significa el algoritmo 13, lo leen de aquí; así no pueden contradecirse (R19.43).

Familias: `viejo` (obsoleto o con SHA-1/MD5: rojo), `rsa`, `ecdsa`, `eddsa` (clásicos: amarillo), `pq` (verde) y
`por_confirmar` (amarillo: el número existe en el registro de IANA según una consulta anterior, pero ninguna fuente
oficial leída lo confirma, así que nunca se marca verde).

Fuentes (clones de solo lectura; ver project docs):
- BIND 9 (isc-projects/bind9, `e140ded`): `lib/dns/include/dns/keyvalues.h` y `lib/dns/rcode.c` (números y nombres,
  incluido `DNS_KEYALG_MLDSA44 = 18`; BIND lo trae como experimental, sin estándar del IETF).
- RFC 8624 (MUST NOT / NOT RECOMMENDED para firmar): tal como lo dejó la ronda R4.13; el RFC y el registro IANA no se
  pudieron abrir después, por eso queda anotado como por confirmar en the pending-items list.
"""
from __future__ import annotations

from typing import NamedTuple, Optional


class Alg(NamedTuple):
    nombre: str
    familia: str
    nivel: str        # rojo / amarillo / verde
    fuente: str


_BIND = "BIND 9 keyvalues.h (e140ded)"
_BIND_8624 = "BIND 9 keyvalues.h (e140ded); categoría RFC 8624 según R4.13"
_SIN = "registro IANA (consulta de R4.13); sin fuente de repo oficial: por confirmar"

ALGORITMOS: dict[int, Alg] = {
    1: Alg("RSAMD5", "viejo", "rojo", _BIND_8624),
    3: Alg("DSA", "viejo", "rojo", _BIND_8624),
    5: Alg("RSASHA1", "viejo", "rojo", _BIND_8624),
    6: Alg("DSA-NSEC3-SHA1", "viejo", "rojo", _BIND_8624),
    7: Alg("RSASHA1-NSEC3-SHA1", "viejo", "rojo", _BIND_8624),
    8: Alg("RSASHA256", "rsa", "amarillo", _BIND),
    10: Alg("RSASHA512", "rsa", "amarillo", _BIND_8624 + " (NOT RECOMMENDED para firmar)"),
    12: Alg("ECC-GOST", "viejo", "rojo", _BIND_8624),
    13: Alg("ECDSAP256SHA256", "ecdsa", "amarillo", _BIND),
    14: Alg("ECDSAP384SHA384", "ecdsa", "amarillo", _BIND),
    15: Alg("ED25519", "eddsa", "amarillo", _BIND),
    16: Alg("ED448", "eddsa", "amarillo", _BIND),
    17: Alg("SM2SM3", "por_confirmar", "amarillo", _SIN),
    18: Alg("MLDSA44", "pq", "verde", "BIND 9 keyvalues.h (e140ded): experimental, sin estándar del IETF"),
    19: Alg("MTLMLDSA44", "por_confirmar", "amarillo", _SIN),
    23: Alg("ECC-GOST12", "por_confirmar", "amarillo", _SIN),
}
# Otros nombres que acepta BIND para el mismo número (`lib/dns/rcode.c`).
SINONIMOS = {"nsec3rsasha1": 7, "nsec3dsa": 6, "eccgost": 12, "ecdsa256": 13, "ecdsa384": 14,
             "rsasha1-nsec3": 7, "dsa-nsec3-sha1": 6}
POR_NOMBRE = {a.nombre.lower(): n for n, a in ALGORITMOS.items()}
POR_NOMBRE.update(SINONIMOS)


def buscar(numero: Optional[int]) -> Alg:
    """El algoritmo de ese número; uno que no está en la tabla es `por_confirmar` (amarillo)."""
    if numero in ALGORITMOS:
        return ALGORITMOS[numero]
    return Alg(f"algoritmo {numero}", "por_confirmar", "amarillo", "número fuera de la lista confirmada")


def nivel(numero: Optional[int]) -> str:
    return buscar(numero).nivel
