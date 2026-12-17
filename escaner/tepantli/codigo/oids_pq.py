"""Tabla de OIDs de llaves postcuánticas de NIST (ML-KEM, ML-DSA, SLH-DSA) y lector mínimo de DER.

Portado (reescrito a Python, solo la tabla de OIDs, nombres y tamaños, y la comprobación de tamaños de llave) de
cbomkit-theia (proyecto PQCA, https://github.com/cbomkit/cbomkit-theia), commit
0276fcec96e3349a8eb4a4240f4e9ee9e2db1f87:
  - scanner/cryptography/registry_oids.go  "Copyright 2026 PQCA"  SPDX-License-Identifier: Apache-2.0
  - scanner/key/pqc.go                     "Copyright 2024 PQCA"  SPDX-License-Identifier: Apache-2.0
Licencia: Apache License 2.0 (http://www.apache.org/licenses/LICENSE-2.0), LICENSE del repositorio leída el
2026-12-17. Este archivo es una obra derivada reescrita; no se copia el código Go. Aviso también en
THIRD_PARTY_NOTICES.md.

Fuentes de la forma de las llaves: RFC 9881 (ML-DSA), RFC 9935 (ML-KEM) y RFC 9909 (SLH-DSA), citadas por theia
en su código; los números de OID y tamaños son los de la tabla de theia. Los certificados y llaves híbridos o
compuestos (borrador IETF LAMPS) NO están en esa tabla: quedan "por confirmar" (ver red/certificados.py).

Solo lee estructuras públicas (SubjectPublicKeyInfo) y la forma de una llave privada PKCS#8: nunca devuelve ni
guarda los bytes de la llave; solo nombre, familia y tamaños.
"""
from __future__ import annotations

from dataclasses import dataclass

_NIST = "2.16.840.1.101.3.4."


@dataclass(frozen=True)
class AlgoritmoPQ:
    oid: str
    nombre: str
    familia: str          # "ML-DSA" | "ML-KEM" | "SLH-DSA"
    tipo: str             # "firma" | "kem"
    llave_publica: int    # bytes
    llave_privada: int    # bytes (forma expandida)
    semilla: int          # bytes; 0 = la llave privada va como bytes crudos (SLH-DSA)


def _ml_dsa(sufijo: str, nombre: str, pub: int, priv: int) -> AlgoritmoPQ:
    return AlgoritmoPQ(_NIST + "3." + sufijo, "ML-DSA-" + nombre, "ML-DSA", "firma", pub, priv, 32)


def _ml_kem(sufijo: str, nombre: str, pub: int, priv: int) -> AlgoritmoPQ:
    return AlgoritmoPQ(_NIST + "4." + sufijo, "ML-KEM-" + nombre, "ML-KEM", "kem", pub, priv, 64)


def _slh(sufijo: str, hash_: str, nombre: str, pub: int) -> AlgoritmoPQ:
    # RFC 9909: llave pública de 2n bytes y privada de 4n bytes (= 2 x la pública).
    return AlgoritmoPQ(_NIST + "3." + sufijo, f"SLH-DSA-{hash_}-{nombre}", "SLH-DSA", "firma", pub, 2 * pub, 0)


TABLA: dict[str, AlgoritmoPQ] = {a.oid: a for a in (
    _ml_dsa("17", "44", 1312, 2560), _ml_dsa("18", "65", 1952, 4032), _ml_dsa("19", "87", 2592, 4896),
    _ml_kem("1", "512", 800, 1632), _ml_kem("2", "768", 1184, 2400), _ml_kem("3", "1024", 1568, 3168),
    _slh("20", "SHA2", "128s", 32), _slh("21", "SHA2", "128f", 32),
    _slh("22", "SHA2", "192s", 48), _slh("23", "SHA2", "192f", 48),
    _slh("24", "SHA2", "256s", 64), _slh("25", "SHA2", "256f", 64),
    _slh("26", "SHAKE", "128s", 32), _slh("27", "SHAKE", "128f", 32),
    _slh("28", "SHAKE", "192s", 48), _slh("29", "SHAKE", "192f", 48),
    _slh("30", "SHAKE", "256s", 64), _slh("31", "SHAKE", "256f", 64),
)}


# ---------- lector DER mínimo (solo biblioteca estándar) ----------

def _tlv(b: bytes, p: int) -> tuple[int, bool, bytes, int] | None:
    """(clase+etiqueta, compuesto, contenido, posición siguiente) o None si no es DER bien formado."""
    if p + 2 > len(b):
        return None
    t = b[p]
    if t & 0x1F == 0x1F:          # etiquetas largas: no se usan aquí
        return None
    n = b[p + 1]
    p += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or p + k > len(b):
            return None
        n = int.from_bytes(b[p:p + k], "big")
        p += k
    if p + n > len(b):
        return None
    return t, bool(t & 0x20), b[p:p + n], p + n


def _oid_texto(c: bytes) -> str:
    if not c:
        return ""
    partes = [str(min(c[0] // 40, 2)), str(c[0] - 40 * min(c[0] // 40, 2))]
    v = 0
    for x in c[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            partes.append(str(v))
            v = 0
    return ".".join(partes)


def _algoritmo(c: bytes) -> tuple[str, bool] | None:
    """AlgorithmIdentifier -> (OID, trae_parametros)."""
    o = _tlv(c, 0)
    if not o or o[0] != 0x06:
        return None
    return _oid_texto(o[2]), o[3] < len(c)


def _secuencia(der: bytes) -> bytes | None:
    s = _tlv(der, 0)
    if not s or s[0] != 0x30 or s[3] != len(der):
        return None
    return s[2]


def _buscar(oid: str, params: bool) -> AlgoritmoPQ | None:
    a = TABLA.get(oid)
    # Las tres familias exigen parámetros ausentes (RFC 9881, 9935, 9909).
    return None if a is None or params else a


def describir_llave_publica(der: bytes) -> AlgoritmoPQ | None:
    """SubjectPublicKeyInfo DER. Devuelve el algoritmo si el OID es postcuántico y la llave tiene el tamaño de su
    conjunto de parámetros; si no, None."""
    cuerpo = _secuencia(der)
    if cuerpo is None:
        return None
    alg = _tlv(cuerpo, 0)
    if not alg or alg[0] != 0x30:
        return None
    ai = _algoritmo(alg[2])
    bits = _tlv(cuerpo, alg[3])
    if not ai or not bits or bits[0] != 0x03 or bits[3] != len(cuerpo) or not bits[2] or bits[2][0] != 0:
        return None
    a = _buscar(*ai)
    return a if a is not None and len(bits[2]) - 1 == a.llave_publica else None


def _privada_valida(a: AlgoritmoPQ, priv: bytes) -> bool:
    if a.semilla == 0:
        return len(priv) == a.llave_privada
    e = _tlv(priv, 0)
    if not e or e[3] != len(priv):
        return False
    t, compuesto, c, _ = e
    if t == 0x80 and not compuesto:                 # [0] IMPLICIT semilla
        return len(c) == a.semilla
    if t == 0x04 and not compuesto:                 # OCTET STRING: llave expandida
        return len(c) == a.llave_privada
    if t == 0x30:                                   # SEQUENCE { semilla, llave expandida }
        s = _tlv(c, 0)
        x = _tlv(c, s[3]) if s else None
        return bool(s and x and s[0] == 0x04 and x[0] == 0x04 and x[3] == len(c)
                    and len(s[2]) == a.semilla and len(x[2]) == a.llave_privada)
    return False


def describir_llave_privada(der: bytes) -> AlgoritmoPQ | None:
    """PKCS#8 (OneAsymmetricKey) DER sin cifrar. Solo comprueba la forma y los tamaños; no devuelve la llave."""
    cuerpo = _secuencia(der)
    if cuerpo is None:
        return None
    ver = _tlv(cuerpo, 0)
    if not ver or ver[0] != 0x02 or ver[2] not in (b"\x00", b"\x01"):
        return None
    alg = _tlv(cuerpo, ver[3])
    if not alg or alg[0] != 0x30:
        return None
    ai = _algoritmo(alg[2])
    priv = _tlv(cuerpo, alg[3])
    if not ai or not priv or priv[0] != 0x04:
        return None
    a = _buscar(*ai)
    return a if a is not None and _privada_valida(a, priv[2]) else None
