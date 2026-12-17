"""Llaves OpenPGP en el repositorio (PQC-PGP-*): `.asc`, `.gpg`, `.pgp`, armadas o binarias. Sin red.

Lee los PAQUETES de llave (RFC 9580 sección 4 y 5.5): clave pública (6) y subclave pública (14), y las secretas
(5 y 7) solo para avisar de la exposición. De cada llave saca la versión (3, 4 o 6), el algoritmo y el tamaño; nada
más. NUNCA se guarda ni se repite el material de una llave: el fragmento de un aviso es solo el encabezado
(`-----BEGIN PGP PRIVATE KEY BLOCK-----`).

Lector a prueba de basura: todo acceso revisa los límites; una longitud falsa (más grande que el archivo, partial body
sin fin, MPI con más bits de los que caben) detiene la lectura de ESE paquete y se sigue o se termina, nunca se cuelga.
Topes: 16 MB por archivo, 5000 paquetes, 64 llaves detalladas por archivo.

Fuentes (clones de solo lectura, R19.44; ver project docs y the pending-items list §38):
- rnpgp/rnp (`8ceec40`, BSD): `include/repgp/repgp_def.h` (números de algoritmo de clave pública 1, 2, 3, 16, 17, 18,
  19, 22, 25-28 y los compuestos postcuánticos 30-44).
- RFC 9980 (https://www.rfc-editor.org/rfc/rfc9980, Proposed Standard, junio de 2026) y el registro IANA "OpenPGP Public
  Key Algorithms": 30 (ML-DSA-65+Ed25519), 31 (ML-DSA-87+Ed448), 32-34 (SLH-DSA-SHAKE), 35 (ML-KEM-768+X25519) y 36
  (ML-KEM-1024+X448), CONFIRMADOS (R26.8, project docs). Antes el borrador `draft-openpgp-pqc`
  (`ad570f3`) los traía como `TBD(n)`. Un número que NO está en esa lista sigue por confirmar (amarillo), nunca verde.
- RFC 9580 (formato de paquetes): las longitudes viejas/nuevas y los MPI como se implementan aquí; el texto del RFC no se
  pudo abrir en esta ronda (por confirmar), se verificó contra el código de rnp.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import base64
import re
from typing import Optional

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from .reglas import IGNORAR

MAX_BYTES = 16 * 1024 * 1024
MAX_PAQUETES = 5000
MAX_LLAVES = 64

EXTENSIONES = (".asc", ".gpg", ".pgp", ".pkr", ".skr")
TAGS_PUBLICA = {6: "llave pública", 14: "subllave pública"}
TAGS_SECRETA = {5: "llave secreta", 7: "subllave secreta"}

# Algoritmos de clave pública de OpenPGP: número -> (nombre, familia). Familias: rsa, dsa, elgamal, ecc, pq.
ALGORITMOS = {
    1: ("RSA", "rsa"), 2: ("RSA (solo cifrar)", "rsa"), 3: ("RSA (solo firmar)", "rsa"),
    16: ("ElGamal", "elgamal"), 17: ("DSA", "dsa"), 18: ("ECDH", "ecc"), 19: ("ECDSA", "ecc"),
    20: ("ElGamal (cifrar o firmar)", "elgamal"), 22: ("EdDSA (heredado)", "ecc"),
    25: ("X25519", "ecc"), 26: ("X448", "ecc"), 27: ("Ed25519", "ecc"), 28: ("Ed448", "ecc"),
}
# Compuestos postcuánticos de RFC 9980 (números 30 a 36). Leídos el 2026-12-15 en la sec. 11 del RFC
# (https://www.rfc-editor.org/rfc/rfc9980.txt) y en el registro de IANA (https://www.iana.org/assignments/openpgp/).
# Un número fuera de PQ_CONFIRMADOS (p. ej. de un borrador futuro) sale amarillo "por confirmar", nunca verde.
PQ_BORRADOR = {
    30: "ML-DSA-65+Ed25519", 31: "ML-DSA-87+Ed448", 32: "SLH-DSA-SHAKE-128s", 33: "SLH-DSA-SHAKE-128f",
    34: "SLH-DSA-SHAKE-256s", 35: "ML-KEM-768+X25519", 36: "ML-KEM-1024+X448",
}
PQ_CONFIRMADOS: set[int] = set(PQ_BORRADOR)

CURVAS = {
    bytes.fromhex("2A8648CE3D030107"): "P-256", bytes.fromhex("2B81040022"): "P-384", bytes.fromhex("2B81040023"): "P-521",
    bytes.fromhex("2B8104000A"): "secp256k1", bytes.fromhex("2B06010401DA470F01"): "Ed25519",
    bytes.fromhex("2B060104019755010501"): "Curve25519", bytes.fromhex("2B2403030208010107"): "brainpoolP256r1",
    bytes.fromhex("2B240303020801010B"): "brainpoolP384r1", bytes.fromhex("2B240303020801010D"): "brainpoolP512r1",
}

T: dict[str, tuple[str, str, str, str]] = {
    "RSA_CORTA": (
        "Llave OpenPGP RSA de {t} bits ({d}): menos de 2048 bits, ya es débil hoy y además una computadora cuántica la rompería.",
        "Crea una llave nueva (ECC Curve25519 o RSA de 3072 bits o más), publica la nueva, revoca la vieja y avisa a quienes la usan.",
        "OpenPGP RSA key of {t} bits ({d}): under 2048 bits, it is weak today and a quantum computer would break it too.",
        "Create a new key (Curve25519 ECC or RSA of 3072 bits or more), publish the new one, revoke the old one and tell the people who use it.",
    ),
    "VIEJO": (
        "Llave OpenPGP {a} ({d}): es un algoritmo en retirada (DSA y ElGamal ya no se recomiendan) y además no es postcuántico.",
        "Crea una llave nueva (ECC Curve25519 o RSA de 3072 bits o más), publica la nueva, revoca la vieja y avisa a quienes la usan.",
        "OpenPGP {a} key ({d}): a legacy algorithm (DSA and ElGamal are no longer recommended) and not post-quantum.",
        "Create a new key (Curve25519 ECC or RSA of 3072 bits or more), publish the new one, revoke the old one and tell the people who use it.",
    ),
    "RSA": (
        "Llave OpenPGP {a} ({d}): hoy es normal, pero una computadora cuántica podría falsificar firmas o descifrar lo que se cifró con ella. Ya existe el estándar de OpenPGP postcuántico (RFC 9980), pero esta llave no lo usa.",
        "Nada urgente. El estándar de OpenPGP postcuántico ya es el RFC 9980: revisa si tu programa (GnuPG, Sequoia, RNP) ya lo soporta y planea cambiar de llave cuando sí.",
        "OpenPGP {a} key ({d}): normal today, but a quantum computer could forge signatures or decrypt what was encrypted to it. The post-quantum OpenPGP standard now exists (RFC 9980), but this key does not use it.",
        "Nothing urgent. The post-quantum OpenPGP standard is now RFC 9980: check whether your tool (GnuPG, Sequoia, RNP) already supports it and plan to switch keys when it does.",
    ),
    "ECC": (
        "Llave OpenPGP {a} ({d}): curva elíptica, hoy es normal pero una computadora cuántica podría falsificar firmas o descifrar lo que se cifró con ella. Ya existe el estándar de OpenPGP postcuántico (RFC 9980), pero esta llave no lo usa.",
        "Nada urgente. El estándar de OpenPGP postcuántico ya es el RFC 9980: revisa si tu programa (GnuPG, Sequoia, RNP) ya lo soporta y planea cambiar de llave cuando sí.",
        "OpenPGP {a} key ({d}): elliptic curve, normal today but a quantum computer could forge signatures or decrypt what was encrypted to it. The post-quantum OpenPGP standard now exists (RFC 9980), but this key does not use it.",
        "Nothing urgent. The post-quantum OpenPGP standard is now RFC 9980: check whether your tool (GnuPG, Sequoia, RNP) already supports it and plan to switch keys when it does.",
    ),
    "PQ_BORRADOR": (
        "Llave OpenPGP con el algoritmo número {n} ({a}, {d}): es un algoritmo postcuántico cuyo número no está entre los confirmados del RFC 9980 (30 a 36) ni en el registro de IANA que se revisó. Queda por confirmar y no se marca verde.",
        "Si la generaste con una versión de prueba de RNP o Sequoia, conserva también una llave clásica y, si puedes, genera una con alguno de los algoritmos del RFC 9980 (https://www.rfc-editor.org/rfc/rfc9980).",
        "OpenPGP key with algorithm number {n} ({a}, {d}): a post-quantum algorithm whose number is not among those confirmed in RFC 9980 (30 to 36) or in the IANA registry that was checked. It is left to be confirmed and not marked green.",
        "If you generated it with a test build of RNP or Sequoia, keep a classical key too and, if you can, generate one with an algorithm from RFC 9980 (https://www.rfc-editor.org/rfc/rfc9980).",
    ),
    "PQ": (
        "Llave OpenPGP con {a} ({d}): algoritmo postcuántico con número confirmado. Bien hecho.",
        "Nada que cambiar. Comprueba que quienes te escriben o verifican tus firmas usan un programa que lo soporte.",
        "OpenPGP key with {a} ({d}): a post-quantum algorithm with a confirmed number. Well done.",
        "Nothing to change. Check that the people who write to you or verify your signatures use a tool that supports it.",
    ),
    "DESCONOCIDO": (
        "Llave OpenPGP con el algoritmo número {n} ({d}): no está en la lista confirmada de esta herramienta, así que no se puede evaluar. Queda por confirmar.",
        "Revísala con `gpg --list-packets` y busca el número en el registro de algoritmos de llave pública de OpenPGP de IANA.",
        "OpenPGP key with algorithm number {n} ({d}): it is not in this tool's confirmed list, so it cannot be assessed. It is left to be confirmed.",
        "Inspect it with `gpg --list-packets` and look the number up in the IANA OpenPGP public-key algorithm registry.",
    ),
    "PRIVADA": (
        "Hay una llave PRIVADA de OpenPGP dentro del repositorio ({a}). Cualquiera que lea el repositorio puede usarla para firmar como tú o descifrar tus mensajes, y una vez publicada no se puede recoger.",
        "Considérala comprometida: revócala (`gpg --gen-revoke`), crea una llave nueva fuera del repositorio, quita este archivo también del historial de git y guarda la nueva en un gestor de secretos o en una tarjeta/llave de hardware.",
        "There is an OpenPGP PRIVATE key inside the repository ({a}). Anyone who can read the repository can use it to sign as you or decrypt your messages, and once published it cannot be taken back.",
        "Treat it as compromised: revoke it (`gpg --gen-revoke`), create a new key outside the repository, remove this file from git history too, and keep the new one in a secrets manager or a hardware token.",
    ),
    "ILEGIBLE": (
        "Este archivo dice ser una llave OpenPGP pero no se pudo leer ({d}). No se revisó.",
        "Comprueba el archivo con `gpg --list-packets` (puede estar cortado o dañado).",
        "This file claims to be an OpenPGP key but could not be read ({d}). It was not checked.",
        "Check the file with `gpg --list-packets` (it may be truncated or damaged).",
    ),
}


class PgpIlegible(ValueError):
    pass


# ------------------------------------------------------------------ armadura y paquetes
_RE_ARMOR = re.compile(rb"-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----[ \t]*\r?\n(.*?)-----END PGP \1 KEY BLOCK-----", re.S)


def _desarmar(cuerpo: bytes) -> bytes:
    """Cuerpo de un bloque armado (RFC 9580 sección 6): saltar cabeceras `Clave: valor`, quitar el CRC `=xxxx`."""
    lineas = cuerpo.replace(b"\r", b"").split(b"\n")
    i = 0
    if lineas and b":" in lineas[0]:                       # cabeceras hasta la primera línea en blanco
        while i < len(lineas) and lineas[i].strip():
            i += 1
    b64 = []
    for l in lineas[i:]:
        l = l.strip()
        if not l or (l.startswith(b"=") and len(l) <= 5):      # línea vacía o CRC-24 (`=xxxx`)
            continue
        b64.append(l)
    try:
        return base64.b64decode(b"".join(b64), validate=False)
    except Exception as e:  # noqa: BLE001
        raise PgpIlegible("base64 no válido") from e


def paquetes(datos: bytes):
    """Genera (tag, cuerpo) de cada paquete. Longitud falsa o archivo cortado: levanta PgpIlegible con lo leído ya entregado."""
    n, i, cuenta = len(datos), 0, 0
    while i < n:
        cuenta += 1
        if cuenta > MAX_PAQUETES:
            raise PgpIlegible("demasiados paquetes")
        b = datos[i]
        if not b & 0x80:
            raise PgpIlegible("no es un paquete OpenPGP")
        i += 1
        if b & 0x40:                                        # formato nuevo
            tag = b & 0x3F
            cuerpo = b""
            while True:
                if i >= n:
                    raise PgpIlegible("paquete cortado")
                o = datos[i]
                if o < 192:
                    ln, i, parcial = o, i + 1, False
                elif o < 224:
                    if i + 1 >= n:
                        raise PgpIlegible("paquete cortado")
                    ln, i, parcial = ((o - 192) << 8) + datos[i + 1] + 192, i + 2, False
                elif o == 255:
                    if i + 4 >= n:
                        raise PgpIlegible("paquete cortado")
                    ln, i, parcial = int.from_bytes(datos[i + 1:i + 5], "big"), i + 5, False
                else:
                    ln, i, parcial = 1 << (o & 0x1F), i + 1, True
                if ln > n - i:
                    raise PgpIlegible("longitud de paquete mayor que el archivo")
                cuerpo += datos[i:i + ln]
                i += ln
                if not parcial:
                    break
                if len(cuerpo) > MAX_BYTES:
                    raise PgpIlegible("paquete demasiado grande")
        else:                                               # formato viejo
            tag, tipo = (b >> 2) & 0x0F, b & 3
            if tipo == 3:
                ln = n - i
            else:
                tam = (1, 2, 4)[tipo]
                if i + tam > n:
                    raise PgpIlegible("paquete cortado")
                ln = int.from_bytes(datos[i:i + tam], "big")
                i += tam
            if ln > n - i:
                raise PgpIlegible("longitud de paquete mayor que el archivo")
            cuerpo = datos[i:i + ln]
            i += ln
        yield tag, cuerpo


def _mpi_bits(c: bytes, i: int) -> tuple[int, int]:
    """(bits declarados, posición siguiente) de un MPI; revisa que el número quepa."""
    if i + 2 > len(c):
        raise PgpIlegible("MPI cortado")
    bits = int.from_bytes(c[i:i + 2], "big")
    largo = (bits + 7) // 8
    if i + 2 + largo > len(c):
        raise PgpIlegible("MPI más grande que el paquete")
    return bits, i + 2 + largo


def leer_llave(tag: int, c: bytes) -> dict:
    """Versión, algoritmo y tamaño de un paquete de llave. Levanta PgpIlegible si el cuerpo no tiene sentido."""
    if len(c) < 6:
        raise PgpIlegible("paquete de llave muy corto")
    ver = c[0]
    if ver in (2, 3):
        if len(c) < 8:
            raise PgpIlegible("paquete de llave muy corto")
        algo, i = c[7], 8
    elif ver in (4, 6):
        algo, i = c[5], 6
        if ver == 6:
            if len(c) < 10:
                raise PgpIlegible("paquete de llave muy corto")
            i = 10                                          # 4 octetos: largo del material de la llave pública
    else:
        raise PgpIlegible(f"versión de llave {ver} desconocida")
    info = {"version": ver, "algoritmo_numero": algo, "tag": tag, "tamano": None, "curva": None}
    fam = ALGORITMOS.get(algo, (None, None))[1]
    try:
        if fam == "rsa":
            info["tamano"], _ = _mpi_bits(c, i)
        elif fam in ("dsa", "elgamal"):
            info["tamano"], _ = _mpi_bits(c, i)
        elif algo in (18, 19, 22):
            if i >= len(c):
                raise PgpIlegible("curva cortada")
            ln = c[i]
            if ln in (0, 255) or i + 1 + ln > len(c):
                raise PgpIlegible("OID de curva no válido")
            info["curva"] = CURVAS.get(bytes(c[i + 1:i + 1 + ln]), "curva " + c[i + 1:i + 1 + ln].hex())
        elif algo in (25, 27):
            info["tamano"], info["curva"] = 256, ALGORITMOS[algo][0]
        elif algo in (26, 28):
            info["tamano"], info["curva"] = 448, ALGORITMOS[algo][0]
    except PgpIlegible:
        raise
    return info


def _describir(info: dict) -> str:
    n = info["algoritmo_numero"]
    base = ALGORITMOS.get(n, (None,))[0] or PQ_BORRADOR.get(n) or f"algoritmo {n}"
    if info.get("tamano") and ALGORITMOS.get(n, (None, ""))[1] in ("rsa", "dsa", "elgamal"):
        return f"{base}-{info['tamano']}"
    if info.get("curva") and n in (18, 19, 22):
        return f"{base} {info['curva']}"
    return base


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# Criterio único (O-074, `tepantli/semaforo_uso.py`): el número de algoritmo dice el uso. Cifrar o intercambiar
# llaves (2, 18, 25, 26) rojo; solo firmar (3, 19, 22, 27, 28) amarillo; RSA «cifrar o firmar» (1) no se sabe: rojo.
_USO_PGP = {2: "secreto", 18: "secreto", 25: "secreto", 26: "secreto",
            3: "firma", 19: "firma", 22: "firma", 27: "firma", 28: "firma"}


def uso_pgp(n: int) -> str:
    return _USO_PGP.get(n, _S.DESCONOCIDO)


def _clasificar(info: dict, rel: str, linea: Optional[int], sitio: str) -> Hallazgo:
    n = info["algoritmo_numero"]
    nombre = _describir(info)
    fam = ALGORITMOS.get(n, (None, None))[1]
    ev = {"version": info["version"], "algoritmo_numero": n, "paquete": sitio}
    if info.get("tamano"):
        ev["tamano"] = info["tamano"]
    if info.get("curva"):
        ev["curva"] = info["curva"]
    d = f"{sitio}, versión {info['version']}"
    if fam == "rsa" and (info["tamano"] or 0) < 2048:
        regla, nivel, textos = "PQC-PGP-001", "rojo", _t("RSA_CORTA", t=info["tamano"], d=d)
    elif fam in ("dsa", "elgamal"):
        regla, nivel, textos = "PQC-PGP-002", "rojo", _t("VIEJO", a=nombre, d=d)
    elif fam == "rsa":
        regla, nivel, textos = "PQC-PGP-003", _S.nivel(uso_pgp(n)), _t("RSA", a=nombre, d=d)
    elif fam == "ecc":
        regla, nivel, textos = "PQC-PGP-004", _S.nivel(uso_pgp(n)), _t("ECC", a=nombre, d=d)
    elif n in PQ_BORRADOR and n in PQ_CONFIRMADOS:
        regla, nivel, textos = "PQC-PGP-006", "verde", _t("PQ", a=nombre, d=d)
    elif n in PQ_BORRADOR:
        regla, nivel, textos = "PQC-PGP-005", "amarillo", _t("PQ_BORRADOR", n=n, a=nombre, d=d)
    else:
        regla, nivel, textos = "PQC-PGP-007", "amarillo", _t("DESCONOCIDO", n=n, d=d)
    return Hallazgo(regla=regla, nivel=nivel, categoria="codigo", algoritmo=nombre, archivo=rel, linea=linea,
                    evidencia=ev, **textos)


def _privada(rel: str, linea: Optional[int], info: Optional[dict], marca: str) -> Hallazgo:
    nombre = _describir(info) if info else "algoritmo no leído"
    ev = {"formato": "OpenPGP"}
    if info:
        ev.update(algoritmo_numero=info["algoritmo_numero"], version=info["version"])
    return Hallazgo(regla="PQC-PGP-010", nivel="rojo", categoria="codigo", algoritmo="llave privada OpenPGP",
                    archivo=rel, linea=linea, fragmento=marca, evidencia=ev, **_t("PRIVADA", a=nombre))


def _ilegible(rel: str, linea: Optional[int], motivo: str) -> Hallazgo:
    return Hallazgo(regla="PQC-PGP-011", nivel="amarillo", categoria="codigo", algoritmo="llave OpenPGP ilegible",
                    archivo=rel, linea=linea, evidencia={"motivo": motivo}, **_t("ILEGIBLE", d=motivo))


# ------------------------------------------------------------------ revisión
def _revisar_paquetes(datos: bytes, rel: str, linea: Optional[int], armado_privado: bool) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    if not datos and linea is not None:
        return [_ilegible(rel, linea, "el bloque armado está vacío o no es base64")]
    privada: Optional[dict] = None
    hay_privada = armado_privado
    llaves = 0
    try:
        for tag, cuerpo in paquetes(datos):
            if tag in TAGS_SECRETA:
                hay_privada = True
                if privada is None:
                    try:
                        privada = leer_llave(tag, cuerpo)
                    except PgpIlegible:
                        privada = None
            elif tag in TAGS_PUBLICA and llaves < MAX_LLAVES:
                llaves += 1
                try:
                    out.append(_clasificar(leer_llave(tag, cuerpo), rel, linea, TAGS_PUBLICA[tag]))
                except PgpIlegible as e:
                    out.append(_ilegible(rel, linea, str(e)))
    except PgpIlegible as e:
        if not out and not hay_privada:
            out.append(_ilegible(rel, linea, str(e)))
    if hay_privada:
        marca = "-----BEGIN PGP PRIVATE KEY BLOCK-----" if armado_privado else "paquete de llave secreta OpenPGP"
        return [_privada(rel, linea, privada, marca)]   # la exposición manda; no se detallan las demás
    return out


def escanear(datos: bytes, rel: str) -> list[Hallazgo]:
    """Revisa un archivo OpenPGP (armado o binario). Devuelve [] si no contiene llaves (mensajes, firmas, otra cosa)."""
    if len(datos) > MAX_BYTES:
        return []
    out: list[Hallazgo] = []
    bloques = list(_RE_ARMOR.finditer(datos))
    if bloques:
        for m in bloques[:16]:
            linea = datos.count(b"\n", 0, m.start()) + 1
            try:
                crudo = _desarmar(m.group(2))
            except PgpIlegible as e:
                out.append(_ilegible(rel, linea, str(e)))
                continue
            out += _revisar_paquetes(crudo, rel, linea, m.group(1) == b"PRIVATE")
        return out
    if datos[:1] and datos[0] & 0x80:                      # binario
        crudo_ok = datos[0] & 0x40 or ((datos[0] >> 2) & 0x0F) in (5, 6, 7, 14)
        if not crudo_ok:
            return []
        hs = _revisar_paquetes(datos, rel, None, False)
        # un binario cualquiera con bit alto (cifrado, imagen) no es llave: si solo salió "ilegible" y el primer paquete
        # no es de llave, se calla.
        if hs and all(h.regla == "PQC-PGP-011" for h in hs):
            try:
                primero = next(paquetes(datos))[0]
            except (PgpIlegible, StopIteration):
                primero = -1
            if primero not in TAGS_PUBLICA and primero not in TAGS_SECRETA:
                return []
        return hs
    return []


def es_archivo_openpgp(nombre: str) -> bool:
    return nombre.lower().endswith(EXTENSIONES)


def revisar_texto(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """Para cualquier archivo de texto (`.key`, `.txt`, `.md`, un script...): un bloque ARMADO con llave privada OpenPGP."""
    if "PGP PRIVATE KEY BLOCK" not in texto:
        return [], set()
    hs, cub = [], set()
    for i, l in enumerate(texto.splitlines()):
        if re.match(r"^\s*-----BEGIN PGP PRIVATE KEY BLOCK-----", l) and not IGNORAR.search(l):
            h = _privada(rel, i + 1, None, "-----BEGIN PGP PRIVATE KEY BLOCK-----")
            hs.append(h)
            cub.add(i + 1)
    return hs, cub
