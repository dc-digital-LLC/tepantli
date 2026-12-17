"""QUIC (RFC 9000/9001, y v2 de RFC 9369): lee los paquetes Initial de una captura para ver el saludo TLS 1.3.

Solo funciones puras sobre bytes (no importa `socket`, no se conecta a nada). Los paquetes Initial se protegen con
llaves que cualquiera puede calcular a partir del Destination Connection ID del primer Initial del cliente
(RFC 9001 sección 5.2), así que el ClientHello y el ServerHello se pueden leer en una captura. Los paquetes
Handshake y 1-RTT usan llaves secretas y NO se pueden ni se intentan leer.

CONFIRMADO (the pending-items list §18, R14.2, leído en rfc-editor.org el 2026-12-12): el salt de v1, las llaves y los
paquetes protegidos completos del apéndice A de RFC 9001, y la versión, el salt, las etiquetas y los paquetes de RFC 9369.
`tests/test_captura_quic.py` los compara byte por byte.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")      # RFC 9001 sección 5.2
SALT_V2 = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")      # RFC 9369 (confirmado, R14.2)
VERSION_1, VERSION_2 = 0x00000001, 0x6B3343CF
TIPO_INITIAL = {VERSION_1: 0, VERSION_2: 1}   # bits 5-4 del primer byte
MAX_CRYPTO = 65536


class QuicInvalido(ValueError):
    pass


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, largo: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < largo:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:largo]


def expand_label(secreto: bytes, etiqueta: str, largo: int) -> bytes:
    """HKDF-Expand-Label de TLS 1.3 (RFC 8446 7.1) con contexto vacío."""
    et = b"tls13 " + etiqueta.encode()
    return _hkdf_expand(secreto, struct.pack(">H", largo) + bytes([len(et)]) + et + b"\x00", largo)


def llaves_initial(dcid: bytes, version: int, servidor: bool) -> tuple[bytes, bytes, bytes]:
    """(key, iv, hp) de los paquetes Initial del cliente o del servidor."""
    v2 = version == VERSION_2
    inicial = _hkdf_extract(SALT_V2 if v2 else SALT_V1, dcid)
    secreto = expand_label(inicial, "server in" if servidor else "client in", 32)
    p = "quicv2 " if v2 else "quic "
    return expand_label(secreto, p + "key", 16), expand_label(secreto, p + "iv", 12), expand_label(secreto, p + "hp", 16)


def varint(b: bytes, p: int) -> tuple[int, int]:
    if p >= len(b):
        raise QuicInvalido("varint cortado")
    n = 1 << (b[p] >> 6)
    if p + n > len(b):
        raise QuicInvalido("varint cortado")
    return int.from_bytes(b[p:p + n], "big") & ((1 << (8 * n - 2)) - 1), p + n


def cabecera_larga(d: bytes, p: int = 0) -> dict | None:
    """Campos de un paquete long header (sin descifrar nada). None si no es un long header con versión conocida."""
    if len(d) - p < 7 or not d[p] & 0x80:
        return None
    version = struct.unpack(">I", d[p + 1:p + 5])[0]
    if version not in TIPO_INITIAL:
        return None
    q = p + 5
    n = d[q]
    dcid = d[q + 1:q + 1 + n]
    q += 1 + n
    if n > 20 or q >= len(d):
        return None
    n = d[q]
    scid = d[q + 1:q + 1 + n]
    q += 1 + n
    if n > 20 or q > len(d):
        return None
    tipo = (d[p] >> 4) & 3
    out = {"version": version, "dcid": bytes(dcid), "scid": bytes(scid), "initial": tipo == TIPO_INITIAL[version]}
    try:
        if out["initial"]:
            tl, q = varint(d, q)
            q += tl
        largo, q = varint(d, q)
    except QuicInvalido:
        return None
    if q + largo > len(d):
        return None
    out.update(pn_offset=q, fin=q + largo)
    return out


def descifrar_initial(d: bytes, p: int, cab: dict, dcid_llaves: bytes, servidor: bool) -> tuple[int, bytes]:
    """Quita la protección de cabecera y descifra un Initial. Devuelve (número de paquete, carga). Lanza
    QuicInvalido si las llaves no corresponden (el AEAD no autentica)."""
    key, iv, hp = llaves_initial(dcid_llaves, cab["version"], servidor)
    pn_off = cab["pn_offset"]
    if pn_off + 4 + 16 > cab["fin"]:
        raise QuicInvalido("paquete demasiado corto para la muestra de protección")
    muestra = d[pn_off + 4:pn_off + 20]
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()      # AES-ECB solo para la máscara (RFC 9001 5.4.3)  pqc-scan: ignorar
    mascara = enc.update(muestra) + enc.finalize()
    primero = d[p] ^ (mascara[0] & 0x0F)
    pnlen = (primero & 3) + 1
    pn_bytes = bytes(d[pn_off + i] ^ mascara[1 + i] for i in range(pnlen))
    pn = int.from_bytes(pn_bytes, "big")
    aad = bytes([primero]) + d[p + 1:pn_off] + pn_bytes
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    try:
        carga = AESGCM(key).decrypt(nonce, d[pn_off + pnlen:cab["fin"]], aad)
    except InvalidTag:
        raise QuicInvalido("no se pudo autenticar el paquete Initial") from None
    return pn, carga


def frames_crypto(carga: bytes) -> list[tuple[int, bytes]]:
    """(offset, datos) de los frames CRYPTO de la carga. Se detiene en el primer frame que no conoce."""
    p, out = 0, []
    while p < len(carga):
        t = carga[p]
        p += 1
        if t == 0x00 or t == 0x01:                       # PADDING, PING
            continue
        if t in (0x02, 0x03):                            # ACK
            _, p = varint(carga, p)
            _, p = varint(carga, p)
            n, p = varint(carga, p)
            _, p = varint(carga, p)
            for _ in range(n):
                _, p = varint(carga, p)
                _, p = varint(carga, p)
            if t == 0x03:
                for _ in range(3):
                    _, p = varint(carga, p)
        elif t == 0x06:                                  # CRYPTO
            off, p = varint(carga, p)
            n, p = varint(carga, p)
            if p + n > len(carga):
                raise QuicInvalido("frame CRYPTO cortado")
            out.append((off, carga[p:p + n]))
            p += n
        else:
            break
    return out


class FlujoCrypto:
    """Junta frames CRYPTO por offset (puede venir en varios paquetes, repetido o desordenado)."""

    def __init__(self) -> None:
        self.partes: dict[int, bytes] = {}
        self.guardado = 0

    def agregar(self, off: int, datos: bytes) -> None:
        if off in self.partes or self.guardado + len(datos) > MAX_CRYPTO or off > MAX_CRYPTO:
            return
        self.partes[off] = datos
        self.guardado += len(datos)

    def datos(self) -> bytes:
        out = bytearray()
        for off in sorted(self.partes):
            if off > len(out):
                break
            seg = self.partes[off]
            if off + len(seg) > len(out):
                out += seg[len(out) - off:]
        return bytes(out)


def mensajes(handshake: bytes) -> list[tuple[int, bytes]]:
    """Mensajes de handshake TLS (sin capa de registros, como van en CRYPTO)."""
    out, q = [], 0
    while q + 4 <= len(handshake):
        n = int.from_bytes(handshake[q + 1:q + 4], "big")
        if q + 4 + n > len(handshake):
            break
        out.append((handshake[q], bytes(handshake[q + 4:q + 4 + n])))
        q += 4 + n
    return out


class Conexiones:
    """Sigue las conexiones QUIC de una captura. `servidor`/`cliente` son (ip, puerto)."""

    MAX = 5000

    def __init__(self) -> None:
        self.conns: dict[tuple, dict] = {}

    def agregar(self, origen: tuple, destino: tuple, datagrama: bytes) -> None:
        """Procesa un datagrama UDP (puede traer varios paquetes QUIC pegados)."""
        if not datagrama or not datagrama[0] & 0x80:
            return                                       # no es long header: se tira sin guardar nada
        p = 0
        while p < len(datagrama):
            cab = cabecera_larga(datagrama, p)
            if cab is None:
                return
            if cab["initial"]:
                self._initial(origen, destino, datagrama, p, cab)
            p = cab["fin"]

    def _initial(self, origen: tuple, destino: tuple, d: bytes, p: int, cab: dict) -> None:
        # ¿Es de una conexión que ya conocemos? (el servidor contesta con DCID = SCID del cliente)
        conn = None
        for c in self.conns.values():
            if c["cliente"] == destino and c["servidor"] == origen and cab["dcid"] == c["scid_cli"]:
                conn = c
        if conn is not None:
            self._leer(conn, "srv", d, p, cab, conn["dcid0"], True)
            return
        for (cli, srv, scid), c in self.conns.items():
            if cli == origen and srv == destino and cab["dcid"] == c["dcid0"] and cab["scid"] == scid:
                self._leer(c, "cli", d, p, cab, c["dcid0"], False)     # otro Initial de la misma conexión
                return
        if len(self.conns) >= self.MAX:
            return
        # Initial nuevo: lo tomamos como el primero del cliente
        c = {"cliente": origen, "servidor": destino, "dcid0": cab["dcid"], "scid_cli": cab["scid"],
             "version": cab["version"], "cli": FlujoCrypto(), "srv": FlujoCrypto()}
        if self._leer(c, "cli", d, p, cab, cab["dcid"], False):
            self.conns[(origen, destino, cab["scid"])] = c

    @staticmethod
    def _leer(c: dict, lado: str, d: bytes, p: int, cab: dict, dcid_llaves: bytes, servidor: bool) -> bool:
        try:
            _pn, carga = descifrar_initial(d, p, cab, dcid_llaves, servidor)
            for off, datos in frames_crypto(carga):
                c[lado].agregar(off, datos)
            return True
        except (QuicInvalido, struct.error, IndexError):
            return False

    def resultados(self):
        """Genera (cliente, servidor, version, mensajes_cliente, mensajes_servidor)."""
        for c in self.conns.values():
            yield (c["cliente"], c["servidor"], c["version"],
                   mensajes(c["cli"].datos()), mensajes(c["srv"].datos()))
