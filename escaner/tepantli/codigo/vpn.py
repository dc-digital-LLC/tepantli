"""Reglas de VPN (PQC-VPN-*): strongSwan, OpenVPN y WireGuard.

Solo lee texto, sin red. Archivos: `swanctl.conf` e `ipsec.conf` (strongSwan), `*.ovpn` y `.conf` con directivas de
OpenVPN, y `.conf` de WireGuard (`[Interface]` y `[Peer]`). Las directivas se buscan al principio de la línea: un
comentario o un texto dentro de una cadena no marca. Nunca se guarda una llave: las reglas de WireGuard se anclan en la
línea `[Interface]`, no en `PrivateKey` ni `PresharedKey`.

Nombres de opciones y valores confirmados en las fuentes oficiales (R17.4; ver project docs y
the pending-items list): strongswan/strongswan (`src/swanctl/swanctl.opt`, `man/ipsec.conf.5.in`,
`proposal_keywords_static.txt`, NEWS), OpenVPN/openvpn (`doc/man-sections/*.rst`, `README.wolfssl`) y
WireGuard (`wg(8)` de wireguard-tools y wireguard.com/protocol).

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import re
from typing import Optional

from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

T: dict[str, tuple[str, str, str, str]] = {
    "DH_DEBIL": (
        "{d} usa el grupo Diffie-Hellman {v}, de menos de 2048 bits: es débil hoy (un atacante con recursos puede romperlo) y además un computador cuántico lo rompería.",
        "Usa un grupo de 2048 bits o más (hoy, `x25519` o `ecp256`) y, para protegerte de la cosecha de tráfico, agrega un intercambio ML-KEM adicional (`ke1_mlkem768`, strongSwan 6.0 o más nuevo). Prueba con el otro extremo antes de aplicarlo.",
        "{d} uses the Diffie-Hellman group {v}, under 2048 bits: it is weak today (a well-resourced attacker can break it) and a quantum computer would break it too.",
        "Use a group of 2048 bits or more (today `x25519` or `ecp256`) and, to protect against harvest-now-decrypt-later, add an extra ML-KEM key exchange (`ke1_mlkem768`, strongSwan 6.0 or newer). Test with the other end before applying it.",
    ),
    "DH_MODP": (
        "{d} usa el grupo Diffie-Hellman {v} sin ML-KEM: no está roto hoy, pero una computadora cuántica lo rompería y el tráfico grabado hoy podría descifrarse después.",
        "Agrega un intercambio ML-KEM adicional (`ke1_mlkem768`; RFC 9370, strongSwan 6.0 o más nuevo, con el plugin `ml`, `openssl` 3.5+, `botan` o `wolfssl`) y deja el grupo clásico como respaldo mientras el otro extremo no lo soporte.",
        "{d} uses the Diffie-Hellman group {v} without ML-KEM: it is not broken today, but a quantum computer would break it and traffic recorded today could be decrypted later.",
        "Add an extra ML-KEM key exchange (`ke1_mlkem768`; RFC 9370, strongSwan 6.0 or newer, with the `ml`, `openssl` 3.5+, `botan` or `wolfssl` plugin) and keep the classical group as fallback while the other end does not support it.",
    ),
    "DH_EC": (
        "{d} usa la curva {v} sin ML-KEM: no está rota hoy, pero una computadora cuántica la rompería y el tráfico grabado hoy podría descifrarse después.",
        "Agrega un intercambio ML-KEM adicional (`ke1_mlkem768`; RFC 9370, strongSwan 6.0 o más nuevo, con el plugin `ml`, `openssl` 3.5+, `botan` o `wolfssl`) y deja la curva como respaldo mientras el otro extremo no lo soporte.",
        "{d} uses the curve {v} without ML-KEM: it is not broken today, but a quantum computer would break it and traffic recorded today could be decrypted later.",
        "Add an extra ML-KEM key exchange (`ke1_mlkem768`; RFC 9370, strongSwan 6.0 or newer, with the `ml`, `openssl` 3.5+, `botan` or `wolfssl` plugin) and keep the curve as fallback while the other end does not support it.",
    ),
    "KE_PQ": (
        "{d} incluye ML-KEM ({v}) como intercambio de llaves adicional. Bien hecho.",
        "Nada que cambiar. Hace falta strongSwan 6.0 o más nuevo en los dos extremos (NEWS: soporte de varios intercambios, RFC 9370, y ML-KEM con los plugins `ml`, `botan`, `wolfssl` u `openssl` con AWS-LC; con `openssl` 3.5+ desde 6.0.2). Mantén el respaldo clásico mientras el otro extremo lo necesite.",
        "{d} includes ML-KEM ({v}) as an additional key exchange. Well done.",
        "Nothing to change. strongSwan 6.0 or newer is needed at both ends (NEWS: several key exchanges, RFC 9370, and ML-KEM with the `ml`, `botan`, `wolfssl` or `openssl` (AWS-LC) plugins; with `openssl` 3.5+ since 6.0.2). Keep the classical fallback while the other end needs it.",
    ),
    "OVPN_TLS_VIEJO": (
        "{d} acepta TLS {v} como versión mínima: protocolo viejo con fallas conocidas que además no puede usar intercambio postcuántico.",
        "Usa `tls-version-min 1.2` (ideal 1.3; el valor por defecto desde OpenVPN 2.6.0 es 1.2) y prueba tus clientes.",
        "{d} accepts TLS {v} as the minimum version: a legacy protocol with known flaws that also cannot use post-quantum key exchange.",
        "Use `tls-version-min 1.2` (ideally 1.3; the default since OpenVPN 2.6.0 is 1.2) and test your clients.",
    ),
    "OVPN_TLS_MAX": (
        "{d} limita el máximo a TLS {v}: sin TLS 1.3 no hay intercambio de llaves postcuántico (ML-KEM híbrido), y el tráfico grabado hoy podría descifrarse después.",
        "Quita la línea (el máximo por defecto es la versión más alta de tu biblioteca TLS) o sube el máximo a 1.3; prueba tus clientes.",
        "{d} limits the maximum to TLS {v}: without TLS 1.3 there is no post-quantum (hybrid ML-KEM) key exchange, and traffic recorded today could be decrypted later.",
        "Remove the line (the default maximum is the highest your TLS library supports) or raise the maximum to 1.3; test your clients.",
    ),
    "OVPN_GRUPOS_SIN_PQ": (
        "{d} fija los grupos/curvas de TLS sin ML-KEM: la documentación avisa que esta opción también limita el intercambio de llaves de TLS 1.3, así que el tráfico grabado hoy podría descifrarse después con una computadora cuántica.",
        "Agrega un grupo híbrido con ML-KEM al inicio (con OpenSSL, p. ej. `X25519MLKEM768`; con wolfSSL, p. ej. `X25519_ML_KEM_768`) y deja una curva clásica como respaldo, o quita la línea si tu OpenSSL ya trae el híbrido por defecto. Revisa con `openvpn --show-groups` qué nombres acepta tu compilación.",
        "{d} sets the TLS groups/curves without ML-KEM: the documentation warns that this option also limits the TLS 1.3 key exchange, so traffic recorded today could be decrypted later by a quantum computer.",
        "Put a hybrid ML-KEM group first (with OpenSSL, e.g. `X25519MLKEM768`; with wolfSSL, e.g. `X25519_ML_KEM_768`) and keep a classical curve as fallback, or remove the line if your OpenSSL already includes the hybrid by default. Check with `openvpn --show-groups` which names your build accepts.",
    ),
    "OVPN_GRUPO_PQ": (
        "{d} incluye un grupo con ML-KEM. Bien hecho.",
        "Nada que cambiar. Hace falta una biblioteca TLS que conozca ese grupo (OpenSSL con ML-KEM, o wolfSSL compilado con ML-KEM); si no lo conoce, OpenVPN no arranca o descarta el grupo. Mantén una curva clásica como respaldo.",
        "{d} includes an ML-KEM group. Well done.",
        "Nothing to change. A TLS library that knows the group is needed (OpenSSL with ML-KEM, or wolfSSL built with ML-KEM); if it does not know it, OpenVPN will not start or will drop the group. Keep a classical curve as fallback.",
    ),
    "OVPN_CIFRADO": (
        "{d} permite el cifrado {v}: es un cifrado de bloque de 64 bits, débil y obsoleto (OpenVPN ya no lo permite por defecto).",
        "Usa `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` y quita `cipher {v}` o cámbialo por uno de esos. Si algún cliente muy viejo lo necesita, actualiza ese cliente.",
        "{d} allows the cipher {v}: it is a 64-bit block cipher, weak and obsolete (OpenVPN no longer allows it by default).",
        "Use `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` and remove `cipher {v}` or change it to one of those. If a very old client needs it, update that client.",
    ),
    "OVPN_AUTH_SHA1": (
        "{d} usa HMAC-SHA1 (`auth SHA1`): no está roto como HMAC, pero SHA-1 está en retiro y conviene un hash más fuerte.",
        "Usa un cifrado AEAD (`AES-256-GCM`, que no usa `auth` para los datos) y `auth SHA256` o más para `tls-auth`; mejor aún, `tls-crypt`.",
        "{d} uses HMAC-SHA1 (`auth SHA1`): it is not broken as an HMAC, but SHA-1 is being phased out and a stronger hash is advisable.",
        "Use an AEAD cipher (`AES-256-GCM`, which does not use `auth` for the data) and `auth SHA256` or stronger for `tls-auth`; better still, `tls-crypt`.",
    ),
    "WG_SIN_PSK": (
        "WireGuard usa Curve25519 para el intercambio de llaves y no tiene una parte postcuántica estándar: el tráfico grabado hoy podría descifrarse después con una computadora cuántica. Informativo. {v}",
        "WireGuard ofrece `PresharedKey` en cada `[Peer]` (se crea con `wg genpsk`): es una capa extra de cifrado simétrico mezclada con la llave pública, que su documentación describe como ayuda para resistencia postcuántica. Debe ser secreta, distinta por cada par de extremos y repartirse por un canal seguro. Vigila los avances del proyecto.",
        "WireGuard uses Curve25519 for key exchange and has no standard post-quantum part: traffic recorded today could be decrypted later by a quantum computer. Informational. {v}",
        "WireGuard offers `PresharedKey` in each `[Peer]` (created with `wg genpsk`): an extra layer of symmetric-key cryptography mixed into the public-key cryptography, which its documentation describes as helping post-quantum resistance. It must be secret, different for each pair of endpoints and distributed over a secure channel. Watch the project for updates.",
    ),
    "WG_CON_PSK": (
        "WireGuard usa Curve25519 para el intercambio de llaves y no tiene una parte postcuántica estándar. Este archivo usa `PresharedKey` en todos los peers, la capa extra que su documentación recomienda para resistencia postcuántica. Informativo. {v}",
        "Mantén cada `PresharedKey` secreta, distinta por par de extremos y fuera del repositorio; cámbialas de vez en cuando. Vigila los avances del proyecto hacia una parte postcuántica estándar.",
        "WireGuard uses Curve25519 for key exchange and has no standard post-quantum part. This file uses `PresharedKey` on every peer, the extra layer its documentation points to for post-quantum resistance. Informational. {v}",
        "Keep each `PresharedKey` secret, different for each pair of endpoints and out of the repository; rotate them now and then. Watch the project for a standard post-quantum part.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


def _s(s: _Salida, num: int, regla: str, nivel: str, alg: str, fam: str, textos: dict, formato: str,
       clave: str, cub: set[int], prim: str = "protocol") -> None:
    s.add(num, regla, nivel, alg, fam, prim, textos, formato, directiva=clave)
    cub.add(num)


# --------------------------------------------------------------------------- strongSwan
_DH_DEBIL = {"modp768", "modp1024", "modp1536", "modp1024s160"}
_DH_MODP = {"modp2048", "modp3072", "modp4096", "modp6144", "modp8192", "modp2048s224", "modp2048s256"}
_DH_EC = {"ecp192", "ecp224", "ecp256", "ecp384", "ecp521", "ecp224bp", "ecp256bp", "ecp384bp", "ecp512bp",
          "curve25519", "x25519", "curve448", "x448"}
_DH_PQ = {"mlkem512", "mlkem768", "mlkem1024"}
_SW_SWANCTL = re.compile(r"^\s*(proposals|esp_proposals|ah_proposals)\s*=\s*(.*?)\s*$", re.I)
_SW_IPSEC = re.compile(r"^\s*(ike|esp|ah)\s*=\s*(.*?)\s*$", re.I)


def _grupos(propuesta: str) -> tuple[list[str], list[str]]:
    """(grupos clásicos, ML-KEM) de una propuesta `aes256-sha256-modp2048-ke1_mlkem768` (palabras con `keX_` incluidas)."""
    clasicos, pq = [], []
    for tok in propuesta.strip().rstrip("!").lower().split("-"):
        tok = re.sub(r"^ke[1-7]_", "", tok)
        if tok in _DH_PQ:
            pq.append(tok)
        elif tok in _DH_DEBIL or tok in _DH_MODP or tok in _DH_EC:
            clasicos.append(tok)
    return clasicos, pq


def _strongswan(lineas: list[str], s: _Salida, cub: set[int], formato: str) -> None:
    patron = _SW_SWANCTL if formato == "swanctl" else _SW_IPSEC
    for i, l in enumerate(lineas):
        m = patron.match(l)
        if not m:
            continue
        clave, valor = m.group(1).lower(), m.group(2).strip().strip("\"'")
        d = f"`{clave}`"
        debiles: list[str] = []
        modp: list[str] = []
        ec: list[str] = []
        pq: list[str] = []
        for prop in valor.split(","):
            clasicos, kem = _grupos(prop)
            for g in clasicos:
                if g in _DH_DEBIL and g not in debiles:
                    debiles.append(g)
                elif not kem and g in _DH_MODP and g not in modp:
                    modp.append(g)
                elif not kem and g in _DH_EC and g not in ec:
                    ec.append(g)
            for g in kem:
                if g not in pq:
                    pq.append(g)
        num = i + 1
        if debiles:
            _s(s, num, "PQC-VPN-001", "rojo", ", ".join(debiles), "DH", _t("DH_DEBIL", d=d, v=", ".join(debiles)), formato, clave, cub, "key-agree")
        if modp:
            _s(s, num, "PQC-VPN-002", _uso.nivel(_uso.SECRETO), ", ".join(modp), "DH", _t("DH_MODP", d=d, v=", ".join(modp)), formato, clave, cub, "key-agree")
        if ec:
            _s(s, num, "PQC-VPN-003", _uso.nivel(_uso.SECRETO), ", ".join(ec), "ECC", _t("DH_EC", d=d, v=", ".join(ec)), formato, clave, cub, "key-agree")
        if pq:
            _s(s, num, "PQC-VPN-004", "verde", ", ".join(pq).upper().replace("MLKEM", "ML-KEM-"), "PQ", _t("KE_PQ", d=d, v=", ".join(pq)),
               formato, clave, cub, "kem")


# --------------------------------------------------------------------------- OpenVPN
_OV = re.compile(r"^\s*(tls-version-min|tls-version-max|tls-groups|cipher|data-ciphers|data-ciphers-fallback|ncp-ciphers|auth)\s+(.*?)\s*$", re.I)
_OV_PISTAS = re.compile(
    r"^\s*(?:tls-version-min|tls-version-max|tls-groups|data-ciphers|ncp-ciphers|tls-crypt|tls-auth|tls-client|tls-server|"
    r"remote-cert-tls|dev\s+(?:tun|tap)\d*|proto\s+(?:udp|tcp)\S*|remote\s+\S+\s+\d+)\b", re.I | re.M)
_OV_VIEJOS = {"1.0": "1.0", "1.1": "1.1"}
_OV_BAJOS_MAX = {"1.0", "1.1", "1.2"}
_OV_MALOS = re.compile(r"^(?:BF-CBC|BF-CFB|BF-OFB|DES-[A-Z0-9-]+|DESX-CBC)$", re.I)
_OV_PQ = re.compile(r"ML[-_]?KEM", re.I)


def _openvpn(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    dentro: Optional[str] = None
    for i, l in enumerate(lineas):
        mt = re.match(r"^\s*<(/?)([a-z0-9\-]+)>\s*$", l, re.I)
        if mt:                                     # bloques en línea (<ca>...</ca>): su contenido no son directivas
            dentro = None if mt.group(1) else mt.group(2)
            continue
        if dentro:
            continue
        m = _OV.match(l)
        if not m:
            continue
        clave, valor = m.group(1).lower(), m.group(2).strip().strip("\"'")
        d = f"`{clave}`"
        num = i + 1
        if clave == "tls-version-min":
            v = valor.split()[0] if valor.split() else ""
            if v in _OV_VIEJOS:
                _s(s, num, "PQC-VPN-010", "rojo", f"TLS {v}", "TLS", _t("OVPN_TLS_VIEJO", d=d, v=v), "openvpn", clave, cub)
        elif clave == "tls-version-max":
            v = valor.split()[0] if valor.split() else ""
            if v in _OV_BAJOS_MAX:
                _s(s, num, "PQC-VPN-011", _uso.nivel(_uso.SECRETO), f"Máximo TLS {v}", "TLS", _t("OVPN_TLS_MAX", d=d, v=v), "openvpn", clave, cub)
        elif clave == "tls-groups":
            if _OV_PQ.search(valor) or re.search(r"X25519(?:MLKEM|_ML_KEM)", valor, re.I):
                _s(s, num, "PQC-VPN-013", "verde", "ML-KEM", "PQ", _t("OVPN_GRUPO_PQ", d=d), "openvpn", clave, cub, "kem")
            else:
                _s(s, num, "PQC-VPN-012", _uso.nivel(_uso.SECRETO), "Grupos sin ML-KEM (OpenVPN)", "TLS", _t("OVPN_GRUPOS_SIN_PQ", d=d), "openvpn", clave, cub)
        elif clave in ("cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers"):
            malos = [c for c in re.split(r"[:\s]+", valor) if c and _OV_MALOS.match(c)]
            if malos:
                _s(s, num, "PQC-VPN-014", "rojo", malos[0].upper(), "SYM", _t("OVPN_CIFRADO", d=d, v=malos[0].upper()), "openvpn", clave, cub, "block-cipher")
        elif clave == "auth" and valor.split() and valor.split()[0].upper() in ("SHA1", "SHA-1"):
            _s(s, num, "PQC-VPN-015", "amarillo", "HMAC-SHA1", "SHA1", _t("OVPN_AUTH_SHA1", d=d), "openvpn", clave, cub, "mac")


# --------------------------------------------------------------------------- WireGuard
def _wireguard(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    interfaz: Optional[int] = None
    peers: list[bool] = []                      # un elemento por [Peer]: ¿trae PresharedKey?
    seccion = ""
    for i, l in enumerate(lineas):
        t = l.strip().lower()
        if t == "[interface]":
            seccion = "i"
            interfaz = interfaz or (i + 1)
        elif t == "[peer]":
            seccion = "p"
            peers.append(False)
        elif seccion == "p" and re.match(r"^presharedkey\s*=\s*\S+", t):
            peers[-1] = True
    if interfaz is None:
        return
    con = sum(peers)
    if peers and con == len(peers):
        v = f"({len(peers)} peer(s), todos con PresharedKey)"
        _s(s, interfaz, "PQC-VPN-021", "amarillo", "Curve25519 + PresharedKey", "ECC", _t("WG_CON_PSK", v=v), "wireguard", "[Interface]", cub, "key-agree")
    else:
        v = f"({len(peers) - con} de {len(peers)} peer(s) sin PresharedKey)" if peers else "(sin peers en este archivo)"
        _s(s, interfaz, "PQC-VPN-020", _uso.nivel(_uso.SECRETO), "Curve25519", "ECC", _t("WG_SIN_PSK", v=v), "wireguard", "[Interface]", cub, "key-agree")


# --------------------------------------------------------------------------- entrada
def tipo_vpn(rel: str, texto: str) -> Optional[str]:
    """`swanctl`, `ipsec`, `openvpn` o `wireguard` según el nombre y el contenido; None si no es un archivo de VPN."""
    partes = rel.lower().split("/")
    n = partes[-1]
    if n == "swanctl.conf" or ("swanctl" in partes[:-1] and n.endswith(".conf")):
        return "swanctl"
    if n == "ipsec.conf" or (n.startswith("ipsec.") and n.endswith(".conf") and re.search(r"^\s*conn\s+\S+", texto, re.M)):
        return "ipsec"
    if n.endswith(".ovpn"):
        return "openvpn"
    if n.endswith(".conf"):
        if re.search(r"^\s*\[Interface\]\s*$", texto, re.I | re.M) and re.search(r"^\s*PrivateKey\s*=", texto, re.I | re.M):
            return "wireguard"
        if _OV_PISTAS.search(texto):
            return "openvpn"
    return None


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-VPN-*, líneas que cubren las reglas: el motor no les aplica las genéricas)."""
    tipo = tipo_vpn(rel, texto)
    if not tipo:
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    if tipo == "openvpn":      # OpenVPN: `#` o `;` en la primera columna es comentario
        lineas = ["" if l.lstrip().startswith(("#", ";")) else l for l in crudas]
    else:
        lineas = limpiar_comentarios(texto, "hash")
    if tipo in ("swanctl", "ipsec"):
        _strongswan(lineas, s, cub, tipo)
    elif tipo == "openvpn":
        _openvpn(lineas, s, cub)
    else:
        _wireguard(lineas, s, cub)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub
