"""Revisión SSH pasiva: lee el banner y el KEXINIT del servidor.

No hay autenticación ni intercambio de llaves: solo se manda nuestro banner
y se lee el primer paquete (SSH_MSG_KEXINIT) que el servidor envía.
"""
from __future__ import annotations

import socket
import struct

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from . import datos_ssh

KEX_PQ = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com",
          "sntrup761x25519-sha512", "mlkem1024nistp384-sha384")
KEX_DEBIL = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
             "diffie-hellman-group-exchange-sha1")
# Confirmado en openssh-portable V_10_6_P1 (myproposal.h, ssh-mldsa-eddsa.c): el nombre en el cable es
# `ssh-mldsa44-ed25519` (y `ssh-mldsa44-ed25519-cert`); `mldsa44-ed25519` es el nombre de `ssh-keygen -t`.
HOSTKEY_PQ_PREFIJOS = ("ssh-mldsa", "mldsa", "ml-dsa", "ssh-slh", "slh-dsa")
HOSTKEY_DEBIL = ("ssh-rsa", "ssh-dss")


def _es_clasico(k: str) -> bool:
    return (k.startswith("diffie-hellman-") or k.startswith("ecdh-sha2-")
            or k.startswith("curve25519-sha256") or k.startswith("rsa1024") or k.startswith("rsa2048"))


def _leer(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        p = s.recv(n - len(buf))
        if not p:
            raise ConnectionError("el servidor cerró la conexión")
        buf += p
    return buf


def _leer_linea(s: socket.socket, limite: int = 512) -> bytes:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < limite:
        buf += _leer(s, 1)
    return buf


def parsear_kexinit(payload: bytes) -> dict:
    if not payload or payload[0] != 20:
        raise ValueError("el primer paquete no es KEXINIT")
    p = 17  # tipo + cookie(16)
    nombres = ("kex", "host_key", "cifrado_c2s", "cifrado_s2c", "mac_c2s", "mac_s2c",
               "compresion_c2s", "compresion_s2c", "idioma_c2s", "idioma_s2c")
    out = {}
    for n in nombres:
        ln = struct.unpack(">I", payload[p:p + 4])[0]
        p += 4
        out[n] = [x for x in payload[p:p + ln].decode("ascii", "replace").split(",") if x]
        p += ln
    return out


def leer_servidor(host: str, puerto: int = 22, timeout: float = 5.0) -> dict:
    with socket.create_connection((host, puerto), timeout=timeout) as s:
        s.settimeout(timeout)
        banner = b""
        for _ in range(20):  # algunos servidores mandan texto antes del banner
            linea = _leer_linea(s)
            if linea.startswith(b"SSH-"):
                banner = linea.strip()
                break
        if not banner:
            raise ValueError("no se recibió banner SSH")
        s.sendall(b"SSH-2.0-tepantli_0.1\r\n")
        largo = struct.unpack(">I", _leer(s, 4))[0]
        if not 6 <= largo <= 65536:
            raise ValueError("paquete KEXINIT con tamaño raro")
        cuerpo = _leer(s, largo)
        relleno = cuerpo[0]
        info = parsear_kexinit(cuerpo[1:largo - relleno])
        info["banner"] = banner.decode("ascii", "replace")
        return info


def analizar(info: dict, objetivo: str) -> list[Hallazgo]:
    kex = info["kex"]
    hk = info["host_key"]
    ev_base = {"banner": info.get("banner", "")}
    # R35 #7: clasificación con la base de ssh-audit (MIT, red/datos_ssh.py): PQ híbrido, PQ solo, no PQ, nivel NIST, fallas.
    ev_base["clasificacion_kex"] = datos_ssh.clasificar_lista("kex", kex)
    ev_base["clasificacion_host_key"] = datos_ssh.clasificar_lista("key", hk)
    desc = datos_ssh.desconocidos("kex", kex) + datos_ssh.desconocidos("key", hk)
    if desc:
        ev_base["no_clasificados"] = desc     # algoritmos que la base no conoce: no se dan por buenos ni por malos
    out: list[Hallazgo] = []

    pq = [k for k in kex if k in KEX_PQ or datos_ssh.es_postcuantico_kex(k)]
    clasicos = [k for k in kex if _es_clasico(k)]
    if pq:
        out.append(Hallazgo(
            regla="PQC-SSH-KEX-001", nivel="verde", categoria="ssh", algoritmo=pq[0],
            explicacion_es=f"El servidor SSH ofrece intercambio postcuántico híbrido: {', '.join(pq)}.",
            arreglo_es="Nada que hacer. Asegura que sea el primero de la lista.",
            explicacion_en=f"The SSH server offers hybrid post-quantum key exchange: {', '.join(pq)}.",
            arreglo_en="Nothing to do. Make sure it is first in the list.",
            objetivo=objetivo, evidencia=dict(ev_base, kex=kex)))
    elif clasicos:
        debiles = [k for k in clasicos if k in KEX_DEBIL]
        extra = f" Además {', '.join(debiles)} ya es débil hoy." if debiles else ""
        out.append(Hallazgo(
            regla="PQC-SSH-KEX-002", nivel=_S.nivel(_S.SECRETO), categoria="ssh", algoritmo=clasicos[0],
            explicacion_es=("El servidor SSH solo ofrece intercambios de llaves clásicos (ninguno "
                            f"postcuántico): {', '.join(clasicos)}.{extra}"),
            arreglo_es=("Actualiza OpenSSH a 9.0+ (sntrup761x25519) o a 9.9+ (mlkem768x25519-sha256; "
                        "es el predeterminado desde 10.0) y ponlo primero en KexAlgorithms."),
            explicacion_en=("The SSH server only offers classical key exchanges (none post-quantum): "
                            f"{', '.join(clasicos)}."),
            arreglo_en="Upgrade OpenSSH to 9.0+ (sntrup761x25519) or 9.9+ (mlkem768x25519-sha256, the default since 10.0).",
            objetivo=objetivo, evidencia=dict(ev_base, kex=kex)))

    hk_pq = [h for h in hk if h.startswith(HOSTKEY_PQ_PREFIJOS)]
    hk_viejos = [h for h in hk if h not in hk_pq and (
        h.startswith(("ssh-rsa", "rsa-sha2", "ecdsa-", "ssh-ed", "ssh-dss", "sk-", "webauthn-sk-")))]
    debiles = [h for h in hk_viejos if h.split("-cert")[0] in HOSTKEY_DEBIL]
    if hk_viejos and not hk_pq and pq and not debiles:
        out.append(Hallazgo(
            regla="PQC-SSH-HOSTKEY-003", nivel="amarillo", categoria="ssh", algoritmo=hk_viejos[0],
            explicacion_es=("El servidor ofrece intercambio híbrido, pero solo llaves de host clásicas "
                            f"({', '.join(hk_viejos)}). Lo que se envía queda protegido; la autenticación del "
                            "servidor no: una computadora cuántica podría falsificarlo."),
            arreglo_es=("Con OpenSSH 10.6+ agrega una llave `mldsa44-ed25519` (tú la generas: "
                        "`ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N \"\"`), "
                        "déjala junto a la clásica y avisa a tus clientes del cambio de huella (known_hosts)."),
            explicacion_en=("The server offers hybrid key exchange but only classical host keys "
                            f"({', '.join(hk_viejos)}). Traffic is protected; server authentication is not: a "
                            "quantum computer could impersonate the server."),
            arreglo_en=("With OpenSSH 10.6+ add an `mldsa44-ed25519` host key (you generate it) next to the "
                        "classical one and tell your clients about the new fingerprint (known_hosts)."),
            objetivo=objetivo, evidencia=dict(ev_base, host_key=hk, kex=kex)))
    elif hk_viejos and not hk_pq:
        extra = " ssh-rsa (SHA-1) y ssh-dss ya son débiles hoy." if debiles else ""
        out.append(Hallazgo(
            # Criterio único (O-074): la llave de host firma -> amarillo; ssh-rsa (SHA-1) y ssh-dss rojo.
            regla="PQC-SSH-HOSTKEY-001", nivel=_S.nivel(_S.FIRMA, debil_hoy=bool(debiles)), categoria="ssh", algoritmo=hk_viejos[0],
            explicacion_es=("La llave del servidor SSH usa firmas no postcuánticas "
                            f"({', '.join(hk_viejos)}).{extra}"),
            arreglo_es=("Actualiza a OpenSSH 10.6+ y agrega una llave de host `mldsa44-ed25519`; mientras tanto "
                        "usa ed25519 o RSA 3072+."),
            explicacion_en=f"The SSH host key uses non post-quantum signatures ({', '.join(hk_viejos)}).",
            arreglo_en="Upgrade to OpenSSH 10.6+ and add an mldsa44-ed25519 host key; meanwhile use ed25519 or RSA 3072+.",
            objetivo=objetivo, evidencia=dict(ev_base, host_key=hk)))
    elif hk_pq:
        out.append(Hallazgo(
            regla="PQC-SSH-HOSTKEY-002", nivel="verde", categoria="ssh", algoritmo=hk_pq[0],
            explicacion_es=f"El servidor SSH ofrece firma postcuántica: {', '.join(hk_pq)}.",
            arreglo_es="Nada que hacer.", explicacion_en=f"The SSH server offers a post-quantum signature: {', '.join(hk_pq)}.",
            arreglo_en="Nothing to do.", objetivo=objetivo, evidencia=dict(ev_base, host_key=hk)))
    return out


def escanear(host: str, puerto: int = 22, timeout: float = 5.0) -> list[Hallazgo]:
    objetivo = f"{host}:{puerto}"
    try:
        info = leer_servidor(host, puerto, timeout)
    except (OSError, ValueError, struct.error) as e:
        return [Hallazgo(
            regla="PQC-RED-CONN-001", nivel="amarillo", categoria="ssh", algoritmo="sin conexión",
            explicacion_es=f"No se pudo conectar a {objetivo} por SSH: {e}. No se revisó este servidor.",
            arreglo_es="Revisa el nombre, el puerto y el firewall, y vuelve a correr el escaneo.",
            explicacion_en=f"Could not connect to {objetivo} over SSH: {e}. This server was not checked.",
            arreglo_en="Check the host name, port and firewall, then run the scan again.",
            objetivo=objetivo, evidencia={"error": str(e)})]
    return analizar(info, objetivo)
