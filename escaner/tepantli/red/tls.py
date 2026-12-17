"""Revisión TLS pasiva: una conexión normal + un saludo (ClientHello) mínimo.

1. Conexión TLS normal (sin validar la cadena: solo observamos) -> versión,
   cifrado y certificados que entrega el servidor.
2. Sonda de intercambio postcuántico: un ClientHello TLS 1.3 propio, con socket
   puro, que ofrece SOLO grupos postcuánticos (X25519MLKEM768 0x11EC,
   SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED y MLKEM512/768/1024
   0x0200-0x0202). Si el servidor contesta un ServerHello (o un
   HelloRetryRequest) con uno de ellos, lo soporta y se reporta cuál; si
   contesta una alerta, no. No se completa el handshake ni se envían datos.
"""
from __future__ import annotations

import os
import socket
import ssl
import struct
import time

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from . import certificados, starttls as _st, versiones as _ver

# Grupos postcuánticos de TLS 1.3 (registro IANA "TLS Supported Groups").
# Híbridos estándar: RFC 10024 (0x11EB, 0x11EC, 0x11ED). ML-KEM puro: draft-ietf-tls-mlkem (0x0200-0x0202,
# IANA lo lista como [RFC-ietf-tls-mlkem-10]). Otros híbridos registrados en IANA solo por borradores
# individuales (BORRADOR): 0x11E9, 0x11EA, 0x11EE, 0x11EF; se ofrecen en supported_groups (sin key_share).
# Obsoletos (no se ofrecen): 0x6399 X25519Kyber768Draft00 y 0x639A SecP256r1Kyber768Draft00.
GRUPO_HIBRIDO = 0x11EC  # X25519MLKEM768
GRUPO_X25519 = 0x001D   # solo lo usa la sonda de «clientes solo clásicos»
GRUPOS_PQ = {
    0x11EC: ("X25519MLKEM768", "hibrido", 3),
    0x11EB: ("SecP256r1MLKEM768", "hibrido", 3),
    0x11ED: ("SecP384r1MLKEM1024", "hibrido", 4),
    0x0200: ("MLKEM512", "puro", 2),
    0x0201: ("MLKEM768", "puro", 3),
    0x0202: ("MLKEM1024", "puro", 4),
    0x11E9: ("SecP256r1MLKEM512", "hibrido", 1),
    0x11EA: ("MLKEM512X25519", "hibrido", 1),
    0x11EE: ("curveSM2MLKEM768", "hibrido", 3),
    0x11EF: ("MLKEM1024X448", "hibrido", 4),
}
BORRADOR_PURO = {0x0200, 0x0201, 0x0202}   # ML-KEM puro: draft-ietf-tls-mlkem (borrador del IETF; R20.6)
# Grupos con key_share propio que la sonda por grupo prueba uno por uno (R20.6)
GRUPOS_SONDEO = (0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202)
BORRADOR = {0x11E9, 0x11EA, 0x11EE, 0x11EF}   # solo borradores individuales del IETF, aún no estándar
OBSOLETOS = {0x6399: "X25519Kyber768Draft00", 0x639A: "SecP256r1Kyber768Draft00"}   # IANA: OBSOLETE (RFC 10024)
Q_MLKEM = 3329
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def nombre_grupo(grupo: int | None) -> str:
    if grupo is None:
        return "?"
    return GRUPOS_PQ[grupo][0] if grupo in GRUPOS_PQ else f"0x{grupo:04x}"


def _clave_mlkem_formato_valido(k: int = 3) -> bytes:
    """Llave de encapsulación ML-KEM con el formato correcto (k=2: 800 bytes,
    k=3: 1184, k=4: 1568; k x 384 bytes de coeficientes < q + 32 bytes de rho).
    No es una llave de verdad (nadie podrá descifrar nada): solo pasa la
    revisión de formato."""
    n = 256 * k
    coefs = []
    while len(coefs) < n:
        v = int.from_bytes(os.urandom(2), "big") & 0x0FFF
        if v < Q_MLKEM:
            coefs.append(v)
    out = bytearray()
    for i in range(0, n, 2):
        a, b = coefs[i], coefs[i + 1]
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out) + os.urandom(32)


def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


def _ext(tipo: int, cuerpo: bytes) -> bytes:
    return _u16(tipo) + _u16(len(cuerpo)) + cuerpo


def _key_share(grupo: int) -> bytes:
    """key_share del cliente según RFC 10024 (híbridos) / draft-ietf-tls-mlkem (puros)."""
    if grupo == 0x11EC:      # ML-KEM-768 primero, luego X25519
        x = X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return _clave_mlkem_formato_valido(3) + x
    if grupo in (0x11EB, 0x11ED):   # curva NIST primero, luego ML-KEM
        curva, k = (ec.SECP256R1(), 3) if grupo == 0x11EB else (ec.SECP384R1(), 4)
        punto = ec.generate_private_key(curva).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return punto + _clave_mlkem_formato_valido(k)
    if grupo in (0x0200, 0x0201, 0x0202):
        return _clave_mlkem_formato_valido({0x0200: 2, 0x0201: 3, 0x0202: 4}[grupo])
    if grupo == GRUPO_X25519:    # R35 #9: solo para la sonda «¿acepta clientes solo clásicos?»
        return X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    raise ValueError(f"grupo 0x{grupo:04x} no soportado por la sonda")


def construir_client_hello(host: str, grupo: int = GRUPO_HIBRIDO, ofrecer: tuple[int, ...] | None = None,
                           alpn: tuple[str, ...] | None = None) -> bytes:
    """Registro TLS con un ClientHello 1.3. `grupo` lleva el key_share; `ofrecer`
    (por defecto solo `grupo`) es la lista de grupos de supported_groups; `alpn` (p. ej. ("h2",)) agrega esa extensión."""
    share = _key_share(grupo)
    ofrecer = tuple(ofrecer) if ofrecer else (grupo,)
    if grupo not in ofrecer:
        ofrecer = (grupo,) + ofrecer
    exts = b""
    if host and not host.replace(".", "").isdigit() and ":" not in host:
        nombre = host.encode("idna")
        exts += _ext(0, _u16(len(nombre) + 3) + b"\x00" + _u16(len(nombre)) + nombre)
    exts += _ext(43, b"\x02\x03\x04")                      # supported_versions: 1.3
    exts += _ext(10, _u16(2 * len(ofrecer)) + b"".join(_u16(g) for g in ofrecer))  # supported_groups
    # R35 (O-062): también Ed25519/Ed448 (RFC 8446) y ML-DSA-44/65/87 (0x0904-0x0906, oqs-provider ALGORITHMS.md): sin
    # ellos un servidor con certificado solo ML-DSA contesta handshake_failure y parecía «sin ML-KEM» (falsa alarma).
    algs = [0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0905, 0x0904, 0x0906]
    exts += _ext(13, _u16(2 * len(algs)) + b"".join(_u16(a) for a in algs))
    ks = _u16(grupo) + _u16(len(share)) + share
    exts += _ext(51, _u16(len(ks)) + ks)                   # key_share
    if alpn:
        nombres = b"".join(bytes([len(a)]) + a.encode("ascii") for a in alpn)
        exts += _ext(16, _u16(len(nombres)) + nombres)     # application_layer_protocol_negotiation
    suites = [0x1301, 0x1302, 0x1303]
    cuerpo = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
              + _u16(2 * len(suites)) + b"".join(_u16(s) for s in suites)
              + b"\x01\x00" + _u16(len(exts)) + exts)
    hs = b"\x01" + len(cuerpo).to_bytes(3, "big") + cuerpo
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


def _leer_exacto(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        parte = s.recv(n - len(buf))
        if not parte:
            raise ConnectionError("el servidor cerró la conexión")
        buf += parte
    return buf


def interpretar_respuesta(tipo_registro: int, cuerpo: bytes) -> dict:
    """Interpreta el primer registro que contesta el servidor."""
    if tipo_registro == 21:  # alerta
        desc = cuerpo[1] if len(cuerpo) >= 2 else -1
        return {"resultado": "no", "motivo": f"alerta TLS (descripción {desc})", "alerta": desc, "hrr": False}
    if tipo_registro != 22 or len(cuerpo) < 4 or cuerpo[0] != 2:
        return {"resultado": "desconocido", "motivo": f"respuesta inesperada (registro {tipo_registro})"}
    # ServerHello: tipo(1) long(3) version(2) random(32) sid_len(1) sid ...
    p = 4 + 2
    random = cuerpo[p:p + 32]
    p += 32
    sid = cuerpo[p]
    p += 1 + sid + 2 + 1  # session id, cipher suite, compresión
    ext_len = struct.unpack(">H", cuerpo[p:p + 2])[0] if len(cuerpo) >= p + 2 else 0
    p += 2
    fin = min(len(cuerpo), p + ext_len)
    version13 = False
    grupo = None
    while p + 4 <= fin:
        t, ln = struct.unpack(">HH", cuerpo[p:p + 4])
        d = cuerpo[p + 4:p + 4 + ln]
        if t == 43 and d == b"\x03\x04":
            version13 = True
        if t == 51 and len(d) >= 2:
            grupo = struct.unpack(">H", d[:2])[0]
        p += 4 + ln
    if random == HRR_RANDOM and grupo in GRUPOS_PQ:
        # pidió reintento con otro grupo postcuántico que también ofrecimos: lo soporta
        return {"resultado": "si", "motivo": f"el servidor eligió {nombre_grupo(grupo)} (pidió reintento)",
                "grupo": grupo, "grupo_nombre": nombre_grupo(grupo), "hrr": True}
    if random == HRR_RANDOM:
        return {"resultado": "no", "motivo": "el servidor pidió otro grupo (HelloRetryRequest)",
                "grupo": grupo, "hrr": True}
    if not version13:
        return {"resultado": "no", "motivo": "el servidor no negoció TLS 1.3", "hrr": False}
    if grupo in GRUPOS_PQ:
        return {"resultado": "si", "motivo": f"el servidor eligió {nombre_grupo(grupo)}", "grupo": grupo,
                "grupo_nombre": nombre_grupo(grupo), "hrr": False}
    return {"resultado": "no", "motivo": f"el servidor eligió otro grupo (0x{grupo:04x})" if grupo else
            "ServerHello sin grupo", "grupo": grupo, "hrr": False}


def sonda_hibrido(host: str, puerto: int = 443, timeout: float = 5.0, starttls: str | None = None,
                  grupos: tuple[int, ...] | None = None, alpn: tuple[str, ...] | None = None) -> dict:
    """Devuelve {"resultado": "si"|"no"|"desconocido", "motivo": ..., "grupo", "grupo_nombre"}.
    Una sola conexión: ofrece todos los grupos postcuánticos de GRUPOS_PQ (o los de `grupos`) y
    reporta cuál eligió el servidor. El key_share va para el primero (X25519MLKEM768 por defecto).
    Con `starttls` ("smtp"/"imap"/"pop3") el ClientHello se manda tras STARTTLS."""
    grupos = tuple(grupos) if grupos else tuple(GRUPOS_PQ)
    try:
        with socket.create_connection((host, puerto), timeout=timeout) as s:
            s.settimeout(timeout)
            if starttls:
                _st.negociar(s, starttls)
            s.sendall(construir_client_hello(host, grupos[0], grupos, alpn))
            cab = _leer_exacto(s, 5)
            largo = struct.unpack(">H", cab[3:5])[0]
            cuerpo = _leer_exacto(s, min(largo, 16384))
            return interpretar_respuesta(cab[0], cuerpo)
    except (OSError, ConnectionError, struct.error, IndexError) as e:
        return {"resultado": "desconocido", "motivo": f"{type(e).__name__}: {e}"}


def sondear_grupos(host: str, puerto: int = 443, timeout: float = 5.0, starttls: str | None = None,
                   alpn: tuple[str, ...] | None = None, grupos: tuple[int, ...] | None = None,
                   pausa: float = 0.0) -> dict:
    """R20.6: prueba cada grupo postcuántico POR SEPARADO (un ClientHello que ofrece solo ese grupo, con su
    key_share; solo el saludo: no se completa el handshake ni se mandan datos). Devuelve
    {"aceptados": [...], "rechazados": [...], "inciertos": [...], "detalle": {nombre: {"resultado", "hrr"}}}.
    Un HelloRetryRequest que pide un grupo que SÍ ofrecimos cuenta como aceptado (hrr=True); uno que pide otro
    grupo, una alerta o un ServerHello clásico cuentan como rechazo; basura o corte, como incierto.
    Tope de tiempo total: 4 x timeout (lo que no alcance a probarse queda en `inciertos`)."""
    limite = time.monotonic() + 4 * timeout
    out: dict = {"aceptados": [], "rechazados": [], "inciertos": [], "detalle": {}}
    for k, g in enumerate(tuple(grupos) if grupos else GRUPOS_SONDEO):
        n = nombre_grupo(g)
        if k and pausa > 0:
            time.sleep(pausa)
        if time.monotonic() >= limite:
            r = {"resultado": "desconocido", "motivo": "sin tiempo", "hrr": False}
        else:
            r = sonda_hibrido(host, puerto, timeout, starttls, (g,), alpn)
        bucket = {"si": "aceptados", "no": "rechazados"}.get(r["resultado"], "inciertos")
        out[bucket].append(n)
        out["detalle"][n] = {"resultado": r["resultado"], "hrr": bool(r.get("hrr"))}
    return out


def sonda_solo_clasico(host: str, puerto: int = 443, timeout: float = 5.0, starttls: str | None = None,
                       alpn: tuple[str, ...] | None = None) -> dict:
    """R35 #9: ¿el servidor acepta a un cliente que ofrece SOLO X25519 (sin ML-KEM)? Un solo saludo corto.
    {"acepta": True|False|None, "motivo": ...}; None = no se pudo confirmar (corte, respuesta rara)."""
    r = sonda_hibrido(host, puerto, timeout, starttls, (GRUPO_X25519,), alpn)
    if r.get("grupo") == GRUPO_X25519 and r.get("resultado") == "no" and "otro grupo" in r.get("motivo", ""):
        return {"acepta": True, "motivo": "el servidor eligió X25519"}
    if r.get("resultado") == "no" and r.get("alerta") is not None:
        return {"acepta": False, "motivo": r["motivo"]}
    if r.get("resultado") == "no" and r.get("hrr"):
        return {"acepta": False, "motivo": r["motivo"]}
    return {"acepta": None, "motivo": r.get("motivo", "sin respuesta clara")}


def conectar(host: str, puerto: int = 443, timeout: float = 5.0, starttls: str | None = None,
             alpn: tuple[str, ...] | None = None) -> dict:
    """Conexión TLS normal sin validar. Devuelve versión, cifrado y cadena DER (y `alpn`, el protocolo
    que el servidor eligió, si se ofreció alguno)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pass
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    with socket.create_connection((host, puerto), timeout=timeout) as raw:
        raw.settimeout(timeout)
        if starttls:
            _st.negociar(raw, starttls)
        with ctx.wrap_socket(raw, server_hostname=host if not _es_ip(host) else None) as s:
            cadena = _cadena_der(s)
            if not cadena:
                der = s.getpeercert(binary_form=True)
                cadena = [der] if der else []
            cif = s.cipher()
            info = {"version": s.version(), "cifrado": cif[0] if cif else None,
                    "bits_cifrado": cif[2] if cif else None, "cadena": cadena}
            if alpn:
                info["alpn"] = s.selected_alpn_protocol()
            return info


def _cadena_der(s: ssl.SSLSocket) -> list[bytes]:
    """Cadena sin validar, en DER. Python 3.13+ tiene `get_unverified_chain()` público; en 3.10-3.12 el
    mismo dato sale del objeto interno `_sslobj` (stdlib, solo lectura). Si ninguno responde, devuelve
    [] y quien llama usa solo la hoja (`getpeercert`)."""
    for obj in (s, getattr(s, "_sslobj", None)):
        f = getattr(obj, "get_unverified_chain", None)
        if f is None:
            continue
        try:
            out = []
            for c in f():
                if isinstance(c, (bytes, bytearray)):
                    out.append(bytes(c))
                elif hasattr(c, "public_bytes"):
                    out.append(c.public_bytes(ssl._ssl.ENCODING_DER))  # type: ignore[attr-defined]
            if out:
                return out
        except Exception:  # noqa: BLE001 - versión de Python sin esta función
            continue
    return []


def _es_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, host)
        return True
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return True
    except OSError:
        return False


def analizar_tls(objetivo: str, info: dict, sonda_fn) -> list[Hallazgo]:
    """Hallazgos de versión e intercambio de llaves. `info` trae version, cifrado, bits_cifrado;
    `sonda_fn` es el resultado de la sonda (dict) o una función que lo calcula (solo se llama con TLS 1.3).
    Lo usan `escanear` (conexión) y `captura` (paquetes ya capturados)."""
    out: list[Hallazgo] = []
    ver = info["version"] or "desconocida"
    ev = {"version": ver, "cifrado": info["cifrado"], "bits_cifrado": info["bits_cifrado"]}
    if info.get("alpn"):
        ev["alpn"] = info["alpn"]
    if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(Hallazgo(
            regla="PQC-TLS-VER-001", nivel="rojo", categoria="tls", algoritmo=ver,
            explicacion_es=f"El servidor negoció {ver}, una versión obsoleta y rota hoy.",
            arreglo_es="Desactiva TLS 1.0/1.1 y activa TLS 1.3 (y 1.2 como respaldo).",
            explicacion_en=f"The server negotiated {ver}, an obsolete and broken version.",
            arreglo_en="Disable TLS 1.0/1.1 and enable TLS 1.3 (with 1.2 as fallback).",
            objetivo=objetivo, evidencia=ev))
    elif ver == "TLSv1.2":
        out.append(Hallazgo(
            # Criterio único (O-074): TLS 1.2 solo intercambia llaves clásicas -> protege secretos -> rojo.
            regla="PQC-TLS-VER-002", nivel=_S.nivel(_S.SECRETO), categoria="tls", algoritmo="TLS 1.2",
            explicacion_es=("El servidor negoció TLS 1.2: sin intercambio postcuántico. "
                            "Lo que se cifra hoy podría descifrarse en el futuro."),
            arreglo_es="Activa TLS 1.3 con un grupo híbrido (X25519MLKEM768) en tu servidor o CDN.",
            explicacion_en="The server negotiated TLS 1.2: no post-quantum key exchange.",
            arreglo_en="Enable TLS 1.3 with a hybrid group (X25519MLKEM768) on your server or CDN.",
            objetivo=objetivo, evidencia=ev))
    elif ver == "TLSv1.3":
        sonda = sonda_fn() if callable(sonda_fn) else sonda_fn
        ev2 = dict(ev, sonda=sonda["motivo"])
        if sonda["resultado"] == "si":
            g = nombre_grupo(sonda["grupo"])
            tipo = GRUPOS_PQ[sonda["grupo"]][1]
            ev2.update(grupo=g, grupo_codigo=f"0x{sonda['grupo']:04X}", grupo_tipo=tipo)
            es_h = "híbrido" if tipo == "hibrido" else "ML-KEM puro (sin parte clásica)"
            en_h = "hybrid" if tipo == "hibrido" else "pure ML-KEM (no classical part)"
            if sonda["grupo"] in BORRADOR_PURO:
                ev2["grupo_en_borrador"] = True
                es_h += " (borrador draft-ietf-tls-mlkem)"
                en_h += " (draft-ietf-tls-mlkem draft)"
            if sonda.get("hrr"):
                ev2["hrr"] = True
            if sonda["grupo"] in BORRADOR:
                ev2["grupo_borrador"] = True
                es_h += " (solo borrador del IETF, aún no estándar)"
                en_h += " (IETF draft only, not a standard yet)"
            out.append(Hallazgo(
                regla="PQC-TLS-KEX-001", nivel="verde", categoria="tls", algoritmo=g,
                explicacion_es=f"El servidor acepta el intercambio {es_h} {g} (postcuántico).",
                arreglo_es="Nada que hacer.",
                explicacion_en=f"The server accepts the {en_h} {g} key exchange.",
                arreglo_en="Nothing to do.", objetivo=objetivo, evidencia=ev2))
        elif sonda["resultado"] == "no":
            out.append(Hallazgo(
                regla="PQC-TLS-KEX-002", nivel=_S.nivel(_S.SECRETO), categoria="tls", algoritmo="TLS 1.3 sin ML-KEM",
                explicacion_es=("TLS 1.3 sin intercambio postcuántico: el servidor no aceptó ningún grupo ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) "
                                f"({sonda['motivo']}). El tráfico de hoy podría descifrarse en el futuro."),
                arreglo_es=("Actualiza OpenSSL a 3.5 o superior (o tu CDN/balanceador) y activa el grupo "
                            "X25519MLKEM768."),
                explicacion_en=("TLS 1.3 without hybrid key exchange: the server did not accept "
                                f"X25519MLKEM768 ({sonda['motivo']})."),
                arreglo_en="Upgrade to OpenSSL 3.5+ (or your CDN/load balancer) and enable X25519MLKEM768.",
                objetivo=objetivo, evidencia=ev2))
        else:
            out.append(_no_comprobado(objetivo, ev2, sonda["motivo"]))
    else:
        out.append(_no_comprobado(objetivo, ev, f"versión TLS no reconocida: {ver}"))

    return out


def escanear(host: str, puerto: int = 443, timeout: float = 5.0, starttls: str | None = None,
             versiones: bool = False, alpn: tuple[str, ...] | None = None, etiqueta: str | None = None,
             por_grupo: bool = False, pausa: float = 0.0) -> list[Hallazgo]:
    """`alpn` (p. ej. ("h2",)): protocolo de aplicación que se ofrece; si el servidor no lo acepta sale
    `PQC-TLS-ALPN-001` y se revisa el TLS sin ALPN. `etiqueta`: nombre del objetivo en los hallazgos.
    `por_grupo` (R20.6, solo `pqc-scan red`): agrega a la evidencia los grupos aceptados (hasta 6 saludos más); `dominio` no lo
    usa para respetar su tope de 2 o 3 conexiones."""
    objetivo = etiqueta or f"{host}:{puerto}"
    extra: list[Hallazgo] = []
    alpn_ofrecido = alpn
    try:
        try:
            info = conectar(host, puerto, timeout, starttls, alpn)
            if alpn and not info.get("alpn"):
                extra.append(_alpn_no_aceptado(objetivo, alpn, "el servidor no eligió ningún protocolo de aplicación"))
        except ssl.SSLError as e:
            if not alpn:
                raise
            if _es_alerta_alpn(e):
                motivo = "el servidor rechazó el protocolo (alerta no_application_protocol)"
                alpn = None
                info = conectar(host, puerto, timeout, starttls)
            elif _es_error_alpn_probable(e):
                # OpenSSL 1.1.1 (p. ej. Python 3.10 de python.org) da "unknown error" en vez de la alerta: un solo
                # reintento sin ALPN; si así conecta, probablemente el servidor rechazó el ALPN ofrecido. Si no, vale el error original.
                try:
                    info = conectar(host, puerto, timeout, starttls)
                except (OSError, ssl.SSLError, _st.SinTLS):
                    raise e from None
                alpn = None
                motivo = "probablemente el servidor rechazó el protocolo (error de OpenSSL sin la alerta no_application_protocol)"
            else:
                raise   # S52-08: otro error TLS (certificado, versión, cifrado, reinicio...) no es de ALPN: no se reintenta
            extra.append(_alpn_no_aceptado(objetivo, alpn_ofrecido, motivo))
    except _st.SinTLS as e:
        return [_texto_plano(objetivo, starttls, str(e))]
    except (OSError, ssl.SSLError) as e:
        return [Hallazgo(
            regla="PQC-RED-CONN-001", nivel="amarillo", categoria="tls", algoritmo="sin conexión",
            explicacion_es=f"No se pudo conectar a {objetivo}: {e}. No se revisó este servidor.",
            arreglo_es="Revisa el nombre, el puerto y el firewall, y vuelve a correr el escaneo.",
            explicacion_en=f"Could not connect to {objetivo}: {e}. This server was not checked.",
            arreglo_en="Check the host name, port and firewall, then run the scan again.",
            objetivo=objetivo, evidencia={"error": str(e)})]

    alpn_ok = alpn if info.get("alpn") else None
    guardada: dict = {}

    def _sonda():
        guardada["r"] = sonda_hibrido(host, puerto, timeout, starttls, alpn=alpn_ok)
        return guardada["r"]

    out = extra + analizar_tls(objetivo, info, _sonda)
    for h in out:   # R20.6: solo a servidores que ya aceptaron un grupo PQ (si no, no hay nada más que sondear)
        if por_grupo and h.regla == "PQC-TLS-KEX-001":
            if pausa > 0:
                time.sleep(pausa)
            d = sondear_grupos(host, puerto, timeout, starttls, alpn_ok, pausa=pausa)
            h.evidencia.update(grupos_aceptados=d["aceptados"], grupos_rechazados=d["rechazados"],
                               grupos_inciertos=d["inciertos"], grupo_preferido=h.algoritmo,
                               hrr=bool(guardada.get("r", {}).get("hrr")))
            if pausa > 0:
                time.sleep(pausa)
            c = sonda_solo_clasico(host, puerto, timeout, starttls, alpn_ok)   # R35 #9
            h.evidencia["acepta_solo_clasicos"] = c["acepta"]

    if versiones:
        out += _ver.hallazgos(host, puerto, timeout, starttls)

    if info["cadena"]:
        try:
            out += certificados.analizar_cadena_der(info["cadena"], objetivo)
        except Exception as e:  # noqa: BLE001
            out.append(Hallazgo(
                regla="PQC-CERT-000", nivel="amarillo", categoria="certificado", algoritmo="ilegible",
                explicacion_es=f"No se pudo leer el certificado del servidor: {e}",
                arreglo_es="Revísalo a mano con openssl.", explicacion_en=f"Could not parse the certificate: {e}",
                arreglo_en="Inspect it manually with openssl.", objetivo=objetivo))
    return out


def _es_alerta_alpn(e: Exception) -> bool:
    """Alerta no_application_protocol: según la versión de Python/OpenSSL sale como
    'NO_APPLICATION_PROTOCOL', 'no application protocol' o 'tlsv1 alert no application protocol'."""
    m = str(e).upper().replace("_", " ")
    return "NO APPLICATION PROTOCOL" in m or "APPLICATION PROTOCOL" in m


def _es_error_alpn_probable(e: ssl.SSLError) -> bool:
    """S52-08: solo el "unknown error" genérico de OpenSSL 1.1.1 (sin motivo concreto) justifica el reintento sin ALPN.
    Un error con motivo propio (CERTIFICATE_VERIFY_FAILED, WRONG_VERSION_NUMBER, HANDSHAKE_FAILURE, EOF...) no."""
    m = str(e).lower()
    reason = (getattr(e, "reason", None) or "").upper()
    return "unknown error" in m and reason in ("", "UNKNOWN")


def _alpn_no_aceptado(objetivo: str, alpn: tuple[str, ...], motivo: str) -> Hallazgo:
    nombre = ", ".join(alpn)
    return Hallazgo(
        regla="PQC-TLS-ALPN-001", nivel="amarillo", categoria="tls", algoritmo=f"ALPN {nombre} no aceptado",
        explicacion_es=(f"{objetivo} no aceptó el protocolo de aplicación {nombre} (ALPN): {motivo}. Un cliente gRPC no podría "
                        "usar este puerto; puede que no sea un servidor gRPC o que su TLS esté mal configurado. Aun así se "
                        "revisó su TLS sin ALPN."),
        arreglo_es=("Comprueba que el puerto sea el del servicio gRPC (HTTP/2 sobre TLS) y que el servidor anuncie `h2` en ALPN; "
                    "si es otro servicio, revísalo con su tipo correcto."),
        explicacion_en=(f"{objetivo} did not accept the application protocol {nombre} (ALPN): {motivo}. A gRPC client could not "
                        "use this port; it may not be a gRPC server or its TLS may be misconfigured. Its TLS was still checked "
                        "without ALPN."),
        arreglo_en=("Check that the port is the gRPC service (HTTP/2 over TLS) and that the server advertises `h2` in ALPN; "
                    "if it is another service, scan it with its right type."),
        objetivo=objetivo, evidencia={"alpn_ofrecido": list(alpn), "motivo": motivo})


def _texto_plano(objetivo: str, proto: str | None, motivo: str) -> Hallazgo:
    if proto == "rdp":
        return Hallazgo(
            regla="PQC-TLS-RDP-001", nivel="rojo", categoria="tls", algoritmo="RDP sin TLS (Standard RDP Security)",
            explicacion_es=(f"El escritorio remoto (RDP) de {objetivo} no usa TLS: {motivo}. Esa seguridad vieja de "
                            "RDP usa RC4 y RSA y no comprueba bien al servidor; alguien en medio podría ver la "
                            "sesión o robar la contraseña."),
            arreglo_es=("En el servidor Windows exige TLS y NLA (Autenticación a nivel de red): capa de seguridad "
                        "\"SSL\" o \"Negociar\" con un certificado instalado, y no dejes RDP abierto a internet "
                        "(usa VPN o una puerta de enlace). Luego vuelve a revisar."),
            explicacion_en=(f"Remote desktop (RDP) on {objetivo} does not use TLS: {motivo}. That old RDP security "
                            "uses RC4 and RSA and does not properly verify the server; someone in the middle could "
                            "see the session or steal the password."),
            arreglo_en=("On the Windows server require TLS and NLA (Network Level Authentication): security layer "
                        "\"SSL\" or \"Negotiate\" with a certificate installed, and do not leave RDP open to the "
                        "internet (use a VPN or a gateway). Then scan again."),
            objetivo=objetivo, evidencia={"protocolo": proto, "motivo": motivo})
    if proto == "ftp":
        return Hallazgo(
            regla="PQC-TLS-FTP-001", nivel="rojo", categoria="tls", algoritmo="FTP sin TLS (texto plano)",
            explicacion_es=(f"El servidor FTP {objetivo} no acepta AUTH TLS: {motivo}. El usuario, la contraseña "
                            "y los archivos viajarían en texto plano."),
            arreglo_es=("Activa FTPS (AUTH TLS, RFC 4217) con un certificado y exige TLS para entrar, o cambia a "
                        "SFTP (sobre SSH). Luego vuelve a revisar."),
            explicacion_en=(f"The FTP server {objetivo} does not accept AUTH TLS: {motivo}. User name, password and "
                            "files would travel in plain text."),
            arreglo_en=("Enable FTPS (AUTH TLS, RFC 4217) with a certificate and require TLS to log in, or move to "
                        "SFTP (over SSH). Then scan again."),
            objetivo=objetivo, evidencia={"protocolo": proto, "motivo": motivo})
    return Hallazgo(
        regla="PQC-TLS-PLANO-001", nivel="rojo", categoria="tls", algoritmo="sin TLS (texto plano)",
        explicacion_es=(f"{objetivo} ({proto}) no acepta TLS: {motivo}. Los datos, y las contraseñas, "
                        "viajarían en texto plano."),
        arreglo_es=("Activa TLS en el servicio (PostgreSQL: `ssl = on`; MySQL/MariaDB: certificado y "
                    "`require_secure_transport`; LDAP: StartTLS en el servidor o usa ldaps://) y vuelve a revisar."),
        explicacion_en=(f"{objetivo} ({proto}) does not accept TLS: {motivo}. Data and passwords would travel "
                        "in plain text."),
        arreglo_en=("Enable TLS on the service (PostgreSQL: `ssl = on`; MySQL/MariaDB: certificate and "
                    "`require_secure_transport`; LDAP: StartTLS on the server or use ldaps://) and scan again."),
        objetivo=objetivo, evidencia={"protocolo": proto, "motivo": motivo})


def _no_comprobado(objetivo: str, ev: dict, motivo: str) -> Hallazgo:
    return Hallazgo(
        regla="PQC-TLS-KEX-003", nivel="amarillo", categoria="tls", algoritmo="intercambio no comprobado",
        explicacion_es=f"No se pudo comprobar el intercambio híbrido: {motivo}.",
        arreglo_es="Vuelve a correr el escaneo; si persiste, revisa con `openssl s_client -groups X25519MLKEM768`.",
        explicacion_en=f"Could not verify the hybrid key exchange: {motivo}.",
        arreglo_en="Run the scan again; if it persists, check with `openssl s_client -groups X25519MLKEM768`.",
        objetivo=objetivo, evidencia=dict(ev, motivo=motivo))
