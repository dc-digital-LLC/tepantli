"""Consulta DNS hecha a mano (stdlib) para revisar los algoritmos DNSSEC de un dominio.

Arma y lee el mensaje DNS (RFC 1035) con EDNS0 y el bit DO (RFC 6891 / RFC 4035),
por UDP, al resolvedor del sistema (/etc/resolv.conf) o al que indiques. Solo
pregunta DNSKEY y DS del dominio que escribiste (2 consultas) y nada más.

Registro de algoritmos DNSSEC (IANA):
https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml
"""
from __future__ import annotations

import os
import random
import socket
import struct

from .. import dnssec_algoritmos as _TABLA
from ..modelo import Hallazgo

TIPO_DS, TIPO_DNSKEY, TIPO_OPT = 43, 48, 41
TIPO_MX, TIPO_TXT = 15, 16
TIMEOUT = 3.0

# Tabla única en `tepantli/dnssec_algoritmos.py` (la comparte con el escáner de archivos). Aquí queda la vista que
# usa este módulo: número -> (nombre, familia, usa SHA-1/MD5 o es obsoleto). `por_confirmar` (17, 19, 23...) no es verde.
ALGORITMOS = {n: (a.nombre, "rsa" if a.nombre.startswith(("RSA",)) else a.familia, a.familia == "viejo")
              for n, a in _TABLA.ALGORITMOS.items()}
# 5 y 7 se aceptan al validar (RECOMMENDED) pero NO se deben usar para firmar (MUST NOT): rojo.
# 10 (RSASHA512) es NOT RECOMMENDED para firmar. 18 (MLDSA44) viene de BIND 9 como experimental: verde sin estándar.
# 19 (MTLMLDSA44) no tiene fuente oficial leída: amarillo "por confirmar" (R19.43).


class ErrorDNS(Exception):
    pass


def resolvedor_del_sistema(ruta: str = "/etc/resolv.conf") -> str:
    try:
        with open(ruta, encoding="utf-8", errors="replace") as f:
            for linea in f:
                p = linea.split()
                if len(p) >= 2 and p[0] == "nameserver" and ":" not in p[1]:
                    return p[1]
    except OSError:
        pass
    raise ErrorDNS("no encontré un resolvedor en /etc/resolv.conf; usa --resolvedor IP")


def construir_consulta(nombre: str, tipo: int, id_: int | None = None) -> bytes:
    id_ = random.randint(0, 0xFFFF) if id_ is None else id_
    q = b""
    for et in nombre.rstrip(".").split("."):
        b = et.encode("idna") if et else b""
        if not b or len(b) > 63:
            raise ErrorDNS(f"nombre de dominio inválido: {nombre}")
        q += bytes([len(b)]) + b
    q += b"\x00"
    cab = struct.pack(">HHHHHH", id_, 0x0100, 1, 0, 0, 1)           # RD=1, 1 pregunta, 1 adicional (OPT)
    opt = b"\x00" + struct.pack(">HHIH", TIPO_OPT, 4096, 0x00008000, 0)  # EDNS0, payload 4096, DO=1
    return cab + q + struct.pack(">HH", tipo, 1) + opt


def _nombre(msg: bytes, p: int) -> tuple[str, int]:
    """Lee un nombre con compresión. Devuelve (nombre, posición tras el nombre en el flujo original)."""
    partes, fin, saltos = [], None, 0
    while True:
        if p >= len(msg):
            raise ErrorDNS("respuesta DNS cortada")
        n = msg[p]
        if n == 0:
            p += 1
            break
        if n & 0xC0 == 0xC0:
            if p + 1 >= len(msg):
                raise ErrorDNS("respuesta DNS cortada")
            if fin is None:
                fin = p + 2
            p = ((n & 0x3F) << 8) | msg[p + 1]
            saltos += 1
            if saltos > 20:
                raise ErrorDNS("bucle en nombres comprimidos")
            continue
        partes.append(msg[p + 1:p + 1 + n].decode("ascii", "replace"))
        p += 1 + n
    return ".".join(partes), (fin if fin is not None else p)


def leer_respuesta(datos: bytes, id_esperado: int | None = None) -> dict:
    """{'rcode', 'ad', 'tc', 'respuestas': [(tipo, rdata)], 'msg', 'pos' (donde empieza cada rdata)}."""
    if len(datos) < 12:
        raise ErrorDNS("respuesta DNS demasiado corta")
    id_, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", datos[:12])
    if id_esperado is not None and id_ != id_esperado:
        raise ErrorDNS("la respuesta no corresponde a la consulta")
    if not flags & 0x8000:
        raise ErrorDNS("no es una respuesta DNS")
    p = 12
    try:
        for _ in range(qd):
            _, p = _nombre(datos, p)
            p += 4
        resp, pos = [], []
        for _ in range(an):
            _, p = _nombre(datos, p)
            tipo, _cl, _ttl, largo = struct.unpack(">HHIH", datos[p:p + 10])
            p += 10
            if p + largo > len(datos):
                raise ErrorDNS("respuesta DNS cortada")
            resp.append((tipo, datos[p:p + largo]))
            pos.append(p)
            p += largo
    except struct.error:
        raise ErrorDNS("respuesta DNS cortada") from None
    return {"rcode": flags & 0xF, "ad": bool(flags & 0x20), "tc": bool(flags & 0x200), "respuestas": resp,
            "msg": datos, "pos": pos}


def consultar(nombre: str, tipo: int, resolvedor: str, timeout: float = TIMEOUT, puerto: int = 53) -> dict:
    id_ = random.randint(0, 0xFFFF)
    msg = construir_consulta(nombre, tipo, id_)
    af = socket.AF_INET6 if ":" in resolvedor else socket.AF_INET
    with socket.socket(af, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(msg, (resolvedor, puerto))
            datos, _ = s.recvfrom(8192)
        except OSError as e:
            raise ErrorDNS(f"el resolvedor {resolvedor} no contestó: {e}") from None
    return leer_respuesta(datos, id_)


def tamano_rsa(llave: bytes) -> int | None:
    """Bits del módulo RSA de una llave DNSKEY (RFC 3110)."""
    if not llave:
        return None
    if llave[0] == 0:
        if len(llave) < 3:
            return None
        n_exp = struct.unpack(">H", llave[1:3])[0]
        resto = llave[3 + n_exp:]
    else:
        resto = llave[1 + llave[0]:]
    if not resto:
        return None
    return len(resto) * 8 - (8 - resto[0].bit_length())


def interpretar(respuestas: list[tuple[int, bytes]]) -> dict:
    """Saca DNSKEY ({alg, bits, ksk}) y DS ({alg, tipo_digest}) de las respuestas."""
    claves, ds = [], []
    for tipo, r in respuestas:
        if tipo == TIPO_DNSKEY and len(r) >= 5:
            flags, _proto, alg = struct.unpack(">HBB", r[:4])
            bits = tamano_rsa(r[4:]) if ALGORITMOS.get(alg, ("", "", 0))[1] == "rsa" else None
            claves.append({"alg": alg, "bits": bits, "ksk": bool(flags & 1)})
        elif tipo == TIPO_DS and len(r) >= 4:
            _tag, alg, dig = struct.unpack(">HBB", r[:4])
            ds.append({"alg": alg, "tipo_digest": dig})
    return {"dnskey": claves, "ds": ds}


def _h(regla, nivel, alg, es, arreglo_es, en, arreglo_en, objetivo, ev):
    return Hallazgo(regla=regla, nivel=nivel, categoria="dns", algoritmo=alg, explicacion_es=es,
                    arreglo_es=arreglo_es, explicacion_en=en, arreglo_en=arreglo_en, objetivo=objetivo, evidencia=ev)


ESPERAR_ES = "Esperar el estándar del IETF; nada que hacer hoy salvo quitar SHA-1 y RSA menor de 2048."
ESPERAR_EN = "Wait for the IETF standard; nothing to do today except removing SHA-1 and RSA below 2048."


def hallazgos_dnssec(dominio: str, info: dict, ad: bool = False) -> list[Hallazgo]:
    vistos: dict[tuple, dict] = {}
    for k in info["dnskey"]:
        vistos[(k["alg"], k["bits"])] = {"origen": "DNSKEY"}
    for d in info["ds"]:
        vistos.setdefault((d["alg"], None), {"origen": "DS"})
    if not vistos:
        return [_h("PQC-DNS-001", "amarillo", "sin DNSSEC",
                   f"{dominio} no tiene DNSSEC (no se encontró DNSKEY ni DS). Es informativo: hoy no hay "
                   "algoritmo DNSSEC postcuántico estándar.",
                   "Considera activar DNSSEC con ECDSA P-256 (13) o Ed25519 (15) en tu registrador o DNS.",
                   f"{dominio} has no DNSSEC (no DNSKEY or DS found). Informational: there is no standard "
                   "post-quantum DNSSEC algorithm yet.",
                   "Consider enabling DNSSEC with ECDSA P-256 (13) or Ed25519 (15) at your registrar or DNS host.",
                   dominio, {})]
    out: list[Hallazgo] = []
    for (alg, bits), ev0 in sorted(vistos.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
        nombre, fam, viejo = ALGORITMOS.get(alg, (f"algoritmo {alg}", "por_confirmar", False))
        etiqueta = f"{nombre} ({alg})" + (f", {bits} bits" if bits else "")
        ev = dict(ev0, numero=alg, nombre=nombre, validado_por_resolvedor=ad)
        if bits:
            ev["bits"] = bits
        if fam == "por_confirmar":
            out.append(_h("PQC-DNS-007", "amarillo", etiqueta,
                          f"DNSSEC de {dominio}: el algoritmo {etiqueta} no está en la lista confirmada de esta herramienta "
                          "(ninguna fuente oficial leída lo confirma), así que queda por confirmar y no se marca como postcuántico.",
                          "Búscalo en el registro de algoritmos DNSSEC de IANA; si no es postcuántico, trátalo como clásico.",
                          f"DNSSEC for {dominio}: the algorithm {etiqueta} is not in this tool's confirmed list (no official "
                          "source read confirms it), so it is left to be confirmed and not marked post-quantum.",
                          "Look it up in the IANA DNSSEC algorithm registry; if it is not post-quantum, treat it as classical.",
                          dominio, ev))
        elif fam == "pq":
            out.append(_h("PQC-DNS-006", "verde", etiqueta,
                          f"DNSSEC de {dominio}: {etiqueta} es una firma postcuántica (ML-DSA). BIND 9 la trae como "
                          "experimental: todavía no es estándar del IETF y pocos resolvedores la validan.",
                          "Nada que hacer; vigila que tus resolvedores y tu proveedor de DNS la soporten.",
                          f"DNSSEC for {dominio}: {etiqueta} is a post-quantum signature (ML-DSA). BIND 9 ships it as "
                          "experimental: it is not an IETF standard yet and few resolvers validate it.",
                          "Nothing to do; check that your resolvers and DNS provider support it.", dominio, ev))
        elif viejo or (fam == "rsa" and bits and bits < 2048):
            motivo = "usa SHA-1 o es obsoleto" if viejo else f"la llave RSA de {bits} bits es corta"
            out.append(_h("PQC-DNS-002", "rojo", etiqueta,
                          f"DNSSEC de {dominio}: {etiqueta} {motivo}; además no es postcuántico.",
                          "Cambia a RSASHA256 con 2048+ bits o, mejor, ECDSAP256SHA256 (13) / ED25519 (15) "
                          "con tu proveedor de DNS.",
                          f"DNSSEC for {dominio}: {etiqueta} is weak or obsolete (SHA-1 or short key) and not post-quantum.",
                          "Move to RSASHA256 with 2048+ bits or, better, ECDSAP256SHA256 (13) / ED25519 (15).",
                          dominio, ev))
        else:
            if alg == 10:
                ev["nota_iana"] = "NOT RECOMMENDED para firmar"
            out.append(_h("PQC-DNS-003", "amarillo", etiqueta,
                          f"DNSSEC de {dominio}: {etiqueta}. Una computadora cuántica podría romperlo; "
                          f"todavía no existe un algoritmo DNSSEC postcuántico estándar. {ESPERAR_ES}",
                          ESPERAR_ES,
                          f"DNSSEC for {dominio}: {etiqueta}. A quantum computer could break it; no standard "
                          f"post-quantum DNSSEC algorithm exists yet. {ESPERAR_EN}", ESPERAR_EN, dominio, ev))
    if any(d["tipo_digest"] == 1 for d in info["ds"]):
        out.append(_h("PQC-DNS-004", "amarillo", "DS con SHA-1",
                      f"El registro DS de {dominio} usa un digest SHA-1.", "Pide a tu registrador un DS con SHA-256 (digest 2).",
                      f"The DS record of {dominio} uses a SHA-1 digest.", "Ask your registrar for a SHA-256 DS (digest type 2).",
                      dominio, {}))
    return out


def no_comprobado(dominio: str, motivo: str) -> Hallazgo:
    return _h("PQC-DNS-005", "amarillo", "DNSSEC no comprobado",
              f"No se pudo comprobar DNSSEC de {dominio}: {motivo}.", "Repite con --resolvedor IP de un resolvedor que soporte DNSSEC.",
              f"Could not check DNSSEC for {dominio}: {motivo}.", "Retry with --resolvedor IP of a DNSSEC-aware resolver.",
              dominio, {"motivo": motivo})


def revisar(dominio: str, resolvedor: str | None = None, timeout: float = TIMEOUT, puerto: int = 53) -> list[Hallazgo]:
    """Máximo 2 consultas: DNSKEY y DS."""
    try:
        res = resolvedor or resolvedor_del_sistema()
        r1 = consultar(dominio, TIPO_DNSKEY, res, timeout, puerto)
        r2 = consultar(dominio, TIPO_DS, res, timeout, puerto)
    except ErrorDNS as e:
        return [no_comprobado(dominio, str(e))]
    for r in (r1, r2):
        if r["rcode"] not in (0, 3):  # 0 NOERROR, 3 NXDOMAIN
            return [no_comprobado(dominio, f"el resolvedor respondió con código {r['rcode']}")]
        if r["tc"] and not r["respuestas"]:
            return [no_comprobado(dominio, "respuesta truncada (más grande que UDP)")]
    if r1["rcode"] == 3:
        return [no_comprobado(dominio, "el dominio no existe (NXDOMAIN)")]
    info = interpretar(r1["respuestas"] + r2["respuestas"])
    return hallazgos_dnssec(dominio, info, r1["ad"])
