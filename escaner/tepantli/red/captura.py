"""`pqc-scan captura ARCHIVO.pcap|pcapng`: inventario de TLS/SSH leyendo una captura de red PROPIA.

NO se conecta a nada y no importa `socket`: solo lee un archivo. Del tráfico saca únicamente metadatos del
arranque: TLS (versión, grupos ofrecidos y elegido, nombre SNI, algoritmos de firma ofrecidos, certificado en
TLS 1.2) y SSH (banner y KEXINIT). El contenido de aplicación se descarta en cuanto se ve que el flujo no es
TLS ni SSH, y de los flujos que sí lo son solo se guardan los primeros bytes mientras se arma el saludo.

Además de TCP, lee UDP (IPv4/IPv6) y QUIC v1/v2: descifra los paquetes Initial (llaves públicas derivadas del
Destination Connection ID, ver `quic.py`) para ver el ClientHello y el ServerHello de HTTP/3. Reensambla fragmentos
IPv4. Formatos: pcap (little/big endian, micro/nanosegundos) y pcapng (SHB, IDB, EPB, SPB). Capas: Ethernet (con VLAN),
Linux cooked (SLL/SLL2), IP crudo, loopback BSD; IPv4/IPv6; TCP con reensamble simple por flujo.
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from ..cbom_version import agregar_opcion
from ..modelo import Hallazgo, Resultado, semaforo
from . import certificados, quic, ssh, tls
from .inventario import Objetivo

MAX_FLUJO = 65536          # bytes por dirección que se guardan para armar el saludo
MAX_PAQUETES = 5_000_000
MAX_FLUJOS = 20000
MAGIC_PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
              b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
VERSIONES = {0x0304: "TLSv1.3", 0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1", 0x0300: "SSLv3"}
FIRMAS = {0x0201: "rsa_pkcs1_sha1", 0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
          0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
          0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
          0x0807: "ed25519", 0x0808: "ed448", 0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384",
          0x080B: "rsa_pss_pss_sha512", 0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87"}


class CapturaInvalida(ValueError):
    pass


# ------------------------------------------------------------------ lectura de archivos
def leer_paquetes(datos: bytes):
    """Genera (linktype, bytes_del_paquete). Lanza CapturaInvalida si la cabecera no es de pcap/pcapng.
    Si el archivo está cortado, se queda con lo que alcanzó a leer y avisa con `info['cortada']`."""
    info = {"cortada": False, "paquetes": 0}
    if len(datos) < 12:
        raise CapturaInvalida("archivo demasiado corto para ser una captura")
    if datos[:4] == b"\x0a\x0d\x0d\x0a":
        return _pcapng(datos, info), info
    if datos[:4] in MAGIC_PCAP:
        return _pcap(datos, info), info
    raise CapturaInvalida("no es un archivo pcap ni pcapng (número mágico desconocido)")


def _pcap(datos: bytes, info: dict):
    fin, _res = MAGIC_PCAP[datos[:4]]
    if len(datos) < 24:
        raise CapturaInvalida("cabecera pcap cortada")
    link = struct.unpack(fin + "I", datos[20:24])[0] & 0x0FFFFFFF
    p = 24
    while p + 16 <= len(datos):
        _s, _u, cap, _orig = struct.unpack(fin + "IIII", datos[p:p + 16])
        p += 16
        if cap > 0x4000000 or p + cap > len(datos):
            info["cortada"] = True
            return
        info["paquetes"] += 1
        yield link, datos[p:p + cap]
        p += cap
    if p < len(datos):
        info["cortada"] = True


def _pcapng(datos: bytes, info: dict):
    p, fin, ifaces = 0, "<", []
    while p + 12 <= len(datos):
        tipo_raw = datos[p:p + 4]
        if tipo_raw == b"\x0a\x0d\x0d\x0a":           # Section Header Block: define el orden de bytes
            if p + 12 > len(datos):
                break
            bom = datos[p + 8:p + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                fin = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                fin = ">"
            else:
                raise CapturaInvalida("pcapng con orden de bytes desconocido")
            ifaces = []
        tipo, largo = struct.unpack(fin + "II", datos[p:p + 8])
        if largo < 12 or largo % 4 or p + largo > len(datos):
            if p == 0:
                raise CapturaInvalida("bloque pcapng inválido")
            info["cortada"] = True
            return
        cuerpo = datos[p + 8:p + largo - 4]
        if tipo == 1 and len(cuerpo) >= 8:               # Interface Description Block
            ifaces.append(struct.unpack(fin + "H", cuerpo[:2])[0])
        elif tipo == 6 and len(cuerpo) >= 20:            # Enhanced Packet Block
            idi, _th, _tl, cap, _orig = struct.unpack(fin + "IIIII", cuerpo[:20])
            if cap <= len(cuerpo) - 20 and idi < len(ifaces):
                info["paquetes"] += 1
                yield ifaces[idi], cuerpo[20:20 + cap]
        elif tipo == 3 and ifaces and len(cuerpo) >= 4:  # Simple Packet Block
            orig = struct.unpack(fin + "I", cuerpo[:4])[0]
            info["paquetes"] += 1
            yield ifaces[0], cuerpo[4:4 + min(orig, len(cuerpo) - 4)]
        p += largo
    if p < len(datos):
        info["cortada"] = True


# ------------------------------------------------------------------ capas de red
def _ip_desde_enlace(link: int, pkt: bytes):
    """Devuelve los bytes desde la cabecera IP, o None si no es IP / no se entiende."""
    if link == 1:                                          # Ethernet
        if len(pkt) < 14:
            return None
        et, p = struct.unpack(">H", pkt[12:14])[0], 14
        while et in (0x8100, 0x88A8) and len(pkt) >= p + 4:  # VLAN
            et = struct.unpack(">H", pkt[p + 2:p + 4])[0]
            p += 4
        return pkt[p:] if et in (0x0800, 0x86DD) else None
    if link == 113:                                        # Linux cooked v1
        return pkt[16:] if len(pkt) > 16 and pkt[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if link == 276:                                        # Linux cooked v2
        return pkt[20:] if len(pkt) > 20 and pkt[:2] in (b"\x08\x00", b"\x86\xdd") else None
    if link in (101, 228, 229):                            # IP crudo
        return pkt
    if link in (0, 108):                                   # loopback BSD / OpenBSD
        return pkt[4:] if len(pkt) > 4 else None
    return None


def _ip(a: bytes) -> str:
    if len(a) == 4:
        return ".".join(str(x) for x in a)
    grupos = [f"{int.from_bytes(a[i:i + 2], 'big'):x}" for i in range(0, 16, 2)]
    return ":".join(grupos)       # sin comprimir: basta como identificador


class Fragmentos:
    """Reensamble simple de fragmentos IPv4: se guardan solo mientras falta alguno, con topes."""

    MAX_PENDIENTES = 2048

    def __init__(self) -> None:
        self.pend: dict[tuple, dict] = {}

    def agregar(self, ip: bytes, ihl: int, frag: int):
        """Devuelve el paquete IPv4 completo cuando ya están todos los fragmentos, o None."""
        off, mas = (frag & 0x1FFF) * 8, bool(frag & 0x2000)
        clave = (ip[12:20], ip[4:6], ip[9])
        total = struct.unpack(">H", ip[2:4])[0] or len(ip)
        carga = ip[ihl:total]
        e = self.pend.get(clave)
        if e is None:
            if len(self.pend) >= self.MAX_PENDIENTES:
                self.pend.pop(next(iter(self.pend)))
            e = self.pend[clave] = {"partes": {}, "fin": None, "cab": None, "bytes": 0}
        if e["bytes"] + len(carga) > 65535 or off + len(carga) > 65535:
            self.pend.pop(clave, None)
            return None
        if off not in e["partes"]:
            e["partes"][off] = carga
            e["bytes"] += len(carga)
        if off == 0:
            e["cab"] = ip[:ihl]
        if not mas:
            e["fin"] = off + len(carga)
        if e["fin"] is None or e["cab"] is None:
            return None
        datos = bytearray()
        for o in sorted(e["partes"]):
            if o > len(datos):
                return None                      # falta un fragmento
            seg = e["partes"][o]
            if o + len(seg) > len(datos):
                datos += seg[len(datos) - o:]
        if len(datos) < e["fin"]:
            return None
        del self.pend[clave]
        cab = bytearray(e["cab"])
        cab[2:4] = struct.pack(">H", len(cab) + e["fin"])
        cab[6:8] = b"\x00\x00"
        return bytes(cab) + bytes(datos[:e["fin"]])


def _capa_ip(ip: bytes, frags: Fragmentos | None = None):
    """(protocolo, origen, destino, carga de transporte) de un paquete IPv4/IPv6, o None. Reensambla fragmentos IPv4."""
    if not ip:
        return None
    v = ip[0] >> 4
    if v == 4:
        if len(ip) < 20:
            return None
        ihl = (ip[0] & 15) * 4
        if ihl < 20 or len(ip) < ihl:
            return None
        frag = struct.unpack(">H", ip[6:8])[0]
        if frag & 0x3FFF:                                  # fragmento: se junta o se descarta
            if frags is None:
                return None
            ip = frags.agregar(ip, ihl, frag)
            if ip is None:
                return None
        total = struct.unpack(">H", ip[2:4])[0]
        return ip[9], _ip(ip[12:16]), _ip(ip[16:20]), ip[ihl:total or len(ip)]
    if v == 6:
        if len(ip) < 40:
            return None
        nh, p = ip[6], 40
        for _ in range(8):                                  # saltar extensiones
            if nh in (6, 17):
                break
            if nh in (0, 43, 60) and len(ip) >= p + 8:
                nh, p = ip[p], p + 8 * (ip[p + 1] + 1)
            else:
                return None
        else:
            return None
        n = struct.unpack(">H", ip[4:6])[0]
        return nh, _ip(ip[8:24]), _ip(ip[24:40]), ip[p:40 + n if n else len(ip)]
    return None


def _tcp(tr: bytes):
    """(sport, dport, flags, seq, carga) de un segmento TCP, o None."""
    if len(tr) < 20:
        return None
    sp, dp, seq, _ack, off, flags = struct.unpack(">HHIIBB", tr[:14])
    doff = (off >> 4) * 4
    if doff < 20 or doff > len(tr):
        return None
    return sp, dp, flags, seq, tr[doff:]


def _udp(tr: bytes):
    """(sport, dport, carga) de un datagrama UDP, o None."""
    if len(tr) < 8:
        return None
    sp, dp, n = struct.unpack(">HHH", tr[:6])
    return sp, dp, tr[8:n] if 8 <= n <= len(tr) else tr[8:]


# ------------------------------------------------------------------ reensamble por flujo
class Direccion:
    """Un sentido de un flujo TCP. Guarda solo los primeros MAX_FLUJO bytes y se descarta si no es TLS/SSH."""

    def __init__(self) -> None:
        self.segs: dict[int, bytes] = {}
        self.base: int | None = None
        self.tipo: str | None = None        # 'tls' | 'ssh' | 'otro'
        self.guardado = 0

    def agregar(self, seq: int, carga: bytes, syn: bool = False) -> None:
        if syn:
            self.base = (seq + 1) & 0xFFFFFFFF
            return
        if not carga or self.tipo == "otro" or self.guardado >= MAX_FLUJO:
            return
        if self.base is None:
            self.base = seq
        rel = (seq - self.base) & 0xFFFFFFFF
        if rel > 0x7FFFFFFF:                 # segmento anterior al que se creía el primero: se reacomoda
            corrimiento = (self.base - seq) & 0xFFFFFFFF
            self.segs = {k + corrimiento: v for k, v in self.segs.items()}
            self.base, rel = seq, 0
        if rel not in self.segs:
            self.segs[rel] = carga[:MAX_FLUJO - self.guardado]
            self.guardado += len(self.segs[rel])
        self._clasificar()

    def datos(self) -> bytes:
        out = bytearray()
        for rel in sorted(self.segs):
            if rel > len(out):
                break                         # hueco: hasta aquí hay datos contiguos
            seg = self.segs[rel]
            if rel + len(seg) > len(out):
                out += seg[len(out) - rel:]
        return bytes(out)

    def _clasificar(self) -> None:
        if self.tipo is not None:
            return
        d = self.datos()
        if len(d) < 4:
            return
        if d[:4] == b"SSH-":
            self.tipo = "ssh"
        elif d[0] == 0x16 and d[1] == 3 and d[2] <= 4:
            self.tipo = "tls"
        else:
            self.tipo = "otro"
            self.segs.clear()                # contenido de aplicación: se tira de inmediato
            self.guardado = 0


# ------------------------------------------------------------------ análisis de TLS
def _mensajes_handshake(d: bytes) -> list[tuple[int, bytes]]:
    """Mensajes de handshake de los registros TLS en claro (tipo 22) al inicio del flujo."""
    p, hs = 0, bytearray()
    while p + 5 <= len(d) and d[p] == 22 and d[p + 1] == 3:
        n = struct.unpack(">H", d[p + 3:p + 5])[0]
        hs += d[p + 5:p + 5 + n]
        p += 5 + n
    out, q = [], 0
    while q + 4 <= len(hs):
        n = int.from_bytes(hs[q + 1:q + 4], "big")
        if q + 4 + n > len(hs):
            break
        out.append((hs[q], bytes(hs[q + 4:q + 4 + n])))
        q += 4 + n
    return out


def _extensiones(b: bytes, p: int) -> dict[int, bytes]:
    if p + 2 > len(b):
        return {}
    fin = min(len(b), p + 2 + struct.unpack(">H", b[p:p + 2])[0])
    p += 2
    out = {}
    while p + 4 <= fin:
        t, n = struct.unpack(">HH", b[p:p + 4])
        out[t] = b[p + 4:p + 4 + n]
        p += 4 + n
    return out


def _u16s(b: bytes, saltar: int = 2) -> list[int]:
    return [struct.unpack(">H", b[i:i + 2])[0] for i in range(saltar, len(b) - 1, 2)]


def parsear_client_hello(cuerpo: bytes) -> dict:
    p = 2 + 32
    p += 1 + cuerpo[p]
    p += 2 + struct.unpack(">H", cuerpo[p:p + 2])[0]
    p += 1 + cuerpo[p]
    ext = _extensiones(cuerpo, p)
    sni = None
    if 0 in ext and len(ext[0]) >= 5 and ext[0][2] == 0:
        n = struct.unpack(">H", ext[0][3:5])[0]
        sni = ext[0][5:5 + n].decode("ascii", "replace")
    grupos = _u16s(ext[10]) if 10 in ext else []
    firmas = _u16s(ext[13]) if 13 in ext else []
    versiones = [struct.unpack(">H", ext[43][i:i + 2])[0] for i in range(1, len(ext[43]) - 1, 2)] if 43 in ext else []
    alpn = []
    if 16 in ext and len(ext[16]) >= 2:
        q = 2
        while q < len(ext[16]) and q + 1 + ext[16][q] <= len(ext[16]):
            alpn.append(ext[16][q + 1:q + 1 + ext[16][q]].decode("ascii", "replace"))
            q += 1 + ext[16][q]
    return {"sni": sni, "grupos": grupos, "firmas": firmas, "versiones": versiones, "alpn": alpn}


def _seguro(f, cuerpo: bytes):
    """Corre un lector de hello; si el mensaje viene roto o cortado, da None en vez de excepción."""
    try:
        return f(cuerpo)
    except (struct.error, IndexError, ValueError):
        return None


def parsear_server_hello(cuerpo: bytes) -> dict:
    version = struct.unpack(">H", cuerpo[:2])[0]
    random = cuerpo[2:34]
    p = 34
    p += 1 + cuerpo[p]
    suite = struct.unpack(">H", cuerpo[p:p + 2])[0]
    ext = _extensiones(cuerpo, p + 3)
    if 43 in ext and len(ext[43]) >= 2:
        version = struct.unpack(">H", ext[43][:2])[0]
    grupo = struct.unpack(">H", ext[51][:2])[0] if 51 in ext and len(ext[51]) >= 2 else None
    return {"version": VERSIONES.get(version, f"0x{version:04x}"), "grupo": grupo, "suite": f"0x{suite:04X}",
            "hrr": random == tls.HRR_RANDOM}


def _certificados_tls12(msgs: list[tuple[int, bytes]]) -> list[bytes]:
    for t, c in msgs:
        if t == 11 and len(c) >= 3:           # Certificate (TLS 1.0-1.2: en claro)
            total = int.from_bytes(c[:3], "big")
            p, out = 3, []
            while p + 3 <= min(len(c), 3 + total):
                n = int.from_bytes(c[p:p + 3], "big")
                out.append(c[p + 3:p + 3 + n])
                p += 3 + n
            return [x for x in out if x]
    return []


def _nombres(codigos, tabla=None) -> list[str]:
    return [(tabla or {}).get(c) or tls.nombre_grupo(c) for c in codigos if (c & 0x0F0F) != 0x0A0A]   # sin GREASE


def analizar_tls(objetivo: str, ch: dict | None, sh: dict, certs: list[bytes]) -> list[Hallazgo]:
    ver = sh["version"]
    ev_extra = {"origen": "captura"}
    if ch:
        ev_extra.update(sni=ch["sni"], alpn=ch.get("alpn", []), grupos_ofrecidos=_nombres(ch["grupos"]),
                        firmas_ofrecidas=_nombres(ch["firmas"], FIRMAS))
    grupo = sh["grupo"]
    if grupo is not None:
        ev_extra["grupo_elegido"] = tls.nombre_grupo(grupo)
    info = {"version": ver, "cifrado": sh["suite"], "bits_cifrado": None}
    ofrecio_pq = bool(ch) and any(g in tls.GRUPOS_PQ for g in ch["grupos"])
    if grupo in tls.GRUPOS_PQ:
        sonda = {"resultado": "si", "grupo": grupo, "motivo": f"el servidor eligió {tls.nombre_grupo(grupo)} (captura)"}
    elif grupo is not None and ofrecio_pq:
        sonda = {"resultado": "no", "grupo": grupo,
                 "motivo": f"el cliente ofrecía ML-KEM y el servidor eligió {tls.nombre_grupo(grupo)} (captura)"}
    else:
        sonda = {"resultado": "desconocido", "grupo": grupo,
                 "motivo": "en la captura el cliente no ofrecía ningún grupo ML-KEM, no se puede saber si el servidor lo acepta"}
    hs = tls.analizar_tls(objetivo, info, sonda)
    for h in hs:
        h.evidencia.update(ev_extra)
    if certs:
        try:
            hs += certificados.analizar_cadena_der(certs, objetivo)
        except Exception:  # noqa: BLE001
            pass
    return hs


# ------------------------------------------------------------------ SSH
def _ssh_info(d: bytes) -> dict | None:
    """Banner y KEXINIT del primer paquete binario de un flujo SSH."""
    i = d.find(b"\n")
    if i < 0 or not d.startswith(b"SSH-"):
        return None
    banner = d[:i].strip().decode("ascii", "replace")
    r = d[i + 1:]
    if len(r) < 6:
        return {"banner": banner, "kex": None}
    n = struct.unpack(">I", r[:4])[0]
    if not 6 <= n <= 65536 or len(r) < 4 + n:
        return {"banner": banner, "kex": None}
    cuerpo = r[4:4 + n]
    try:
        info = ssh.parsear_kexinit(cuerpo[1:n - cuerpo[0]])
    except (ValueError, struct.error, IndexError):
        return {"banner": banner, "kex": None}
    info["banner"] = banner
    return info


# ------------------------------------------------------------------ análisis de la captura
def analizar_captura(datos: bytes) -> tuple[list[tuple[Objetivo, list[Hallazgo]]], dict]:
    paquetes, info = leer_paquetes(datos)
    flujos: dict[tuple, dict] = {}
    frags, quic_conns = Fragmentos(), quic.Conexiones()
    n_tcp = n_udp = 0
    for n, (link, pkt) in enumerate(paquetes):
        if n >= MAX_PAQUETES:
            info["cortada"] = True
            break
        ip = _ip_desde_enlace(link, pkt)
        capa = _capa_ip(ip, frags) if ip else None
        if not capa:
            continue
        proto, o, d, tr = capa
        if proto == 17:
            u = _udp(tr)
            if u:
                n_udp += 1
                quic_conns.agregar((o, u[0]), (d, u[1]), u[2])
            continue
        t = _tcp(tr)
        if not t:
            continue
        n_tcp += 1
        sp, dp, flags, seq, carga = t
        a, b = (o, sp), (d, dp)
        clave = (a, b) if a <= b else (b, a)
        f = flujos.get(clave)
        if f is None:
            if len(flujos) >= MAX_FLUJOS:
                continue
            f = flujos[clave] = {"dir": {}, "servidor": None}
        syn, ack = bool(flags & 2), bool(flags & 16)
        if syn and ack:
            f["servidor"] = a                      # quien contesta el SYN es el servidor
        elif syn:
            f["servidor"] = f["servidor"] or b
        f["dir"].setdefault(a, Direccion()).agregar(seq, carga, syn)
    out: dict[tuple, list[Hallazgo]] = {}
    tipos: dict[tuple, str] = {}
    for clave, f in flujos.items():
        dirs = f["dir"]
        for origen, dr in dirs.items():
            otro = clave[0] if clave[1] == origen else clave[1]
            if dr.tipo == "tls":
                msgs = _mensajes_handshake(dr.datos())
                tipos_msg = {t for t, _ in msgs}
                if 2 in tipos_msg:                                     # este sentido es el del servidor
                    # con HelloRetryRequest el ServerHello definitivo es el siguiente
                    sh2 = [x for x in (_seguro(parsear_server_hello, c) for t, c in msgs if t == 2) if x]
                    if not sh2:
                        continue                                       # ServerHello roto: se ignora este flujo
                    sh = next((x for x in sh2 if not x["hrr"]), sh2[-1])
                    cli = dirs.get(otro)
                    ch = None
                    if cli and cli.tipo == "tls":
                        cm = [c for t, c in _mensajes_handshake(cli.datos()) if t == 1]
                        ch = _seguro(parsear_client_hello, cm[0]) if cm else None
                    obj = f"{origen[0]}:{origen[1]}"
                    clave_srv = (origen, "tls")
                    try:
                        out[clave_srv] = analizar_tls(obj, ch, sh, _certificados_tls12(msgs))
                        tipos[clave_srv] = "tls"
                    except (struct.error, IndexError, ValueError):
                        continue
            elif dr.tipo == "ssh":
                srv = f["servidor"] or (origen if origen[1] < otro[1] else None)
                if srv != origen:
                    continue
                inf = _ssh_info(dr.datos())
                if inf and inf.get("kex"):
                    obj = f"{origen[0]}:{origen[1]}"
                    out[(origen, "ssh")] = ssh.analizar(inf, obj)
                    tipos[(origen, "ssh")] = "ssh"
    for cli, srv, version, msg_cli, msg_srv in quic_conns.resultados():
        sh = [x for x in (_seguro(parsear_server_hello, c) for t, c in msg_srv if t == 2) if x]
        if not sh:
            continue
        cm = [c for t, c in msg_cli if t == 1]
        try:
            ch = _seguro(parsear_client_hello, cm[0]) if cm else None
            sh = next((x for x in sh if not x["hrr"]), sh[-1])
            obj = f"quic://{srv[0]}:{srv[1]}"
            hs = analizar_tls(obj, ch, sh, [])
        except (struct.error, IndexError, ValueError):
            continue
        for h in hs:
            h.evidencia.update(transporte="quic", quic_version="v2" if version == quic.VERSION_2 else "v1")
        out[(srv, "quic")] = hs
        tipos[(srv, "quic")] = "quic"
    resultado = []
    for (srv, tipo), hs in sorted(out.items()):
        resultado.append((Objetivo(tipo, srv[0], srv[1]), hs))
    return resultado, {"paquetes": info["paquetes"], "tcp": n_tcp, "udp": n_udp, "cortada": info["cortada"]}


def _h(regla, nivel, alg, es, arreglo_es, en, arreglo_en, ev=None):
    return Hallazgo(regla=regla, nivel=nivel, categoria="captura", algoritmo=alg, explicacion_es=es,
                    arreglo_es=arreglo_es, explicacion_en=en, arreglo_en=arreglo_en, evidencia=ev or {})


def hallazgos_de_captura(meta: dict, hay_servidores: bool) -> list[Hallazgo]:
    out = []
    if meta["cortada"]:
        out.append(_h("PQC-CAP-001", "amarillo", "captura incompleta",
                      "La captura está cortada o tiene bloques dañados: solo se revisó lo que se pudo leer.",
                      "Vuelve a capturar el tráfico (por ejemplo con tcpdump -w) y revisa el archivo completo.",
                      "The capture is truncated or has damaged blocks: only what could be read was checked.",
                      "Capture the traffic again (for example with tcpdump -w) and scan the complete file.", dict(meta)))
    if not hay_servidores:
        out.append(_h("PQC-CAP-002", "amarillo", "sin TLS ni SSH",
                      f"No se encontró un saludo TLS o SSH completo en la captura ({meta['paquetes']} paquetes, "
                      f"{meta['tcp']} TCP, {meta['udp']} UDP). Puede estar cifrada de otra forma o empezar a mitad de las conexiones.",
                      "Captura desde el inicio de las conexiones (incluye el saludo) y sin filtrar por contenido.",
                      "No complete TLS or SSH handshake was found in the capture. It may be encrypted differently or start "
                      "mid-connection.", "Capture from the start of the connections (handshake included).", dict(meta)))
    return out


# ------------------------------------------------------------------ CLI
DESCRIPCION = """Inventario de TLS y SSH a partir de una captura de red PROPIA (pcap o pcapng).

PRIVACIDAD: solo lee el archivo; no se conecta a nada y no manda nada a ningún lado. Solo guarda metadatos del
saludo (versión, grupos, SNI, algoritmos); el contenido de las conexiones se descarta. Captura solo tráfico tuyo
o con permiso."""


def registrar(sub) -> None:
    p = sub.add_parser("captura", help="Inventario de TLS/SSH leyendo un archivo pcap/pcapng propio (sin red).",
                       description=DESCRIPCION)
    p.add_argument("archivo", metavar="ARCHIVO.pcap|pcapng")
    p.add_argument("--json", action="store_true", help="imprime el resultado en JSON (mismo formato que `red`)")
    p.add_argument("--cbom", metavar="SALIDA.cdx.json", help="guarda un CBOM CycloneDX (1.7 por defecto) de los servidores vistos")
    agregar_opcion(p)
    p.add_argument("--idioma", choices=("es", "en"), default="es")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args) -> int:
    en = args.idioma == "en"
    ruta = Path(args.archivo)
    if not ruta.is_file():
        raise ValueError(f"no existe el archivo: {args.archivo}")
    try:
        servidores, meta = analizar_captura(ruta.read_bytes())
    except CapturaInvalida as e:
        raise ValueError(f"{args.archivo}: {e}") from None
    extra = hallazgos_de_captura(meta, bool(servidores))
    todos = [h for _, hs in servidores for h in hs] + extra
    res = Resultado(tipo="red", objetivo=f"captura:{ruta.name}", hallazgos=todos)
    if args.cbom:
        from . import cbom_red
        cbom_red.escribir(cbom_red.cbom_red(res, servidores, getattr(args, "version_cbom", None)), args.cbom)
    if args.json:
        d = res.a_dict()
        d["servidores"] = [{"objetivo": f"{o.host}:{o.puerto}", "protocolo": o.tipo, "semaforo": semaforo(hs)}
                           for o, hs in servidores]
        import json
        print(json.dumps(d, ensure_ascii=False, indent=2))
    else:
        print(f"Captura: {ruta.name} ({meta['paquetes']} paquetes, {meta['tcp']} TCP, {meta['udp']} UDP, {len(servidores)} servidor(es))")
        for o, hs in servidores:
            sem = semaforo(hs)
            print(f"\n=== {sem.upper()} ===  {o.tipo.upper()} {o.host}:{o.puerto}")
            for h in hs:
                if h.categoria in ("tls", "ssh"):
                    print(f"  - [{h.nivel}] {h.algoritmo}: {h.explicacion_en if en else h.explicacion_es}")
                    ev = h.evidencia
                    if ev.get("sni"):
                        print(f"    SNI: {ev['sni']}")
                    if ev.get("grupos_ofrecidos"):
                        print(f"    {'Groups offered' if en else 'Grupos ofrecidos'}: {', '.join(ev['grupos_ofrecidos'])}")
        for h in extra:
            print(f"\n[{h.nivel}] {h.explicacion_en if en else h.explicacion_es}")
    return 1 if semaforo(todos) == "rojo" else 0
