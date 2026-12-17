"""Arranque pasivo antes de TLS: STARTTLS (SMTP, IMAP, POP3, LDAP), bases de datos, FTP y RDP.

Solo se manda lo mínimo para llegar al TLS: EHLO/CAPABILITY/CAPA y STARTTLS
(STLS en POP3), el SSLRequest de PostgreSQL/MySQL, `AUTH TLS` en FTP (RFC 4217)
o la petición de conexión X.224 con RDP_NEG_REQ en RDP (MS-RDPBCGR 2.2.1.1).
Nunca autenticación, usuario, contraseña ni datos. Después de esto el socket
queda listo para el saludo TLS (el normal o la sonda X25519MLKEM768).
"""
from __future__ import annotations

import socket
import struct

PROTOCOLOS = ("smtp", "imap", "pop3", "postgres", "mysql", "ldap", "ftp", "rdp")
PUERTOS = {"smtp": 25, "imap": 143, "pop3": 110, "postgres": 5432, "mysql": 3306, "ldap": 389,
           "ftp": 21, "rdp": 3389}
OID_STARTTLS = "1.3.6.1.4.1.1466.20037"   # LDAP StartTLS (RFC 4511 / RFC 4513)
CLIENT_SSL = 0x0800                        # bandera de capacidades de MySQL/MariaDB
# RDP (MS-RDPBCGR 2.2.1.1 y 2.2.1.2): TPKT (versión 3) + X.224 Connection Request (LI 0x0E, CR 0xE0,
# DST-REF 0, SRC-REF 0, clase 0) + RDP_NEG_REQ (tipo 0x01, flags 0, largo 8, requestedProtocols en
# little endian). Se piden PROTOCOL_SSL (0x1) y PROTOCOL_HYBRID (0x2, CredSSP); sin cookie ni usuario.
PROTOCOL_RDP, PROTOCOL_SSL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX = 0x0, 0x1, 0x2, 0x8
RDP_CONNECTION_REQUEST = (b"\x03\x00\x00\x13"                       # TPKT: versión 3, largo 19
                          + b"\x0e\xe0\x00\x00\x00\x00\x00"           # X.224 CR
                          + b"\x01\x00\x08\x00"                       # RDP_NEG_REQ, flags 0, largo 8
                          + struct.pack("<I", PROTOCOL_SSL | PROTOCOL_HYBRID))
RDP_PROTOCOLOS = {PROTOCOL_SSL: "TLS", PROTOCOL_HYBRID: "CredSSP (NLA) sobre TLS",
                  PROTOCOL_HYBRID_EX: "CredSSP extendido sobre TLS"}
# failureCode de RDP_NEG_FAILURE (MS-RDPBCGR 2.2.1.2.2)
RDP_FALLAS = {1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
              4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER", 6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
              7: "ENTRA_AUTH_REQUIRED_BY_SERVER"}   # 7: POR CONFIRMAR (the pending-items list §24, R2b): solo el nombre del mensaje
RDP_SIN_TLS = {2, 3}      # el servidor solo puede usar "Standard RDP Security" (sin TLS)
# FTP: 234 = acepta AUTH TLS (RFC 4217 4.2). 500/502/504/534 vienen de RFC 2228 (AUTH): 500 no reconoce el
# comando, 502 no tiene las extensiones, 504 no entiende el mecanismo, 534 lo niega por política.
FTP_SIN_TLS = {500, 502, 504, 534}
MAX_LINEA = 8192
MAX_LINEAS = 100


class ErrorStartTLS(OSError):
    """El servidor no ofrece o no acepta STARTTLS."""


class SinTLS(ErrorStartTLS):
    """El servidor contestó claramente que NO habla TLS (la conexión sería en texto plano)."""


class RDPSoloEstandar(SinTLS):
    """El servidor RDP solo acepta "Standard RDP Security" (cifrado propio de RDP, sin TLS)."""


class NoOfreceStartTLS(ErrorStartTLS):
    """Un servidor de correo que contestó bien pero no ofrece (o rechazó) STARTTLS: hablaría en texto plano."""


def _linea(s: socket.socket, buf: bytearray) -> str:
    while b"\n" not in buf:
        if len(buf) > MAX_LINEA:
            raise ErrorStartTLS("respuesta demasiado larga")
        parte = s.recv(1024)
        if not parte:
            raise ErrorStartTLS("el servidor cerró la conexión durante STARTTLS")
        buf += parte
    i = buf.index(b"\n")
    out = bytes(buf[:i + 1])
    del buf[:i + 1]
    return out.decode("latin-1").rstrip("\r\n")


def _smtp_respuesta(s, buf) -> tuple[int, list[str]]:
    lineas = []
    for _ in range(MAX_LINEAS):
        l = _linea(s, buf)
        lineas.append(l)
        if len(l) < 3 or not l[:3].isdigit():
            raise ErrorStartTLS(f"respuesta SMTP inesperada: {l[:60]!r}")
        if len(l) == 3 or l[3] != "-":
            return int(l[:3]), lineas
    raise ErrorStartTLS("respuesta SMTP demasiado larga")


def _ftp_respuesta(s, buf) -> int:
    """Lee una respuesta FTP (RFC 959): una línea `NNN texto` o varias que empiezan con `NNN-` y
    terminan con una línea `NNN texto` del mismo código. Devuelve el código."""
    l = _linea(s, buf)
    if len(l) < 3 or not l[:3].isdigit():
        raise ErrorStartTLS(f"respuesta FTP inesperada: {l[:60]!r}")
    cod = l[:3]
    if l[3:4] == "-":
        for _ in range(MAX_LINEAS):
            l = _linea(s, buf)
            if l.startswith(cod) and l[3:4] in ("", " "):
                break
        else:
            raise ErrorStartTLS("respuesta FTP demasiado larga")
    return int(cod)


def _rdp(s: socket.socket, buf: bytearray) -> int:
    """Manda la petición X.224 y lee la confirmación. Devuelve el protocolo elegido (TLS o CredSSP)."""
    s.sendall(RDP_CONNECTION_REQUEST)
    cab = _bytes(s, buf, 4)
    if cab[0] != 3:
        raise ErrorStartTLS("la respuesta no es RDP (falta la cabecera TPKT)")
    largo = int.from_bytes(cab[2:4], "big")
    if not 11 <= largo <= 1024:
        raise ErrorStartTLS("respuesta RDP con tamaño raro")
    tpdu = _bytes(s, buf, largo - 4)
    if tpdu[1] & 0xF0 != 0xD0:
        raise ErrorStartTLS("el servidor RDP no confirmó la conexión X.224")
    neg = tpdu[7:]
    if len(neg) < 8:
        # Sin RDP_NEG_RSP: servidor viejo que solo conoce la seguridad estándar de RDP.
        raise RDPSoloEstandar("el servidor RDP no negocia TLS: solo usa \"Standard RDP Security\"")
    tipo, valor = neg[0], int.from_bytes(neg[4:8], "little")
    if tipo == 0x02:                                    # RDP_NEG_RSP
        if valor == PROTOCOL_RDP:
            raise RDPSoloEstandar("el servidor RDP eligió \"Standard RDP Security\" (sin TLS)")
        if valor not in RDP_PROTOCOLOS:
            raise ErrorStartTLS(f"el servidor RDP eligió un protocolo que no se pidió (0x{valor:x})")
        return valor
    if tipo == 0x03:                                    # RDP_NEG_FAILURE
        nombre = RDP_FALLAS.get(valor, f"código {valor}")
        if valor in RDP_SIN_TLS:
            raise RDPSoloEstandar(f"el servidor RDP rechazó TLS ({nombre}): solo usa \"Standard RDP Security\"")
        raise ErrorStartTLS(f"el servidor RDP rechazó la negociación ({nombre})")
    raise ErrorStartTLS(f"respuesta de negociación RDP desconocida (tipo {tipo})")


def _bytes(s: socket.socket, buf: bytearray, n: int) -> bytes:
    while len(buf) < n:
        parte = s.recv(4096)
        if not parte:
            raise ErrorStartTLS("el servidor cerró la conexión durante el arranque")
        buf += parte
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _ldap_respuesta(s: socket.socket, buf: bytearray) -> int:
    """Lee un LDAPMessage con un ExtendedResponse y devuelve su resultCode."""
    if _bytes(s, buf, 1) != b"\x30":
        raise ErrorStartTLS("respuesta LDAP inesperada")
    b = _bytes(s, buf, 1)[0]
    largo = b if b < 0x80 else int.from_bytes(_bytes(s, buf, b & 0x7F), "big")
    if not 5 <= largo <= 4096:
        raise ErrorStartTLS("respuesta LDAP con tamaño raro")
    m = _bytes(s, buf, largo)
    if m[:3] != b"\x02\x01\x01" or m[3:4] not in (b"\x78", b"\x61", b"\x65"):
        raise ErrorStartTLS("la respuesta LDAP no es un ExtendedResponse")
    # [APPLICATION 24] len, ENUMERATED(0x0a) 1 byte
    i = 5 if m[4] < 0x80 else 5 + (m[4] & 0x7F)
    if m[i:i + 2] != b"\x0a\x01" or len(m) < i + 3:
        raise ErrorStartTLS("ExtendedResponse LDAP sin resultCode")
    return m[i + 2]


def negociar(s: socket.socket, protocolo: str) -> None:
    """Deja `s` listo para empezar el saludo TLS. Lanza ErrorStartTLS si no."""
    buf = bytearray()
    if protocolo == "smtp":
        cod, _ = _smtp_respuesta(s, buf)
        if cod != 220:
            raise ErrorStartTLS(f"saludo SMTP inesperado ({cod})")
        s.sendall(b"EHLO pqc-scan.invalid\r\n")
        cod, lineas = _smtp_respuesta(s, buf)
        if cod != 250 or not any(l[4:].strip().upper() == "STARTTLS" for l in lineas):
            raise NoOfreceStartTLS("el servidor SMTP no ofrece STARTTLS")
        s.sendall(b"STARTTLS\r\n")
        cod, _ = _smtp_respuesta(s, buf)
        if cod != 220:
            raise NoOfreceStartTLS(f"el servidor SMTP rechazó STARTTLS ({cod})")
    elif protocolo == "imap":
        saludo = _linea(s, buf)
        if not saludo.startswith("* OK") and not saludo.startswith("* PREAUTH"):
            raise ErrorStartTLS(f"saludo IMAP inesperado: {saludo[:60]!r}")
        s.sendall(b"a1 CAPABILITY\r\n")
        caps: list[str] = []
        for _ in range(MAX_LINEAS):
            l = _linea(s, buf)
            if l.startswith("a1 "):
                if not l.startswith("a1 OK"):
                    raise ErrorStartTLS("CAPABILITY rechazado")
                break
            if l.upper().startswith("* CAPABILITY"):
                caps += l.upper().split()[2:]
        else:
            raise ErrorStartTLS("respuesta IMAP demasiado larga")
        if "STARTTLS" not in caps:
            raise ErrorStartTLS("el servidor IMAP no ofrece STARTTLS")
        s.sendall(b"a2 STARTTLS\r\n")
        for _ in range(MAX_LINEAS):
            l = _linea(s, buf)
            if l.startswith("a2 "):
                if not l.startswith("a2 OK"):
                    raise ErrorStartTLS("el servidor IMAP rechazó STARTTLS")
                break
        else:
            raise ErrorStartTLS("respuesta IMAP demasiado larga")
    elif protocolo == "pop3":
        if not _linea(s, buf).startswith("+OK"):
            raise ErrorStartTLS("saludo POP3 inesperado")
        s.sendall(b"CAPA\r\n")
        if not _linea(s, buf).startswith("+OK"):
            raise ErrorStartTLS("el servidor POP3 no soporta CAPA")
        caps = []
        for _ in range(MAX_LINEAS):
            l = _linea(s, buf)
            if l == ".":
                break
            caps.append(l.upper())
        else:
            raise ErrorStartTLS("respuesta POP3 demasiado larga")
        if "STLS" not in caps:
            raise ErrorStartTLS("el servidor POP3 no ofrece STLS")
        s.sendall(b"STLS\r\n")
        if not _linea(s, buf).startswith("+OK"):
            raise ErrorStartTLS("el servidor POP3 rechazó STLS")
    elif protocolo == "postgres":
        # SSLRequest: longitud 8 + código 80877103. Contesta 1 byte: 'S' (sí) o 'N' (no).
        s.sendall(struct.pack(">II", 8, 80877103))
        r = _bytes(s, buf, 1)
        if r == b"N":
            raise SinTLS("el servidor PostgreSQL contestó 'N': no acepta TLS")
        if r != b"S":
            raise ErrorStartTLS(f"respuesta PostgreSQL inesperada al SSLRequest: {r!r}")
    elif protocolo == "mysql":
        # El servidor habla primero (handshake v10). Si anuncia CLIENT_SSL mandamos un SSLRequest.
        cab = _bytes(s, buf, 4)
        largo = int.from_bytes(cab[:3], "little")
        if not 10 <= largo <= 4096:
            raise ErrorStartTLS("saludo MySQL con tamaño raro")
        cuerpo = _bytes(s, buf, largo)
        if cuerpo[0] == 0xFF:
            raise ErrorStartTLS("MySQL contestó con un error al conectar")
        if cuerpo[0] != 10:
            raise ErrorStartTLS(f"versión de protocolo MySQL no soportada ({cuerpo[0]})")
        fin = cuerpo.index(b"\x00", 1)               # versión del servidor, terminada en NUL
        p = fin + 1 + 4 + 8 + 1                        # thread id, auth-data-1, relleno
        if len(cuerpo) < p + 2:
            raise ErrorStartTLS("saludo MySQL cortado")
        caps = int.from_bytes(cuerpo[p:p + 2], "little")
        if not caps & CLIENT_SSL:
            raise SinTLS("el servidor MySQL no anuncia CLIENT_SSL: no acepta TLS")
        pet = struct.pack("<IIB", CLIENT_SSL | 0x0200 | 0x8000 | 0x80000, 1 << 24, 0x21) + b"\x00" * 23
        s.sendall(len(pet).to_bytes(3, "little") + b"\x01" + pet)   # SSLRequest, secuencia 1
    elif protocolo == "ldap":
        oid = OID_STARTTLS.encode()
        interno = b"\x80" + bytes([len(oid)]) + oid               # [0] requestName
        pet = b"\x02\x01\x01" + b"\x77" + bytes([len(interno)]) + interno   # messageID 1, ExtendedRequest
        s.sendall(b"\x30" + bytes([len(pet)]) + pet)
        r = _ldap_respuesta(s, buf)
        if r != 0:
            raise SinTLS(f"el servidor LDAP rechazó StartTLS (resultCode {r})")
    elif protocolo == "ftp":
        cod = _ftp_respuesta(s, buf)
        if cod != 220:
            raise ErrorStartTLS(f"saludo FTP inesperado ({cod})")
        s.sendall(b"AUTH TLS\r\n")
        cod = _ftp_respuesta(s, buf)
        if cod in FTP_SIN_TLS:
            raise SinTLS(f"el servidor FTP no acepta AUTH TLS (respuesta {cod})")
        if cod != 234:
            raise ErrorStartTLS(f"respuesta FTP inesperada a AUTH TLS ({cod})")
    elif protocolo == "rdp":
        _rdp(s, buf)
    else:
        raise ValueError(f"protocolo STARTTLS no soportado: {protocolo}")
    if buf:
        raise ErrorStartTLS("datos inesperados después de STARTTLS")
