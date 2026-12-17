"""`pqc-scan red --desde-nmap salida.xml`: objetivos a partir de un escaneo nmap que la empresa YA hizo de su red.

NUNCA corre nmap ni se conecta a nada aquí: solo lee el archivo XML (`nmap -oX`). De cada host activo toma los
puertos TCP abiertos cuyo servicio se reconoce (por el nombre de servicio de nmap o, si no, por el número de puerto)
como TLS, SSH, correo, base de datos, LDAP, FTP, RDP o mensajería con TLS, y los devuelve como `Objetivo` para que
`red` los revise con las mismas protecciones de `--lista` (confirmación, máximo, pausa, timeout).

Lector seguro: se rechaza cualquier DOCTYPE o ENTITY (nada de entidades externas ni de expansión), se limita el
tamaño del archivo y la cantidad de objetivos. Los puertos con servicios en texto plano (http, mqtt, amqp...) o
desconocidos no se revisan; solo se cuentan en las notas.
"""
from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET

from .inventario import Objetivo, PUERTOS, TIPOS, tipo_por_puerto

MAX_BYTES = 50 * 1024 * 1024
MAX_OBJETIVOS = 100000


class NmapInvalido(ValueError):
    pass


# Nombre de servicio de nmap -> tipo de `red`. Con `tunnel="ssl"` se usa SERVICIO_SSL.
SERVICIO = {
    "ssh": "ssh", "smtp": "smtp", "submission": "smtp", "imap": "imap", "pop3": "pop3",
    "postgresql": "postgres", "mysql": "mysql", "ldap": "ldap", "ldapssl": "ldaps", "ldaps": "ldaps",
    "ftp": "ftp", "ftps": "ftps", "ms-wbt-server": "rdp", "rdp": "rdp",
    "https": "tls", "https-alt": "tls", "ssl": "tls", "imaps": "tls", "pop3s": "tls", "smtps": "tls",
    "secure-mqtt": "mqtts", "amqps": "amqps", "kafka-ssl": "kafka",
}
SERVICIO_SSL = {"ldap": "ldaps", "ftp": "ftps", "mqtt": "mqtts", "amqp": "amqps", "kafka": "kafka", "grpc": "grpc"}
# Por número de puerto, cuando nmap no reconoció el servicio (tcpwrapped, unknown...).
PUERTO = {22: "ssh", 25: "smtp", 587: "smtp", 465: "tls", 143: "imap", 993: "tls", 110: "pop3", 995: "tls",
          443: "tls", 8443: "tls", 9443: "tls", 5432: "postgres", 3306: "mysql", 389: "ldap", 636: "ldaps",
          21: "ftp", 990: "ftps", 3389: "rdp", 8883: "mqtts", 5671: "amqps", 9093: "kafka"}
GENERICOS = {"", "unknown", "tcpwrapped"}
_PELIGRO = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.I)


def _tipo(nombre: str, tunel: str, puerto: int) -> str | None:
    n = nombre.lower()
    if n in GENERICOS:
        return PUERTO.get(puerto)
    if tunel.lower() == "ssl":                 # TLS desde el primer byte (smtps, imaps, ldaps...): se revisa como TLS directo
        if n in SERVICIO_SSL:
            return SERVICIO_SSL[n]
        t = SERVICIO.get(n)
        return t if t in ("tls", "ldaps", "ftps", "mqtts", "amqps", "kafka") else "tls"
    return SERVICIO.get(n)


def _cargar(ruta: str) -> ET.Element:
    try:
        tam = os.path.getsize(ruta)
    except OSError as e:
        raise NmapInvalido(f"no pude abrir {ruta}: {e.strerror or e}") from None
    if tam > MAX_BYTES:
        raise NmapInvalido(f"{ruta} pesa {tam // (1024 * 1024)} MB y el máximo es {MAX_BYTES // (1024 * 1024)} MB; "
                           "pártelo o escanea menos hosts")
    with open(ruta, "rb") as f:
        crudo = f.read(MAX_BYTES + 1)
    texto = crudo.decode("utf-8", errors="replace")
    if _PELIGRO.search(texto):
        raise NmapInvalido("el XML trae DOCTYPE/ENTITY; por seguridad no se lee")
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError as e:
        raise NmapInvalido(f"{ruta} no es un XML válido: {e}") from None
    if raiz.tag != "nmaprun":
        raise NmapInvalido(f"{ruta} no parece una salida de nmap en XML (`nmap -oX`): la raíz es <{raiz.tag[:40]}>")
    return raiz


def _nombre_host(h: ET.Element) -> str | None:
    por_tipo: dict[str, str] = {}
    for hn in h.iter("hostname"):
        if hn.get("name"):
            por_tipo.setdefault(hn.get("type", "PTR"), hn.get("name"))
    for a in h.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6") and a.get("addr"):
            ip = a.get("addr")
            break
    else:
        ip = None
    # El nombre que tú escribiste en nmap (user) sirve para el SNI; si no, el PTR; si no, la IP.
    return por_tipo.get("user") or por_tipo.get("PTR") or ip


def leer(ruta: str) -> tuple[list[Objetivo], dict]:
    """(objetivos, notas). `notas` = {hosts, abiertos, sin_reconocer, omitidos_tope}. Lanza NmapInvalido."""
    raiz = _cargar(ruta)
    out: list[Objetivo] = []
    vistos: set[tuple] = set()
    notas = {"hosts": 0, "abiertos": 0, "sin_reconocer": 0, "omitidos_tope": 0}
    for h in raiz.iter("host"):
        st = h.find("status")
        if st is not None and st.get("state") not in (None, "up"):
            continue
        host = _nombre_host(h)
        if not host or any(c.isspace() for c in host):
            continue
        notas["hosts"] += 1
        for p in h.iterfind("ports/port"):
            est = p.find("state")
            if p.get("protocol") != "tcp" or est is None or est.get("state") != "open":
                continue
            try:
                puerto = int(p.get("portid", ""))
            except ValueError:
                continue
            if not 1 <= puerto <= 65535:
                continue
            notas["abiertos"] += 1
            sv = p.find("service")
            tipo = _tipo(sv.get("name", "") if sv is not None else "", sv.get("tunnel", "") if sv is not None else "", puerto)
            if tipo is None or tipo not in TIPOS:
                notas["sin_reconocer"] += 1
                continue
            clave = (tipo, host, puerto)
            if clave in vistos:
                continue
            if len(out) >= MAX_OBJETIVOS:
                notas["omitidos_tope"] += 1
                continue
            vistos.add(clave)
            out.append(Objetivo(tipo, host, puerto))
    return out, notas
