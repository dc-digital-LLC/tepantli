"""`pqc-scan dominio X --web`: una petición `HEAD /` por HTTPS para ver dos cabeceras.

- `Strict-Transport-Security` (HSTS, RFC 6797): falta = amarillo; `max-age` bajo = amarillo.
- `Alt-Svc` (RFC 7838): si anuncia `h3`, el sitio ofrece HTTP/3 (QUIC). Informativo: no se prueba QUIC aquí.

Reglas de seguridad: una sola petición `HEAD` (no hay cuerpo que leer); no se manda ninguna cookie ni
credencial; se sigue como máximo UNA redirección y solo si va al mismo dominio y puerto por HTTPS; solo se
leen las cabeceras (máximo 16 KB) y no se guarda nada más que `max-age` y los nombres de protocolo de Alt-Svc.
Solo dominios propios o con permiso. `socket` + `ssl` de la biblioteca estándar, sin librerías externas.
"""
from __future__ import annotations

import socket
import ssl
from urllib.parse import urlsplit

from ..modelo import Hallazgo
from . import tls

MAX_CABECERAS = 16384
MAX_AGE_MINIMO = 15552000          # 180 días: decisión propia; RFC 6797 no fija mínimo (POR-CONFIRMAR §22)
MAX_REDIRECCIONES = 1


def _h(regla, nivel, alg, es, arreglo_es, en, arreglo_en, objetivo, ev=None):
    return Hallazgo(regla=regla, nivel=nivel, categoria="web", algoritmo=alg, explicacion_es=es, arreglo_es=arreglo_es,
                    explicacion_en=en, arreglo_en=arreglo_en, objetivo=objetivo, evidencia=ev or {})


def head(host: str, puerto: int, timeout: float, ruta: str = "/") -> dict:
    """Una petición HEAD. Devuelve {'estado': int, 'cabeceras': {nombre_minuscula: [valores]}}. Lanza OSError/ValueError."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    h = host if puerto == 443 else f"{host}:{puerto}"
    if ":" in host:
        h = f"[{host}]" + ("" if puerto == 443 else f":{puerto}")
    peticion = (f"HEAD {ruta} HTTP/1.1\r\nHost: {h}\r\nUser-Agent: pqc-scan\r\nAccept: */*\r\n"
                "Connection: close\r\n\r\n").encode("ascii")           # sin Cookie, sin Authorization
    with socket.create_connection((host, puerto), timeout=timeout) as raw:
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw, server_hostname=host if not tls._es_ip(host) else None) as s:
            s.sendall(peticion)
            buf = b""
            while b"\r\n\r\n" not in buf:
                if len(buf) > MAX_CABECERAS:
                    raise ValueError("cabeceras demasiado largas")
                parte = s.recv(4096)
                if not parte:
                    break
                buf += parte
    cab = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    partes = cab[0].split(" ", 2)
    if len(partes) < 2 or not partes[0].startswith("HTTP/") or not partes[1].isdigit():
        raise ValueError("la respuesta no es HTTP")
    cabeceras: dict[str, list[str]] = {}
    for l in cab[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            cabeceras.setdefault(k.strip().lower(), []).append(v.strip())
    return {"estado": int(partes[1]), "cabeceras": cabeceras}


def max_age(valor: str) -> int | None:
    """`max-age` de un valor de HSTS (`max-age=31536000; includeSubDomains`), o None si no es válido."""
    for d in valor.split(";"):
        k, _, v = d.strip().partition("=")
        if k.strip().lower() == "max-age":
            v = v.strip().strip('"')
            return int(v) if v.isdigit() else None
    return None


def protocolos_alt_svc(valor: str) -> list[str]:
    """Identificadores de protocolo de un Alt-Svc (`h3=":443"; ma=86400, h2=...`). `clear` da lista vacía."""
    if valor.strip().lower() == "clear":
        return []
    out = []
    for alt in valor.split(","):
        k, _, _ = alt.strip().partition("=")
        if k.strip():
            out.append(k.strip().lower())
    return out


def destino_redireccion(location: str, host: str, puerto: int) -> tuple[str | None, str]:
    """(ruta si es seguro seguirla o None, motivo/destino legible). Solo mismo host, mismo puerto y HTTPS."""
    u = urlsplit(location)
    if u.scheme and u.scheme.lower() != "https":
        return None, location[:200]
    if u.netloc or u.scheme:
        try:
            mismo = (u.hostname or "").lower() == host.lower() and (u.port or 443) == puerto
        except ValueError:
            mismo = False
        if not mismo:
            return None, location[:200]
    ruta = u.path or "/"
    if not ruta.startswith("/"):
        return None, location[:200]
    return ruta + (f"?{u.query}" if u.query else ""), location[:200]


def revisar(host: str, puerto: int = 443, timeout: float = 4.0) -> tuple[list[Hallazgo], dict]:
    objetivo = f"https://{host}:{puerto}/"
    resumen: dict = {"estado": None, "hsts": None, "h3": False, "redireccion": None}
    out: list[Hallazgo] = []
    try:
        r = head(host, puerto, timeout)
        for _ in range(MAX_REDIRECCIONES):
            loc = (r["cabeceras"].get("location") or [None])[0]
            if r["estado"] not in (301, 302, 303, 307, 308) or not loc:
                break
            ruta, destino = destino_redireccion(loc, host, puerto)
            if ruta is None:
                resumen["redireccion"] = destino
                out.append(_h("PQC-WEB-006", "amarillo", "redirección no seguida",
                              f"{objetivo} redirige a {destino}, que es otro dominio, puerto o no es HTTPS: no se siguió "
                              "(solo se revisa el dominio que escribiste). Las cabeceras de abajo son las de la primera respuesta.",
                              "Si quieres revisar ese destino, córrelo también con `pqc-scan dominio ... --web` (si es tuyo).",
                              f"{objetivo} redirects to {destino}, which is another domain, port or not HTTPS: it was not followed "
                              "(only the domain you typed is checked). The headers below are from the first response.",
                              "To check that target, run `pqc-scan dominio ... --web` on it too (if it is yours).",
                              objetivo, {"destino": destino}))
                break
            r = head(host, puerto, timeout, ruta)
    except (OSError, ValueError, ssl.SSLError) as e:
        return [_h("PQC-WEB-007", "amarillo", "web no comprobada",
                   f"No se pudo hacer la petición HEAD a {objetivo}: {e}.",
                   "Revisa que el sitio responda por HTTPS y vuelve a correrlo.",
                   f"Could not send the HEAD request to {objetivo}: {e}.",
                   "Check that the site answers over HTTPS and run it again.", objetivo, {"error": str(e)})], resumen
    resumen["estado"] = r["estado"]
    hsts = (r["cabeceras"].get("strict-transport-security") or [None])[0]       # solo cuenta la primera (RFC 6797)
    if hsts is None:
        out.append(_h("PQC-WEB-001", "amarillo", "sin HSTS",
                      f"{objetivo} no manda la cabecera Strict-Transport-Security (HSTS): un atacante en el camino puede "
                      "forzar la versión sin cifrar la primera vez.",
                      "Agrega `Strict-Transport-Security: max-age=31536000; includeSubDomains` en tu servidor web o CDN.",
                      f"{objetivo} does not send the Strict-Transport-Security (HSTS) header: an attacker on the path can force "
                      "the unencrypted version on the first visit.",
                      "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on your web server or CDN.",
                      objetivo, {"estado_http": r["estado"]}))
    else:
        edad = max_age(hsts)
        resumen["hsts"] = edad if edad is not None else -1
        if edad is None or edad < MAX_AGE_MINIMO:
            motivo = "no trae un max-age válido" if edad is None else f"max-age={edad} segundos es bajo (menos de 180 días)"
            motivo_en = "has no valid max-age" if edad is None else f"max-age={edad} seconds is low (under 180 days)"
            out.append(_h("PQC-WEB-002", "amarillo", "HSTS con max-age bajo",
                          f"{objetivo}: la cabecera HSTS {motivo}.",
                          "Sube `max-age` a 31536000 (1 año) cuando ya estés seguro de que todo el sitio funciona por HTTPS.",
                          f"{objetivo}: the HSTS header {motivo_en}.",
                          "Raise `max-age` to 31536000 (1 year) once you are sure the whole site works over HTTPS.",
                          objetivo, {"hsts_max_age": edad}))
        else:
            out.append(_h("PQC-WEB-003", "verde", "HSTS",
                          f"{objetivo} manda HSTS con max-age={edad} segundos.", "Nada que hacer.",
                          f"{objetivo} sends HSTS with max-age={edad} seconds.", "Nothing to do.",
                          objetivo, {"hsts_max_age": edad}))
    protos = []
    for v in r["cabeceras"].get("alt-svc", []):
        protos += protocolos_alt_svc(v)
    resumen["h3"] = any(p == "h3" or p.startswith("h3-") for p in protos)
    if resumen["h3"]:
        out.append(_h("PQC-WEB-004", "verde", "HTTP/3 anunciado",
                      f"{objetivo} anuncia HTTP/3 (Alt-Svc: {', '.join(sorted(set(protos)))}). Es solo informativo: aquí no se prueba QUIC; "
                      "HTTP/3 usa TLS 1.3, así que puede usar ML-KEM, y `pqc-scan captura` lo puede comprobar en una captura de red propia.",
                      "Nada que hacer.",
                      f"{objetivo} advertises HTTP/3 (Alt-Svc: {', '.join(sorted(set(protos)))}). Informational only: QUIC is not probed here; "
                      "HTTP/3 uses TLS 1.3, so it can use ML-KEM, and `pqc-scan captura` can check it in your own packet capture.",
                      "Nothing to do.", objetivo, {"alt_svc": sorted(set(protos))}))
    return out, resumen


def resumen_texto(r: dict, en: bool = False) -> list[str]:
    if r["estado"] is None:
        return ["HTTPS headers: could not be checked." if en else "Cabeceras HTTPS: no se pudieron comprobar."]
    if r["hsts"] is None:
        h = "no" if en else "no"
    elif r["hsts"] < 0:
        h = "yes, without a valid max-age" if en else "sí, sin max-age válido"
    else:
        h = f"yes (max-age {r['hsts']})" if en else f"sí (max-age {r['hsts']})"
    h3 = ("advertised" if r["h3"] else "not advertised") if en else ("anunciado" if r["h3"] else "no anunciado")
    return [f"HSTS: {h}; HTTP/3 (Alt-Svc): {h3}."]
