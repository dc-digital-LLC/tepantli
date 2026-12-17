"""Subcomando `pqc-scan dominio`: revisión rápida "desde afuera".

Una conexión TLS normal más la sonda ML-KEM híbrido (2 conexiones en total,
timeout corto). Sin rastreo, sin puertos extra, sin enviar resultados a
ningún lado: solo se conecta al dominio que tú escribes.
"""
from __future__ import annotations

import argparse
import sys
import time

from ..modelo import Hallazgo, Resultado, semaforo
from . import correo, dns, hist_dominio, permitidos, tls, web
from .cli import parsear_objetivo

MAX_DOMINIOS = 10
TIMEOUT_DEFECTO = 4.0

DESCRIPCION = """Revisión rápida de un dominio, en segundos: ¿ofrece ML-KEM híbrido?,
versión de TLS, llave y firma del certificado y días para vencer.

AVISO: revisa solo dominios tuyos o con permiso de su dueño.
PRIVACIDAD: solo se conecta al dominio que escribes (2 conexiones en total:
una normal y una sonda corta). Sin rastreo, sin otros puertos, sin enviar
resultados a ningún lado."""

AVISO = "Recuerda: revisa solo dominios tuyos o con permiso de su dueño."
AVISO_EN = "Reminder: only check domains you own or have permission to test."

_ICONO = {"verde": "VERDE", "amarillo": "AMARILLO", "rojo": "ROJO"}


def registrar(sub) -> None:
    p = sub.add_parser("dominio", help="Revisión rápida desde afuera de un dominio (solo propios o con permiso).",
                       description=DESCRIPCION, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("dominios", nargs="+", metavar="EJEMPLO.COM", help="dominio a revisar (uno por llamada)")
    p.add_argument("--puerto", type=int, default=443)
    p.add_argument("--json", action="store_true", help="imprime el resultado en JSON (mismo formato que `red`)")
    p.add_argument("--dns", action="store_true",
                   help="revisa también los algoritmos DNSSEC (2 consultas DNS: DNSKEY y DS) al resolvedor del sistema")
    p.add_argument("--resolvedor", metavar="IP", help="resolvedor DNS a usar con --dns (por defecto /etc/resolv.conf)")
    p.add_argument("--correo", action="store_true",
                   help="revisa también el correo del dominio: MX, STARTTLS de cada MX (máx. 3, puerto 25), MTA-STS y TLS-RPT")
    p.add_argument("--web", action="store_true",
                   help="una petición HEAD / por HTTPS: ¿manda HSTS?, ¿anuncia HTTP/3 (Alt-Svc)? Solo cabeceras, sin cuerpo ni cookies")
    p.add_argument("--puerto-smtp", type=int, default=correo.PUERTO_SMTP, help=argparse.SUPPRESS)
    p.add_argument("--historial", nargs="?", const=hist_dominio.DEFECTO, metavar="CARPETA",
                   help=f"guarda el resultado en tu computadora y lo compara con el anterior (por defecto {hist_dominio.DEFECTO})")
    p.add_argument("--idioma", choices=("es", "en"), default="es")
    p.add_argument("--confirmar-objetivos", action="store_true",
                   help="necesario si escribes más de un dominio (confirmas que son tuyos o tienes permiso)")
    p.add_argument("--permitidos", metavar="ARCHIVO",
                   help="lista de TUS dominios y servidores, un host por línea (ejemplo.com, *.ejemplo.com para subdominios, una IP o "
                        "una red CIDR; # comentarios). Si la das, reemplaza a --confirmar-objetivos y RECHAZA, antes de conectar, "
                        "todo dominio que no esté en la lista; con --correo, un MX que no esté en la lista no se revisa. Se compara "
                        "con el nombre tal como lo escribiste, sin resolver DNS. Archivo ausente, ilegible o vacío: error y no se escanea nada")
    p.add_argument("--timeout", type=float, default=TIMEOUT_DEFECTO)
    p.set_defaults(ejecutar=ejecutar)


def _dias(hs: list[Hallazgo]) -> int | None:
    for h in hs:
        if h.categoria == "certificado" and h.evidencia.get("posicion") == "hoja" \
                and "dias_restantes" in h.evidencia:
            return h.evidencia["dias_restantes"]
    return None


def _cert(hs: list[Hallazgo]) -> Hallazgo | None:
    for h in hs:
        if h.categoria == "certificado" and h.evidencia.get("posicion") == "hoja" \
                and h.regla.startswith("PQC-CERT-") and h.regla != "PQC-CERT-HASH-001":
            return h
    return None


def resumen_dueno(host: str, hs: list[Hallazgo], en: bool = False) -> list[str]:
    """3-5 líneas sencillas para el dueño."""
    kex = next((h for h in hs if h.regla.startswith("PQC-TLS-KEX") or h.regla.startswith("PQC-TLS-VER")), None)
    ver = next((h.evidencia.get("version") for h in hs if h.evidencia.get("version")), None)
    cert = _cert(hs)
    dias = _dias(hs)
    l: list[str] = []
    if kex is not None and kex.regla == "PQC-TLS-KEX-001":
        g = kex.algoritmo
        l.append(f"Post-quantum ML-KEM key exchange ({g}): YES." if en else f"ML-KEM postcuántico ({g}): SÍ.")
    elif kex is not None and kex.regla == "PQC-TLS-KEX-003":
        l.append("Hybrid ML-KEM: could not be checked." if en else "ML-KEM híbrido: no se pudo comprobar.")
    else:
        l.append("Hybrid ML-KEM (X25519MLKEM768): NO." if en else "ML-KEM híbrido (X25519MLKEM768): NO.")
    l.append(f"TLS version: {ver or 'unknown'}." if en else f"Versión de TLS: {ver or 'desconocida'}.")
    if cert:
        firma = cert.evidencia.get("algoritmo_firma", "?")
        l.append(f"Certificate key: {cert.algoritmo}; signature: {firma}." if en
                 else f"Llave del certificado: {cert.algoritmo}; firma: {firma}.")
    if dias is not None:
        if dias < 0:
            l.append(f"The certificate expired {-dias} days ago." if en else f"El certificado venció hace {-dias} días.")
        else:
            l.append(f"Days until the certificate expires: {dias}." if en else f"Días para que venza el certificado: {dias}.")
    d = [h for h in hs if h.categoria == "dns"]
    if d:
        if d[0].regla == "PQC-DNS-001":
            l.append("DNSSEC: not enabled." if en else "DNSSEC: no activado.")
        elif d[0].regla == "PQC-DNS-005":
            l.append("DNSSEC: could not be checked." if en else "DNSSEC: no se pudo comprobar.")
        else:
            nombres = ", ".join(sorted({h.algoritmo for h in d if h.regla in ("PQC-DNS-002", "PQC-DNS-003")}))
            l.append(f"DNSSEC algorithms: {nombres}." if en else f"Algoritmos DNSSEC: {nombres}.")
    return l


def que_hacer(hs: list[Hallazgo], sem: str, en: bool = False) -> str:
    if sem == "verde":
        return "Nothing urgent: keep it up to date." if en else "Nada urgente: solo mantenlo actualizado."
    pri = [h for h in hs if h.nivel == sem]
    h = next((x for x in pri if x.categoria == "tls"), pri[0] if pri else None)
    if h is None:
        return "Run the full scan." if en else "Corre el escaneo completo."
    return (h.arreglo_en or h.arreglo_es) if en else h.arreglo_es


def _sin_conexion(hs: list[Hallazgo]) -> Hallazgo | None:
    return next((h for h in hs if h.regla == "PQC-RED-CONN-001"), None)


def ejecutar(args) -> Resultado | int:
    _t0 = time.monotonic()
    en = args.idioma == "en"
    doms = args.dominios
    if len(doms) > MAX_DOMINIOS:
        raise ValueError(f"escribiste {len(doms)} dominios y el máximo es {MAX_DOMINIOS} por llamada.")
    lista_perm = None
    if getattr(args, "permitidos", None):
        try:
            lista_perm = permitidos.cargar(args.permitidos)
            permitidos.verificar(lista_perm, [parsear_objetivo(t, args.puerto)[0] for t in doms])
        except permitidos.PermitidosInvalido as e:
            raise ValueError(str(e)) from None
    if lista_perm is None and len(doms) > 1 and not args.confirmar_objetivos:
        raise ValueError(f"escribiste {len(doms)} dominios. Por defecto se revisa 1 por llamada; si todos son "
                         "tuyos o tienes permiso, repite el comando con --confirmar-objetivos.")
    print(AVISO_EN if en else AVISO, file=sys.stderr)
    todos: list[Hallazgo] = []
    nombres: list[str] = []
    por_dom: list[tuple[str, list[Hallazgo]]] = []
    fallo = False
    estados: dict[str, str | None] = {}
    resumenes_correo: dict[str, dict] = {}
    sin_web: set[str] = set()
    resumenes_web: dict[str, dict] = {}
    for t in doms:
        host, puerto = parsear_objetivo(t, args.puerto)
        hs = tls.escanear(host, puerto, args.timeout)
        nombres.append(f"{host}:{puerto}")
        err = _sin_conexion(hs)
        if err:
            solo_correo = getattr(args, "correo", False) and not tls._es_ip(host)
            fallo = fallo or not solo_correo
            resto = ("The mail check still runs." if solo_correo else "Nothing was checked.") if en else \
                    ("El correo sí se revisa." if solo_correo else "No se revisó nada.")
            msg = (f"Could not connect to {host}:{puerto}: {err.evidencia.get('error')}. {resto}"
                   if en else f"No se pudo conectar a {host}:{puerto}: {err.evidencia.get('error')}. {resto}")
            print(f"Error: {msg}", file=sys.stderr)
            if not solo_correo:
                continue
            hs = []                                  # sin web, pero el correo sí se puede revisar
            sin_web.add(f"{host}:{puerto}")
        if getattr(args, "dns", False) and not tls._es_ip(host):
            hs += dns.revisar(host, getattr(args, "resolvedor", None), args.timeout)
        if getattr(args, "web", False) and f"{host}:{puerto}" not in sin_web:
            hw, rw = web.revisar(host, puerto, args.timeout)
            hs += hw
            resumenes_web[f"{host}:{puerto}"] = rw
        if getattr(args, "correo", False):
            if tls._es_ip(host):
                raise ValueError("--correo necesita un dominio (con registros MX), no una dirección IP.")
            hc, rc = correo.revisar(host, getattr(args, "resolvedor", None), args.timeout,
                                    puerto_smtp=getattr(args, "puerto_smtp", correo.PUERTO_SMTP),
                                    permitido=lista_perm.permite if lista_perm else None)
            hs += hc
            resumenes_correo[f"{host}:{puerto}"] = rc
        estado = None
        if getattr(args, "historial", None):
            estado, alertas = hist_dominio.registrar_y_comparar(
                Resultado(tipo="red", objetivo=f"{host}:{puerto}", hallazgos=hs), f"{host}:{puerto}", args.historial)
            hs += alertas
        estados[f"{host}:{puerto}"] = estado
        por_dom.append((f"{host}:{puerto}", hs))
        todos += hs
    if fallo and not por_dom:
        return 2
    res = Resultado(tipo="red", objetivo=", ".join(nombres), hallazgos=todos, duracion_s=time.monotonic() - _t0)
    if args.json:
        print(res.a_json())
    else:
        for nombre, hs in por_dom:
            sem = semaforo(hs)
            print(f"\n=== {_ICONO[sem]} ===  {nombre}")
            for linea in ([("Web (HTTPS): could not connect." if en else "Web (HTTPS): no se pudo conectar.")]
                          if nombre in sin_web else resumen_dueno(nombre, hs, en)):
                print(f"  - {linea}")
            if nombre in resumenes_web:
                for linea in web.resumen_texto(resumenes_web[nombre], en):
                    print(f"  - {linea}")
            if nombre in resumenes_correo:
                for linea in correo.resumen_texto(resumenes_correo[nombre], hs, en):
                    print(f"  - {linea}")
            print(("  What to do: " if en else "  Qué hacer: ") + que_hacer(hs, sem, en))
            if estados.get(nombre):
                txt = {"primera": ("first check saved", "primera revisión guardada"),
                       "igual": ("same as the previous check", "igual que la revisión anterior"),
                       "mejoro": ("better than the previous check", "mejor que la revisión anterior"),
                       "empeoro": ("WORSE than the previous check", "PEOR que la revisión anterior")}[estados[nombre]]
                print(f"  {'History' if en else 'Historial'}: {txt[0] if en else txt[1]}")
                for a in hs:
                    if a.regla.startswith("PQC-HIST-"):
                        print(f"  ! {a.explicacion_en if en else a.explicacion_es}")
    if fallo:
        return 2
    return 1 if semaforo(todos) == "rojo" else 0
