"""Inventario de red de tu propia empresa: `pqc-scan red --lista hosts.txt`.

Lee una lista (una línea por objetivo), revisa uno por uno con pausa, y deja
la lista de objetivos lista para el CBOM de red. Reutiliza tls, ssh, starttls
y dns; aquí no hay código de red nuevo.

Formato de la lista:  host[:puerto] [tls|ssh|smtp|imap|pop3|postgres|mysql|ldap|ldaps|ftp|ftps|rdp|mqtts|amqps|kafka|grpc|dominio]   (# comentarios)
Sin tipo, los puertos 21, 990, 3389, 8883, 5671 y 9093 se revisan como ftp, ftps, rdp, mqtts, amqps y kafka (los demás, como tls; gRPC se pide con el tipo grpc).
También acepta CSV (archivo .csv o con comas): columnas host, puerto, tipo y grupo (las tres últimas opcionales),
con o sin encabezado. Con `--reanudar` guarda el avance en `.pqc/red-lista/` (solo nombres de servidor, nivel y
hallazgos resumidos: nada de llaves ni contenido) para seguir donde se cortó, y al final resume por grupo.
"""
from __future__ import annotations

import csv
from ..seguro import cargar_json_tope
import dataclasses
import hashlib
import io
import json
import os
import time

from ..modelo import NIVELES, Hallazgo, semaforo
from . import dns, ssh, starttls, tls

TIPOS = ("tls", "ssh", "smtp", "imap", "pop3", "dominio", "postgres", "mysql", "ldap", "ldaps", "ftp", "ftps", "rdp",
         "mqtts", "amqps", "kafka", "grpc")
PUERTOS = {"tls": 443, "dominio": 443, "ssh": 22, "ldaps": 636, "ftps": 990,
           "mqtts": 8883, "amqps": 5671, "kafka": 9093, "grpc": 443, **starttls.PUERTOS}
# TLS directo de servicios de mensajería y RPC: se revisa con la misma sonda; solo cambian el puerto, el ALPN y el nombre.
SERVICIOS = {"mqtts": "MQTT", "amqps": "AMQP", "kafka": "Kafka", "grpc": "gRPC"}
ALPN = {"grpc": ("h2",)}
# Puertos que no hablan TLS directo (o que tienen nombre propio): sin tipo escrito se revisan así.
TIPO_POR_PUERTO = {21: "ftp", 990: "ftps", 3389: "rdp", 8883: "mqtts", 5671: "amqps", 9093: "kafka"}


def tipo_por_puerto(puerto: int, defecto: str = "tls") -> str:
    return TIPO_POR_PUERTO.get(puerto, defecto)
PAUSA_DEFECTO = 1.0
TIMEOUT_LISTA = 3.0

AVISO = ("AVISO: el inventario solo debe revisar servidores PROPIOS (o con permiso escrito de su dueño). "
         "Solo se conecta a los que escribiste en la lista, de uno en uno y con pausa; nada se manda a ningún lado.")


@dataclasses.dataclass
class Objetivo:
    tipo: str
    host: str
    puerto: int
    grupo: str = dataclasses.field(default="", compare=False)   # solo para el resumen; no cambia la identidad

    @property
    def etiqueta(self) -> str:
        if self.tipo == "ssh":
            return f"ssh://{self.host}:{self.puerto}"
        if self.tipo == "rdp":
            return f"rdp://{self.host}:{self.puerto}"
        if self.tipo == "ftp":
            return f"ftp+authtls://{self.host}:{self.puerto}"
        if self.tipo in starttls.PROTOCOLOS:
            return f"{self.tipo}+starttls://{self.host}:{self.puerto}"
        if self.tipo in ("ldaps", "ftps") or self.tipo in SERVICIOS:
            return f"{self.tipo}://{self.host}:{self.puerto}"
        if self.tipo == "quic":
            return f"quic://{self.host}:{self.puerto}"
        return f"{self.host}:{self.puerto}"

    @property
    def endpoint(self) -> str:
        esquema = {"ssh": "ssh", "tls": "tls", "dominio": "tls"}.get(self.tipo, self.tipo)
        return f"{esquema}://{self.host}:{self.puerto}"


def _host_puerto(texto: str, defecto: int) -> tuple[str, int]:
    t = texto
    for pref in ("https://", "http://", "ssh://"):
        if t.startswith(pref):
            t = t[len(pref):]
    t = t.split("/")[0]
    if t.startswith("["):
        host, _, resto = t[1:].partition("]")
        return host, int(resto[1:]) if resto.startswith(":") else defecto
    if t.count(":") == 1:
        host, p = t.split(":")
        puerto = int(p)
        if not 1 <= puerto <= 65535:
            raise ValueError("puerto fuera de rango")
        return host, puerto
    return t, defecto


COLUMNAS = ("host", "puerto", "tipo", "grupo")
MAX_GRUPO = 40
DIR_AVANCE = ".pqc/red-lista"


def _es_csv(ruta: str, lineas: list[str]) -> bool:
    if ruta.lower().endswith(".csv"):
        return True
    primera = next((l for l in lineas if l.split("#", 1)[0].strip()), "")
    return "," in primera.split("#", 1)[0]


def _leer_csv(lineas: list[str], errores: list[str]) -> list[Objetivo]:
    filas = []
    for n, l in enumerate(lineas, 1):
        if not l.strip() or l.lstrip().startswith("#"):
            continue
        try:
            fila = next(csv.reader([l]))
        except csv.Error as e:
            errores.append(f"línea {n}: CSV mal formado ({e})")
            continue
        filas.append((n, [c.strip() for c in fila]))
    if not filas:
        return []
    cols = list(COLUMNAS)
    primera = [c.lower() for c in filas[0][1]]
    if "host" in primera or "servidor" in primera:
        cols = ["host" if c == "servidor" else c for c in primera]
        malas = [c for c in cols if c not in COLUMNAS]
        if malas or "host" not in cols:
            errores.append(f"encabezado no válido ({', '.join(filas[0][1])}); usa: {', '.join(COLUMNAS)}")
            return []
        filas = filas[1:]
    out: list[Objetivo] = []
    for n, fila in filas:
        donde = f"línea {n}"
        if len(fila) > len(cols):
            errores.append(f"{donde}: demasiadas columnas ({len(fila)}); usa {', '.join(cols)}")
            continue
        d = dict(zip(cols, fila + [""] * (len(cols) - len(fila))))
        tipo = (d.get("tipo") or "").lower()
        if not tipo:
            tipo = tipo_por_puerto(int(d["puerto"])) if d.get("puerto", "").isdigit() else "tls"
        if tipo not in TIPOS:
            errores.append(f"{donde}: tipo '{tipo}' no válido (usa {', '.join(TIPOS)})")
            continue
        grupo = d.get("grupo", "")
        if len(grupo) > MAX_GRUPO:
            errores.append(f"{donde}: el grupo es demasiado largo (máximo {MAX_GRUPO} caracteres)")
            continue
        try:
            host = d["host"]
            if not host or any(c.isspace() for c in host):
                raise ValueError("falta el host o tiene espacios")
            if d.get("puerto"):
                if not d["puerto"].isdigit() or not 1 <= int(d["puerto"]) <= 65535:
                    raise ValueError(f"puerto no válido ({d['puerto']!r})")
                host, puerto = _host_puerto(host, PUERTOS[tipo])[0], int(d["puerto"])
            else:
                host, puerto = _host_puerto(host, PUERTOS[tipo])
            if not host:
                raise ValueError("falta el host")
        except ValueError as e:
            errores.append(f"{donde}: objetivo no válido ({d.get('host', '')!r}): {e}")
            continue
        o = Objetivo(tipo, host, puerto, grupo)
        if o not in out:
            out.append(o)
    return out


def leer_lista(ruta: str) -> list[Objetivo]:
    """Lee la lista (texto o CSV). Si hay líneas con error, no se revisa nada y se explican todas."""
    with open(ruta, encoding="utf-8-sig") as f:
        lineas = f.read().splitlines()
    out: list[Objetivo] = []
    errores: list[str] = []
    if _es_csv(ruta, lineas):
        out = _leer_csv(lineas, errores)
        lineas = []
    for n, crudo in enumerate(lineas, 1):
        txt = crudo.split("#", 1)[0].strip()
        if not txt:
            continue
        partes = txt.split()
        if len(partes) > 2:
            errores.append(f"línea {n}: demasiados campos ({txt!r}); usa 'host[:puerto] [tipo]'")
            continue
        tipo = partes[1].lower() if len(partes) == 2 else ""
        if not tipo:
            try:
                tipo = tipo_por_puerto(_host_puerto(partes[0], 443)[1])
            except ValueError:
                tipo = "tls"      # el error del puerto se explica abajo
        if tipo not in TIPOS:
            errores.append(f"línea {n}: tipo '{tipo}' no válido (usa {', '.join(TIPOS)})")
            continue
        try:
            host, puerto = _host_puerto(partes[0], PUERTOS[tipo])
            if not host:
                raise ValueError("falta el host")
        except ValueError as e:
            errores.append(f"línea {n}: objetivo no válido ({partes[0]!r}): {e}")
            continue
        o = Objetivo(tipo, host, puerto)
        if o not in out:
            out.append(o)
    if errores:
        raise ValueError(f"{ruta} tiene {len(errores)} línea(s) con error; no se revisó nada:\n  " + "\n  ".join(errores))
    if not out:
        raise ValueError(f"{ruta} no tiene ningún objetivo (solo líneas vacías o comentarios)")
    return out


def pausar(segundos: float) -> None:
    if segundos > 0:
        time.sleep(segundos)


def escanear_objetivo(o: Objetivo, timeout: float, versiones: bool = False, pausa: float = 0.0) -> list[Hallazgo]:
    if o.tipo == "ssh":
        return ssh.escanear(o.host, o.puerto, timeout)
    if o.tipo in starttls.PROTOCOLOS:
        return tls.escanear(o.host, o.puerto, timeout, starttls=o.tipo, versiones=versiones, por_grupo=True, pausa=pausa)
    if o.tipo in SERVICIOS:
        hs = tls.escanear(o.host, o.puerto, timeout, versiones=versiones, alpn=ALPN.get(o.tipo), etiqueta=o.etiqueta, por_grupo=True, pausa=pausa)
        for h in hs:
            h.evidencia["servicio"] = SERVICIOS[o.tipo]
        return hs
    hs = tls.escanear(o.host, o.puerto, timeout, versiones=versiones, por_grupo=True, pausa=pausa)
    if o.tipo == "dominio" and not tls._es_ip(o.host):
        hs += dns.revisar(o.host, None, timeout)
    return hs


# ------------------------------------------------------------------ avance (--reanudar) y resumen por grupo
def archivo_avance(ruta_lista: str, carpeta: str | None = None) -> str:
    clave = hashlib.sha256(os.path.abspath(ruta_lista).encode()).hexdigest()[:16]
    return os.path.join(carpeta or DIR_AVANCE, f"{clave}.json")


def cargar_avance(ruta: str, versiones: bool) -> dict[tuple, list[Hallazgo]]:
    """{(tipo, host, puerto): hallazgos} de lo ya revisado. Un archivo roto o de otra opción se ignora."""
    try:
        d = cargar_json_tope(ruta)
        if d.get("version") != 1 or d.get("versiones") != versiones:
            return {}
        return {(x["tipo"], x["host"], x["puerto"]): [Hallazgo.desde_dict(h) for h in x["hallazgos"]] for x in d["hechos"]}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def guardar_avance(ruta: str, hechos: list[tuple[Objetivo, list[Hallazgo]]], versiones: bool) -> None:
    """Escritura atómica y solo para el dueño. Lleva nombre de servidor, puerto, tipo, grupo y los hallazgos
    resumidos (algoritmo, regla, nivel); nunca llaves, contraseñas ni contenido."""
    os.makedirs(os.path.dirname(ruta) or ".", mode=0o700, exist_ok=True)
    d = {"version": 1, "versiones": versiones,
         "hechos": [{"tipo": o.tipo, "host": o.host, "puerto": o.puerto, "grupo": o.grupo,
                     "hallazgos": [h.a_dict() for h in hs]} for o, hs in hechos]}
    tmp = ruta + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False)
    os.replace(tmp, ruta)


def resumen_grupos(por_objetivo: list[tuple[Objetivo, list[Hallazgo]]]) -> list[dict]:
    """Un renglón por grupo (en el orden en que aparecen): servidores, semáforo y conteo por nivel."""
    grupos: dict[str, list[tuple[Objetivo, list[Hallazgo]]]] = {}
    for o, hs in por_objetivo:
        grupos.setdefault(o.grupo or "(sin grupo)", []).append((o, hs))
    out = []
    for g, xs in grupos.items():
        todos = [h for _o, hs in xs for h in hs]
        cuenta = {n: sum(1 for h in todos if h.nivel == n) for n in NIVELES}
        peores = [o.etiqueta for o, hs in xs if semaforo(hs) == semaforo(todos) and semaforo(todos) != "verde"]
        out.append({"grupo": g, "servidores": len(xs), "semaforo": semaforo(todos), **cuenta, "peores": peores})
    return out


def imprimir_grupos(filas: list[dict], en: bool = False, file=None) -> None:
    import sys
    f = file or sys.stdout
    print("\n== " + ("Summary by group" if en else "Resumen por grupo") + " ==", file=f)
    for r in filas:
        print(f"  {r['semaforo'].upper():9} {r['grupo']}: {r['servidores']} " + ("server(s)" if en else "servidor(es)")
              + f" (rojo {r['rojo']}, amarillo {r['amarillo']}, verde {r['verde']})", file=f)
        if r["peores"]:
            print("            " + ("worst: " if en else "los peores: ") + ", ".join(r["peores"][:5])
                  + (" ..." if len(r["peores"]) > 5 else ""), file=f)
