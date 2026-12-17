"""Regla para `openssl.cnf`: la configuración de TLS de todo el sistema (R27.1 = R26.5, unida en R34).

Sigue el camino que documenta OpenSSL (`config(5)` y `SSL_CONF_cmd(3)`, ver project docs):
  sección sin nombre: `openssl_conf = <sección>`  ->  `ssl_conf = <sección>`  ->  cada nombre
  (`system_default`, `server`, `client`...) apunta a una sección con `MinProtocol`, `Groups`/`Curves`,
  `CipherString` y `Ciphersuites`.

Reusa las reglas de los servidores (mismo criterio que nginx/Apache):
  PQC-IAC-001 (rojo)     `MinProtocol` = SSLv3/TLSv1/TLSv1.1 (o DTLSv1)
  PQC-IAC-002 (rojo «alto», O-076) `Groups`/`Curves` sin ningún grupo ML-KEM
  PQC-IAC-004 (verde)    `Groups`/`Curves` con un grupo ML-KEM (no cuenta como hallazgo)
  PQC-IAC-005 (rojo)     `CipherString`/`Ciphersuites` con RC4, 3DES, NULL, EXPORT...

`.include` solo se lee si el archivo queda DENTRO de la raíz que se escanea y ninguna parte del camino es un
enlace simbólico (y se abre con O_NOFOLLOW). Nada sale de la computadora; solo se lee texto.
Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import os
import re
from pathlib import Path
from typing import Optional

from ..modelo import Hallazgo
from ..seguro import EscrituraInsegura, leer_sin_enlaces
from . import iac

MAX_PROFUNDIDAD = 5      # `.include` dentro de `.include`
MAX_ARCHIVOS = 20        # archivos leídos por cada openssl.cnf (incluye carpetas)
MAX_BYTES = 512 * 1024

_RE_NOMBRE = re.compile(r"^openssl[A-Za-z0-9_.-]*\.(?:cnf|conf)(?:\.dist)?$", re.I)
_RE_SECCION = re.compile(r"^\s*\[\s*([^\]]*?)\s*\]\s*$")
_RE_ASIGNA = re.compile(r"^\s*([A-Za-z0-9_.,;-]+)\s*=\s*(.*?)\s*$")
_RE_INCLUDE = re.compile(r"^\s*\.include\s*=?\s*(.+?)\s*$", re.I)

_VIEJOS = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0",
           "tlsv1.1": "TLS 1.1", "dtlsv1": "DTLS 1.0"}


def es_openssl_cnf(nombre: str) -> bool:
    return bool(_RE_NOMBRE.match(nombre))


def _raiz_de(ruta: Path, rel: str) -> Optional[Path]:
    n = len([p for p in rel.split("/") if p])
    try:
        return ruta.parents[n - 1] if n >= 1 else None
    except IndexError:
        return None


def _dentro_sin_enlaces(p: Path, raiz: Path) -> bool:
    """True si `p` está dentro de `raiz` y ni `p` ni sus carpetas (bajo la raíz) son enlaces simbólicos."""
    try:
        resto = p.relative_to(raiz)
    except ValueError:
        return False
    if ".." in resto.parts:
        return False
    actual = raiz
    for parte in resto.parts:
        actual = actual / parte
        if os.path.islink(actual):
            return False
    return True


def _leer(p: Path) -> Optional[str]:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        datos = leer_sin_enlaces(p, MAX_BYTES + 1)
    except (OSError, EscrituraInsegura):
        return None
    if len(datos) > MAX_BYTES:
        return None
    if b"\x00" in datos[:8192]:
        return None
    return datos.decode("utf-8", errors="replace")


class _Cfg:
    def __init__(self, raiz: Path):
        self.raiz = raiz
        self.leidos = 0
        # sección -> nombre(minúsculas) -> lista de (valor, archivo_rel, línea, texto crudo)
        self.secciones: dict[str, dict[str, list[tuple[str, str, int, str]]]] = {}
        self.crudas: dict[str, list[str]] = {}

    def cargar(self, ruta: Path, profundidad: int, seccion_actual: str = "") -> str:
        """Lee `ruta`; devuelve la sección en que quedó (por si el archivo incluido cambia de sección)."""
        if profundidad > MAX_PROFUNDIDAD or self.leidos >= MAX_ARCHIVOS:
            return seccion_actual
        texto = _leer(ruta)
        if texto is None:
            return seccion_actual
        self.leidos += 1
        try:
            rel = ruta.relative_to(self.raiz).as_posix()
        except ValueError:
            return seccion_actual
        crudas = texto.splitlines()
        self.crudas[rel] = crudas
        limpias = iac.limpiar_comentarios(texto, "hash")
        sec = seccion_actual
        i = 0
        while i < len(limpias):
            num = i + 1
            linea = limpias[i]
            # continuación con `\` al final de la línea
            while linea.rstrip().endswith("\\") and i + 1 < len(limpias):
                i += 1
                linea = linea.rstrip()[:-1] + " " + limpias[i].strip()
            i += 1
            if not linea.strip():
                continue
            m = _RE_SECCION.match(linea)
            if m:
                sec = m.group(1)
                self.secciones.setdefault(sec, {})
                continue
            m = _RE_INCLUDE.match(linea)
            if m:
                sec = self._incluir(ruta.parent, m.group(1).strip("\"'"), profundidad, sec)
                continue
            if linea.lstrip().startswith("."):
                continue  # `.pragma`
            m = _RE_ASIGNA.match(linea)
            if m:
                nombre = m.group(1).lower()
                valor = m.group(2).strip().strip("\"'")
                self.secciones.setdefault(sec, {}).setdefault(nombre, []).append((valor, rel, num, linea))
        return sec

    def _incluir(self, carpeta: Path, destino: str, profundidad: int, sec: str) -> str:
        if not destino or "$" in destino or "\x00" in destino:
            return sec
        p = Path(destino) if os.path.isabs(destino) else carpeta / destino
        p = Path(os.path.normpath(p))
        if not _dentro_sin_enlaces(p, self.raiz):
            return sec  # fuera de la raíz o con enlaces simbólicos: no se lee
        # R41 (F41-04): `Path.is_dir`/`is_file` lanzan OSError con un nombre de más de 255 bytes; `os.path` no
        if os.path.isdir(p):
            try:
                nombres = sorted(n for n in os.listdir(p) if n.lower().endswith((".cnf", ".conf")))
            except OSError:
                return sec
            for n in nombres[:MAX_ARCHIVOS]:
                q = p / n
                if os.path.isfile(q) and _dentro_sin_enlaces(q, self.raiz):
                    self.cargar(q, profundidad + 1, sec)
            return sec
        if os.path.isfile(p):
            self.cargar(p, profundidad + 1, sec)
        return sec


def _ultimo(sec: dict[str, list], *nombres: str):
    """Último valor asignado entre los nombres dados (en OpenSSL el último gana)."""
    res = None
    for n in nombres:
        for v in sec.get(n, []):
            if res is None or (v[1], v[2]) >= (res[1], res[2]):
                res = v
    return res


def escanear(ruta: Path, rel: str) -> list[Hallazgo]:
    """Revisa un `openssl.cnf` (y los `.include` que estén dentro de la raíz). Devuelve hallazgos."""
    raiz = _raiz_de(ruta, rel)
    if raiz is None or os.path.islink(ruta):
        return []
    cfg = _Cfg(raiz)
    cfg.cargar(ruta, 0)
    if not cfg.secciones:
        return []
    # camino: openssl_conf -> ssl_conf -> secciones
    defecto = cfg.secciones.get("", {})
    v = _ultimo(defecto, "openssl_conf")
    if v is None:
        return []
    init = cfg.secciones.get(v[0], {})
    v = _ultimo(init, "ssl_conf")
    if v is None:
        return []
    lista = cfg.secciones.get(v[0], {})
    destinos = []
    for _nombre, valores in lista.items():
        ult = max(valores, key=lambda x: (x[1], x[2]))
        if ult[0] in cfg.secciones and ult[0] not in destinos:
            destinos.append(ult[0])

    from .reglas import IGNORAR
    salida: list[Hallazgo] = []
    vistos: set[tuple] = set()

    def agrega(val, regla, nivel, alg, familia, prim, textos, extra):
        clave = (regla, val[1], val[2])
        if clave in vistos:
            return
        vistos.add(clave)
        cruda = cfg.crudas[val[1]][val[2] - 1]
        if IGNORAR.search(cruda):
            return
        salida.append(Hallazgo(
            regla=regla, nivel=nivel, categoria="codigo", algoritmo=alg, archivo=val[1], linea=val[2],
            fragmento=cruda.strip()[:200],
            evidencia={"familia": familia, "primitiva": prim, "formato": "openssl.cnf", **extra}, **textos))

    for nom_sec in destinos:
        sec = cfg.secciones[nom_sec]
        # el prefijo antes del primer punto se ignora (`RSA.Certificate`); aquí solo importan estos nombres
        for val in sec.get("minprotocol", []):
            viejo = _VIEJOS.get(val[0].strip().lower())
            if viejo:
                d = "`MinProtocol`"
                agrega(val, "PQC-IAC-001", "rojo", viejo, "TLS", "protocol",
                       iac._textos("PROTO_VIEJO", d=d, v=viejo), {"directiva": "MinProtocol", "protocolos": [viejo],
                                                                   "seccion": nom_sec})
        val = _ultimo(sec, "groups", "curves")
        if val is not None and val[0]:
            if not iac._grupo_pq(val[0]):
                agrega(val, "PQC-IAC-002", _uso.nivel(_uso.SECRETO), "Grupos TLS sin híbrido", "TLS", "protocol",
                       iac._textos("GRUPOS_SIN_PQ", d="`Groups`"), {"directiva": "Groups", "seccion": nom_sec})
        for nombre, etiqueta in (("cipherstring", "CipherString"), ("ciphersuites", "Ciphersuites")):
            for val in sec.get(nombre, []):
                malos = iac._cifrados_debiles(val[0])
                if malos:
                    agrega(val, "PQC-IAC-005", "rojo", "Cifrados débiles", "TLS", "protocol",
                           iac._textos("CIFRADO_DEBIL", d=f"`{etiqueta}`", c=", ".join(malos[:4])),
                           {"directiva": etiqueta, "cifrados": malos, "seccion": nom_sec})
    return salida
