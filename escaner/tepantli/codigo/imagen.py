"""Escaneo de una imagen de contenedor ya construida (`pqc-scan imagen ARCHIVO.tar`).

Escrito desde cero para Tepantli (R26.1). Solo biblioteca estándar (`tarfile`, `json`): sin Docker, sin red y sin
ejecutar nada de la imagen.

Lee la salida de `docker save` (`manifest.json` con la lista `Layers`) o el diseño OCI en tar (`index.json` y `blobs/`),
aplica las capas en orden (la primera es la base) y respeta los whiteouts de la especificación OCI
(image-spec, layer.md; ver project docs):
- `.wh.<nombre>` borra `<nombre>` (y lo que tenga dentro) de las capas de abajo;
- `.wh..wh..opq` en una carpeta esconde todo lo que esa carpeta traía de las capas de abajo;
- un whiteout solo afecta a capas de abajo, nunca a archivos de su propia capa (por eso se aplican antes de los
  archivos nuevos de la capa, sin importar el orden dentro del tar).

Seguridad: nada se extrae a disco fuera de una carpeta temporal propia (permisos 0700) y solo se escriben ahí los
archivos que el escáner sí lee (configuraciones, llaves, manifiestos...). Se rechazan, con aviso, las rutas absolutas,
las que llevan `..`, los enlaces simbólicos y duros (no se siguen), los dispositivos y FIFOs. Hay tope por archivo
(`--max-kb`), tope total de bytes leídos y tope de número de entradas; al pasarlos sale un aviso, nunca un error mudo.
Los hallazgos llevan la ruta dentro de la imagen (`imagen.tar:/etc/nginx/nginx.conf`) y nunca el contenido de una llave.
"""
from __future__ import annotations

import bz2
import gzip
import json
import lzma
import os
import posixpath
import re
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Iterable, Optional

from ..modelo import Hallazgo
from ..seguro import abrir_sin_enlaces
from . import escaner as E
from . import openpgp

TOPE_TOTAL = 512 * 1024 * 1024     # bytes de archivos que se leen en total (en memoria)
TOPE_ARCHIVOS = 200_000            # entradas de las capas, sumadas
TOPE_CAPA = 1024 * 1024 * 1024     # bytes que una capa puede inflarse al descomprimir (bomba de descompresión)
TOPE_DESCOMP = 4 * 1024 * 1024 * 1024   # bytes descomprimidos de todas las capas juntas
TOPE_SEGUNDOS = 600                # tiempo total del escaneo de la imagen
TOPE_ENCABEZADO = 1024 * 1024      # bytes de un encabezado GNU L/K, PAX x/g, Solaris X o bloques extendidos de GNU sparse; lo legítimo mide < 64 KB
_TROZO = 1024 * 1024               # la descompresión se lee en trozos de este tamaño
_reloj = time.monotonic            # las pruebas lo cambian por un reloj simulado
TOPE_JSON = 4 * 1024 * 1024        # manifest.json, index.json y manifiestos OCI
TOPE_IMAGENES = 16                 # imágenes dentro de un mismo tar
TOPE_CAPAS = 512
EJEMPLOS = 5                       # rutas de ejemplo en cada aviso (solo nombres, nunca contenido)

_DIGEST = re.compile(r"sha256:([0-9a-f]{64})\Z")
_ZSTD = b"\x28\xb5\x2f\xfd"
_TIPOS_INDICE = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
_OPACO = ".wh..wh..opq"


class ImagenInvalida(ValueError):
    """El archivo no es una imagen de contenedor que se pueda leer."""


class _Corte(Exception):
    """Se pasó un tope de descompresión o de tiempo; `motivo` es la clave del aviso."""

    def __init__(self, motivo: str):
        super().__init__(motivo)
        self.motivo = motivo


# ------------------------------------------------------------------ avisos (solo nombres y números)
_AVISOS = {
    "absoluta": ("{n} entrada(s) con ruta absoluta no se leyeron (rechazadas por seguridad). Ejemplos: {ej}",
                 "{n} entry(ies) with an absolute path were not read (rejected for safety). Examples: {ej}"),
    "salida": ("{n} entrada(s) con `..` en la ruta no se leyeron (intentaban salir de la imagen). Ejemplos: {ej}",
               "{n} entry(ies) with `..` in the path were not read (they tried to leave the image). Examples: {ej}"),
    "simbolico": ("{n} enlace(s) simbólico(s) no se siguieron. Ejemplos: {ej}",
                  "{n} symbolic link(s) were not followed. Examples: {ej}"),
    "duro": ("{n} enlace(s) duro(s) no se siguieron; si apuntan a una llave o configuración, revísala por su ruta original. Ejemplos: {ej}",
             "{n} hard link(s) were not followed; if they point to a key or a configuration, check it by its original path. Examples: {ej}"),
    "especial": ("{n} dispositivo(s), FIFO(s) u otras entradas especiales no se leyeron. Ejemplos: {ej}",
                 "{n} device(s), FIFO(s) or other special entries were not read. Examples: {ej}"),
    "whiteout_malo": ("{n} whiteout(s) sin nombre (`.wh.` solo) no son válidos y se ignoraron. Ejemplos: {ej}",
                      "{n} whiteout(s) without a name (bare `.wh.`) are not valid and were ignored. Examples: {ej}"),
    "conflicto": ("{n} archivo(s) chocan con una carpeta del mismo nombre y no se revisaron. Ejemplos: {ej}",
                  "{n} file(s) clash with a folder of the same name and were not scanned. Examples: {ej}"),
    "tope_total": ("Se llegó al tope total de {tope} MB leídos (--max-mb-total): {n} archivo(s) más no se revisaron. Ejemplos: {ej}",
                   "The total limit of {tope} MB read was reached (--max-mb-total): {n} more file(s) were not scanned. Examples: {ej}"),
    "tope_archivos": ("Se llegó al tope de {tope} entradas (--max-archivos): el resto de la imagen no se revisó y el resultado está incompleto.",
                      "The limit of {tope} entries was reached (--max-archivos): the rest of the image was not scanned and the result is incomplete."),
    "capa_ilegible": ("{n} capa(s) no se pudieron leer (comprimidas con zstd, dañadas o faltantes); lo que traen no se revisó. Ejemplos: {ej}",
                      "{n} layer(s) could not be read (zstd-compressed, damaged or missing); what they contain was not scanned. Examples: {ej}"),
    "tope_capa": ("{n} capa(s) se inflaron por encima de {tope} MB al descomprimirse (--max-mb-capa): se dejaron de leer y lo que traen no se revisó. Capas: {ej}",
                  "{n} layer(s) inflated past {tope} MB when decompressed (--max-mb-capa): reading stopped and what they contain was not scanned. Layers: {ej}"),
    "tope_descomp": ("Se llegó al tope de {tope} MB descomprimidos en total (--max-mb-descomprimido): se paró la lectura y el resultado está incompleto. Capa: {ej}",
                     "The limit of {tope} MB decompressed in total was reached (--max-mb-descomprimido): reading stopped and the result is incomplete. Layer: {ej}"),
    "tope_tiempo": ("Se llegó al tope de tiempo de {tope} segundos (--max-segundos): se paró la lectura y el resultado está incompleto. Capa: {ej}",
                    "The time limit of {tope} seconds was reached (--max-segundos): reading stopped and the result is incomplete. Layer: {ej}"),
    "tope_encabezado": ("{n} capa(s) declaran un encabezado tar (nombre largo o PAX) de más de {tope} KB: tarfile lo leería entero en memoria. La capa se saltó y lo que trae no se revisó. Capas: {ej}",
                        "{n} layer(s) declare a tar header (long name or PAX) larger than {tope} KB: tarfile would read it whole into memory. The layer was skipped and what it contains was not scanned. Layers: {ej}"),
    "imagenes": ("El tar trae {n} imágenes; solo se revisaron las primeras {tope}.",
                 "The tar holds {n} images; only the first {tope} were scanned."),
}


def _aviso(etiqueta: str, clave: str, n: int, ejemplos: Iterable[str] = (), tope: int | str = "") -> Hallazgo:
    ej = ", ".join(sorted(set(ejemplos))[:EJEMPLOS]) or "-"
    es, en = _AVISOS[clave]
    return Hallazgo(
        regla="PQC-INFO-IMAGEN", nivel="verde", categoria="codigo", algoritmo="(no revisado)",
        archivo=f"{etiqueta}:/",
        explicacion_es=es.format(n=n, ej=ej, tope=tope),
        arreglo_es="Es solo un aviso: no cambia el semáforo. No se leyó el contenido de esas entradas.",
        explicacion_en=en.format(n=n, ej=ej, tope=tope),
        arreglo_en="Notice only: it does not change the traffic light. The content of those entries was not read.",
        evidencia={"motivo": clave, "cuantos": n, "saltado": True},
    )


# ------------------------------------------------------------------ rutas
def _normalizar(nombre: str) -> tuple[Optional[str], Optional[str]]:
    """(ruta limpia sin `./` inicial, motivo de rechazo). Nunca toca el disco."""
    if "\x00" in nombre:
        return None, "especial"
    if nombre.startswith("/") or re.match(r"[A-Za-z]:[\\/]", nombre) or nombre.startswith("\\"):
        return None, "absoluta"
    partes = [p for p in nombre.split("/") if p not in ("", ".")]
    if any(p == ".." or "\\" in p for p in partes):
        return None, "salida"
    return "/".join(partes), None


def _quiere(rel: str) -> bool:
    """True si el escáner de carpetas leería este archivo (el mismo criterio que `pqc-scan codigo`)."""
    nombre = posixpath.basename(rel)
    if rel == ".pqcignore":
        return False   # un .pqcignore de la imagen no decide qué revisamos
    return E._revisable(nombre, rel) or openpgp.es_archivo_openpgp(nombre)


# ------------------------------------------------------------------ lectura del tar de afuera
class _Exterior:
    def __init__(self, tar: tarfile.TarFile, tope_entradas: int):
        self.tar = tar
        self.miembros: dict[str, tarfile.TarInfo] = {}
        for i, m in enumerate(tar):
            if i >= tope_entradas:
                raise ImagenInvalida("el tar de la imagen tiene demasiadas entradas")
            limpio, _ = _normalizar(m.name)
            if limpio:
                self.miembros[limpio] = m

    def abrir(self, nombre: str):
        """Archivo dentro del tar (sin tocar el disco). Un enlace del tar de afuera se resuelve solo dentro del tar."""
        limpio, motivo = _normalizar(nombre)
        if motivo or not limpio or limpio not in self.miembros:
            return None
        m = self.miembros[limpio]
        if not (m.isreg() or m.issym() or m.islnk()):
            return None
        try:
            return self.tar.extractfile(m)
        except (KeyError, tarfile.TarError, OSError):
            return None

    def json(self, nombre: str):
        f = self.abrir(nombre)
        if f is None:
            return None
        datos = f.read(TOPE_JSON + 1)
        if len(datos) > TOPE_JSON:
            raise ImagenInvalida(f"{nombre} es demasiado grande")
        try:
            return json.loads(datos.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ImagenInvalida(f"{nombre} no es JSON válido") from None


def _blob(digest) -> Optional[str]:
    m = _DIGEST.match(digest) if isinstance(digest, str) else None
    return f"blobs/sha256/{m.group(1)}" if m else None


def _imagenes(ext: _Exterior) -> list[list[str]]:
    """Lista de imágenes; cada una es la lista de capas (nombres dentro del tar, de la base hacia arriba)."""
    if "manifest.json" in ext.miembros:          # docker save (también el de Docker 25+, que además trae index.json)
        datos = ext.json("manifest.json")
        if not isinstance(datos, list):
            raise ImagenInvalida("manifest.json no tiene el formato de docker save")
        salida = []
        for img in datos:
            capas = img.get("Layers") if isinstance(img, dict) else None
            if isinstance(capas, list) and all(isinstance(c, str) for c in capas):
                salida.append(capas)
        return salida
    if "index.json" in ext.miembros:             # diseño OCI
        salida, vistos = [], set()

        def recorrer(indice, profundidad):
            if profundidad > 4 or not isinstance(indice, dict):
                return
            for d in indice.get("manifests") or []:
                if not isinstance(d, dict):
                    continue
                ruta = _blob(d.get("digest"))
                if ruta is None or ruta in vistos:
                    continue
                vistos.add(ruta)
                doc = ext.json(ruta)
                if not isinstance(doc, dict):
                    continue
                if d.get("mediaType") in _TIPOS_INDICE or doc.get("mediaType") in _TIPOS_INDICE or "manifests" in doc:
                    recorrer(doc, profundidad + 1)
                elif isinstance(doc.get("layers"), list):
                    capas = [_blob(c.get("digest")) for c in doc["layers"] if isinstance(c, dict)]
                    salida.append([c for c in capas if c])
        recorrer(ext.json("index.json"), 0)
        return salida
    raise ImagenInvalida("no es una imagen de contenedor: falta manifest.json (docker save) o index.json (OCI)")


# ------------------------------------------------------------------ capas
class _Estado:
    """Sistema de archivos unido de la imagen. Solo guarda los archivos que el escáner lee."""

    def __init__(self, max_bytes: int, max_total: int, max_archivos: int):
        self.archivos: dict[str, tuple[Optional[bytes], int, Optional[str]]] = {}   # ruta -> (datos, tamaño, motivo)
        self.max_bytes, self.max_total, self.max_archivos = max_bytes, max_total, max_archivos
        self.leidos = 0
        self.descomp = 0                 # bytes descomprimidos de todas las capas
        self.max_capa, self.max_descomp, self.limite = TOPE_CAPA, TOPE_DESCOMP, None   # limite: hora (reloj) de corte
        self.entradas = 0
        self.rechazos: dict[str, list[str]] = {}
        self.sin_tope = True
        self._padres: set[str] = set()

    def rechazo(self, motivo: str, ruta: str) -> None:
        self.rechazos.setdefault(motivo, []).append(ruta[:200])

    def _quitar(self, ruta: str, con_hijos: bool = True) -> None:
        self.archivos.pop(ruta, None)
        if con_hijos and ruta in self._padres:   # solo se recorre si de verdad hay algo dentro
            pref = ruta + "/" if ruta else ""
            for k in [k for k in self.archivos if k.startswith(pref)]:
                del self.archivos[k]

    def aplicar(self, capa: tarfile.TarFile) -> None:
        nuevos: dict[str, tuple[Optional[bytes], int, Optional[str]]] = {}
        tapados: list[tuple[str, bool]] = []   # (ruta, es_carpeta) que esta capa pone encima de las de abajo
        borrar: list[str] = []           # whiteouts `.wh.<nombre>`
        opacas: list[str] = []           # whiteouts opacos (carpetas)
        for m in capa:
            if self.limite is not None and _reloj() > self.limite:
                raise _Corte("tope_tiempo")
            self.entradas += 1
            if self.entradas > self.max_archivos:
                self.sin_tope = False
                break
            ruta, motivo = _normalizar(m.name)
            if motivo:
                self.rechazo(motivo, m.name)
                continue
            if not ruta:
                continue
            padre, base = posixpath.split(ruta)
            if base.startswith(".wh."):
                if base == _OPACO:
                    opacas.append(padre)
                elif base == ".wh.":
                    self.rechazo("whiteout_malo", ruta)
                else:
                    borrar.append(posixpath.join(padre, base[4:]))
                continue
            if m.isdir():
                tapados.append((ruta, True))   # una carpeta tapa a un archivo de abajo con el mismo nombre, no a sus hijos
                continue
            tapados.append((ruta, False))
            nuevos.pop(ruta, None)
            if m.issym():
                self.rechazo("simbolico", ruta)
                continue
            if m.islnk():
                self.rechazo("duro", ruta)
                continue
            if not m.isreg():
                self.rechazo("especial", ruta)
                continue
            if not _quiere(ruta):
                continue                   # no se lee: el escáner no revisaría este archivo
            if m.size > self.max_bytes:
                nuevos[ruta] = (None, m.size, "tamano")
                continue
            if self.leidos + m.size > self.max_total:
                nuevos[ruta] = (None, m.size, "tope_total")
                continue
            f = capa.extractfile(m)
            datos = f.read(self.max_bytes + 1) if f is not None else b""
            self.leidos += len(datos)
            nuevos[ruta] = (datos[: self.max_bytes], m.size, None)
        self._padres = {""} if self.archivos else set()
        for k in self.archivos:
            partes = k.split("/")
            for i in range(1, len(partes)):
                self._padres.add("/".join(partes[:i]))
        # 1) whiteouts: solo contra las capas de abajo (OCI layer.md), antes de lo nuevo de esta capa
        for carpeta in opacas:
            self._quitar(carpeta)            # la carpeta se queda; lo que traía de abajo se va
        for ruta in borrar:
            self._quitar(ruta)
        # 2) lo que esta capa trae reemplaza lo de abajo con el mismo nombre; algo que no es carpeta (archivo, enlace,
        #    dispositivo) encima de una carpeta de abajo también esconde lo que esa carpeta traía
        for ruta, es_carpeta in tapados:
            self._quitar(ruta, con_hijos=not es_carpeta)
        self.archivos.update(nuevos)


_TIPOS_EXTENDIDOS = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
                     tarfile.SOLARIS_XHDTYPE)       # L, K, x, g, X: tarfile lee sus datos enteros en memoria


class _LecturaAcotada:
    """Envuelve `tarfile.fileobj` mientras se leen los bloques extendidos de un GNU sparse ('S' con `isextended`):
    corta con `_Corte("tope_encabezado")` al pasar TOPE_ENCABEZADO bytes. Lo demás (tell, seek) pasa igual."""

    def __init__(self, real):
        self._real, self._leidos = real, 0

    def read(self, n=-1):
        datos = self._real.read(n)
        self._leidos += len(datos)
        if self._leidos > TOPE_ENCABEZADO:
            raise _Corte("tope_encabezado")
        return datos

    def __getattr__(self, nombre):
        return getattr(self._real, nombre)


class _TarInfoAcotado(tarfile.TarInfo):
    """S-07 / S52-01 / S52-02: el corte se hace DENTRO de `tarfile` (`tarfile.open(..., tarinfo=_TarInfoAcotado)`),
    con el mismo enmarcado con el que `tarfile` lee: antes de leer a memoria los datos de un encabezado extendido
    (L, K, x, g o X) se mira su `size`, y si pasa TOPE_ENCABEZADO se levanta `_Corte("tope_encabezado")`. Los
    bloques extendidos de un GNU sparse se leen con tope. `_proc_member` es el punto que `tarfile` deja para que
    una subclase lo cambie (comentario en `tarfile.TarInfo`, igual en Python 3.10 a 3.13)."""

    def _proc_member(self, tarfile_):
        if self.type in _TIPOS_EXTENDIDOS and self.size > TOPE_ENCABEZADO:
            raise _Corte("tope_encabezado")
        return super()._proc_member(tarfile_)

    def _proc_sparse(self, tarfile_):
        real = tarfile_.fileobj
        tarfile_.fileobj = _LecturaAcotada(real)
        try:
            return super()._proc_sparse(tarfile_)
        finally:
            tarfile_.fileobj = real


def _revisar_descompresion(ruta, max_descomp: int = TOPE_DESCOMP, limite: Optional[float] = None) -> None:
    """Si el tar de afuera viene comprimido, lo descomprime una vez sin guardar nada y corta (`_Corte`) al pasar
    `max_descomp` bytes descomprimidos o el tiempo `limite` (R30.2). Los encabezados los vigila `_TarInfoAcotado`."""
    with open(ruta, "rb") as crudo:
        cabeza = crudo.read(6)
        crudo.seek(0)
        if cabeza[:2] == b"\x1f\x8b":
            f = gzip.GzipFile(fileobj=crudo)
        elif cabeza[:3] == b"BZh":
            f = bz2.BZ2File(crudo)
        elif cabeza == b"\xfd7zXZ\x00":
            f = lzma.LZMAFile(crudo)
        else:
            return                         # tar plano: no hay nada que inflar
        total = 0
        while True:
            datos = f.read(_TROZO)
            if not datos:
                return
            total += len(datos)
            if total > max_descomp:
                raise _Corte("tope_descomp")
            if limite is not None and _reloj() > limite:
                raise _Corte("tope_tiempo")


class _Contador:
    """Lee en trozos de `_TROZO` y corta en cuanto la capa pasa un tope (bytes descomprimidos o tiempo)."""

    def __init__(self, fuente, estado: _Estado):
        self.fuente, self.estado, self.capa = fuente, estado, 0

    def read(self, n: int = -1) -> bytes:
        datos = self.fuente.read(_TROZO if n is None or n < 0 else min(n, _TROZO))
        self.capa += len(datos)
        self.estado.descomp += len(datos)
        if self.capa > self.estado.max_capa:
            raise _Corte("tope_capa")
        if self.estado.descomp > self.estado.max_descomp:
            raise _Corte("tope_descomp")
        if self.estado.limite is not None and _reloj() > self.estado.limite:
            raise _Corte("tope_tiempo")
        return datos


def _capa(ext: _Exterior, nombre: str, estado: _Estado):
    """Abre una capa (tar, tar+gzip, bzip2 o xz) en modo flujo, descomprimiendo con tope. None si no se puede (p. ej. zstd)."""
    f = ext.abrir(nombre)
    if f is None:
        return None
    cabeza = f.read(6)
    f.seek(0)
    if cabeza[:4] == _ZSTD:
        return None                     # zstd no está en la biblioteca estándar de Python 3.13
    if cabeza[:2] == b"\x1f\x8b":
        f = gzip.GzipFile(fileobj=f)
    elif cabeza[:3] == b"BZh":
        f = bz2.BZ2File(f)
    elif cabeza == b"\xfd7zXZ\x00":
        f = lzma.LZMAFile(f)
    try:
        return tarfile.open(fileobj=_Contador(f, estado), mode="r|", tarinfo=_TarInfoAcotado)
    except _Corte:
        raise
    except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, ValueError):
        return None


# ------------------------------------------------------------------ escaneo
def _a_disco(estado: _Estado, carpeta: str) -> list[str]:
    """Escribe en la carpeta temporal propia solo los archivos a revisar. Devuelve las rutas que chocaron."""
    choques = []
    for ruta, (datos, _, motivo) in sorted(estado.archivos.items()):
        if datos is None:
            continue
        destino = os.path.join(carpeta, *ruta.split("/"))
        try:
            os.makedirs(os.path.dirname(destino), mode=0o700, exist_ok=True)
            fd = abrir_sin_enlaces(destino, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError:
            choques.append(ruta)
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(datos)
    return choques


def _limpiar(valor, carpeta: str):
    """Quita la carpeta temporal de cualquier texto del hallazgo (nunca debe salir)."""
    if isinstance(valor, str):
        return valor.replace(carpeta + os.sep, "").replace(carpeta, "")
    if isinstance(valor, dict):
        return {k: _limpiar(v, carpeta) for k, v in valor.items()}
    if isinstance(valor, list):
        return [_limpiar(v, carpeta) for v in valor]
    return valor


def escanear_imagen(ruta: str | os.PathLike, max_bytes: Optional[int] = None, max_total: Optional[int] = None,
                    max_archivos: Optional[int] = None, excluir: Iterable[str] = (), max_capa: Optional[int] = None,
                    max_descomp: Optional[int] = None, max_segundos: Optional[float] = None) -> list[Hallazgo]:
    """Escanea `docker save` u OCI en tar. Devuelve hallazgos con rutas `ARCHIVO.tar:/ruta/dentro`."""
    ruta = Path(ruta)
    if not ruta.exists():
        raise FileNotFoundError(f"no existe el archivo: {ruta}")
    if not ruta.is_file():
        raise ImagenInvalida(f"no es un archivo tar: {ruta}")
    max_bytes = E.MAX_BYTES if max_bytes is None else max_bytes
    max_total = TOPE_TOTAL if max_total is None else max_total
    max_archivos = TOPE_ARCHIVOS if max_archivos is None else max_archivos
    topes = (TOPE_CAPA if max_capa is None else max_capa, TOPE_DESCOMP if max_descomp is None else max_descomp,
             _reloj() + (TOPE_SEGUNDOS if max_segundos is None else max_segundos),
             TOPE_SEGUNDOS if max_segundos is None else max_segundos)
    tope_kb = TOPE_ENCABEZADO // 1024
    msg_encabezado = (f"el tar trae un encabezado (nombre largo o PAX) de más de {tope_kb} KB; no se abrió / "
                      f"the tar has a header (long name or PAX) larger than {tope_kb} KB; it was not opened")
    try:
        _revisar_descompresion(ruta, topes[1], topes[2])
    except _Corte as c:
        if c.motivo == "tope_descomp":
            raise ImagenInvalida(
                f"el tar de afuera se infla a más de {topes[1] // (1024 * 1024)} MB al descomprimirlo (bomba de descompresión); no se abrió / "
                f"the outer tar inflates past {topes[1] // (1024 * 1024)} MB when decompressed (decompression bomb); it was not opened") from None
        raise ImagenInvalida(
            f"se pasó el tope de tiempo de {topes[3]} segundos al descomprimir el tar de afuera; no se abrió / "
            f"time limit of {topes[3]} seconds exceeded while decompressing the outer tar; it was not opened") from None
    except (OSError, EOFError, lzma.LZMAError, ValueError):
        pass                               # lo demás lo dice `tarfile` como siempre
    try:
        tar = tarfile.open(ruta, "r:*", tarinfo=_TarInfoAcotado)    # sustituye a `tarfile.is_tarfile` (sin tope)
    except _Corte:
        raise ImagenInvalida(msg_encabezado) from None
    except tarfile.TarError:
        raise ImagenInvalida(f"no es un archivo tar: {ruta}") from None
    base = ruta.name
    hallazgos: list[Hallazgo] = []
    with tar:
        try:
            ext = _Exterior(tar, max_archivos + 1000)
        except _Corte:
            raise ImagenInvalida(msg_encabezado) from None
        imagenes = _imagenes(ext)
        if not imagenes:
            raise ImagenInvalida("la imagen no trae capas que leer")
        if len(imagenes) > TOPE_IMAGENES:
            hallazgos.append(_aviso(base, "imagenes", len(imagenes), tope=TOPE_IMAGENES))
            imagenes = imagenes[:TOPE_IMAGENES]
        for i, capas in enumerate(imagenes, 1):
            etiqueta = base if len(imagenes) == 1 else f"{base}#{i}"
            hallazgos.extend(_una_imagen(ext, capas, etiqueta, max_bytes, max_total, max_archivos, excluir, topes))
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    hallazgos.sort(key=lambda h: (orden[h.nivel], h.archivo or "", h.linea or 0))
    return hallazgos


def _una_imagen(ext: _Exterior, capas: list[str], etiqueta: str, max_bytes: int, max_total: int,
                max_archivos: int, excluir: Iterable[str], topes: tuple) -> list[Hallazgo]:
    estado = _Estado(max_bytes, max_total, max_archivos)
    estado.max_capa, estado.max_descomp, estado.limite, segundos = topes
    cortes: dict[str, list[str]] = {}
    ilegibles = []
    for nombre in capas[:TOPE_CAPAS]:
        corto = posixpath.basename(nombre)[:24]
        if _reloj() > estado.limite:
            cortes.setdefault("tope_tiempo", []).append(corto)
            break
        try:
            capa = _capa(ext, nombre, estado)
        except _Corte as c:
            cortes.setdefault(c.motivo, []).append(corto)
            if c.motivo == "tope_encabezado":
                continue                   # solo se salta esta capa; las demás se siguen
            if c.motivo != "tope_capa":
                break
            continue
        if capa is None:
            ilegibles.append(corto)
            continue
        try:
            estado.aplicar(capa)
        except _Corte as c:
            cortes.setdefault(c.motivo, []).append(corto)
            if c.motivo not in ("tope_capa", "tope_encabezado"):
                break
        except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, ValueError):
            ilegibles.append(corto)
        finally:
            capa.close()
        if not estado.sin_tope:
            break
    avisos: list[Hallazgo] = []
    for motivo, rutas in sorted(estado.rechazos.items()):
        avisos.append(_aviso(etiqueta, motivo, len(rutas), ("/" + r.lstrip("/") for r in rutas)))
    if ilegibles:
        avisos.append(_aviso(etiqueta, "capa_ilegible", len(ilegibles), ilegibles))
    mb = {"tope_capa": estado.max_capa // (1024 * 1024), "tope_descomp": estado.max_descomp // (1024 * 1024),
          "tope_tiempo": segundos, "tope_encabezado": TOPE_ENCABEZADO // 1024}
    for motivo, nombres in sorted(cortes.items()):
        avisos.append(_aviso(etiqueta, motivo, len(nombres), nombres, tope=mb[motivo]))
    if not estado.sin_tope:
        avisos.append(_aviso(etiqueta, "tope_archivos", 1, tope=max_archivos))
    grandes = [(r, t) for r, (d, t, m) in estado.archivos.items() if m == "tamano"]
    for r, t in sorted(grandes):
        h = E.aviso_tamano(f"{etiqueta}:/{r}", t)
        avisos.append(h)
    fuera = [r for r, (d, t, m) in estado.archivos.items() if m == "tope_total"]
    if fuera:
        avisos.append(_aviso(etiqueta, "tope_total", len(fuera), ("/" + r for r in fuera), tope=max_total // (1024 * 1024)))
    hallazgos: list[Hallazgo] = []
    with tempfile.TemporaryDirectory(prefix="pqc-imagen-") as carpeta:
        os.chmod(carpeta, 0o700)
        choques = _a_disco(estado, carpeta)
        estado.archivos.clear()
        if choques:
            avisos.append(_aviso(etiqueta, "conflicto", len(choques), ("/" + r for r in choques)))
        with os.scandir(carpeta) as entradas:       # R33.1: `with` cierra el iterador (sin ResourceWarning)
            hay_algo = any(entradas)
        if hay_algo:
            hallazgos = E.escanear_ruta(carpeta, excluir=excluir, max_bytes=max_bytes)
        for h in hallazgos:
            h.archivo = f"{etiqueta}:/{h.archivo}" if h.archivo else f"{etiqueta}:/"
            h.evidencia = _limpiar(h.evidencia, carpeta)
            if h.fragmento:
                h.fragmento = _limpiar(h.fragmento, carpeta)
            for campo in ("explicacion_es", "explicacion_en", "arreglo_es", "arreglo_en"):
                setattr(h, campo, _limpiar(getattr(h, campo), carpeta))
    return hallazgos + avisos
