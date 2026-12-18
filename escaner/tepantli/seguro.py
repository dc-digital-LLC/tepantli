"""Escritura y lectura de rutas con desconfianza (R27.9, informe de seguridad S-01..S-04).

Todo lo que viene del repo que se escanea (enlaces simbólicos, `.pqc/` entero, el `archivo` de un resultado
o del historial, el registro `arreglos.json`) es dato NO confiable. Este módulo es el único lugar donde se
decide qué ruta es segura:

- `resolver_en_raiz`: la misma validación para el MCP, la pantalla de aprobar y `arreglar pendientes`
  (sin `..`, sin absolutas fuera de la raíz, sin enlaces en ningún componente, sin control ni saltos de línea).
- `escribir_atomico`: escribe un archivo de estado sin seguir enlaces (temporal con nombre al azar,
  `O_EXCL|O_NOFOLLOW`, `os.replace`), y rechaza si `.pqc` o cualquier componente de la ruta es un enlace.
- `crear_exclusivo`: crea un archivo nuevo (respaldo) con `O_EXCL|O_NOFOLLOW`.
- `abrir_sin_enlaces`: el único `os.open` que no sigue un enlace en el último componente, también donde no existe
  `O_NOFOLLOW` (Windows): ahí revisa con `lstat` antes de abrir y compara `fstat` contra ese `lstat` después (R45).
Solo biblioteca estándar; no usa red.
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import sys
import unicodedata
from pathlib import Path
from typing import Any

MAX_RUTA = 1024
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_BINARY = getattr(os, "O_BINARY", 0)    # Windows: sin O_BINARY, os.open abre en modo texto (CRLF y Ctrl-Z como fin)
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_MASCARA_INO = (1 << 64) - 1


class RutaNoPermitida(ValueError):
    pass


class RutaNoEncontrada(ValueError):
    pass


class EscrituraInsegura(OSError):
    """No se escribió nada porque la ruta es un enlace o sale de la raíz. Mensaje ES / EN."""


def es_peligroso(c: str) -> bool:
    """Control (C0/C1, DEL), formato invisible (bidi, ancho cero) y separadores de línea/párrafo de Unicode."""
    return unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp", "Cs")


def limpio(texto: Any, tope: int = 300) -> str:
    """Texto del repo para mostrar: sin caracteres de control ni invisibles (se escriben como \\xNN) y con tope de largo."""
    t = str(texto)
    t = "".join(f"\\x{ord(c):02x}" if ord(c) < 256 and es_peligroso(c) else (f"\\u{ord(c):04x}" if es_peligroso(c) else c) for c in t)
    return t if len(t) <= tope else t[:tope] + "…"


def resolver_en_raiz(raiz: Path, raiz_dada: Path | None, ruta: Any, debe_ser_archivo: bool = False) -> tuple[Path, str]:
    """Valida `ruta` (no confiable) y devuelve (ruta_absoluta_real, ruta_relativa_posix).

    Rechaza: rutas fuera de la raíz, componentes `..`, enlaces simbólicos en cualquier parte del camino
    dentro de la raíz, controles/saltos de línea, y rutas que no existen (RutaNoEncontrada)."""
    raiz = Path(raiz)
    raiz_dada = Path(raiz_dada) if raiz_dada is not None else raiz
    if not isinstance(ruta, str) or not ruta.strip() or "\x00" in ruta:
        raise RutaNoPermitida("ruta inválida")
    if len(ruta) > MAX_RUTA:
        raise RutaNoPermitida("ruta demasiado larga")
    if any(es_peligroso(c) for c in ruta):
        raise RutaNoPermitida("la ruta tiene saltos de línea o caracteres de control")
    p = Path(ruta)
    if ".." in p.parts:
        raise RutaNoPermitida(f"no se permiten rutas con '..': {limpio(ruta)}")
    if p.is_absolute():
        rel = None
        for base in (raiz, raiz_dada):
            try:
                rel = Path(os.path.normpath(p)).relative_to(base)
                break
            except ValueError:
                continue
        if rel is None:
            raise RutaNoPermitida(f"la ruta está fuera de la carpeta permitida: {limpio(ruta)}")
    elif p.drive or p.root:
        # R33 (O-039): en Windows '/etc' o 'C:dir' no son absolutas (falta la unidad o la raíz) pero tampoco son
        # relativas a la raíz: `raiz / '/etc'` saltaría a la raíz de la unidad. Se rechazan igual que una ruta absoluta ajena.
        raise RutaNoPermitida(f"la ruta está fuera de la carpeta permitida: {limpio(ruta)}")
    else:
        rel = Path(os.path.normpath(p))
    actual = raiz
    for parte in rel.parts:
        if parte in ("", "."):
            continue
        actual = actual / parte
        if actual.is_symlink():
            raise RutaNoPermitida(f"no se siguen enlaces simbólicos: {limpio(ruta)}")
    if not actual.exists():
        raise RutaNoEncontrada(f"no existe: {limpio(ruta)}")
    real = actual.resolve()
    if real != raiz and raiz not in real.parents:
        raise RutaNoPermitida(f"la ruta está fuera de la carpeta permitida: {limpio(ruta)}")
    if debe_ser_archivo and not real.is_file():
        raise RutaNoEncontrada(f"no es un archivo: {limpio(ruta)}")
    relativa = real.relative_to(raiz).as_posix() if real != raiz else "."
    return real, relativa


# ---------------------------------------------------------------- escritura
def _err(es: str, en: str) -> EscrituraInsegura:
    return EscrituraInsegura(f"{es} / {en}")


def raiz_de_estado(ruta: Path) -> Path:
    """Carpeta que contiene el `.pqc` más cercano en `ruta`; si no hay `.pqc`, la carpeta del archivo."""
    partes = ruta.parts
    for i in range(len(partes) - 1, -1, -1):
        if partes[i] == ".pqc":
            return Path(*partes[:i]) if i else Path(ruta.anchor)
    return ruta.parent


def _revisar_componentes(raiz: Path, ruta: Path, incluir_final: bool = True) -> None:
    """Ningún componente de `ruta` por debajo de `raiz` (ni el final) es un enlace; todo cae dentro de `raiz`."""
    try:
        rel = ruta.relative_to(raiz)
    except ValueError:
        raise _err(f"La ruta queda fuera de la carpeta del proyecto: {limpio(ruta)}",
                   f"The path is outside the project folder: {limpio(ruta)}") from None
    actual = raiz
    partes = rel.parts if incluir_final else rel.parts[:-1]
    for parte in partes:
        actual = actual / parte
        if os.path.islink(actual):   # islink no lanza: da False si no existe
            raise _err(f"No escribo: {limpio(actual)} es un enlace simbólico (puede venir del repo).",
                       f"I do not write: {limpio(actual)} is a symbolic link (it may come from the repo).")
    real_raiz = os.path.realpath(raiz)
    real_padre = os.path.realpath(ruta.parent)
    if real_padre != real_raiz and not real_padre.startswith(real_raiz + os.sep):
        raise _err(f"La ruta resuelve fuera de la carpeta del proyecto: {limpio(ruta)}",
                   f"The path resolves outside the project folder: {limpio(ruta)}")


def preparar_carpeta(carpeta: str | Path) -> Path:
    """`mkdir -p` sin pasar por enlaces: si `.pqc` (o un componente bajo la raíz) es enlace, rechaza."""
    carpeta = Path(os.path.abspath(carpeta))
    raiz = raiz_de_estado(carpeta / "x") if ".pqc" in carpeta.parts else carpeta
    if ".pqc" in carpeta.parts:
        _revisar_componentes(raiz, carpeta)
    carpeta.mkdir(parents=True, exist_ok=True)
    if ".pqc" in carpeta.parts:
        _revisar_componentes(raiz, carpeta)
    return carpeta


def verificar_salida(carpeta: str | Path, arbol: bool = True) -> Path:
    """R27.10 (V-2): comprueba TODA la carpeta de salida ANTES de escribir el primer archivo.

    Bajo `.pqc/`: ningún componente de la ruta ni nada de lo que ya hay dentro (archivos o subcarpetas) puede ser
    un enlace simbólico (vienen del repo). Fuera de `.pqc/` (carpeta explícita del usuario, p. ej. `--salida`):
    se respeta su elección, pero una subcarpeta que sea enlace se rechaza; un archivo final que sea enlace se
    reemplaza (el enlace, no su destino) con `escribir_atomico`. No crea nada."""
    carpeta = Path(os.path.abspath(carpeta))
    bajo_pqc = ".pqc" in carpeta.parts
    if bajo_pqc:
        _revisar_componentes(raiz_de_estado(carpeta / "x"), carpeta)
    if not os.path.lexists(carpeta):
        return carpeta
    if os.path.islink(carpeta) and bajo_pqc:
        raise _err(f"No escribo: {limpio(carpeta)} es un enlace simbólico.", f"I do not write: {limpio(carpeta)} is a symbolic link.")
    if not arbol:   # carpeta compartida (p. ej. `.pqc/` con la carta de la junta): solo la ruta; el archivo final lo cuida escribir_atomico
        return carpeta
    for dirpath, dirnames, filenames in os.walk(carpeta, followlinks=False):
        for nombre in dirnames + (filenames if bajo_pqc else []):
            r = os.path.join(dirpath, nombre)
            if os.path.islink(r):
                raise _err(f"No escribo: {limpio(r)} es un enlace simbólico (puede venir del repo).",
                           f"I do not write: {limpio(r)} is a symbolic link (it may come from the repo).")
    return carpeta


def _es_enlace(st: os.stat_result) -> bool:
    """Enlace simbólico, o cualquier punto de reanálisis de Windows (enlace, unión de carpetas, etc.)."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE)


def _mismo_archivo(a: os.stat_result, b: os.stat_result) -> bool:
    # En Windows `st_dev` puede salir del número de serie de 32 o de 64 bits según la llamada; se compara solo el
    # número de archivo (64 bits bajos). En los demás sistemas, dispositivo e inodo.
    if sys.platform == "win32":
        return (a.st_ino & _MASCARA_INO) == (b.st_ino & _MASCARA_INO)
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _err_enlace(ruta: Any) -> OSError:
    return OSError(errno.ELOOP, "es un enlace simbólico o cambió al abrirlo / is a symbolic link or changed while opening",
                   os.fspath(ruta))


def abrir_sin_enlaces(ruta: str | os.PathLike, flags: int, modo: int = 0o600) -> int:
    """`os.open` que NO sigue un enlace simbólico en el último componente de `ruta`. Devuelve el descriptor.

    Con `O_NOFOLLOW` (Linux, macOS) lo hace el sistema. Sin él (Windows), R45: se rechaza si `os.lstat` dice que es
    enlace o punto de reanálisis; se abre; y se compara `os.fstat` del descriptor con ese `lstat` (o con un `lstat`
    nuevo si el archivo se acaba de crear) para cerrar la carrera de cambiar el archivo por un enlace entre las dos
    llamadas. `O_TRUNC` se hace con `ftruncate` DESPUÉS de comprobar, para no vaciar el destino de un enlace.
    Enlace = `OSError(ELOOP)`; ya existe con `O_CREAT|O_EXCL` = `FileExistsError`; no existe = `FileNotFoundError`.
    Siempre agrega `O_BINARY` (Windows) y `O_CLOEXEC`."""
    flags |= _CLOEXEC | _BINARY
    if _NOFOLLOW:
        return os.open(ruta, flags | _NOFOLLOW, modo)
    truncar = bool(flags & os.O_TRUNC)
    flags &= ~os.O_TRUNC
    try:
        antes: os.stat_result | None = os.lstat(ruta)
    except FileNotFoundError:
        if not flags & os.O_CREAT:
            raise
        antes = None
    if antes is not None:
        if flags & os.O_CREAT and flags & os.O_EXCL:   # como O_EXCL|O_NOFOLLOW: un enlace (aunque esté roto) ya «existe»
            raise FileExistsError(errno.EEXIST, "ya existe / already exists", os.fspath(ruta))
        if _es_enlace(antes):
            raise _err_enlace(ruta)
    fd = os.open(ruta, flags, modo)
    try:
        despues = os.fstat(fd)
        ref = antes if antes is not None else os.lstat(ruta)
        if _es_enlace(ref) or not _mismo_archivo(ref, despues):
            raise _err_enlace(ruta)
        if truncar:
            os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    return fd


def crear_exclusivo(ruta: Path, datos: bytes, modo: int = 0o600) -> None:
    """Crea `ruta` NUEVA (falla si existe, aunque sea un enlace roto) y escribe `datos`."""
    fd = abrir_sin_enlaces(ruta, os.O_CREAT | os.O_EXCL | os.O_WRONLY, modo)
    try:
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(datos)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        if fd >= 0:
            os.close(fd)
        raise


def escribir_atomico(ruta: str | Path, datos: bytes | str, modo: int = 0o600) -> Path:
    """Escribe `datos` en `ruta` sin seguir enlaces: temporal al azar con `O_EXCL|O_NOFOLLOW` en la misma carpeta
    y `os.replace`. Rechaza (EscrituraInsegura) si `.pqc`, un componente, el destino o el temporal son enlaces."""
    ruta = Path(os.path.abspath(ruta))
    if isinstance(datos, str):
        datos = datos.encode("utf-8")
    raiz = raiz_de_estado(ruta)
    if ".pqc" in ruta.parts:
        _revisar_componentes(raiz, ruta.parent)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    # R27.10: fuera de `.pqc/` (ruta explícita del usuario) un enlace en el ARCHIVO FINAL se reemplaza (el enlace, no su destino)
    final_libre = ".pqc" not in ruta.parts
    _revisar_componentes(raiz, ruta, incluir_final=not final_libre)
    if ruta.is_dir() and not ruta.is_symlink():
        raise _err(f"{limpio(ruta)} es una carpeta", f"{limpio(ruta)} is a folder")
    for _ in range(20):
        tmp = ruta.with_name(f".{ruta.name}.{secrets.token_hex(8)}.tmp")
        try:
            crear_exclusivo(tmp, datos, modo)
            break
        except FileExistsError:
            continue
    else:  # pragma: no cover
        raise _err("No pude crear un archivo temporal", "I could not create a temporary file")
    try:
        _revisar_componentes(raiz, ruta, incluir_final=not final_libre)  # justo antes de reemplazar
        os.replace(tmp, ruta)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return ruta


def leer_estado(ruta: str | Path) -> bytes:
    """Lee un archivo de estado (`.pqc/...`): ni `.pqc`, ni un componente, ni el archivo pueden ser enlaces."""
    ruta = Path(os.path.abspath(ruta))
    _revisar_componentes(raiz_de_estado(ruta), ruta)
    return leer_sin_enlaces(ruta)


def leer_estado_tope(ruta: str | Path, tope: int) -> bytes:
    """Como `leer_estado` (ningún enlace desde la raíz del `.pqc`), pero con tope de bytes: más grande que `tope` = error."""
    ruta = Path(os.path.abspath(ruta))
    _revisar_componentes(raiz_de_estado(ruta), ruta)
    datos = leer_sin_enlaces(ruta, tope + 1)
    if len(datos) > tope:
        raise _err(f"{limpio(ruta)} es demasiado grande", f"{limpio(ruta)} is too large")
    return datos


def leer_sin_enlaces(ruta: str | Path, tope: int | None = None) -> bytes:
    """Lee un archivo regular sin seguir un enlace en el último componente (`abrir_sin_enlaces`)."""
    try:
        # R41 (F41-01): O_NONBLOCK para que una FIFO no deje esperando el `open` (después se rechaza por no ser S_ISREG)
        fd = abrir_sin_enlaces(ruta, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        raise _err(f"No leo {limpio(ruta)}: {e.strerror or e}", f"I do not read {limpio(ruta)}: {e.strerror or e}") from e
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise _err(f"{limpio(ruta)} no es un archivo normal", f"{limpio(ruta)} is not a regular file")
        return f.read() if tope is None else f.read(tope)


def objetivo_fuera_de_raiz(objetivo: Any, base: str | Path) -> bool:
    """R27.9 (V-1) / R29 (S-08): True si `objetivo` es una carpeta que existe y cae fuera de `base` (realpath).
    Los objetivos que no son carpeta (hosts, listas) no se juzgan aquí."""
    if not (isinstance(objetivo, str) and objetivo.strip() and "\x00" not in objetivo and os.path.isdir(objetivo)):
        return False
    real_base, real_obj = os.path.realpath(base), os.path.realpath(objetivo)
    return real_obj != real_base and not real_obj.startswith(real_base + os.sep)


def programa_en_path(nombre: str) -> str | None:
    """S38-03: como `shutil.which`, pero NUNCA busca en la carpeta actual. En Windows `shutil.which` (y CreateProcess)
    prueban primero la carpeta actual: un `openssl.bat` o `sshd.exe` de un repo clonado se ejecutaría solo por correr
    el comando dentro de él. Aquí solo cuentan las carpetas ABSOLUTAS del PATH (se saltan «.», vacías y relativas)."""
    import sys
    exts = [""]
    if sys.platform == "win32":
        exts = [e for e in (os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
        if any(nombre.upper().endswith(e.upper()) for e in exts):
            exts = [""] + exts
    for carpeta in (os.environ.get("PATH") or os.defpath).split(os.pathsep):
        carpeta = carpeta.strip().strip('"')
        if not carpeta or not os.path.isabs(carpeta):
            continue
        for e in exts:
            c = os.path.join(carpeta, nombre + e)
            if os.path.isfile(c) and os.access(c, os.X_OK):
                return c
    return None


# ---------------------------------------------------------------------------------------------------------------
# R42 (O-088): JSON de entrada externa con tope de tamaño y de profundidad
# ---------------------------------------------------------------------------------------------------------------
TOPE_JSON_BYTES = 64 * 1024 * 1024   # resultados, historial, CBOM, evidencia: 64 MB
TOPE_JSON_PROFUNDIDAD = 200          # niveles de [ y { anidados (un resultado real usa menos de 12)
_CADENAS_JSON = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*"?', re.S)
_CORCHETES_JSON = re.compile(rb"[\[\]{}]")


class JsonDemasiado(ValueError):
    """JSON más grande o más anidado que el tope. Es ValueError: los `except ValueError` de siempre lo atrapan."""

    def __init__(self, es: str, en: str):
        super().__init__(f"{es} / {en}")
        self.es = es
        self.en = en


def _profundidad_json(crudo: bytes, tope: int) -> bool:
    """True si la anidación de `[`/`{` (fuera de cadenas) pasa de `tope`. Sin recursión de Python."""
    if crudo.count(b"[") + crudo.count(b"{") <= tope:
        return False
    sin_cadenas = _CADENAS_JSON.sub(b'""', crudo)
    prof = 0
    for m in _CORCHETES_JSON.finditer(sin_cadenas):
        if m.group() in b"[{":
            prof += 1
            if prof > tope:
                return True
        elif prof:
            prof -= 1
    return False


def cargar_json_tope(origen: Any, max_bytes: int | None = None, max_profundidad: int | None = None,
                     nombre: str | None = None, errores: str = "strict") -> Any:
    """Lee JSON externo con tope. `origen`: ruta (str/Path; se lee max+1 bytes, sin cargar todo), `bytes` o `str`.

    Pasa de `max_bytes` o de `max_profundidad` = `JsonDemasiado` (ES/EN); JSON roto = `ValueError` normal.
    Nunca un RecursionError. Solo mide: no cambia nada del contenido."""
    max_bytes = TOPE_JSON_BYTES if max_bytes is None else max_bytes
    max_profundidad = TOPE_JSON_PROFUNDIDAD if max_profundidad is None else max_profundidad
    if isinstance(origen, (str, os.PathLike)):
        nombre = nombre or os.path.basename(os.fspath(origen))
        with open(origen, "rb") as f:
            crudo = f.read(max_bytes + 1)
    else:
        crudo = bytes(origen)
    nom = limpio(nombre or "JSON", 80)
    lim = f"{max_bytes // (1024 * 1024)} MB" if max_bytes >= 1024 * 1024 else f"{max_bytes} bytes"
    if len(crudo) > max_bytes:
        raise JsonDemasiado(f"el archivo {nom} es demasiado grande para leerlo de forma segura (tope {lim})",
                            f"the file {nom} is too large to read safely (limit {lim})")
    if _profundidad_json(crudo, max_profundidad):
        raise JsonDemasiado(f"el archivo {nom} está demasiado anidado para leerlo de forma segura (tope {max_profundidad} niveles)",
                            f"the file {nom} is nested too deeply to read safely (limit {max_profundidad} levels)")
    try:
        return json.loads(crudo.decode("utf-8-sig", errors=errores))
    except RecursionError:
        raise JsonDemasiado(f"el archivo {nom} está demasiado anidado para leerlo de forma segura",
                            f"the file {nom} is nested too deeply to read safely") from None


def cargar_json_texto(texto: str | bytes, nombre: str = "JSON", max_bytes: int | None = None,
                      max_profundidad: int | None = None) -> Any:
    """Igual que `cargar_json_tope` pero para texto/bytes ya leídos (entrada por stdio, manifiestos)."""
    if isinstance(texto, str):
        texto = texto.encode("utf-8", errors="replace")
    return cargar_json_tope(bytes(texto), max_bytes, max_profundidad, nombre)
