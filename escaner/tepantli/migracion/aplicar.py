"""Aplicar y deshacer cambios con respaldo y registro local (`.pqc/arreglos.json`).

- Respaldo: `ARCHIVO.pqc-respaldo-AAAAMMDD-HHMMSS-<al azar>` (copia exacta, byte por byte).
- Registro: lista JSON con archivo, respaldo, fecha, tipo, cambios y huellas
  SHA-256 de antes y después. Solo vive en la computadora del usuario.
- Deshacer: restaura el último respaldo, pero solo si el archivo no cambió
  después del arreglo (si cambió, avisa y no toca nada salvo con `forzar`).
"""
from __future__ import annotations
from ..estado import crear_carpeta

import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path

from ..seguro import (EscrituraInsegura, RutaNoEncontrada, RutaNoPermitida, crear_exclusivo, escribir_atomico, leer_sin_enlaces,
                      limpio, resolver_en_raiz)

REGISTRO_DEFECTO = ".pqc/arreglos.json"
SUFIJO = ".pqc-respaldo-"


class RespaldoInseguro(ValueError):
    """El respaldo o el registro no pasan las revisiones de `deshacer` (R27.9, S-04). Mensaje ES / EN."""


def _sha(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def _leer_registro(registro: Path) -> list[dict]:
    if not os.path.lexists(registro):
        return []
    if os.path.islink(registro):   # R27.9 (S-01/S-04): el registro puede venir en el repo; un enlace no se lee
        return []
    return json.loads(leer_sin_enlaces(registro).decode("utf-8"))


def _guardar_registro(registro: Path, entradas: list[dict]) -> None:
    """Escritura segura (R27.9, S-01): no sigue enlaces, temporal al azar `O_EXCL|O_NOFOLLOW`, `os.replace`."""
    crear_carpeta(registro.parent)
    escribir_atomico(registro, json.dumps(entradas, ensure_ascii=False, indent=2) + "\n")


_PATRON_RESPALDO = re.compile(r"^\d{8}-\d{6}(-[0-9a-f]{8})?(-\d+)?$")


def _ruta_respaldo(archivo: Path, ahora: _dt.datetime) -> Path:
    """Nombre impredecible (R27.9, S-03): `ARCHIVO.pqc-respaldo-AAAAMMDD-HHMMSS-<8 hex al azar>`."""
    base = archivo.with_name(archivo.name + SUFIJO + ahora.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4))
    ruta, n = base, 2
    while os.path.lexists(ruta):   # `exists()` da False para un enlace roto
        ruta = base.with_name(f"{base.name}-{n}")
        n += 1
    return ruta


def _respaldo_valido(archivo: Path, respaldo: Path, sha_antes: str | None) -> bytes:
    """S-04: el registro `.pqc/arreglos.json` no es confiable. El respaldo debe estar en la carpeta del archivo, llevar
    nuestro nombre, no ser enlace y (si hay entrada) tener la huella registrada al crearlo. Devuelve sus bytes."""
    def malo(es: str, en: str):
        return RespaldoInseguro(f"{es} / {en}")
    r = Path(os.path.abspath(respaldo))
    if r.parent != Path(os.path.abspath(archivo)).parent:
        raise malo(f"Rechazo el respaldo {limpio(respaldo)}: no está en la carpeta del archivo; no toqué nada.",
                   f"I reject the backup {limpio(respaldo)}: it is not in the file's folder; I touched nothing.")
    nombre = r.name
    pref = archivo.name + SUFIJO
    if not nombre.startswith(pref) or not _PATRON_RESPALDO.match(nombre[len(pref):]):
        raise malo(f"Rechazo el respaldo {limpio(respaldo)}: no tiene el nombre que genera pqc-scan; no toqué nada.",
                   f"I reject the backup {limpio(respaldo)}: it does not have the name pqc-scan generates; I touched nothing.")
    try:
        datos = leer_sin_enlaces(r)   # O_NOFOLLOW + archivo normal
    except EscrituraInsegura as e:
        raise malo(f"Rechazo el respaldo: es un enlace o no es un archivo normal ({e}); no toqué nada.",
                   f"I reject the backup: it is a link or not a regular file ({e}); I touched nothing.") from e
    if sha_antes is not None and _sha(datos) != sha_antes:
        raise malo(f"Rechazo el respaldo {limpio(respaldo)}: su huella no coincide con la que anoté al crearlo "
                   "(alguien lo cambió o el registro no es nuestro); no toqué nada.",
                   f"I reject the backup {limpio(respaldo)}: its fingerprint does not match the one I recorded when I "
                   "created it (someone changed it or the log is not ours); I touched nothing.")
    return datos


def aplicar(archivo: str | Path, nuevo: bytes, tipo: str, cambios: list[str],
            registro: str | Path = REGISTRO_DEFECTO, raiz: str | Path | None = None) -> Path:
    """Guarda respaldo, escribe `nuevo` y anota en el registro. Devuelve la ruta del respaldo.

    Con `raiz` (el repo que se escanea), el archivo se vuelve a validar con `resolver_en_raiz` justo antes de
    escribir (sin enlaces, dentro de la raíz). El original se abre con `O_NOFOLLOW` y se comprueba por inodo que
    es el mismo que se leyó."""
    if raiz is not None:
        try:
            archivo, _ = resolver_en_raiz(Path(raiz).resolve(), Path(os.path.abspath(raiz)), str(archivo), True)
        except (RutaNoPermitida, RutaNoEncontrada) as e:
            raise RutaNoPermitida(f"No cambié nada: {e} / I changed nothing: {e}") from e
    archivo = Path(archivo).resolve()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd_leer = os.open(archivo, flags)
    with os.fdopen(fd_leer, "rb") as fl:
        st0 = os.fstat(fl.fileno())
        original = fl.read()
    ahora = _dt.datetime.now()
    respaldo = None
    for _ in range(50):
        respaldo = _ruta_respaldo(archivo, ahora)
        try:
            crear_exclusivo(respaldo, original, stat.S_IMODE(st0.st_mode) or 0o600)   # O_EXCL|O_NOFOLLOW (S-03)
            break
        except FileExistsError:
            continue
    else:  # pragma: no cover
        raise OSError("no pude crear un respaldo nuevo; no se cambió nada / I could not create a new backup; nothing changed")
    try:
        os.utime(respaldo, ns=(st0.st_atime_ns, st0.st_mtime_ns), follow_symlinks=False)   # como copy2
    except (OSError, NotImplementedError):
        pass
    if leer_sin_enlaces(respaldo) != original:
        raise OSError(f"el respaldo {respaldo} no quedó idéntico; no se cambió nada")
    fd = os.open(archivo, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))   # misma ruta: conserva dueño y permisos
    with os.fdopen(fd, "wb") as f:
        st1 = os.fstat(f.fileno())
        if (st1.st_dev, st1.st_ino) != (st0.st_dev, st0.st_ino):
            raise OSError(f"{archivo} cambió mientras lo leía; no se cambió nada / changed while I was reading it; nothing changed")
        f.truncate(0)
        f.write(nuevo)
    reg = Path(registro)
    entradas = _leer_registro(reg)
    entradas.append({
        "archivo": str(archivo),
        "respaldo": str(respaldo),
        "fecha": ahora.isoformat(timespec="seconds"),
        "tipo": tipo,
        "cambios": cambios,
        "sha256_antes": _sha(original),
        "sha256_despues": _sha(nuevo),
        "deshecho": False,
    })
    _guardar_registro(reg, entradas)
    return respaldo


def deshacer(archivo: str | Path, registro: str | Path = REGISTRO_DEFECTO, forzar: bool = False) -> Path:
    """Restaura el último respaldo de `archivo`. Devuelve la ruta del respaldo usado.

    R27.9 (S-04): el registro puede venir del repo; el respaldo se revisa con `_respaldo_valido` antes de tocar nada."""
    archivo = Path(archivo).resolve()
    reg = Path(registro)
    entradas = _leer_registro(reg)
    entrada = next((e for e in reversed(entradas)
                    if e.get("archivo") == str(archivo) and not e.get("deshecho")), None)
    if entrada is None:
        # Sin registro: se usa el respaldo más reciente junto al archivo (con las mismas revisiones, salvo la huella).
        candidatos = sorted(archivo.parent.glob(archivo.name + SUFIJO + "*"))
        if not candidatos:
            raise FileNotFoundError(f"no hay arreglos ni respaldos para {archivo}")
        respaldo = candidatos[-1]
        datos = _respaldo_valido(archivo, respaldo, None)
    else:
        respaldo = Path(str(entrada.get("respaldo", "")))
        if not os.path.lexists(respaldo):
            raise FileNotFoundError(f"falta el respaldo {respaldo}")
        sha_antes = entrada.get("sha256_antes")
        if not isinstance(sha_antes, str):
            raise RespaldoInseguro(f"Rechazo el registro: no trae la huella del respaldo; no toqué nada. / "
                                   f"I reject the log entry: it has no backup fingerprint; I touched nothing.")
        datos = _respaldo_valido(archivo, respaldo, sha_antes)
        if archivo.exists() and _sha(archivo.read_bytes()) != entrada["sha256_despues"] and not forzar:
            raise RuntimeError(f"{archivo} cambió después del arreglo; no lo toco. "
                               f"El respaldo sigue en {respaldo} (usa --forzar si de verdad quieres volver a él)")
    fd = os.open(archivo, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "wb") as f:
        f.write(datos)
    if entrada is not None:
        entrada["deshecho"] = True
        entrada["fecha_deshecho"] = _dt.datetime.now().isoformat(timespec="seconds")
        _guardar_registro(reg, entradas)
    return respaldo


def registrar_copia(original: str | Path, copia: str | Path, tipo: str, cambios: list[str],
                    nuevo: bytes, registro: str | Path = REGISTRO_DEFECTO) -> None:
    """Anota en el registro una prueba en copia (el original no se tocó)."""
    reg = Path(registro)
    entradas = _leer_registro(reg)
    entradas.append({
        "modo": "copia",
        "archivo": str(Path(original).resolve()),
        "copia": str(Path(copia).resolve()),
        "fecha": _dt.datetime.now().isoformat(timespec="seconds"),
        "tipo": tipo,
        "cambios": cambios,
        "sha256_despues": _sha(nuevo),
        "deshecho": True,  # nada que deshacer: el original no cambió
    })
    _guardar_registro(reg, entradas)


def anotar_verificacion(archivo: str | Path, verificacion: dict,
                        registro: str | Path = REGISTRO_DEFECTO, copia: bool = False) -> None:
    """Agrega `verificacion` a la última entrada de `archivo` (aplicada o de copia)."""
    archivo = str(Path(archivo).resolve())
    reg = Path(registro)
    entradas = _leer_registro(reg)
    for e in reversed(entradas):
        if e.get("archivo") == archivo and (e.get("modo") == "copia") == copia:
            e["verificacion"] = verificacion
            break
    else:
        raise KeyError(f"no hay entrada en el registro para {archivo}")
    _guardar_registro(reg, entradas)
