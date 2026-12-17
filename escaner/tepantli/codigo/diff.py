"""Modo diff: revisar solo las líneas que AGREGA un PR o commit.

Usa `git diff -U0 BASE...HEAD` (cambios desde el ancestro común con BASE). Si
no hay ancestro común (historias distintas o clon superficial), usa
`git diff -U0 BASE`, que compara BASE contra la copia de trabajo.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class ErrorDiff(RuntimeError):
    pass


def _git(carpeta: Path, *args: str) -> subprocess.CompletedProcess:
    try:
        return _correr_git(carpeta, *args)
    except subprocess.TimeoutExpired as e:
        raise ErrorDiff(f"git tardó más de {e.timeout:.0f} s y se canceló") from e
    except OSError as e:
        raise ErrorDiff(f"no pude correr git: {e}") from e


def _correr_git(carpeta: Path, *args: str) -> subprocess.CompletedProcess:
    from ..seguro import programa_en_path   # S38-12: nunca un git.exe/git.bat de la carpeta actual (repo escaneado)
    git = programa_en_path("git")
    if git is None:
        raise FileNotFoundError("git no está en el PATH / git is not on PATH")
    return subprocess.run(
        [git, "-C", str(carpeta), "-c", "core.quotepath=off",
         # el repo escaneado puede no ser de confianza: que su configuración no ejecute programas
         "-c", "core.fsmonitor=false", *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        # R33 (O-039): sin stdin heredado. Dentro del servidor MCP, stdin es el pipe del cliente y otro hilo
        # está leyéndolo; en Windows un git que hereda ese pipe se queda esperando. Tampoco pide credenciales.
        stdin=subprocess.DEVNULL, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, timeout=120,
    )


def raiz_repo(carpeta: Path) -> Path:
    r = _git(carpeta, "rev-parse", "--show-toplevel")
    if r.returncode != 0:
        raise ErrorDiff(f"{carpeta} no está dentro de un repositorio git: {r.stderr.strip()}")
    return Path(r.stdout.strip()).resolve()


def texto_diff(carpeta: Path, base: str) -> str:
    """Devuelve el diff unificado sin contexto (-U0) contra `base`."""
    if _git(carpeta, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}").returncode != 0:
        raise ErrorDiff(f"no encuentro la referencia git '{base}' (¿falta `git fetch` o fetch-depth: 0?)")
    opciones = ["diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=AMRC", "-M"]
    if _git(carpeta, "merge-base", base, "HEAD").returncode == 0:
        r = _git(carpeta, *opciones, f"{base}...HEAD")
    else:
        r = _git(carpeta, *opciones, base)
    if r.returncode != 0:
        raise ErrorDiff(f"git diff falló: {r.stderr.strip()}")
    return r.stdout


def lineas_agregadas(diff: str) -> dict[str, set[int]]:
    """Del texto de `git diff -U0` saca {ruta_en_repo: {números de línea nuevos}}."""
    resultado: dict[str, set[int]] = {}
    actual: str | None = None
    linea_nueva = 0
    for linea in diff.splitlines():
        if linea.startswith("+++ "):
            ruta = linea[4:].rstrip("\t")
            if ruta == "/dev/null":
                actual = None
            else:
                if ruta.startswith('"') and ruta.endswith('"'):
                    ruta = ruta[1:-1]
                actual = ruta[2:] if ruta.startswith("b/") else ruta
                resultado.setdefault(actual, set())
            continue
        if linea.startswith("--- ") or linea.startswith("diff --git"):
            continue
        m = _HUNK.match(linea)
        if m:
            linea_nueva = int(m.group(1))
            continue
        if actual is None:
            continue
        if linea.startswith("+"):
            resultado[actual].add(linea_nueva)
            linea_nueva += 1
        elif linea.startswith(" "):
            linea_nueva += 1
        # las líneas "-" no avanzan el contador del archivo nuevo
    return {k: v for k, v in resultado.items() if v}


def cambios_relativos(carpeta_escaneo: str | Path, base: str) -> dict[str, set[int]]:
    """Líneas agregadas, con rutas relativas a la carpeta que se escanea."""
    carpeta = Path(carpeta_escaneo).resolve()
    if carpeta.is_file():
        carpeta_git = carpeta.parent
    else:
        carpeta_git = carpeta
    raiz = raiz_repo(carpeta_git)
    agregadas = lineas_agregadas(texto_diff(carpeta_git, base))
    salida: dict[str, set[int]] = {}
    for ruta_repo, lineas in agregadas.items():
        absoluta = (raiz / ruta_repo).resolve()
        if carpeta.is_file():
            if absoluta == carpeta:
                salida[carpeta.name] = lineas
            continue
        try:
            rel = absoluta.relative_to(carpeta).as_posix()
        except ValueError:
            continue  # fuera de la carpeta escaneada
        salida[rel] = lineas
    return salida
