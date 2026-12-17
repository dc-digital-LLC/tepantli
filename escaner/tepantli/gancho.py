"""`pqc-scan gancho instalar|quitar|probar` (R9.3): revisión antes de cada commit.

El gancho (`.git/hooks/pre-commit`) lo escribe SOLO el comando `gancho instalar`, cuando tú lo corres.
No pisa un gancho que ya exista (avisa y te dice cómo encadenarlo). Al hacer `git commit` revisa solo lo
que entra en el commit (`git diff --cached`): las líneas nuevas de los archivos preparados, tal como
quedarían en el commit, y bloquea los **rojos nuevos de producción**. `git commit --no-verify` lo salta.

Sin red. La salida lleva regla, algoritmo, archivo, línea y el arreglo corto: nunca el texto de tu código.
Los archivos del commit se copian a una carpeta temporal para revisarlos y se borran al terminar.
"""
from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from .codigo.diff import ErrorDiff, lineas_agregadas, raiz_repo
from .codigo.escaner import escanear_ruta

MARCA = "# pqc-scan gancho"
MAX_BYTES = 2_000_000
OPCIONES_GIT = ["-c", "core.quotepath=off", "-c", "core.fsmonitor=false"]

T = {
    "es": {
        "no_repo": "Esta carpeta no está dentro de un repositorio git.",
        "ya": "El gancho de pqc-scan ya está instalado en {ruta}.",
        "ok": "Listo: instalé el gancho en {ruta}. Antes de cada commit revisa solo lo que entra en él y bloquea rojos nuevos. "
              "Para saltarlo una vez: git commit --no-verify. Para quitarlo: pqc-scan gancho quitar.",
        "existe": "Ya existe un gancho pre-commit en {ruta} y NO lo toqué. Para sumar pqc-scan, agrega esta línea a ese archivo "
                  "(antes de su final):\n    pqc-scan gancho ejecutar || exit 1\nSi usas el framework pre-commit, mejor agrega el hook `pqc-scan` "
                  "de .pre-commit-hooks.yaml.",
        "quitado": "Quité el gancho de pqc-scan ({ruta}).",
        "no_nuestro": "El gancho en {ruta} no lo puso pqc-scan; no lo toqué. Si agregaste a mano la línea `pqc-scan gancho ejecutar`, quítala tú.",
        "no_hay": "No hay gancho pre-commit en {ruta}; nada que quitar.",
        "nada": "No hay archivos preparados (git add): nada que revisar.",
        "bloqueado": "pqc-scan: este commit mete criptografía vieja en rojo ({n}). No se hizo el commit.",
        "linea": "  - {regla} {algoritmo} en {donde}: {arreglo}",
        "como": "Cámbialo y vuelve a intentar. Si es a propósito: comenta la línea con `pqc-scan: ignorar`, apruébalo en excepciones.json, "
                "o salta la revisión una vez con git commit --no-verify.",
        "pasa": "pqc-scan: sin rojos nuevos en lo que entra en este commit.",
        "amarillos": " ({n} amarillo(s) para planear con calma; no bloquean).",
        "sin_pqc": "pqc-scan: el gancho no encontró pqc-scan para correr; el commit sigue sin revisión. Reinstálalo o quita el gancho.",
        "probar_instalado": "Gancho instalado: sí ({ruta}).", "probar_no": "Gancho instalado: no (corre `pqc-scan gancho instalar`).",
        "probar_bloq": "Con lo que está preparado ahora, el gancho BLOQUEARÍA el commit.",
        "probar_pasa": "Con lo que está preparado ahora, el gancho dejaría pasar el commit.",
        "ayuda_exc": "excepciones.json (por defecto: excepciones.json o .pqc/excepciones.json en la raíz del repo, si existe)",
    },
}


def _git(carpeta: Path, *args: str, texto: bool = True) -> subprocess.CompletedProcess:
    from .seguro import programa_en_path   # S38-12: nunca un git.exe/git.bat de la carpeta actual (repo)
    git = programa_en_path("git")
    if git is None:
        raise FileNotFoundError("git no está en el PATH / git is not on PATH")
    return subprocess.run([git, "-C", str(carpeta), *OPCIONES_GIT, *args], capture_output=True,
                          stdin=subprocess.DEVNULL, text=texto, **({"encoding": "utf-8", "errors": "replace"} if texto else {}))


def _ruta_gancho(carpeta: Path) -> Path:
    r = _git(carpeta, "rev-parse", "--git-path", "hooks/pre-commit")
    if r.returncode != 0:
        raise ErrorDiff(T["es"]["no_repo"])
    p = Path(r.stdout.strip())
    return (p if p.is_absolute() else carpeta / p).resolve()


def _script() -> str:
    py = sys.executable.replace('"', "")
    return f'''#!/bin/sh
{MARCA} (lo escribió `pqc-scan gancho instalar`; quítalo con `pqc-scan gancho quitar`)
# Revisa solo lo que entra en el commit y bloquea rojos nuevos. Se salta con: git commit --no-verify
# Sin red: no manda tu código a ningún lado.
if command -v pqc-scan >/dev/null 2>&1; then
  pqc-scan gancho ejecutar
  exit $?
fi
if [ -x "{py}" ] && "{py}" -c "import tepantli" >/dev/null 2>&1; then
  "{py}" -m tepantli gancho ejecutar
  exit $?
fi
echo "{T["es"]["sin_pqc"]}" >&2
exit 0
'''


# ------------------------------------------------------------------ la revisión
def _excepciones(raiz: Path, ruta: str | None) -> dict[str, str]:
    from . import excepciones as E
    candidatos = [Path(ruta)] if ruta else [raiz / "excepciones.json", raiz / ".pqc" / "excepciones.json"]
    for c in candidatos:
        if c.is_file():
            from .seguro import cargar_json_tope
            return E.vigentes(cargar_json_tope(c))
    return {}


def revisar_commit(carpeta: str | Path = ".", excepciones: str | None = None, excluir: list[str] | None = None) -> dict:
    """Escanea lo preparado (git add) y devuelve {"bloqueantes": [...], "amarillos": n, "archivos": n}."""
    carpeta = Path(carpeta).resolve()
    raiz = raiz_repo(carpeta)
    nombres = _git(raiz, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").stdout.split("\0")
    nombres = [n for n in nombres if n]
    if not nombres:
        return {"bloqueantes": [], "amarillos": 0, "archivos": 0}
    d = _git(raiz, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
             "--diff-filter=ACMR", "-M")
    lineas = lineas_agregadas(d.stdout)
    # No se siguen enlaces simbólicos ni submódulos (modo 120000 / 160000).
    raros = set()
    idx = _git(raiz, "ls-files", "-s", "-z", "--", *nombres).stdout
    for entrada in idx.split("\0"):
        m = re.match(r"(\d+) [0-9a-f]+ \d\t(.*)", entrada)
        if m and m.group(1) in ("120000", "160000"):
            raros.add(m.group(2))
    with tempfile.TemporaryDirectory(prefix="pqc-gancho-") as tmp:
        tmp = Path(tmp)
        binarios = set()
        for n in nombres:
            if n in raros:
                continue
            blob = _git(raiz, "show", f":{n}", texto=False)
            if blob.returncode != 0 or len(blob.stdout) > MAX_BYTES:
                continue
            destino = tmp / n
            destino.parent.mkdir(parents=True, exist_ok=True)
            destino.write_bytes(blob.stdout)
            if b"\0" in blob.stdout:
                binarios.add(n)
        for ign in (".pqcignore",):
            if (raiz / ign).is_file():
                (tmp / ign).write_bytes((raiz / ign).read_bytes())
        hallazgos = escanear_ruta(tmp, excluir=excluir or [])
    vigentes = _excepciones(raiz, excepciones)
    from .reportes.plan import coincide
    bloq, amarillos = [], 0
    for h in hallazgos:
        a = h.archivo
        nuevo = a in binarios or (a in lineas and (h.linea is None or h.linea in lineas[a]))
        if not nuevo:
            continue
        hd = h.a_dict()
        if h.nivel == "amarillo":
            amarillos += 1
        elif h.nivel == "rojo" and h.contexto == "produccion":
            if any(coincide(k, hd) for k in vigentes):
                continue
            bloq.append(h)
    return {"bloqueantes": bloq, "amarillos": amarillos, "archivos": len(nombres)}


def _arreglo_corto(h) -> str:
    from .reportes.resumen_pr import _arreglo_corto as corto
    return corto(h.a_dict(), "es")


def _imprimir(r: dict, t: dict, salida=sys.stderr) -> None:
    if not r["archivos"]:
        print(t["nada"], file=salida)
        return
    if r["bloqueantes"]:
        print(t["bloqueado"].format(n=len(r["bloqueantes"])), file=salida)
        for h in r["bloqueantes"]:
            donde = f"{h.archivo}:{h.linea}" if h.linea else h.archivo
            print(t["linea"].format(regla=h.regla, algoritmo=h.algoritmo, donde=donde, arreglo=_arreglo_corto(h)), file=salida)
        print(t["como"], file=salida)
    else:
        extra = t["amarillos"].format(n=r["amarillos"]) if r["amarillos"] else ""
        print(t["pasa"] + extra, file=salida)


# ------------------------------------------------------------------ comandos
def registrar(sub) -> None:
    g = sub.add_parser("gancho", help="Revisa antes de cada commit (git pre-commit): bloquea rojos nuevos; sin red")
    gs = g.add_subparsers(dest="accion", required=True)
    for nombre, ayuda in (("instalar", "escribe .git/hooks/pre-commit (solo cuando tú lo corres; no pisa uno existente)"),
                          ("quitar", "quita el gancho si lo puso pqc-scan"),
                          ("probar", "dice si el gancho está instalado y qué haría con lo que tienes preparado (git add)"),
                          ("ejecutar", "la revisión que corre el gancho (también la usa el framework pre-commit)")):
        p = gs.add_parser(nombre, help=ayuda)
        p.add_argument("--carpeta", default=".", help="carpeta dentro del repositorio (por defecto: la actual)")
        if nombre in ("probar", "ejecutar"):
            p.add_argument("--excepciones", metavar="ARCHIVO", help=T["es"]["ayuda_exc"])
            p.add_argument("--excluir", metavar="GLOB", action="append", default=[], help="patrón a ignorar (se repite)")
        p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> int:
    t = T["es"]
    carpeta = Path(args.carpeta)
    ruta = _ruta_gancho(carpeta)
    if args.accion == "instalar":
        if ruta.exists():
            if MARCA in ruta.read_text(encoding="utf-8", errors="replace"):
                print(t["ya"].format(ruta=ruta))
                return 0
            print(t["existe"].format(ruta=ruta))
            return 1
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(_script(), encoding="utf-8")
        ruta.chmod(ruta.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        print(t["ok"].format(ruta=ruta))
        return 0
    if args.accion == "quitar":
        if not ruta.exists():
            print(t["no_hay"].format(ruta=ruta))
            return 0
        if MARCA not in ruta.read_text(encoding="utf-8", errors="replace"):
            print(t["no_nuestro"].format(ruta=ruta))
            return 1
        ruta.unlink()
        print(t["quitado"].format(ruta=ruta))
        return 0
    r = revisar_commit(carpeta, args.excepciones, args.excluir)
    if args.accion == "probar":
        instalado = ruta.exists() and MARCA in ruta.read_text(encoding="utf-8", errors="replace")
        print(t["probar_instalado"].format(ruta=ruta) if instalado else t["probar_no"])
        _imprimir(r, t, sys.stdout)
        print(t["probar_bloq"] if r["bloqueantes"] else t["probar_pasa"])
        return 0
    _imprimir(r, t)
    return 1 if r["bloqueantes"] else 0
