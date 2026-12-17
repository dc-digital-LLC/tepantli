#!/usr/bin/env python3
"""Arma `pqc-scan.pyz`: un solo archivo que se corre con `python3 pqc-scan.pyz ...` sin instalar.
Builds `pqc-scan.pyz`: a single file you run with `python3 pqc-scan.pyz ...`, no install.

Solo biblioteca estándar (zipfile). No sube ni descarga nada. `cryptography` NO va dentro.
Stdlib only (zipfile). Nothing is uploaded or downloaded. `cryptography` is NOT bundled.

Uso / Usage:  python3 hacer_pyz.py [-o SALIDA.pyz]     (por defecto / default: ./pqc-scan.pyz)
Salida reproducible: archivos en orden fijo, fechas fijas (1980-01-01), permisos fijos.
Reproducible output: fixed file order, fixed dates (1980-01-01), fixed permissions.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import sys
import tempfile
import zipfile

AQUI = pathlib.Path(__file__).resolve().parent
EXCLUIR_DIRS = {"__pycache__", "tests", "build", "dist"}
EXCLUIR_EXT = {".pyc", ".pyo"}
FECHA_FIJA = 315532800  # 1980-01-01 00:00:00 UTC, el mínimo que admite zip


def _copiar_paquete(destino: pathlib.Path) -> int:
    n = 0
    origen = AQUI / "tepantli"
    for raiz, dirs, archivos in os.walk(origen):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUIR_DIRS and not d.endswith(".egg-info"))
        for nombre in sorted(archivos):
            p = pathlib.Path(raiz) / nombre
            if p.suffix in EXCLUIR_EXT or p.is_symlink() or nombre == ".gitignore":
                continue
            rel = p.relative_to(AQUI)
            d = destino / rel
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, d)
            n += 1
    return n


def _zip_ordenado(origen: pathlib.Path, salida: pathlib.Path, interprete: str) -> None:

    with open(salida, "wb") as f:
        f.write(b"#!" + interprete.encode() + b"\n")
        with zipfile.ZipFile(f, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for p in sorted(origen.rglob("*"), key=lambda q: q.relative_to(origen).as_posix()):
                if p.is_file():
                    z.write(p, p.relative_to(origen).as_posix())


def construir(salida: pathlib.Path) -> int:
    with tempfile.TemporaryDirectory(prefix="pqc-pyz-") as tmp:
        t = pathlib.Path(tmp) / "src"
        t.mkdir()
        n = _copiar_paquete(t)
        # zipapp con main= descarta el código de salida; por eso va nuestro propio __main__.py
        # (zipapp's main= drops the exit code, so we ship our own __main__.py)
        (t / "__main__.py").write_text(
            "import sys\nfrom tepantli.cli import main\nsys.exit(main())\n", encoding="utf-8")
        for p in [*t.rglob("*")]:
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
            os.utime(p, (FECHA_FIJA, FECHA_FIJA))
        salida.parent.mkdir(parents=True, exist_ok=True)
        # zipapp de Python 3.10 no ordena las entradas (3.11+ sí): se arma el .zip aquí, ordenado,
        # para que el resultado sea idéntico en todas las versiones (reproducible).
        _zip_ordenado(t, salida, "/usr/bin/env python3")
    os.chmod(salida, 0o755)
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Arma pqc-scan.pyz / Build pqc-scan.pyz")
    ap.add_argument("-o", "--salida", default="pqc-scan.pyz", help="archivo de salida / output file")
    a = ap.parse_args(argv)
    salida = pathlib.Path(a.salida).resolve()
    n = construir(salida)
    print(f"Listo / Done: {salida} ({n} archivos / files, {salida.stat().st_size} bytes)")
    print("Pruébalo / Try it: python3 " + str(salida) + " doctor")
    return 0


if __name__ == "__main__":
    sys.exit(main())
