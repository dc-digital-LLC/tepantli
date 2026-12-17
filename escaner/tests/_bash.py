"""Ayudante de pruebas (R33, O-039): encuentra un `bash` que sirva de verdad.

En Windows, `bash` del PATH suele ser el de WSL (C:\\Windows\\System32\\bash.exe), que sin distribución instalada solo
imprime un aviso en UTF-16 y falla. Se prefiere el bash de Git for Windows y se comprueba que el candidato ejecute algo.
"""
import functools
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _funciona(ruta: str) -> bool:
    try:
        r = subprocess.run([ruta, "-c", "echo ok"], capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() == b"ok"


@functools.lru_cache(maxsize=1)
def bash_real() -> str | None:
    """Ruta de un bash que ejecuta órdenes, o None si no hay (por ejemplo, solo el de WSL sin distribución)."""
    candidatos: list[str] = []
    if sys.platform == "win32":
        for var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
            base = os.environ.get(var)
            if not base:
                continue
            sub = Path(base) / ("Programs" if var == "LOCALAPPDATA" else "") / "Git"
            candidatos += [str(sub / "bin" / "bash.exe"), str(sub / "usr" / "bin" / "bash.exe")]
    hallado = shutil.which("bash")
    if hallado:
        candidatos.append(hallado)
    for c in dict.fromkeys(candidatos):
        if Path(c).is_file() and _funciona(c):
            return c
    return None
