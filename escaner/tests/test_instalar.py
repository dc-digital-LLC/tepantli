"""Instaladores (R8.20): instalar.ps1 estático, instalar.sh con doctor, y la instalación limpia cronometrada (opcional)."""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

import pytest

from _bash import bash_real

RAIZ = pathlib.Path(__file__).resolve().parents[2]
PS1 = (RAIZ / "instalar.ps1").read_text(encoding="utf-8")
SH = (RAIZ / "instalar.sh").read_text(encoding="utf-8")


def test_ps1_no_descarga_ni_pide_administrador():
    bajo = PS1.lower()
    for malo in ("invoke-webrequest", "invoke-restmethod", "iwr ", "curl", "wget", "start-bitstransfer",
                 "downloadfile", "downloadstring", "-verb runas", "runas", "net.webclient", "iex ", "invoke-expression"):
        assert malo not in bajo, malo
    assert not re.search(r"https?://", PS1)
    assert "set-executionpolicy" not in bajo and "reg add" not in bajo  # no toca la configuración del sistema


def test_ps1_hace_lo_mismo_que_el_sh():
    assert PS1.isascii()  # PowerShell 5 lee mal los acentos de un archivo sin BOM
    assert "pqc-scan doctor" in PS1 or "& $PQC doctor" in PS1
    assert "3, 10" in PS1 and "pipx" in PS1 and "LOCALAPPDATA" in PS1
    assert "pyproject.toml" in PS1 and "escaner" in PS1  # instala desde la carpeta del repo
    assert "-Probar" in PS1 or "$Probar" in PS1
    assert PS1.count("{") == PS1.count("}") and PS1.count("(") == PS1.count(")")
    assert "codigo $Objetivo" in PS1


def test_sh_corre_doctor_y_es_portable():
    assert '"$PQC" doctor' in SH and "3, 10" in SH
    assert "readlink -f" not in SH and "sed -i" not in SH and "date -d" not in SH and "grep -P" not in SH  # sin GNU-ismos
    assert "http" not in SH.replace("https://github.com/<ORGANIZACION>/tepantli", "")
    bash = bash_real()   # en Windows, el de Git for Windows (el de WSL sin distribución no sirve)
    if bash:
        assert subprocess.run([bash, "-n", str(RAIZ / "instalar.sh")]).returncode == 0


@pytest.mark.skipif(not shutil.which("pwsh"), reason="no hay pwsh en este entorno")
def test_ps1_modo_probar_con_pwsh(tmp_path):
    r = subprocess.run(["pwsh", "-NoProfile", "-File", str(RAIZ / "instalar.ps1"), "-Probar"], cwd=tmp_path,
                       capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 0 and "no se instala nada" in r.stdout and not list(tmp_path.iterdir())


@pytest.mark.skipif(not os.environ.get("PQC_PRUEBA_INSTALACION"),
                    reason="usa pip con red; actívala con PQC_PRUEBA_INSTALACION=1")
def test_instalacion_limpia_cronometrada(tmp_path):
    proyecto = tmp_path / "proy"
    proyecto.mkdir()
    (proyecto / "a.py").write_text("k = RSA.generate(2048)\n", encoding="utf-8")
    env = {**os.environ, "PQC_SIN_PIPX": "1", "PQC_VENV": str(tmp_path / "venv")}
    env.pop("PYTHONPATH", None)
    t0 = time.time()
    r = subprocess.run(["bash", str(RAIZ / "instalar.sh")], cwd=proyecto, env=env, capture_output=True, text=True, encoding="utf-8", timeout=300)
    seg = time.time() - t0
    assert r.returncode == 0, r.stderr
    assert "pqc-scan doctor" in r.stdout and "Semáforo general" in r.stdout and "PQC-RSA-001" in r.stdout
    assert seg < 300  # meta: menos de 5 minutos
    print(f"instalación limpia + doctor + escaneo: {seg:.1f} s")


# ---- R38 (cinco minutos): mensajes del instalador en ES/EN, errores claros y --version
def _sh(env_extra, *args, cwd=None):
    import os
    env = {**os.environ, **env_extra}
    bash = bash_real()   # R45: en Windows, el de Git for Windows (el de WSL sin distribución no sirve)
    if bash is None:
        pytest.skip("hace falta un bash que funcione (en Windows, el de Git for Windows; el de WSL sin distribución no sirve)")
    return subprocess.run([bash, str(RAIZ / "instalar.sh"), *args], cwd=cwd, env=env, capture_output=True,
                          text=True, encoding="utf-8", timeout=120)


def test_instalar_sh_carpeta_inexistente_avisa_en_es_y_en(tmp_path):
    for idioma, frase in (("es", "No existe la carpeta"), ("en", "does not exist")):
        r = _sh({"PQC_IDIOMA": idioma}, str(tmp_path / "no-existe"))
        assert r.returncode == 2 and frase in r.stderr, r.stderr


def test_instalar_sh_tiene_pares_es_en_y_errores_claros():
    for clave in ("python3-venv", "pip no pudo instalar", "pip could not install", "Installing in a local environment",
                  "Checking that everything is ready", "To scan again"):
        assert clave in SH, clave


@pytest.mark.skipif(sys.platform == "win32", reason="usa una tubería de shell POSIX")
def test_version_y_tuberia_cerrada_sin_traceback():
    import os
    env = {**os.environ, "PYTHONPATH": str(RAIZ / "escaner")}
    r = subprocess.run([sys.executable, "-m", "tepantli", "--version"], env=env, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0 and r.stdout.startswith("pqc-scan ")
    p = subprocess.run(f'"{sys.executable}" -m tepantli codigo "{RAIZ / "pruebas" / "demo" / "tienda"}" | head -n 1',
                       shell=True, env=env, capture_output=True, text=True, encoding="utf-8")
    assert "Traceback" not in p.stderr and "BrokenPipe" not in p.stderr, p.stderr
