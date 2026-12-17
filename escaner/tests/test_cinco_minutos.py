"""Promesa de la regla de privacidad: instalar y tener un resultado real en menos de 5 minutos con un solo comando.

De punta a punta y SIN red: construye el paquete (wheel) con lo que ya hay en la máquina, lo instala en un venv nuevo
con `--no-index`, corre el comando único que dice el README con la demo incluida, mide el tiempo y comprueba que hubo
un resultado real (semáforo y hallazgos) y que ningún proceso intentó abrir una conexión de red.

Tope de tiempo ajustable: PQC_TOPE_CINCO_MIN_SEG (por defecto 300 s). Es lenta: omítela con `-m "not slow"`.
"""
from __future__ import annotations

import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import time

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
ESCANER = RAIZ / "escaner"
TOPE_SEG = float(os.environ.get("PQC_TOPE_CINCO_MIN_SEG", "300"))
COMANDO_DEMO = "bash instalar.sh pruebas/demo/tienda"
PS1_DEMO = r"-Ruta pruebas\demo\tienda"

# Guardia de sockets para procesos hijos: cualquier intento de conexión se anota y falla.
GUARDIA = '''
import os, socket
_LOG = os.environ["PQC_GUARDIA_LOG"]
def _prohibido(*a, **k):
    with open(_LOG, "a") as f:
        f.write("conexion: %r\\n" % (a[:2],))
    raise OSError("sin red: la guardia de la prueba bloquea las conexiones")
socket.getaddrinfo = _prohibido
socket.create_connection = _prohibido
_orig = socket.socket.connect
def _connect(self, address):
    if self.family == getattr(socket, "AF_UNIX", -1):
        return _orig(self, address)
    _prohibido(address)
socket.socket.connect = _connect
socket.socket.connect_ex = lambda self, address: _prohibido(address)
'''


def comandos_de_readme_y_primeros_pasos():
    return {
        "README.md (ES y EN)": (RAIZ / "README.md").read_text(encoding="utf-8"),
        "primeros-pasos.html": (RAIZ / "pagina" / "primeros-pasos.html").read_text(encoding="utf-8"),
        "getting-started.html": (RAIZ / "pagina" / "en" / "getting-started.html").read_text(encoding="utf-8"),
    }


def test_readme_y_primeros_pasos_dicen_el_mismo_comando_de_la_demo():
    for nombre, t in comandos_de_readme_y_primeros_pasos().items():
        assert COMANDO_DEMO in t, f"{nombre} no dice «{COMANDO_DEMO}»"
        assert "<code>" + COMANDO_DEMO + "</code>" in t or "\n" + COMANDO_DEMO + "\n" in t, nombre
    readme = (RAIZ / "README.md").read_text(encoding="utf-8")
    assert readme.count("\n" + COMANDO_DEMO + "\n") == 2          # una vez en español y una en inglés
    for nombre in ("primeros-pasos.html", "getting-started.html"):
        assert PS1_DEMO.replace("\\", "\\") in comandos_de_readme_y_primeros_pasos()[nombre]
    assert "5 minutos" in readme and "5 minutes" in readme
    # la demo existe y el instalador acepta la carpeta como argumento
    assert (RAIZ / "pruebas" / "demo" / "tienda").is_dir()
    assert '${1:-.}' in (RAIZ / "instalar.sh").read_text(encoding="utf-8")
    assert "-Ruta" in (RAIZ / "instalar.ps1").read_text(encoding="utf-8")


def _comando_del_readme() -> list[str]:
    """El comando único tal como lo dice el README (primer bloque ```bash con la demo)."""
    m = re.search(r"```bash\n(" + re.escape(COMANDO_DEMO) + r")\n```", (RAIZ / "README.md").read_text(encoding="utf-8"))
    assert m, "el README no trae el comando de la demo en un bloque de código"
    return shlex.split(m.group(1))


def test_la_guardia_de_sockets_bloquea_y_anota(tmp_path):
    (tmp_path / "sitecustomize.py").write_text(GUARDIA, encoding="utf-8")
    log = tmp_path / "log.txt"
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "PQC_GUARDIA_LOG": str(log)}
    r = subprocess.run([sys.executable, "-c", "import socket; socket.create_connection(('example.com', 80))"],
                       env=env, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode != 0 and log.read_text().startswith("conexion")


@pytest.mark.slow
def test_instalar_y_ver_un_resultado_real_en_menos_de_5_minutos_sin_red(tmp_path):
    if shutil.which("bash") is None:
        pytest.skip("hace falta bash")
    if sys.platform == "win32":
        pytest.skip("instalar.sh usa $VENV/bin (POSIX); en Windows lo cubre el trabajo `windows-instalar` con instalar.ps1")
    py3 = shutil.which("python3")
    if py3 is None:
        pytest.skip("hace falta `python3` en el PATH (instalar.sh lo usa para crear su entorno)")
    # 1. construir el paquete localmente (sin red: con el setuptools que ya está en la máquina)
    ruedas = tmp_path / "ruedas"
    ruedas.mkdir()
    b = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-build-isolation", "--no-deps", "--no-index", "-q",
                        "-w", str(ruedas), str(ESCANER)], capture_output=True, text=True, encoding="utf-8", timeout=300)
    if b.returncode != 0:
        pytest.skip(f"no se pudo construir el paquete sin red (¿falta setuptools local?): {b.stderr[-300:]}")
    rueda = next(ruedas.glob("tepantli-*.whl"))
    # instalar.sh crea su venv con el `python3` del PATH y --system-site-packages: lo que cuenta es lo que ese
    # entorno ve (no sys.executable, que puede ser otro venv). Se comprueba igual que lo haría el instalador.
    sonda = tmp_path / "sonda"
    v = subprocess.run([py3, "-m", "venv", "--system-site-packages", str(sonda)], capture_output=True, text=True, encoding="utf-8", timeout=120)
    if v.returncode != 0:
        pytest.skip(f"no se pudo crear el entorno de sonda con {py3}: {v.stderr[-200:]}")
    c = subprocess.run([str(sonda / "bin" / "python"), "-c", "import cryptography"], capture_output=True, text=True, encoding="utf-8", timeout=60)
    if c.returncode != 0:
        pytest.skip(f"el `python3` del PATH ({py3}) no tiene `cryptography` ya instalada y sin red no se puede bajar")

    # 2. guardia de sockets para TODOS los procesos de Python del comando (pip, pqc-scan, doctor)
    guardia = tmp_path / "guardia"
    guardia.mkdir()
    (guardia / "sitecustomize.py").write_text(GUARDIA, encoding="utf-8")
    log = tmp_path / "conexiones.txt"
    log.write_text("")
    env = {**os.environ,
           "PQC_SIN_PIPX": "1", "PQC_VENV": str(tmp_path / "venv"), "PQC_VENV_SISTEMA": "1",
           "PQC_PIP_OPCIONES": "--no-index --no-build-isolation", "PQC_FUENTE": str(rueda),
           "PYTHONPATH": str(guardia), "PQC_GUARDIA_LOG": str(log), "HOME": str(tmp_path),
           "PIP_NO_INDEX": "1", "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9"}

    # 3. el comando único del README, y se mide
    t0 = time.monotonic()
    r = subprocess.run(_comando_del_readme(), cwd=RAIZ, env=env, capture_output=True, text=True, encoding="utf-8", timeout=TOPE_SEG + 60)
    seg = time.monotonic() - t0
    print(f"instalar.sh + demo: {seg:.1f} s (tope {TOPE_SEG:.0f} s)")
    assert r.returncode == 0, r.stdout[-800:] + r.stderr[-800:]
    assert seg < TOPE_SEG, f"tardó {seg:.0f} s; la promesa es menos de 5 minutos (tope ajustable con PQC_TOPE_CINCO_MIN_SEG)"

    # 4. resultado real: semáforo y hallazgos con regla, archivo y línea
    out = r.stdout
    assert re.search(r"Semáforo: (ROJO|AMARILLO|VERDE)\s+\(rojo \d+, amarillo \d+, verde \d+\)", out), out[:600]
    assert re.search(r"\[(ROJO|AMARILLO)\] PQC-[A-Z0-9]+-\d+ .* — \S+:\d+", out), out[:600]
    assert "app/pagos.py" in out and "PQC-RSA-001" in out
    assert "pqc-scan doctor" in out
    # 5. nada salió a la red, y la demo no se tocó (solo mira)
    assert log.read_text() == "", log.read_text()
    assert not list((RAIZ / "pruebas" / "demo" / "tienda").rglob(".pqc"))
    assert (tmp_path / "venv" / "bin" / "pqc-scan").is_file()
