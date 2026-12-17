"""R33 (O-036): instalar desde la rueda en un entorno limpio y correr la demo; y que `publicar.yml`
no pueda subir nada si la etiqueta no coincide con la versión.

Sin funciones nuevas: solo pruebas. La de la rueda corre en CI (matriz de Linux, Windows y macOS) y se salta
solo si no hay forma de construir la rueda (sin setuptools local y sin permiso de bajarlo).
"""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys

import pytest
import yaml

from _bash import bash_real

RAIZ = pathlib.Path(__file__).resolve().parents[2]
ESCANER = RAIZ / "escaner"
PUBLICAR = RAIZ / ".github" / "workflows" / "publicar.yml"
DEMO = RAIZ / "pruebas" / "demo" / "tienda"


def _construir_rueda(destino: pathlib.Path) -> pathlib.Path:
    destino.mkdir()
    base = [sys.executable, "-m", "pip", "wheel", "--no-deps", "-q", "-w", str(destino), str(ESCANER)]
    # 1.º sin red (con el setuptools que ya hay); 2.º, solo en CI, con pip normal (única salida a la red permitida)
    r = subprocess.run(base + ["--no-build-isolation", "--no-index"], capture_output=True, text=True, encoding="utf-8", timeout=300)
    if r.returncode != 0 and os.environ.get("CI"):
        r = subprocess.run(base, capture_output=True, text=True, encoding="utf-8", timeout=600)
    if r.returncode != 0:
        pytest.skip(f"no se pudo construir la rueda (¿falta setuptools usable?): {r.stderr[-300:]}")
    return next(destino.glob("tepantli-*.whl"))


@pytest.mark.slow
def test_instalar_desde_la_rueda_en_un_entorno_limpio_y_correr_la_demo(tmp_path):
    if not DEMO.is_dir():
        pytest.skip("la demo no está en esta copia")
    rueda = _construir_rueda(tmp_path / "ruedas")
    venv = tmp_path / "venv"
    en_ci = bool(os.environ.get("CI"))
    if not en_ci:
        try:
            import cryptography  # noqa: F401
        except ImportError:
            pytest.skip("sin CI y sin `cryptography` ya instalada: no se puede instalar la rueda sin red")
    # En CI: entorno totalmente limpio e instalación normal con sus dependencias (pip es la única salida a la red).
    # Fuera de CI: sin red, hereda solo las dependencias ya instaladas en la máquina.
    opciones_venv = [] if en_ci else ["--system-site-packages"]
    subprocess.run([sys.executable, "-m", "venv", *opciones_venv, str(venv)], check=True, timeout=300)
    bin_ = venv / ("Scripts" if os.name == "nt" else "bin")
    py = bin_ / ("python.exe" if os.name == "nt" else "python")
    if not en_ci and subprocess.run([str(py), "-c", "import cryptography"], capture_output=True, timeout=120).returncode != 0:
        # p. ej. si esta Python vive dentro de un venv: `--system-site-packages` no hereda sus paquetes
        pytest.skip("sin CI: el entorno nuevo no hereda `cryptography` y no se puede instalar sin red")
    # --ignore-installed: con PYTHONPATH apuntando a las fuentes, pip creería que `tepantli` ya está instalado
    opciones_pip = ["--ignore-installed"] + ([] if en_ci else ["--no-deps", "--no-index"])
    i = subprocess.run([str(py), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *opciones_pip, str(rueda)],
                       capture_output=True, text=True, encoding="utf-8", timeout=600)
    if i.returncode != 0 and not en_ci:
        pytest.skip(f"no se pudo instalar la rueda sin red: {i.stderr[-300:]}")
    assert i.returncode == 0, i.stderr[-500:]
    exe = bin_ / ("pqc-scan.exe" if os.name == "nt" else "pqc-scan")
    assert exe.is_file(), "la rueda no instaló el comando pqc-scan"
    # corre desde otra carpeta, sin PYTHONPATH: tiene que salir del paquete instalado y no de las fuentes
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    r = subprocess.run([str(exe), "codigo", str(DEMO)], cwd=tmp_path, env=env, capture_output=True,
                       text=True, encoding="utf-8", timeout=300)
    assert r.returncode in (0, 1), r.stdout[-500:] + r.stderr[-500:]      # 1 = hay rojos; la demo los trae a propósito
    assert re.search(r"Semáforo: (ROJO|AMARILLO|VERDE)", r.stdout), r.stdout[:500]
    assert "PQC-RSA-001" in r.stdout
    de = subprocess.run([str(py), "-c", "import tepantli;print(tepantli.__file__)"], cwd=tmp_path, env=env,
                        capture_output=True, text=True, encoding="utf-8", timeout=60).stdout
    assert str(ESCANER) not in de, de
    assert not list(DEMO.rglob(".pqc")), "la demo no se debe tocar (solo mira)"


# ---------------------------------------------------------------- publicar.yml: etiqueta = versión
def _pasos():
    wf = yaml.safe_load(PUBLICAR.read_text(encoding="utf-8"))
    return wf, wf["jobs"]["construir"]["steps"]


def test_publicar_solo_con_etiquetas_v_y_revisa_la_etiqueta_antes_de_subir():
    wf, pasos = _pasos()
    assert wf[True]["push"]["tags"] == ["v*"] and "branches" not in wf[True]["push"]     # `on` lo lee YAML como True
    nombres = [p.get("name", "") for p in pasos]
    iguales = [i for i, p in enumerate(pasos) if "GITHUB_REF_NAME" in p.get("run", "") and "pyproject.toml" in p.get("run", "")]
    wf2 = yaml.safe_load(PUBLICAR.read_text(encoding="utf-8"))
    subida = [i for i, p in enumerate(wf2["jobs"]["publicar"]["steps"]) if "twine upload" in p.get("run", "")]
    assert len(iguales) == 1 and len(subida) == 1, nombres
    # la subida vive en otro trabajo que `needs: construir`, así que la revisión de la etiqueta siempre va ANTES
    assert wf2["jobs"]["publicar"]["needs"] == "construir"
    # y no pueden existir otras subidas ni «continue-on-error» que dejen pasar la falla
    assert not any("twine upload" in p.get("run", "") for p in pasos)
    assert not pasos[iguales[0]].get("continue-on-error")
    assert "exit 1" in pasos[iguales[0]]["run"]
    assert "if" not in pasos[iguales[0]], "la revisión no puede ser condicional"


def test_s52_03_publicar_separa_construir_de_publicar():
    """S52-03: el trabajo que corre pruebas/dependencias NO tiene id-token; el que publica solo tiene id-token (+ lectura de
    Actions para bajar el paquete), el entorno `pypi` y `needs`; ninguno guarda credenciales del checkout."""
    wf = yaml.safe_load(PUBLICAR.read_text(encoding="utf-8"))
    assert set(wf["jobs"]) == {"construir", "publicar"}
    assert wf["permissions"] == {}, "sin permisos por defecto: cada trabajo pide los suyos"
    c, p = wf["jobs"]["construir"], wf["jobs"]["publicar"]
    assert "id-token" not in c["permissions"] and c["permissions"] == {"contents": "read"}
    assert p["permissions"]["id-token"] == "write" and set(p["permissions"]) <= {"id-token", "actions"}
    assert p["permissions"].get("actions", "read") == "read"
    assert p["environment"] == "pypi" and p["needs"] == "construir"
    assert "environment" not in c
    # el trabajo que publica no hace checkout ni corre pruebas ni instala nada fuera de twine fijo
    assert not any("uses" in x for x in p["steps"]), "el trabajo con id-token no usa acciones de terceros"
    texto = "\n".join(x.get("run", "") for x in p["steps"])
    assert "pytest" not in texto and "checkout" not in texto
    assert [m for m in re.findall(r"pip install[^\n]*", texto) if "twine==" not in m] == []
    # checkout sin credenciales guardadas, con historia para comparar con main, y comprobación de ancestro
    co = next(x for x in c["steps"] if str(x.get("uses", "")).startswith("actions/checkout@"))
    assert co["with"]["persist-credentials"] is False and co["with"]["fetch-depth"] == 0
    anc = [x for x in c["steps"] if "merge-base --is-ancestor" in x.get("run", "")]
    assert len(anc) == 1 and "origin/main" in anc[0]["run"] and "exit 1" in anc[0]["run"] and "if" not in anc[0]
    assert c["steps"].index(anc[0]) < next(i for i, x in enumerate(c["steps"]) if "pytest" in x.get("run", ""))
    # el artefacto sube desde `construir` y se compara con sus sumas antes de subir
    assert any(str(x.get("uses", "")).startswith("actions/upload-artifact@") for x in c["steps"])
    assert "sha256sum -c" in p["steps"][0]["run"]


def test_s52_07_publicar_fija_versiones_de_pip_y_las_acciones_por_sha():
    t = PUBLICAR.read_text(encoding="utf-8")
    for linea in re.findall(r"pip install[^\n]*", t):
        paquetes = re.findall(r'"([^"]+)"|\s([A-Za-z][\w.\-]*)(?=\s|$)', linea.replace("pip install --quiet", ""))
        nombres = [a or b for a, b in paquetes]
        assert nombres and all("==" in n for n in nombres), linea
    for uso in re.findall(r"uses:\s*(\S+)", t):
        assert re.fullmatch(r"[\w.\-]+/[\w.\-]+@[0-9a-f]{40}", uso), uso


def _version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', (ESCANER / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    assert m
    return m.group(1)


def _python_con_tomllib() -> str | None:
    p = shutil.which("python3")
    if p and subprocess.run([p, "-c", "import tomllib"], capture_output=True).returncode == 0:
        return p
    return None


@pytest.mark.skipif(bash_real() is None, reason="hace falta un bash que funcione para correr el paso tal cual (en Windows, el de Git for Windows; el de WSL sin distribución no sirve)")
def test_el_paso_de_revision_falla_con_otra_etiqueta_y_pasa_con_la_buena(tmp_path):
    if _python_con_tomllib() is None:
        pytest.skip("el paso usa `python3` con tomllib (Python 3.11 o más nuevo)")
    _, pasos = _pasos()
    paso = next(p for p in pasos if "GITHUB_REF_NAME" in p.get("run", "") and "pyproject.toml" in p.get("run", ""))
    (tmp_path / "paso.sh").write_text("set -e\n" + paso["run"], encoding="utf-8")
    for etiqueta, esperado in (("v" + _version(), 0), ("v999.0.0", 1), (_version(), 1), ("v" + _version() + "x", 1)):
        r = subprocess.run([bash_real(), str(tmp_path / "paso.sh")], cwd=RAIZ, capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "GITHUB_REF_NAME": etiqueta})
        assert r.returncode == esperado, (etiqueta, r.stdout, r.stderr)
        if esperado:
            assert "no coincide" in r.stdout + r.stderr
