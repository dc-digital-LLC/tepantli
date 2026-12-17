"""`pqc-scan gancho` (R9.3): repo git temporal; commit bloqueado, permitido, gancho existente, --no-verify."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest
import yaml

ESCANER = pathlib.Path(__file__).resolve().parents[1]
RAIZ = ESCANER.parent
SECRETO = "SECRETO_DEL_CLIENTE_gancho_77"
ENV = {**os.environ, "PYTHONPATH": str(ESCANER), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(repo, *a, check=True):
    return subprocess.run(["git", *a], cwd=repo, env=ENV, capture_output=True, text=True, encoding="utf-8", check=check)


def pqc(repo, *a):
    return subprocess.run([sys.executable, "-m", "tepantli", *a], cwd=repo, env=ENV, capture_output=True, text=True, encoding="utf-8", timeout=60)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    (r / "viejo.py").write_text("k = RSA.generate(2048)  # ya estaba\n", encoding="utf-8")  # rojo que YA existía
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")
    return r


def test_commit_bloqueado_por_rojo_nuevo_sin_codigo(repo):
    assert pqc(repo, "gancho", "instalar").returncode == 0
    (repo / "nuevo.py").write_text(f"h = RSA.generate(2048)  # {SECRETO}\n", encoding="utf-8")
    git(repo, "add", "nuevo.py")
    r = git(repo, "commit", "-qm", "malo", check=False)
    assert r.returncode != 0 and "PQC-RSA-001" in r.stderr and "nuevo.py:1" in r.stderr
    assert SECRETO not in r.stderr + r.stdout and "RSA.generate" not in r.stderr  # sin código en la salida
    assert git(repo, "log", "--oneline").stdout.count("\n") == 1  # no se hizo el commit


def test_commit_permitido_y_rojo_viejo_no_cuenta(repo):
    pqc(repo, "gancho", "instalar")
    with (repo / "viejo.py").open("a") as f:
        f.write("x = 1\n")  # se toca el archivo, pero la línea roja ya existía
    (repo / "bien.py").write_text("h = hashlib.sha256(x)\n", encoding="utf-8")
    git(repo, "add", "-A")
    r = git(repo, "commit", "-qm", "bien", check=False)
    assert r.returncode == 0, r.stderr
    assert git(repo, "log", "--oneline").stdout.count("\n") == 2


def test_lo_preparado_es_lo_que_se_revisa_y_no_verify_salta(repo):
    pqc(repo, "gancho", "instalar")
    (repo / "a.py").write_text("k = RSA.generate(2048)\n", encoding="utf-8")
    git(repo, "add", "a.py")
    (repo / "a.py").write_text("k = 1\n", encoding="utf-8")  # el arreglo existe pero NO está preparado
    assert git(repo, "commit", "-qm", "x", check=False).returncode != 0
    assert git(repo, "commit", "-qm", "x", "--no-verify", check=False).returncode == 0  # --no-verify lo salta


def test_ignorar_excepciones_pruebas_y_amarillos(repo):
    pqc(repo, "gancho", "instalar")
    (repo / "a.py").write_text("k = RSA.generate(2048)  # pqc-scan: ignorar\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_x.py").write_text("k = RSA.generate(2048)\n", encoding="utf-8")  # contexto de prueba: no bloquea
    git(repo, "add", "-A")
    assert git(repo, "commit", "-qm", "ok", check=False).returncode == 0
    (repo / "b.py").write_text("k = RSA.generate(2048)\n", encoding="utf-8")
    (repo / "excepciones.json").write_text('{"b.py": "lo firma el SAT"}', encoding="utf-8")
    git(repo, "add", "-A")
    assert git(repo, "commit", "-qm", "con excepcion", check=False).returncode == 0  # excepciones.json existe y cubre b.py


def test_no_pisa_un_gancho_existente_y_quitar_solo_lo_nuestro(repo):
    gancho = repo / ".git" / "hooks" / "pre-commit"
    gancho.parent.mkdir(exist_ok=True)
    gancho.write_text("#!/bin/sh\necho mio\n", encoding="utf-8")
    r = pqc(repo, "gancho", "instalar")
    assert r.returncode == 1 and "NO lo toqué" in r.stdout and "pqc-scan gancho ejecutar" in r.stdout
    assert gancho.read_text(encoding="utf-8") == "#!/bin/sh\necho mio\n"
    assert pqc(repo, "gancho", "quitar").returncode == 1 and gancho.exists()  # no es nuestro: no se borra
    gancho.unlink()
    assert pqc(repo, "gancho", "instalar").returncode == 0 and os.access(gancho, os.X_OK)
    assert "ya está instalado" in pqc(repo, "gancho", "instalar").stdout
    assert pqc(repo, "gancho", "quitar").returncode == 0 and not gancho.exists()


def test_el_comando_instalar_es_lo_unico_que_escribe_el_gancho(repo):
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()
    pqc(repo, "gancho", "probar")
    pqc(repo, "gancho", "ejecutar")
    pqc(repo, "codigo", ".")
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_probar_dice_que_haria(repo):
    (repo / "nuevo.py").write_text("k = RSA.generate(2048)\n", encoding="utf-8")
    git(repo, "add", "nuevo.py")
    r = pqc(repo, "gancho", "probar")
    assert r.returncode == 0 and "Gancho instalado: no" in r.stdout and "BLOQUEARÍA" in r.stdout
    git(repo, "reset", "-q")
    assert "dejaría pasar" in pqc(repo, "gancho", "probar").stdout


def test_sin_archivos_preparados_no_hace_nada(repo):
    r = pqc(repo, "gancho", "ejecutar")
    assert r.returncode == 0 and "nada que revisar" in r.stderr


def test_hook_del_framework_pre_commit():
    datos = yaml.safe_load((RAIZ / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    h = next(x for x in datos if x["id"] == "pqc-scan")
    assert h["entry"] == "pqc-scan gancho ejecutar" and h["pass_filenames"] is False and h["always_run"] is True
    # R14.4: campos de la documentación oficial de pre-commit (sections/new-hooks.md); `system` es alias viejo (< 4.4.0)
    assert h["language"] == "unsupported" and h["minimum_pre_commit_version"] == "4.4.0"
    validos = {"id", "name", "entry", "language", "files", "exclude", "types", "types_or", "exclude_types", "always_run",
               "fail_fast", "verbose", "pass_filenames", "require_serial", "description", "language_version",
               "minimum_pre_commit_version", "args", "stages"}
    assert set(h) <= validos and {"id", "name", "entry", "language"} <= set(h)
    texto = (RAIZ / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert not any(p in texto.lower() for p in ("curl", "wget", "certificado", "garantizado"))


def test_script_del_gancho_sin_red():
    from tepantli.gancho import _script
    s = _script()
    assert s.startswith("#!/bin/sh") and "--no-verify" in s and "curl" not in s and "wget" not in s
    assert subprocess.run(["sh", "-n"], input=s, text=True, encoding="utf-8").returncode == 0
