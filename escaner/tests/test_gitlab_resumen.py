"""Plantilla de GitLab CI (R4.27): resumen del MR y reporte de Code Quality, sin código ni red."""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys

import pytest
import yaml

ESCANER = pathlib.Path(__file__).resolve().parents[1]
PLANTILLA = ESCANER.parent / "ci" / "gitlab" / "pqc-scan.gitlab-ci.yml"
SECRETO = "SECRETO_DEL_CLIENTE_777"
SEVERIDADES = {"info", "minor", "major", "critical", "blocker"}


def test_plantilla_yaml_sin_curl_wget_y_con_resumen():
    texto = PLANTILLA.read_text(encoding="utf-8")
    d = yaml.safe_load(texto)
    job = d["pqc-scan"]
    guion = "\n".join(job["script"])
    assert not re.search(r"\b(curl|wget)\b", texto)
    assert "resumen-pr" in guion and "git archive" in guion
    assert "CI_MERGE_REQUEST_DIFF_BASE_SHA" in guion and "CI_MERGE_REQUEST_TARGET_BRANCH_SHA" in guion
    assert job["artifacts"]["expose_as"] == "pqc-scan"
    assert "pqc-resumen-pr.md" in job["artifacts"]["paths"]
    assert job["artifacts"]["reports"]["codequality"] == "gl-code-quality.json"
    assert "por confirmar" not in texto and "docs.gitlab.com/ci/testing/code_quality" in texto  # ya confirmado, con fuente
    assert "token" not in guion.lower() or "sin token" in texto.lower()


def _validar_code_quality(datos) -> None:
    assert isinstance(datos, list) and datos
    huellas = set()
    for h in datos:
        assert isinstance(h["description"], str) and h["description"]
        assert isinstance(h["check_name"], str) and h["check_name"].startswith("PQC-")
        assert re.fullmatch(r"[0-9a-f]{64}", h["fingerprint"])
        assert h["severity"] in SEVERIDADES  # info, minor, major, critical o blocker (docs.gitlab.com Code Quality)
        assert not h["location"]["path"].startswith(("./", "/"))  # ruta relativa a la raíz, sin "./"
        assert isinstance(h["location"]["path"], str) and h["location"]["path"]
        assert isinstance(h["location"]["lines"]["begin"], int) and h["location"]["lines"]["begin"] >= 1
        huellas.add(h["fingerprint"])
    assert len(huellas) == len(datos)  # huellas únicas


def test_code_quality_valido_y_sin_codigo(tmp_path):
    (tmp_path / "a.py").write_text(f"k = RSA.generate(2048)  # {SECRETO}\nh = hashlib.md5(x)\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    cq = tmp_path / "gl-code-quality.json"
    subprocess.run([sys.executable, "-m", "tepantli", "codigo", str(tmp_path), "--codequality", str(cq)],
                   env=env, capture_output=True, timeout=60)
    datos = json.loads(cq.read_text(encoding="utf-8"))
    _validar_code_quality(datos)
    assert SECRETO not in cq.read_text(encoding="utf-8")
    assert {h["severity"] for h in datos} <= SEVERIDADES


@pytest.mark.skipif(sys.platform == "win32", reason="usa un guion #!/bin/sh y bash; en Windows no aplica (R33, O-035)")
def test_guion_del_mr_con_repo_git(tmp_path):
    """Ejecuta el guion real de la plantilla en un repo git: rojos nuevos, artifacts y salida 1."""
    env = {**os.environ, "PQC_RUTA": ".", "PQC_FALLA_EN": "rojo", "PQC_EXCLUIR": "", "PQC_IDIOMA": "es",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    sh = lambda *a: subprocess.run(["git", *a], cwd=tmp_path, env=env, check=True, capture_output=True, text=True, encoding="utf-8")  # noqa: E731
    (tmp_path / "a.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    sh("init", "-q", "-b", "main"); sh("add", "-A"); sh("commit", "-qm", "base")
    base = sh("rev-parse", "HEAD").stdout.strip()
    (tmp_path / "a.py").write_text(f"h = hashlib.md5(x)\nk = RSA.generate(2048)  # {SECRETO}\n", encoding="utf-8")
    sh("commit", "-qam", "mr")
    shim = tmp_path.parent / "shim"
    shim.mkdir(exist_ok=True)
    (shim / "pqc-scan").write_text(f'#!/bin/sh\nPYTHONPATH={ESCANER} exec {sys.executable} -m tepantli "$@"\n')
    (shim / "pqc-scan").chmod(0o755)
    job = yaml.safe_load(PLANTILLA.read_text(encoding="utf-8"))["pqc-scan"]
    guion = "\n".join(s for s in job["script"] if "pip install" not in s)
    guion = guion.replace('git fetch --quiet origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" || true', "true")
    env.update(PATH=f"{shim}:{env['PATH']}", CI_MERGE_REQUEST_TARGET_BRANCH_SHA=base,
               CI_MERGE_REQUEST_TARGET_BRANCH_NAME="main")  # solo la variable alterna: prueba el respaldo
    env.pop("CI_MERGE_REQUEST_DIFF_BASE_SHA", None)
    r = subprocess.run(["bash", "-c", guion], cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 1, r.stdout + r.stderr  # el rojo nuevo hace fallar el pipeline
    md = (tmp_path / "pqc-resumen-pr.md").read_text(encoding="utf-8")
    assert "Rojos nuevos en este PR (1)" in md and "PQC-RSA-001" in md
    assert SECRETO not in md and SECRETO not in (tmp_path / "gl-code-quality.json").read_text(encoding="utf-8")
    _validar_code_quality(json.loads((tmp_path / "gl-code-quality.json").read_text(encoding="utf-8")))


@pytest.mark.skipif(sys.platform == "win32", reason="usa un guion #!/bin/sh y bash; en Windows no aplica (R33, O-035)")
def test_sin_base_solo_escaneo_completo(tmp_path):
    (tmp_path / "a.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    env = {**os.environ, "PQC_RUTA": ".", "PQC_FALLA_EN": "rojo", "PQC_EXCLUIR": "", "PQC_IDIOMA": "en"}
    for k in ("CI_MERGE_REQUEST_DIFF_BASE_SHA", "CI_MERGE_REQUEST_TARGET_BRANCH_SHA"):
        env.pop(k, None)
    shim = tmp_path.parent / "shim2"
    shim.mkdir(exist_ok=True)
    (shim / "pqc-scan").write_text(f'#!/bin/sh\nPYTHONPATH={ESCANER} exec {sys.executable} -m tepantli "$@"\n')
    (shim / "pqc-scan").chmod(0o755)
    env["PATH"] = f"{shim}:{env['PATH']}"
    job = yaml.safe_load(PLANTILLA.read_text(encoding="utf-8"))["pqc-scan"]
    guion = "\n".join(s for s in job["script"] if "pip install" not in s)
    r = subprocess.run(["bash", "-c", guion], cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 1
    md = (tmp_path / "pqc-resumen-pr.md").read_text(encoding="utf-8")
    assert "Current red findings" in md and "New red findings" not in md


def test_code_quality_sin_bom_ni_prefijo_con_punto(tmp_path):
    """GitLab: un solo arreglo JSON, sin BOM UTF-8 y con rutas sin './' (también con --prefijo ./sub)."""
    (tmp_path / "a.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    cq = tmp_path / "cq.json"
    subprocess.run([sys.executable, "-m", "tepantli", "codigo", str(tmp_path), "--codequality", str(cq),
                    "--prefijo", "./sub"], env=env, capture_output=True, timeout=60)
    crudo = cq.read_bytes()
    assert not crudo.startswith(b"\xef\xbb\xbf")
    datos = json.loads(crudo)
    _validar_code_quality(datos)
    assert datos[0]["location"]["path"] == "sub/a.py"
