"""R8.24: la Action y la plantilla de GitLab pasan `--excepciones` al escaneo de la base y del PR/MR.

Se ejecuta de verdad el script de cada paso (extraído del YAML) en un repositorio git temporal,
con un `pqc-scan` de mentira que llama a este mismo código. Sin red.
"""
import datetime as dt
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import textwrap

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]
RAIZ = ESCANER.parent
ACCION = RAIZ / ".github" / "actions" / "pqc-scan" / "action.yml"
GITLAB = RAIZ / "ci" / "gitlab" / "pqc-scan.gitlab-ci.yml"


def _bloque(texto: str, inicio: str, sangria: int) -> str:
    """Texto de un bloque `|` que empieza justo después de la línea `inicio`."""
    lineas = texto.splitlines()
    i = next(n for n, l in enumerate(lineas) if l.strip() == inicio)
    cuerpo = []
    for l in lineas[i + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) < sangria:
            break
        cuerpo.append(l[sangria:] if l.strip() else "")
    return "\n".join(cuerpo)


@pytest.fixture
def repo(tmp_path):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}
    r = tmp_path / "r"
    (r / "src").mkdir(parents=True)
    (r / "src" / "a.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    sh = lambda *a: subprocess.run(["git", *a], cwd=r, env=env, check=True, capture_output=True)  # noqa: E731
    sh("init", "-q", "-b", "main")
    (r / "excepciones.json").write_text("{}", encoding="utf-8")
    sh("add", "-A"); sh("commit", "-qm", "base")
    (r / "src" / "a.py").write_text("h = hashlib.md5(x)\nk = RSA.generate(2048)\n", encoding="utf-8")
    hoy = dt.date.today()
    (r / "excepciones.json").write_text(json.dumps({
        "pronto.ts": {"motivo": "Proveedor", "vence": (hoy + dt.timedelta(days=7)).isoformat(), "aprobo_rol": "TI"},
        "vencida.ts": {"motivo": "Proveedor", "vence": (hoy - dt.timedelta(days=2)).isoformat()}}), encoding="utf-8")
    sh("add", "-A"); sh("commit", "-qm", "pr")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    shim = bin_ / "pqc-scan"
    shim.write_text(f"#!/bin/sh\nPYTHONPATH={ESCANER} exec {sys.executable} -m tepantli \"$@\"\n")
    shim.chmod(shim.stat().st_mode | stat.S_IEXEC)
    base = subprocess.run(["git", "rev-parse", "HEAD~1"], cwd=r, capture_output=True, text=True, encoding="utf-8").stdout.strip()
    return r, {**env, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}"}, base


def _correr(script, repo, extra_env):
    r, env, _ = repo
    p = subprocess.run(["bash", "-c", script], cwd=r, env={**env, **extra_env}, capture_output=True, text=True, encoding="utf-8", timeout=120)
    return p


@pytest.mark.skipif(sys.platform == "win32", reason="usa un guion #!/bin/sh y bash; en Windows no aplica (R33, O-035)")
def test_accion_con_excepciones(repo, tmp_path):
    r, env, base = repo
    texto = ACCION.read_text(encoding="utf-8")
    # el paso «Buscar criptografía vieja» es el segundo bloque `run: |`
    idx = [m.start() for m in re.finditer(r"      run: \|\n", texto)][-1]
    script = textwrap.dedent(texto[idx:].split("\n", 1)[1])
    resumen, salida = tmp_path / "step.md", tmp_path / "out.txt"
    amb = {"PQC_RUTA": ".", "PQC_FALLA_EN": "rojo", "PQC_EXCLUIR": "", "PQC_BASE": base, "PQC_EVENTO": "push",
           "PQC_RAMA_BASE": "", "PQC_IDIOMA": "es", "PQC_EXCEPCIONES": "excepciones.json",
           "GITHUB_STEP_SUMMARY": str(resumen), "GITHUB_OUTPUT": str(salida)}
    p = _correr(script, repo, amb)
    md = resumen.read_text(encoding="utf-8")
    assert "Excepciones por vencer o vencidas (2)" in md, (md, p.stdout, p.stderr)
    assert "vencida.ts" in md and "pronto.ts" in md
    # sin el input, el resumen sigue igual que antes
    resumen.write_text("")
    p = _correr(script, repo, {**amb, "PQC_EXCEPCIONES": ""})
    assert "Excepciones por vencer" not in resumen.read_text(encoding="utf-8")
    # un archivo que no existe solo avisa
    p = _correr(script, repo, {**amb, "PQC_EXCEPCIONES": "no-existe.json"})
    assert "No existe el archivo de excepciones" in p.stdout
    # en inglés
    resumen.write_text("")
    _correr(script, repo, {**amb, "PQC_IDIOMA": "en"})
    assert "Exceptions expiring soon or expired (2)" in resumen.read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform == "win32", reason="usa un guion #!/bin/sh y bash; en Windows no aplica (R33, O-035)")
def test_gitlab_con_excepciones(repo, tmp_path):
    r, env, base = repo
    texto = GITLAB.read_text(encoding="utf-8")
    script = _bloque(texto, "- |", 6)
    amb = {"PQC_RUTA": ".", "PQC_FALLA_EN": "rojo", "PQC_EXCLUIR": "", "PQC_IDIOMA": "es",
           "CI_MERGE_REQUEST_DIFF_BASE_SHA": base, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
           "PQC_EXCEPCIONES": "excepciones.json"}
    p = _correr(script, repo, amb)
    md = (r / "pqc-resumen-pr.md").read_text(encoding="utf-8")
    assert "Excepciones por vencer o vencidas (2)" in md, (md, p.stdout, p.stderr)
    (r / "pqc-resumen-pr.md").unlink()
    _correr(script, repo, {**amb, "PQC_EXCEPCIONES": ""})
    assert "Excepciones por vencer" not in (r / "pqc-resumen-pr.md").read_text(encoding="utf-8")


def test_sin_red_ni_shas_nuevos():
    a = ACCION.read_text(encoding="utf-8")
    assert "excepciones:" in a and "--excepciones" in a and "PQC_EXCEPCIONES" in a
    assert re.findall(r"uses: (\S+)", a) == ["actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065",
                                          "github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3"]  # R19.3: solo estas dos, ambas fijadas por SHA
    g = GITLAB.read_text(encoding="utf-8")
    assert "PQC_EXCEPCIONES" in g and "--excepciones" in g
    for t in (a, g):
        assert not re.search(r"\b(curl|wget)\b", t)
