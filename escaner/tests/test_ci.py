"""R17.5: `pqc-scan ci --plantilla ...`: cada plantilla es válida, sin curl/wget, sin secretos, y el núcleo funciona."""
from __future__ import annotations

import os
import pathlib
import re
import stat
import subprocess
import sys

import pytest
import yaml

from tepantli import ci

ESCANER = pathlib.Path(__file__).resolve().parents[1]
RAIZ = ESCANER.parent
CLAVES = ci.PLANTILLAS
YAMLS = ("github", "gitlab", "azure", "bitbucket")


def pqc(*args):
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    return subprocess.run([sys.executable, "-m", "tepantli", *args], capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(ESCANER))


@pytest.mark.parametrize("idioma", ["es", "en"])
@pytest.mark.parametrize("clave", YAMLS)
def test_yaml_valido(clave, idioma):
    d = yaml.safe_load(ci.plantilla(clave, idioma))
    assert isinstance(d, dict) and d


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_jenkins_groovy_basico(idioma):
    t = ci.plantilla("jenkins", idioma)
    sin_cadenas = re.sub(r"'''.*?'''", "''", t, flags=re.S)
    for a, b in ("{}", "()", "[]"):
        assert sin_cadenas.count(a) == sin_cadenas.count(b), a
    assert t.count("'''") == 2 and t.count("pipeline {") == 1 and "stage('pqc-scan')" in t
    assert not re.search(r"\\\n", t), "Groovy se come la barra invertida al final de línea"
    assert "archiveArtifacts" in t


@pytest.mark.parametrize("clave", CLAVES)
def test_sin_descargas_ni_secretos_ni_promesas(clave):
    for idioma in ("es", "en"):
        t = ci.plantilla(clave, idioma)
        bajo = t.lower()
        # solo los comentarios dicen "sin curl/wget"; en el código no se usan
        codigo = "\n".join(l for l in t.splitlines() if not l.lstrip().startswith(("#", "//")))
        assert not re.search(r"\b(curl|wget|invoke-webrequest|iwr)\b", codigo, re.I)
        assert not re.search(r"(ghp_|glpat-|AKIA[0-9A-Z]{8}|BEGIN [A-Z ]*PRIVATE KEY|password\s*[:=]|token\s*[:=]\s*\S)", t, re.I)
        assert not any(p in bajo for p in ("certificado por", "garantizado", "cumple con"))
        assert "secrets." not in bajo and "GITHUB_TOKEN" not in t
        assert "REEMPLAZA-CON-TU-ESPEJO" in t or clave == "github"


def test_github_usa_los_sha_ya_fijados_del_repo():
    t = ci.plantilla("github")
    usados = re.findall(r"uses: (\S+)@(\S+)", t)
    repo = ((RAIZ / ".github" / "workflows" / "pqc-scan.yml").read_text(encoding="utf-8")
            + (RAIZ / ".github" / "actions" / "pqc-scan" / "action.yml").read_text(encoding="utf-8"))
    for accion, ref in usados:
        if accion.startswith("TU-CUENTA/"):
            assert ref == "REEMPLAZA-CON-EL-SHA"  # el SHA del propio repo se pone al adoptarlo; nunca @main
        else:
            assert re.fullmatch(r"[0-9a-f]{40}", ref), (accion, ref)
            assert f"{accion}@{ref}" in repo, f"{accion}@{ref} no está fijado en el repo"
    assert not re.search(r"uses: \S+@main", t)


def test_gitlab_es_el_mismo_trabajo_que_ci_gitlab():
    ref = RAIZ / "ci" / "gitlab" / "pqc-scan.gitlab-ci.yml"
    if not ref.exists():
        pytest.skip("solo en el repositorio completo")
    a = yaml.safe_load(ci.plantilla("gitlab"))["pqc-scan"]
    b = yaml.safe_load(ref.read_text(encoding="utf-8"))["pqc-scan"]
    assert a == b


def _scripts(clave: str) -> list[str]:
    if clave == "jenkins":
        t = ci.plantilla("jenkins")
        return [re.search(r"sh '''\n(.*?)\n\s*'''", t, re.S).group(1)]
    d = yaml.safe_load(ci.plantilla(clave))
    if clave == "azure":
        return [s["bash"] for s in d["steps"] if "bash" in s]
    if clave == "bitbucket":
        return [s for p in d["pipelines"]["pull-requests"]["**"] for s in p["step"]["script"]]
    return d["pqc-scan"]["script"]


@pytest.mark.parametrize("clave", ["jenkins", "azure", "bitbucket", "gitlab"])
def test_los_scripts_son_shell_valido(clave):
    for i, s in enumerate(_scripts(clave)):
        r = subprocess.run(["sh", "-n"], input=s, capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 0, f"{clave} #{i}: {r.stderr}"


def _git(cwd, *a):
    subprocess.run(["git", "-C", str(cwd), *a], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})


@pytest.mark.skipif(sys.platform == "win32", reason="usa un guion #!/bin/sh y bash; en Windows no aplica (R33, O-035)")
@pytest.mark.parametrize("clave,var", [("bitbucket", "BITBUCKET_PR_DESTINATION_BRANCH"), ("jenkins", "CHANGE_TARGET"),
                                       ("azure", "SYSTEM_PULLREQUEST_TARGETBRANCH")])
def test_el_nucleo_falla_solo_con_rojos_nuevos(tmp_path, clave, var):
    """Corre el script de verdad en un repo de prueba: instalación simulada (sin red), base = main."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "pqc-scan").write_text(f'#!/bin/sh\nexec "{sys.executable}" -m tepantli "$@"\n')
    (bin_ / "python").write_text(f'#!/bin/sh\nif [ "$1" = "-m" ] && [ "$2" = "pip" ]; then exit 0; fi\nexec "{sys.executable}" "$@"\n')
    for f in bin_.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text("print('hola')\n")
    _git(repo, "add", "."); _git(repo, "commit", "-qm", "base")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    script = _scripts(clave)[0]
    objetivo = "refs/heads/main" if clave == "azure" else "main"
    env = {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "PYTHONPATH": str(ESCANER), var: objetivo}
    for k in ("PQC_ESCANER",):
        env.pop(k, None)

    def correr():
        return subprocess.run(["sh", "-c", script], cwd=repo, env=env, capture_output=True, text=True, encoding="utf-8")
    limpio = correr()
    assert limpio.returncode == 0, limpio.stdout + limpio.stderr
    (repo / "llaves.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")
    _git(repo, "add", "."); _git(repo, "commit", "-qm", "rsa nuevo")
    rojo = correr()
    assert rojo.returncode != 0, rojo.stdout + rojo.stderr
    assert "RSA" in rojo.stdout + rojo.stderr or "PQC-" in rojo.stdout
    assert (repo / "pqc-resumen-pr.md").exists()


def test_comando_imprime_y_no_escribe(tmp_path):
    antes = set(os.listdir(tmp_path))
    r = subprocess.run([sys.executable, "-m", "tepantli", "ci", "--plantilla", "gitlab"], capture_output=True, text=True, encoding="utf-8",
                       env={**os.environ, "PYTHONPATH": str(ESCANER)}, cwd=str(tmp_path))
    assert r.returncode == 0 and "pqc-scan:" in r.stdout and set(os.listdir(tmp_path)) == antes


def test_salida_escribe_solo_donde_se_pide(tmp_path):
    destino = tmp_path / "Jenkinsfile"
    r = pqc("ci", "--plantilla", "jenkins", "--idioma", "en", "--salida", str(destino))
    assert r.returncode == 0 and destino.read_text(encoding="utf-8") == ci.plantilla("jenkins", "en")


def test_plantilla_desconocida():
    assert pqc("ci", "--plantilla", "travis").returncode != 0
    with pytest.raises(ValueError):
        ci.plantilla("travis")


def test_github_sube_sarif_con_sha_fijado_y_permiso():
    for idioma in ("es", "en"):
        t = ci.plantilla("github", idioma)
        d = yaml.safe_load(t)
        assert d["permissions"]["security-events"] == "write" and d["permissions"]["contents"] == "read"
        pasos = d["jobs"]["criptografia"]["steps"]
        subir = [p for p in pasos if p.get("uses", "").startswith("github/codeql-action/upload-sarif@")]
        assert len(subir) == 1
        assert re.fullmatch(r"github/codeql-action/upload-sarif@[0-9a-f]{40}", subir[0]["uses"])
        assert subir[0]["with"]["sarif_file"] == "pqc.sarif"
        assert any(p.get("with", {}).get("sarif") == "true" for p in pasos)
        assert not re.search(r"upload-sarif@v\d", t)


def _paso_escaneo():
    d = yaml.safe_load((RAIZ / ".github" / "actions" / "pqc-scan" / "action.yml").read_text(encoding="utf-8"))
    return d, [p for p in d["runs"]["steps"] if p.get("id") == "escaneo"][0]


def test_action_expone_fallar_con_e_insignia_sin_inyeccion():
    d, paso = _paso_escaneo()
    for nombre in ("fallar-con", "insignia"):
        assert d["inputs"][nombre]["default"] == "" and d["inputs"][nombre]["required"] is False
    assert paso["env"]["PQC_FALLAR_CON"] == "${{ inputs.fallar-con }}"
    assert paso["env"]["PQC_INSIGNIA"] == "${{ inputs.insignia }}"
    # Nunca se interpolan entradas dentro del script.
    assert "${{" not in paso["run"]
    assert '"--fallar-con=$letra"' in paso["run"] and '"--insignia=$PQC_INSIGNIA"' in paso["run"]


def test_action_valida_la_letra_solo_a_e():
    # R45: en Windows `bash` del PATH es el de WSL (sin distribución solo imprime un aviso); se usa el de Git for Windows.
    from _bash import bash_real
    bash = bash_real()
    if bash is None:
        pytest.skip("hace falta un bash que funcione (en Windows, el de Git for Windows; el de WSL sin distribución no sirve)")
    _, paso = _paso_escaneo()
    script = paso["run"].split("args=(codigo")[0]
    for valor, esperado in (("D", 0), ("d", 0), ("", 0), ("F", 2), ("A; touch pwn", 2), ("$(id)", 2), ("AB", 2)):
        r = subprocess.run([bash, "-c", script + "\necho OK:$letra"], capture_output=True, text=True, encoding="utf-8",
                           env={"PATH": os.environ["PATH"], "PQC_FALLAR_CON": valor})
        assert r.returncode == esperado, (valor, r.stdout, r.stderr)
        if esperado == 0:
            assert f"OK:{valor.upper()}" in r.stdout
