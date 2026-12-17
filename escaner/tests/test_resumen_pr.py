"""Pruebas de `pqc-scan resumen-pr` (resumen en Markdown para $GITHUB_STEP_SUMMARY)."""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile

from tepantli.reportes.resumen_pr import generar

ESCANER = pathlib.Path(__file__).resolve().parents[1]
SECRETO = "SECRETO_DEL_CLIENTE_555"


def _h(regla, nivel, alg, archivo, linea, arreglo="Usa ML-KEM. Segunda frase que no debe salir."):
    return {"regla": regla, "nivel": nivel, "algoritmo": alg, "archivo": archivo, "linea": linea,
            "explicacion_es": "x", "arreglo_es": arreglo, "explicacion_en": "y",
            "arreglo_en": "Use ML-KEM. Second sentence.", "evidencia": {"fragmento": SECRETO}}


def _res(hs):
    c = {n: sum(1 for h in hs if h["nivel"] == n) for n in ("rojo", "amarillo", "verde")}
    sem = "rojo" if c["rojo"] else "amarillo" if c["amarillo"] else "verde"
    return {"resumen": {**c, "semaforo": sem, "total": len(hs)}, "hallazgos": hs}


BASE = _res([_h("PQC-RSA-001", "rojo", "RSA", "a.py", 3), _h("PQC-CLOUD-001", "amarillo", "TLS viejo", "alb.tf", 5)])
HEAD = _res([_h("PQC-RSA-001", "rojo", "RSA", "a.py", 9),               # sigue (se movió de línea)
             _h("PQC-CLOUD-003", "verde", "TLS PQ", "alb.tf", 5),       # cambió y mejoró
             _h("PQC-MD5-001", "rojo", "MD5", "b.py", 2),               # rojo nuevo
             _h("PQC-SHA1-001", "amarillo", "SHA-1", "c|`x`.py", 4)])   # amarillo nuevo


def _sin_aviso(t: str) -> str:
    return re.sub(r"(?i)no una certificaci[oó]n|not a certification", "", t)


def test_rojos_nuevos_y_sin_codigo():
    md = generar(HEAD, BASE, "es")
    assert "Semáforo: ROJO" in md and "Total 4" in md
    assert "Rojos nuevos en este PR (1)" in md
    assert "| PQC-MD5-001 | `b.py` | 2 | Usa ML-KEM. |" in md
    assert "Segunda frase" not in md                      # solo el arreglo corto
    assert "PQC-SHA1-001" not in md.split("###")[1]       # un amarillo nuevo no es rojo nuevo
    assert "1 cambiaron" in md and "PQC-CLOUD-003" in md and "| sí |" in md
    assert SECRETO not in md                              # nunca texto de código
    assert "(escaner/README.md#qué-revisa)" in md         # enlace relativo a las reglas
    assert "no una certificación ni una garantía de cumplimiento legal" in md


def test_palabras_prohibidas_y_markdown_seguro():
    for idioma in ("es", "en"):
        t = _sin_aviso(generar(HEAD, BASE, idioma)).lower()
        for p in ("certificado", "cumple", "garantizado", "certified", "guaranteed", "compliant"):
            assert p not in t, (idioma, p)
    hs = _res([_h("PQC-RSA-001", "rojo", "RSA", "x|y`z.py", 1)])
    md = generar(hs, _res([]))
    fila = [l for l in md.splitlines() if l.startswith("| PQC-RSA-001")][0]
    assert fila.count("|") == 5  # el tubo del nombre de archivo no rompe la tabla


def test_ingles_y_sin_rojos_nuevos():
    md = generar(HEAD, HEAD, "en")
    assert "No new red findings" in md and "Traffic light: RED" in md
    assert "not a certification" in md


def test_sin_base_lista_rojos_actuales():
    md = generar(HEAD, None, "es")
    assert "No hubo escaneo de la rama base" in md and "Rojos actuales (2)" in md


def test_empeoro_a_rojo_cuenta_como_rojo_nuevo():
    base = _res([_h("PQC-X-001", "amarillo", "A", "d.py", 1)])
    head = _res([_h("PQC-X-002", "rojo", "B", "d.py", 1)])
    assert "Rojos nuevos en este PR (1)" in generar(head, base)


def test_cli_y_accion_con_repo_git(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ESCANER), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}

    def pq(*a, cwd):
        return subprocess.run([sys.executable, "-m", "tepantli", *a], cwd=cwd, env=env, capture_output=True, timeout=60)

    repo = tmp_path / "r"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    sh = lambda *a: subprocess.run(["git", *a], cwd=repo, env=env, check=True, capture_output=True)  # noqa: E731
    sh("init", "-q", "-b", "main"); sh("add", "-A"); sh("commit", "-qm", "base")
    base_dir = tmp_path / "base"
    base_dir.mkdir()
    # sin shell ni `tar` (en Windows la tubería y la ruta con `C:\\` no sirven): git escribe el .tar y Python lo extrae
    tar_base = tmp_path / "base.tar"
    subprocess.run(["git", "archive", "-o", str(tar_base), "HEAD"], cwd=repo, env=env, check=True, capture_output=True)
    with tarfile.open(tar_base) as t:
        t.extractall(base_dir, filter="data") if hasattr(tarfile, "data_filter") else t.extractall(base_dir)
    (repo / "src" / "a.py").write_text("h = hashlib.md5(x)\nk = RSA.generate(2048)\n" + f"# {SECRETO}\n", encoding="utf-8")
    pq("codigo", ".", "--json", "head.json", cwd=repo)
    pq("codigo", ".", "--json", str(tmp_path / "base.json"), cwd=base_dir)
    r = pq("resumen-pr", "--resultados", "head.json", "--base", str(tmp_path / "base.json"), cwd=repo)
    assert r.returncode == 0, r.stderr
    md = r.stdout.decode("utf-8")
    assert "Rojos nuevos en este PR (1)" in md and "PQC-RSA-001" in md and SECRETO not in md
    # --salida escribe el archivo y el código de salida es 0 aunque haya rojos
    r = pq("resumen-pr", "--resultados", "head.json", "--idioma", "en", "--salida", "s.md", cwd=repo)
    assert r.returncode == 0 and "Current red findings" in (repo / "s.md").read_text(encoding="utf-8")


def test_accion_usa_el_resumen_sin_red_ni_shas_nuevos():
    raiz = ESCANER.parent
    texto = (raiz / ".github" / "actions" / "pqc-scan" / "action.yml").read_text(encoding="utf-8")
    assert "resumen-pr" in texto and "idioma:" in texto and "$GITHUB_STEP_SUMMARY" in texto
    assert not re.search(r"\b(curl|wget)\b", texto)
    assert re.findall(r"uses: (\S+)", texto) == ["actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065",
                                          "github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3"]  # R19.3: solo estas dos, ambas fijadas por SHA
