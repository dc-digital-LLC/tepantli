"""La demo para EUA (pruebas/demo-eua) corre de punta a punta, local, y da lo esperado."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from _bash import bash_real

RAIZ = Path(__file__).resolve().parents[2]
DEMO = RAIZ / "pruebas" / "demo-eua"


@pytest.fixture(scope="module")
def salida(tmp_path_factory):
    bash = bash_real()
    if bash is None:
        pytest.skip("hace falta un bash que funcione (en Windows, el de Git for Windows; el de WSL sin distribución no sirve)")
    out = tmp_path_factory.mktemp("demoeua") / "salida"
    r = subprocess.run([bash, str(DEMO / "correr-demo.sh"), str(out)], capture_output=True, text=True, encoding="utf-8",
                       env={"PATH": "/usr/bin:/bin:/usr/local/bin", "PYTHON": sys.executable, "HOME": str(out.parent),
                            # Windows: sin SYSTEMROOT el Python nativo no arranca (no obtiene números al azar)
                            **{k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ},
                            "PYTHONUTF8": "1"},
                       timeout=240)
    assert r.returncode == 0, r.stderr + r.stdout
    return out


def test_el_repo_no_trae_llaves():
    assert not list(DEMO.rglob("*.pem")) and not list(DEMO.rglob("*.key"))


def test_rojos_conocidos(salida):
    hs = json.loads((salida / "scan.json").read_text(encoding="utf-8"))["hallazgos"]
    clave = {(h["regla"], h["archivo"]) for h in hs}
    esperados = {("PQC-ECC-003", "api/main.go"), ("PQC-SHA1-001", "api/main.go"),
                 ("PQC-RSA-001", "java/src/main/java/ejemplo/Firmas.java"),
                 ("PQC-CLOUD-007", "infra/main.tf"), ("PQC-CLOUD-001", "infra/main.tf"),
                 ("PQC-IAC-006", "infra/sshd_config"), ("PQC-CERT-RSA-001", "infra/certificado-de-prueba.pem"),
                 ("PQC-ALM-KEY-001", "tests/llave-de-prueba.pem")}
    assert esperados <= clave
    assert (salida / "scan.txt").read_text(encoding="utf-8").startswith("Semáforo: ROJO")


def test_reporte_eua_en_ingles_con_por_confirmar(salida):
    html = (salida / "eua" / "report.html").read_text(encoding="utf-8")
    assert "<html" in html and "to be verified" in html
    d = json.loads((salida / "eua" / "report-data.json").read_text(encoding="utf-8"))
    ver = {i["id"]: i["verification"] for i in d["requirements"]["items"]}
    assert ver["far-contratistas-pqc"] == "to be verified" and ver["eo-14412"] == "to be verified"
    assert not re.search(r"\bcertified\b|\bcomplies\b|guaranteed", html, re.I) or "not a certification" in html.lower()


def test_cbom_plan_y_app_en_ingles(salida):
    cbom = json.loads((salida / "eua" / "cbom.cdx.json").read_text(encoding="utf-8"))
    assert cbom["specVersion"] == "1.7"
    unido = json.loads((salida / "cbom-unido.cdx.json").read_text(encoding="utf-8"))
    assert unido["specVersion"] == "1.7" and unido["metadata"]["component"]["name"] == "Federal Tickets (demo)"
    assert len(unido["components"]) >= len(cbom["components"])
    plan = (salida / "change-plan.md").read_text(encoding="utf-8")
    assert plan.startswith("# Change plan") and "How to undo" in plan
    for f in ("index.html", "change-plan.html", "owner-summary.html", "roadmap.csv", "roadmap.ics"):
        assert (salida / "app" / f).is_file(), f
    assert 'lang="en"' in (salida / "app" / "index.html").read_text(encoding="utf-8")


def test_guion_sin_precios_ni_promesas():
    t = (DEMO / "SCRIPT.md").read_text(encoding="utf-8")
    for p in ("NIST IR 8547", "14412", "FAR", "TO BE CONFIRMED", "cbom-unido.cdx.json", "cbom --unir"):
        assert p in t
    assert not re.search(r"\bprice|\bpricing|\$\s?\d|\bUSD\b|\bMXN\b|certified|guarantee", t, re.I)
    assert "not a certification" in t
