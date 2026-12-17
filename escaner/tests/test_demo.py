"""La demo (pruebas/demo) corre de punta a punta, local, y da los resultados esperados."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from _bash import bash_real

RAIZ = Path(__file__).resolve().parents[2]
DEMO = RAIZ / "pruebas" / "demo"


@pytest.fixture(scope="module")
def salida(tmp_path_factory):
    bash = bash_real()
    if bash is None:
        pytest.skip("hace falta un bash que funcione (en Windows, el de Git for Windows; el de WSL sin distribución no sirve)")
    out = tmp_path_factory.mktemp("demo") / "salida"
    r = subprocess.run([bash, str(DEMO / "correr-demo.sh"), str(out)], capture_output=True, text=True, encoding="utf-8",
                       env={"PATH": "/usr/bin:/bin:/usr/local/bin", "PYTHON": sys.executable, "HOME": str(out.parent),
                            # Windows: sin SYSTEMROOT el Python nativo no arranca (no obtiene números al azar)
                            **{k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ},
                            "PYTHONUTF8": "1"},
                       timeout=180)
    assert r.returncode == 0, r.stderr + r.stdout
    return out


def _reglas(ruta):
    return {(h["regla"], h["archivo"]) for h in json.loads(Path(ruta).read_text(encoding="utf-8"))["hallazgos"]}


def test_el_repo_no_trae_llaves():
    assert not list(DEMO.rglob("*.pem")) and not list(DEMO.rglob("*.key"))


def test_rojos_conocidos_antes(salida):
    r = _reglas(salida / "antes.json")
    esperados = {("PQC-RSA-001", "app/pagos.py"), ("PQC-SHA1-001", "app/pagos.py"), ("PQC-ECC-001", "web/servidor.js"),
                 ("PQC-IAC-001", "infra/nginx.conf"), ("PQC-IAC-006", "infra/sshd_config"),
                 ("PQC-CLOUD-001", "infra/alb.tf"), ("PQC-ALM-KEY-001", "tests/llave-de-prueba.pem")}
    assert esperados <= r
    assert (salida / "antes.txt").read_text(encoding="utf-8").startswith("Semáforo: ROJO")


def test_arreglos_en_copia_y_original_intacto(salida):
    assert "TLSv1 TLSv1.1" in (salida / "tienda" / "infra" / "nginx.conf").read_text(encoding="utf-8")
    nginx = (salida / "tienda-arreglada" / "infra" / "nginx.conf").read_text(encoding="utf-8")
    assert "X25519MLKEM768" in nginx and "TLSv1 " not in nginx
    assert "mlkem768x25519-sha256" in (salida / "tienda-arreglada" / "infra" / "sshd_config").read_text(encoding="utf-8")
    assert "-PQ-" in (salida / "tienda-arreglada" / "infra" / "alb.tf").read_text(encoding="utf-8")


def test_despues_baja_los_rojos_y_sube_verdes(salida):
    a = json.loads((salida / "antes.json").read_text(encoding="utf-8"))["resumen"]
    d = json.loads((salida / "despues.json").read_text(encoding="utf-8"))["resumen"]
    assert d["rojo"] < a["rojo"] and d["verde"] > a["verde"]
    assert not any(k[0] == "PQC-IAC-001" for k in _reglas(salida / "despues.json"))


def test_carpeta_de_la_app(salida):
    for f in ("index.html", "resumen-dueno.html", "avance.html", "asistente.html", "eua/report.html"):
        assert (salida / "app" / f).is_file(), f
    assert (salida / "app" / "plan-de-cambio.html").is_file()
    assert (salida / "PLAN-DE-CAMBIO.md").is_file() and (salida / "CHANGE-PLAN.md").is_file()
    assert (salida / "app-proyectos" / "index.html").is_file()
    assert len(list((salida / "historial").glob("*.json"))) == 2


def test_cbom_unido_de_la_empresa(salida):
    unido = json.loads((salida / "cbom-unido.cdx.json").read_text(encoding="utf-8"))
    assert unido["specVersion"] == "1.7" and unido["components"]
    assert "cbom-unido.cdx.json" in (DEMO / "GUION.md").read_text(encoding="utf-8")
