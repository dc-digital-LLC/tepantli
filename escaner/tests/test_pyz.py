"""R26.3: `hacer_pyz.py` arma pqc-scan.pyz (un solo archivo, sin instalar)."""
import json
import os
import pathlib
import subprocess
import sys
import zipfile

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]
DEMO = ESCANER.parent / "pruebas" / "demo" / "tienda"


def _correr(args, env_extra=None, **kw):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update(env_extra or {})
    # R45: en Windows el hijo puede escribir en cp1252 (é = 0xe9); errors="replace" evita el error en el hilo lector
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
                          timeout=120, **kw)


@pytest.fixture(scope="module")
def pyz(tmp_path_factory):
    d = tmp_path_factory.mktemp("pyz")
    a, b = d / "a.pyz", d / "b.pyz"
    for x in (a, b):
        r = _correr([str(ESCANER / "hacer_pyz.py"), "-o", str(x)])
        assert r.returncode == 0, r.stderr
    return a, b


def test_reproducible_y_contenido(pyz):
    a, b = pyz
    assert a.read_bytes() == b.read_bytes()
    with zipfile.ZipFile(a) as z:
        nombres = z.namelist()
        assert nombres == sorted(nombres)
        assert "__main__.py" in nombres and "tepantli/cli.py" in nombres
        assert not [n for n in nombres if "__pycache__" in n or n.startswith(("tests", "build")) or n.endswith(".pyc")]
        assert all(n == "__main__.py" or n.startswith("tepantli/") for n in nombres)
        assert {i.date_time for i in z.infolist()} == {(1980, 1, 1, 0, 0, 0)}


def test_mismos_hallazgos_que_el_modulo(pyz, tmp_path):
    a, _ = pyz
    j1, j2 = tmp_path / "p.json", tmp_path / "m.json"
    r1 = _correr([str(a), "codigo", str(DEMO), "--json", str(j1)])
    r2 = _correr(["-m", "tepantli", "codigo", str(DEMO), "--json", str(j2)], {"PYTHONPATH": str(ESCANER)})
    assert r1.returncode == r2.returncode and r1.stdout == r2.stdout
    d1, d2 = json.loads(j1.read_text("utf-8")), json.loads(j2.read_text("utf-8"))
    for d in (d1, d2):
        d.pop("fecha", None), d.pop("duracion_s", None)   # R35: lo que tardó el escaneo cambia en cada corrida
    assert d1 == d2 and d1["hallazgos"]


def test_mcp_arranca_desde_el_pyz(pyz):
    a, _ = pyz
    msg = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
           "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
    r = _correr([str(a), "mcp", "--raiz", str(DEMO), "--solo-lectura"], input=json.dumps(msg) + "\n")
    assert json.loads(r.stdout.splitlines()[0])["result"]["serverInfo"]["name"] == "pqc-scan"


@pytest.mark.parametrize("idioma,frase", [("es", "falta la librería"), ("en", "library is missing")])
def test_sin_cryptography_mensaje_claro(pyz, tmp_path, idioma, frase):
    a, _ = pyz
    (tmp_path / "sitecustomize.py").write_text("import sys\nsys.modules['cryptography'] = None\n")
    r = _correr([str(a), "codigo", str(DEMO)], {"PYTHONPATH": str(tmp_path), "PQC_IDIOMA": idioma})
    assert r.returncode == 2 and frase in r.stderr and "pip install cryptography" in r.stderr
