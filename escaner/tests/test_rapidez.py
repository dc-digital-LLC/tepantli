"""R19.33: rapidez en monorepos. Mismo resultado, menos tiempo."""
import json
import os
import re
import time

import pytest

from tepantli.codigo import cribado
from tepantli.codigo import escaner as E
from tepantli.codigo import reglas as R
import _monorepo


def _json(hallazgos):
    return json.dumps([h.a_dict() for h in hallazgos], sort_keys=True, ensure_ascii=False, indent=1)


@pytest.fixture(scope="module")
def mono(tmp_path_factory):
    raiz = tmp_path_factory.mktemp("mono")
    resumen = _monorepo.generar(raiz, archivos=1200)
    return raiz, resumen


def test_mismo_json_con_1_y_con_n_trabajos(mono):
    raiz, _ = mono
    uno = _json(E.escanear_ruta(raiz, procesos=1))
    assert len(uno) > 100
    for n in (2, 3):
        assert _json(E.escanear_ruta(raiz, procesos=n)) == uno          # byte a byte
    assert _json(E.escanear_ruta(raiz, procesos=None)) == uno            # automático


def test_monorepo_binarios_enormes_y_carpetas_saltadas(mono):
    raiz, resumen = mono
    hs = E.escanear_ruta(raiz)
    archivos = {h.archivo for h in hs}
    assert not any(a.startswith(("node_modules/", ".git/", "vendor/", "target/")) for a in archivos)
    assert not any(a.startswith("recursos/") for a in archivos)        # binarios, ni se abren
    avisos = [h for h in hs if h.regla == "PQC-INFO-TAMANO"]
    assert len(avisos) == resumen["enormes"]


def test_cribado_no_cambia_los_hallazgos(mono, monkeypatch):
    raiz, _ = mono
    con = _json(E.escanear_ruta(raiz))
    monkeypatch.setattr(cribado.Cribador, "puede", lambda self, patron: True)
    assert _json(E.escanear_ruta(raiz)) == con


def test_cribado_encuentra_palabras_clave_de_todas_las_reglas_base():
    for r in R.VERDES + R.NUBE + R.CLASICAS:
        assert cribado.claves(r.patron) is not None, r.id


def test_cribado_es_conservador():
    c = cribado.Cribador("x = RSA.generate(2048)")
    assert c.puede(re.compile(r"RSA\.generate"))
    assert c.puede(re.compile(r"(?i)rsa"))
    assert not c.puede(re.compile(r"ECDSA"))


@pytest.mark.slow
def test_tiempo_en_monorepo_grande(tmp_path):
    """Tope ajustable: PQC_RAPIDEZ_ARCHIVOS (por defecto 6000) y PQC_RAPIDEZ_TOPE_S (por defecto 60 s de CPU)."""
    n = int(os.environ.get("PQC_RAPIDEZ_ARCHIVOS", "6000"))
    tope = float(os.environ.get("PQC_RAPIDEZ_TOPE_S", "60"))
    _monorepo.generar(tmp_path, archivos=n)
    t = time.process_time()
    E.escanear_ruta(tmp_path, procesos=1)
    cpu = time.process_time() - t
    assert cpu < tope, f"{n} archivos tardaron {cpu:.1f} s de CPU (tope {tope} s)"
