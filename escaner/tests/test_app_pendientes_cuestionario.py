"""R22.2: «Mis pendientes» dentro del index.html y el cuestionario como página de la app."""
import re
import zipfile

from tepantli.app.cli import construir
from tepantli.reportes import manifiesto

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bguaranteed\b"


def _esc():
    h = {"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": "a.py",
         "linea": 3, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "fragmento": "SECRETO_CODIGO_XYZ"}
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p",
            "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": [h]}


def test_index_incrusta_pendientes_y_enlaza_cuestionario(tmp_path):
    for idioma, nom, titulo in (("es", "cuestionario.html", "Mis pendientes"), ("en", "questionnaire.html", "My to-do list")):
        salida = tmp_path / idioma
        rutas = construir([_esc()], salida, idioma=idioma, hoy="2026-12-02")
        idx = (salida / "index.html").read_text(encoding="utf-8")
        assert f"<h2 id='pendientes-h'>{titulo}</h2>" in idx and "<table>" in idx and "T1" in idx
        assert "aria-labelledby='pendientes-h'" in idx and "<th scope='col'>" in idx
        assert f"href='{nom}'" in idx
        assert rutas["cuestionario"] == salida / nom
        for f in (idx, (salida / nom).read_text(encoding="utf-8")):
            assert not re.search(r"(?:src|href)\s*=\s*['\"]?(?:https?:)?//", f, re.I)
            assert "SECRETO_CODIGO_XYZ" not in f
        assert not re.search(PROHIBIDAS, idx + (salida / nom).read_text(encoding="utf-8"), re.I)


def test_cuestionario_trae_aviso_de_experto_y_vuelta(tmp_path):
    construir([_esc()], tmp_path, hoy="2026-12-02")
    c = (tmp_path / "cuestionario.html").read_text(encoding="utf-8")
    assert "que las revise un experto en seguridad" in c and "no prometen que cumplas" in c
    assert "href=\"index.html\"" in c
    construir([_esc()], tmp_path / "en", idioma="en", hoy="2026-12-02")
    assert "have a security expert review them" in (tmp_path / "en" / "questionnaire.html").read_text(encoding="utf-8")


def test_sin_escaneos_no_se_rompe_y_manifiesto_incluye_la_pagina(tmp_path):
    construir([], tmp_path, hoy="2026-12-02")
    assert (tmp_path / "cuestionario.html").exists()
    assert "cuestionario.html" in manifiesto.archivos(tmp_path)
    assert "cuestionario.html" in (tmp_path / manifiesto.NOMBRE).read_text(encoding="utf-8")
    z = tmp_path.with_name("x.zip")
    manifiesto.escribir_zip(tmp_path, z)
    assert "cuestionario.html" in zipfile.ZipFile(z).namelist()


def test_index_muestra_pocas_filas_y_enlaza_la_lista_completa(tmp_path):
    from tepantli.app.cli import MAX_PENDIENTES_INDEX
    esc = _esc()
    esc["hallazgos"] = [dict(esc["hallazgos"][0], archivo=f"f{i}.py") for i in range(MAX_PENDIENTES_INDEX + 5)]
    construir([esc], tmp_path, hoy="2026-12-02")
    idx = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert idx.count(">T") >= MAX_PENDIENTES_INDEX and f"T{MAX_PENDIENTES_INDEX + 1}<" not in idx
    assert "href='tareas.html'" in idx
    assert f"T{MAX_PENDIENTES_INDEX + 5}<" in (tmp_path / "tareas.html").read_text(encoding="utf-8")
