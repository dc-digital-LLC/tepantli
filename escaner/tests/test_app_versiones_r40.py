"""R40.3 (S38-10): versiones que dice un archivo del repo llevan un aviso visible ES/EN, en HTML y en el dato (JSON)."""
import json
import pathlib

from tepantli.app.cli import cargar_versiones
from tepantli.historial import tarjetas as TJ
from tepantli.historial import panel as PA

ES = "Estas versiones las dice un archivo del propio proyecto (.pqc/versiones.json); Tepantli no las midió. Revísalas antes de cambiar."
EN = "These versions come from a file in the project itself (.pqc/versiones.json); Tepantli did not measure them. Check them before changing anything."
V = {"openssl": "3.5", "openssh": "9.9", "java": "n/a"}


def test_con_archivo_hay_aviso_es_en_y_campo_json():
    assert TJ.listo_para_cambiar([], V)["versiones_origen"] == "archivo_del_repo"
    json.dumps(TJ.listo_para_cambiar([], V))
    h_es, h_en = TJ.tres_tarjetas([], None, "es", V), TJ.tres_tarjetas([], None, "en", V)
    assert ES in h_es and "ver-aviso" in h_es and "role='note'" in h_es and EN not in h_es
    assert EN in h_en and ES not in h_en


def test_sin_archivo_no_hay_aviso():
    assert TJ.listo_para_cambiar([], None)["versiones_origen"] is None
    assert TJ.listo_para_cambiar([], {})["versiones_origen"] is None
    assert TJ.listo_para_cambiar([], {"otro": "1"})["versiones_origen"] is None
    for i in ("es", "en"):
        assert "class='ver-aviso'" not in TJ.tres_tarjetas([], None, i, None)


def test_el_archivo_del_repo_no_cambia_la_lectura_segura(tmp_path: pathlib.Path):
    (tmp_path / ".pqc").mkdir()
    (tmp_path / ".pqc" / "versiones.json").write_text(json.dumps(V), encoding="utf-8")
    d = cargar_versiones(tmp_path / ".pqc" / "versiones.json")
    assert d == V
    assert ES in TJ.tres_tarjetas([], None, "es", d)


def test_el_panel_lo_muestra():
    esc = [{"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "/p", "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": []}]
    assert ES in PA.generar(esc, idioma="es", versiones=V)
    assert EN in PA.generar(esc, idioma="en", versiones=V)
    assert ES not in PA.generar(esc, idioma="es")
