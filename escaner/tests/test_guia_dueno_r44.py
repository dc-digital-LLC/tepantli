"""R44 (O-094): guía del dueño de 2 páginas (ES/EN), en pagina/, dentro del panel y enlazada desde el reporte HTML.

Solo biblioteca estándar; sin red ni navegador. La guía NO promete certificación ni cumplimiento, sin precios ni ClientePrueba.
"""
from __future__ import annotations

import pathlib
import re

import pytest

from test_accesible_r41 import contrastes, parse
from tepantli.historial import panel
from tepantli.reportes import letra
from tepantli.reportes import pagina as pag

RAIZ = pathlib.Path(__file__).resolve().parents[2]
PAG = RAIZ / "pagina"
DATOS = RAIZ / "escaner" / "tepantli" / "datos"
GUIAS = {"es": PAG / "guia-dueno.html", "en": PAG / "en" / "owner-guide.html"}


def _t(r):
    return r.read_text(encoding="utf-8")


def _texto(r):
    return re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", "", _t(r), flags=re.S))


def test_existen_y_son_pares():
    for r in GUIAS.values():
        assert r.is_file()
    es, en = _t(GUIAS["es"]), _t(GUIAS["en"])
    assert 'href="en/owner-guide.html"' in es and 'href="../guia-dueno.html"' in en
    assert len(re.findall(r"<h2\b", es)) == len(re.findall(r"<h2\b", en)) == 5


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_sin_palabras_prohibidas(idioma):
    t = _t(GUIAS[idioma])
    low = t.lower()
    assert not re.search(r"https?://|<script|<form|@import|\bsrc=", low)
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
    assert "clienteprueba" not in low
    assert "no es una certificación ni garantía de cumplimiento legal" in low or \
        "not a certification or a guarantee of legal compliance" in low


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_terminos_y_contenido(idioma):
    t = _texto(GUIAS[idioma])
    if idioma == "es":
        assert "llave" in t and "hallazgo" in t and "semáforo" in t and not re.search(r"\bclave\b", t, re.I)
        assert "Lo arreglas tú" in t and "Lo arregla tu proveedor" in t
    else:
        assert "key" in t and "finding" in t and "traffic light" in t
        assert "You fix it" in t and "Your vendor fixes it" in t
    assert "pqc-scan guia-proveedores" in t and "<b>C</b>" in _t(GUIAS[idioma])
    assert "ventas/" not in _t(GUIAS[idioma])   # lo interno no va en una página pública


def test_tope_de_la_guia_coincide_con_letra_py():
    assert letra.TECHO_ROJO == "C" and letra.TECHO_SIN_EVIDENCIA == "B"


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_accesible_e_imprimible(idioma):
    t = _t(GUIAS[idioma])
    p = parse(t)
    assert p.lang == idioma and p.titulo.strip() and p.niveles.count(1) == 1
    prev = 0
    for n in p.niveles:
        assert n <= prev + 1, p.niveles
        prev = n
    assert all(c >= 4.5 for _, c in contrastes("\n".join(p.estilos)))
    assert "@media print" in t and "@page" in t and "break-before:page" in t
    assert 'class="skip"' in t and 'id="main"' in t


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_copia_del_paquete_igual_a_la_pagina(idioma):
    assert _t(DATOS / f"guia-dueno-{idioma}.html") == _t(GUIAS[idioma])


@pytest.mark.parametrize("idioma,titulo", [("es", "¿Qué significa esto?"), ("en", "What does this mean?")])
def test_panel_la_trae_sin_red(idioma, titulo):
    h = panel.generar([], hoy="2026-12-17", idioma=idioma)
    assert titulo in h and "guia-dueno" in h and "pqc-scan guia-proveedores" in h
    assert not re.search(r"https?://", h)
    assert "<a href='que-pedirle" not in h and 'href="que-pedirle' not in h and "what-to-ask-your-developer.html" not in h
    p = parse(h)
    prev = 0
    for n in p.niveles:
        assert n <= prev + 1, p.niveles
        prev = n


@pytest.mark.parametrize("idioma,titulo", [("es", "¿Qué significa esto?"), ("en", "What does this mean?")])
def test_reporte_html_la_trae_sin_red(idioma, titulo):
    from tepantli.reportes import resumen
    esc = [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-01T10:00:00+00:00",
            "hallazgos": [{"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA",
                           "archivo": "a.py", "linea": 1}]}]
    h = pag.a_html(resumen.resumen_dueno(esc, None, None, idioma))
    assert titulo in h and "guia-dueno" in h and "pqc-scan guia-proveedores" in h
    assert not re.search(r"https?://", h) and "<script" not in h
    niveles = [int(n) for n in re.findall(r"<h([1-6])\b", h)]
    assert all(b <= a + 1 for a, b in zip([0] + niveles, niveles))


def test_enlazada_desde_otras_paginas_y_llms():
    assert 'href="guia-dueno.html"' in _t(PAG / "como-leer-tu-reporte.html")
    assert 'href="owner-guide.html"' in _t(PAG / "en" / "how-to-read-your-report.html")
    llms = _t(PAG / "llms.txt")
    assert "(guia-dueno.html)" in llms and "(en/owner-guide.html)" in llms
