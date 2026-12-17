"""La página "Qué revisa el escáner" (ES/EN) se genera del código del escáner: si no coincide, esta prueba falla."""
from __future__ import annotations

import importlib.util
import pathlib
import re

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
PAGINA = RAIZ / "pagina"
_spec = importlib.util.spec_from_file_location("generar_cobertura", PAGINA / "generar_cobertura.py")
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

from tepantli.reportes import reglas  # noqa: E402

RUTAS = {"es": PAGINA / "que-revisa.html", "en": PAGINA / "en" / "what-we-scan.html"}


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_pagina_al_dia_con_el_generador(idioma):
    esperado = gen.pagina(idioma)
    assert RUTAS[idioma].read_text(encoding="utf-8") == esperado, (
        f"{RUTAS[idioma].name} no coincide con lo que genera el escáner. Regenera con: {gen.COMANDO}")


def test_conteos_suman_todas_las_reglas():
    d = gen.datos()
    cat = reglas.catalogo()
    assert d["total"] == len(cat) == sum(d["grupos"].values())
    for idioma in ("es", "en"):
        t = RUTAS[idioma].read_text(encoding="utf-8")
        assert f"<strong>{len(cat)} reglas</strong>" in t or f"<strong>{len(cat)} rules</strong>" in t
        filas = re.findall(r'<td class="n">(\d+)</td></tr>', t)
        # las filas de familias (3 tablas) más las de lenguajes con reglas propias
        assert sum(map(int, filas)) >= len(cat) - d["grupos"]["codigo"] - d["grupos"]["lenguajes"]


def test_cada_grupo_de_reglas_aparece():
    d = gen.datos()
    for idioma, i in (("es", 0), ("en", 1)):
        t = RUTAS[idioma].read_text(encoding="utf-8")
        for g, n in d["grupos"].items():
            if g in ("codigo", "lenguajes"):
                continue
            nombre = d["nombres"][g][i]
            assert f"<td>{gen._e(nombre)}</td>" in t, f"falta la familia {g} en {RUTAS[idioma].name}"


def test_lenguajes_y_extensiones_salen_del_escaner():
    from tepantli.codigo import escaner
    for idioma in ("es", "en"):
        t = RUTAS[idioma].read_text(encoding="utf-8")
        for ext, tipo in escaner.EXTENSIONES.items():
            assert re.search(r"(?<![\w.])" + re.escape(ext) + r"(?![\w])", t), f"{ext} no aparece en {RUTAS[idioma].name}"
        for proto in gen._st.PROTOCOLOS:
            assert proto in t


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_pagina_limpia(idioma):
    t = RUTAS[idioma].read_text(encoding="utf-8")
    low = t.lower()
    assert not re.search(r"https?://|(src|href|action)\s*=\s*[\"']?\s*//|@import|<form|<script|fetch\(", low)
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
    assert "clienteprueba" not in low
    assert "no es una certificación" in low or "not a certification" in low
    frase = "Tu código nunca sale de tu computadora" if idioma == "es" else "Your code never leaves your computer"
    assert frase in t
    assert 'lang="' + idioma + '"' in t


def test_enlaces_desde_index_y_llms():
    assert 'href="que-revisa.html"' in (PAGINA / "index.html").read_text(encoding="utf-8")
    assert 'href="what-we-scan.html"' in (PAGINA / "en" / "index.html").read_text(encoding="utf-8")
    llms = (PAGINA / "llms.txt").read_text(encoding="utf-8")
    assert "(que-revisa.html)" in llms and "(en/what-we-scan.html)" in llms
