"""Vigila que el borrador de la página respete la regla de privacidad y los avisos."""
from __future__ import annotations

import pathlib
import re

import pytest

PAGINA = pathlib.Path(__file__).resolve().parents[2] / "pagina"
ARCHIVOS = {"es": PAGINA / "index.html", "en": PAGINA / "en" / "index.html"}
FRASES = {"es": "Tu código nunca sale de tu computadora.", "en": "Your code never leaves your computer."}


def _texto(idioma):
    return ARCHIVOS[idioma].read_text(encoding="utf-8")


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_sin_recursos_externos(idioma):
    t = _texto(idioma)
    assert not re.search(r"""(src|href|action)\s*=\s*["']?\s*(https?:)?//""", t, re.I)
    assert "@import" not in t and "<form" not in t.lower()
    assert not re.search(r"https?://", t, re.I)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_sin_envio_de_datos(idioma):
    t = _texto(idioma)
    for prohibido in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource"):
        assert prohibido not in t


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_frase_central(idioma):
    assert FRASES[idioma] in _texto(idioma)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_sin_precios_ni_promesas(idioma):
    t = _texto(idioma).lower()
    assert "$" not in t and "precio" not in t and not re.search(r"\bprice|pricing\b", t)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b", t)
    assert "clienteprueba" not in t


def test_aviso_y_llms():
    assert "no es una certificación ni garantía de cumplimiento legal" in _texto("es")
    assert "not a certification or a guarantee of legal compliance" in _texto("en")
    llms = (PAGINA / "llms.txt").read_text(encoding="utf-8")
    assert llms.startswith("# ") and "(index.html)" in llms and "(en/index.html)" in llms
    assert "http" not in llms and "clienteprueba" not in llms.lower()


NUEVAS = [PAGINA / "preguntas.html", PAGINA / "en" / "faq.html", PAGINA / "con-tu-ia.html", PAGINA / "en" / "with-your-ai.html"]


@pytest.mark.parametrize("ruta", NUEVAS, ids=lambda r: r.name)
def test_paginas_nuevas_limpias(ruta):
    t = ruta.read_text(encoding="utf-8")
    assert not re.search(r"https?://|(src|href|action)\s*=\s*[\"']?\s*//", t, re.I)
    assert "@import" not in t and "<form" not in t.lower() and "<script" not in t.lower()
    low = t.lower()
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
    assert "clienteprueba" not in low
    assert "no es una certificación" in low or "not a certification" in low


def test_llms_incluye_nuevas_y_estudio_sin_fechas_de_normas():
    llms = (PAGINA / "llms.txt").read_text(encoding="utf-8")
    for ruta in NUEVAS:
        rel = ruta.relative_to(PAGINA).as_posix()
        assert f"({rel})" in llms
    assert "claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz ." in NUEVAS[2].read_text(encoding="utf-8")
    estudio = (PAGINA / "ESTUDIO-DISENO.md").read_text(encoding="utf-8")
    assert "espera al dueño" in estudio and "NO" in estudio
    assert "$" not in estudio


CASOS = {"es": PAGINA / "caso-clienteprueba.html", "en": PAGINA / "en" / "case-clienteprueba.html"}


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_no_hay_pagina_de_caso_de_cliente(idioma):
    # Orden de el titular del proyecto (2026-12-16): sin ClientePrueba en los ejemplos; la página del caso ya no existe.
    assert not CASOS[idioma].exists()


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_index_no_enlaza_caso(idioma):
    t = _texto(idioma)
    assert "caso-clienteprueba" not in t and "case-clienteprueba" not in t and "clienteprueba" not in t.lower()
