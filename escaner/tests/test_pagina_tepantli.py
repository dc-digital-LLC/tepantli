"""Página de Tepantli (borrador, no publicar): enlaces internos, pares ES/EN, sin recursos externos, marcada como borrador."""
from __future__ import annotations

import pathlib
import re

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
PAGINA = RAIZ / "pagina"
HTML = sorted(PAGINA.glob("*.html")) + sorted((PAGINA / "en").glob("*.html"))


def _t(p):
    return p.read_text(encoding="utf-8")


@pytest.mark.parametrize("ruta", HTML, ids=lambda p: p.relative_to(PAGINA).as_posix())
def test_enlaces_internos_existen(ruta):
    for h in re.findall(r'href="([^"]+)"', _t(ruta)):
        if h.startswith(("#", "mailto:")):
            continue
        assert not re.match(r"^(https?:)?//", h), f"{ruta.name}: enlace externo {h}"
        destino = (ruta.parent / h.split("#")[0]).resolve()
        assert destino.exists(), f"{ruta.name}: {h} no existe"


@pytest.mark.parametrize("ruta", HTML, ids=lambda p: p.relative_to(PAGINA).as_posix())
def test_sin_recursos_externos_en_ninguna_pagina(ruta):
    t = _t(ruta)
    assert not re.search(r"""(src|href|action)\s*=\s*["']?\s*(https?:)?//""", t, re.I)
    assert not re.search(r"https?://|@import|<form|<link[^>]+stylesheet", t, re.I)


@pytest.mark.parametrize("idioma,ruta", [("es", PAGINA / "index.html"), ("en", PAGINA / "en" / "index.html")])
def test_index_borrador_y_secciones(idioma, ruta):
    t = _t(ruta)
    assert ("BORRADOR, NO PUBLICAR" if idioma == "es" else "DRAFT, DO NOT PUBLISH") in t
    assert "bash instalar.sh pruebas/demo/tienda" in t
    pref = "../ventas/muestras/" if idioma == "es" else "../../ventas/muestras/"
    for base in ("reporte-dueno", "resumen-junta"):
        assert f'href="{pref}{base}.{idioma}.html"' in t
    for ancla in ("instalar", "paraquien", "reporte", "faq"):
        assert f'id="{ancla}"' in t
    assert "<svg" in t and "Tepantli" in t


def test_logo_y_guiones_en_par():
    svg = _t(PAGINA / "logo.svg")
    assert "<svg" in svg and not re.search(r"https?://(?!www\.w3\.org/2000/svg)|<image|href=", svg)
    es, en = _t(PAGINA / "guion-video-demo.md"), _t(PAGINA / "en" / "video-demo-script.md")
    assert "BORRADOR, NO PUBLICAR" in es and "DRAFT, DO NOT PUBLISH" in en
    assert len(re.findall(r"^\| \d:\d\d", es, re.M)) == len(re.findall(r"^\| \d:\d\d", en, re.M)) == 7
    for t in (es, en):
        low = re.sub(r"`[^`]*`", "", t.lower())
        assert "$" not in low and "clienteprueba" not in low and "ped" + "ro" not in low
        assert not re.search(r"\bprecio|\bprice|pricing", low)
