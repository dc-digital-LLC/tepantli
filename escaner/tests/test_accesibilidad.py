"""Auditoría de accesibilidad (solo librería estándar): páginas de pagina/ y reportes HTML del dueño."""
from __future__ import annotations

import pathlib
import subprocess
import sys

import pytest

from _entorno import entorno_minimo

from accesibilidad_auditoria import contraste, problemas, problemas_contraste

ESCANER = pathlib.Path(__file__).resolve().parents[1]
PAGINA = ESCANER.parent / "pagina"
PAGINAS = sorted(PAGINA.rglob("*.html"))


def _lang(ruta: pathlib.Path) -> str:
    return "en" if ruta.parent.name == "en" else "es"


@pytest.mark.parametrize("ruta", PAGINAS, ids=lambda r: str(r.relative_to(PAGINA)))
def test_pagina_accesible(ruta):
    assert problemas(ruta.read_text(encoding="utf-8"), _lang(ruta)) == []


def test_hay_paginas_que_auditar():
    assert len(PAGINAS) >= 20


# ------------------------------------------------------------------ reportes del dueño
def _pqc(*args, cwd=None):
    r = subprocess.run([sys.executable, "-m", "tepantli", *map(str, args)], capture_output=True, text=True, encoding="utf-8",
                       cwd=ESCANER, env=entorno_minimo(PYTHONPATH=str(ESCANER), PATH="/usr/bin:/bin", HOME=str(cwd or "/tmp")))
    return r


@pytest.fixture(scope="module")
def reportes(tmp_path_factory):
    d = tmp_path_factory.mktemp("a11y")
    proy = d / "proy"
    proy.mkdir()
    (proy / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\nimport hashlib\nhashlib.md5(b'x')\n")
    (proy / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1;\n")
    out = d / "out"
    out.mkdir()
    _pqc("codigo", proy, "--json", out / "r.json", cwd=d)
    r = out / "r.json"
    assert r.is_file()
    for i in ("es", "en"):
        _pqc("panel", "--carpeta", proy, "--salida", out / f"panel-{i}.html", "--idioma", i, cwd=d)
        _pqc("junta", "--resultados", r, "--salida", out / f"junta-{i}.html", "--idioma", i, cwd=d)
        _pqc("guia-proveedores", "--resultados", r, "--idioma", i, "--html", out / f"guia-{i}.html", cwd=d)
        _pqc("resumen", r, "--html", out / f"resumen-{i}.html", "--idioma", i, cwd=d)
        _pqc("app", "--resultados", r, "--salida", out / f"app-{i}", "--idioma", i, cwd=d)
    _pqc("reporte-eua", r, "--salida", out / "eua", cwd=d)
    lista = []
    for f in sorted(out.rglob("*.html")):
        rel = f.relative_to(out).as_posix()
        en = "-en" in rel or rel.startswith("eua/") or "/eua/" in rel
        lista.append((rel, f, "en" if en else "es"))
    return lista


def test_reportes_generados_y_accesibles(reportes):
    nombres = {r[0] for r in reportes}
    for esperado in ("panel-es.html", "panel-en.html", "junta-es.html", "resumen-es.html", "guia-es.html", "app-es/index.html", "eua/report.html"):
        assert esperado in nombres, nombres
    fallas = {}
    for rel, f, lang in reportes:
        p = problemas(f.read_text(encoding="utf-8"), lang)
        if p:
            fallas[rel] = p
    assert fallas == {}


# ------------------------------------------------------------------ la propia auditoría detecta fallas
BASE = '<!doctype html><html lang="es"><head><title>x</title>{css}</head><body>{cuerpo}</body></html>'


def _mala(cuerpo, css="", lang="es"):
    return problemas(BASE.format(css=css, cuerpo=cuerpo), lang)


def test_detecta_lang_y_encabezados():
    assert any("lang" in p for p in _mala("<h1>a</h1>", lang="en"))
    assert any("h1" in p for p in _mala("<h2>a</h2>"))
    assert any("h1" in p for p in _mala("<h1>a</h1><h1>b</h1>"))
    assert any("salto" in p for p in _mala("<h1>a</h1><h3>b</h3>"))
    assert _mala("<h1>a</h1><h2>b</h2><h3>c</h3><h2>d</h2>") == []


def test_detecta_imagenes_svg_ligas_y_formularios():
    assert any("alt" in p for p in _mala('<h1>a</h1><img src="x.png">'))
    assert _mala('<h1>a</h1><img src="x.png" alt="">') == []
    assert any("svg" in p for p in _mala("<h1>a</h1><svg><circle/></svg>"))
    assert _mala('<h1>a</h1><svg role="img" aria-label="gráfica"><circle/></svg>') == []
    assert _mala("<h1>a</h1><svg><title>gráfica</title></svg>") == []
    assert any("vago" in p for p in _mala('<h1>a</h1><a href="x.html">aquí</a>'))
    assert any("vago" in p for p in _mala('<h1>a</h1><a href="x.html">Click here</a>'))
    assert any("sin texto" in p for p in _mala('<h1>a</h1><a href="x.html"></a>'))
    assert any("label" in p for p in _mala('<h1>a</h1><input type="number" id="n">'))
    assert _mala('<h1>a</h1><label for="n">Años</label><input type="number" id="n">') == []
    assert _mala('<h1>a</h1><label>Años <input type="number"></label>') == []
    assert _mala('<h1>a</h1><input type="text" aria-label="Pregunta">') == []


def test_detecta_semaforo_solo_color_y_acepta_texto():
    assert any("indicador" in p for p in _mala('<h1>a</h1><p><span class="bola"></span> Revisar el sitio</p>'))
    assert _mala('<h1>a</h1><p><span class="bola"></span> Rojo: atender primero</p>') == []
    assert _mala('<h1>a</h1><p><span class="bola" aria-label="rojo"></span></p>') == []


def test_calculo_de_contraste_es_el_de_wcag():
    assert round(contraste((0, 0, 0), (255, 255, 255)), 1) == 21.0
    assert round(contraste((119, 119, 119), (255, 255, 255)), 2) == 4.48   # #777 sobre blanco: no llega a 4.5
    assert problemas_contraste("body{background:#fff;color:#777}") != []
    assert problemas_contraste("body{background:#fff;color:#767676}") == []
    css = ":root{--bg:#fff;--fg:#111}@media (prefers-color-scheme:dark){:root{--bg:#111;--fg:#222}}body{background:var(--bg);color:var(--fg)}"
    p = problemas_contraste(css)
    assert p and all("oscuro" in x for x in p)
