"""Accesibilidad e impresión del panel de `pqc-scan app` (se revisa el HTML generado; sin navegador)."""
import re
from html.parser import HTMLParser

import pytest

from tepantli.historial import panel as P
from tests.test_app_carpeta import _correr, _resultado


def _luz(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def razon(a, b):
    la, lb = sorted((_luz(a), _luz(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


@pytest.mark.parametrize("nivel", ["rojo", "amarillo", "verde"])
def test_contraste_semaforo_wcag_aa(nivel):
    assert razon(P.COLOR[nivel], P.FONDO["claro"]) >= 4.5
    assert razon(P.COLOR_OSCURO[nivel], P.FONDO["oscuro"]) >= 4.5
    assert razon("#ffffff", "#2a5bc0") >= 4.5          # botones
    assert razon("#5c5c57", P.FONDO["claro"]) >= 4.5   # texto suave


class _Revisor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.th, self.tablas, self.thead, self.botones, self.ids, self.labels, self.main = [], 0, 0, [], set(), set(), 0
        self.entradas, self.externo = [], []
        self._boton = None

    def handle_starttag(self, tag, a):
        a = dict(a)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "table":
            self.tablas += 1
        if tag == "thead":
            self.thead += 1
        if tag == "th":
            self.th.append(a)
        if tag == "main":
            self.main += 1
        if tag == "label":
            self.labels.add(a.get("for"))
        if tag == "input":
            self.entradas.append(a)
        if tag == "button":
            self._boton = [a, ""]
        for k in ("src", "href"):
            if a.get(k, "").startswith(("http://", "https://", "//")) and tag in ("script", "link", "img"):
                self.externo.append(a[k])

    def handle_data(self, d):
        if self._boton is not None:
            self._boton[1] += d

    def handle_endtag(self, tag):
        if tag == "button" and self._boton:
            self.botones.append(self._boton)
            self._boton = None


@pytest.mark.parametrize("idioma,lang,saltar,nivel", [("es", "es", "Saltar al contenido", "Rojo"),
                                                       ("en", "en", "Skip to content", "Red")])
def test_html_accesible(tmp_path, monkeypatch, idioma, lang, saltar, nivel):
    salida = _correr(tmp_path, monkeypatch, "--resultados", str(_resultado(tmp_path)), "--idioma", idioma)
    paginas = sorted(salida.glob("*.html"))
    assert len(paginas) >= 4
    for p in paginas:
        t = p.read_text(encoding="utf-8")
        assert f'<html lang="{lang}"' in t, p.name
    t = (salida / "index.html").read_text(encoding="utf-8")
    r = _Revisor()
    r.feed(t)
    # teclado: enlace para saltar es lo primero del cuerpo y apunta a un id real; foco visible
    assert re.search(r"<body>\s*<a class='saltar' href='#contenido'>" + saltar, t)
    assert "contenido" in r.ids and r.main == 1
    assert ":focus-visible" in t and "outline:3px" in t
    # el semáforo no depende solo del color: texto + forma
    assert f"<b>{nivel}</b>" in t and "▲" in t
    # tablas con encabezados de columna
    assert r.tablas >= 3 and r.thead >= r.tablas - 1
    assert r.th and all(h.get("scope") in ("col", "row") for h in r.th)
    # botones con nombre y filtros con estado; campos con etiqueta
    assert r.botones and all(txt.strip() or a.get("aria-label") for a, txt in r.botones)
    assert all("aria-pressed" in a for a, _ in r.botones if "data-filtro" in a)
    envueltos = set(re.findall(r"<label[^>]*>[^<]*<input id=\"([^\"]+)\"", t))
    assert all(e.get("id") in r.labels | envueltos or e.get("aria-label") for e in r.entradas)
    assert 'aria-live="polite"' in t
    # impresión
    assert "@media print" in t and "break-inside:avoid" in t and "display:table-header-group" in t
    # sin recursos externos
    assert not r.externo and "@import" not in t and "url(http" not in t


def test_sin_color_solo_en_tabla_inventario(tmp_path, monkeypatch):
    salida = _correr(tmp_path, monkeypatch, "--resultados", str(_resultado(tmp_path)))
    t = (salida / "index.html").read_text(encoding="utf-8")
    for fila in re.findall(r"<tr data-nivel='(\w+)'><td><span class='bola b-\w+'></span>(\w+)</td>", t):
        assert fila[1] == fila[0]   # la bolita siempre lleva su palabra
