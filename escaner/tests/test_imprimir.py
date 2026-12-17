"""Impresión en carta y A4 de los reportes del dueño: reglas `@media print`, semáforo con texto, sin JavaScript nuevo."""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys
from html.parser import HTMLParser

import pytest

from _entorno import entorno_minimo

ESCANER = pathlib.Path(__file__).resolve().parents[1]
NIVELES = re.compile(r"\b(rojo|amarillo|verde|red|yellow|green)\b", re.I)


class _Dom(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.estilos, self.pila, self.indicadores, self.scripts, self.solo_imprimir = [], [], [], [], []
        self._en_estilo = self._en_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cl = set((a.get("class") or "").split())
        if tag == "style":
            self._en_estilo = True
            self.estilos.append("")
        if tag == "script":
            self._en_script = True
            self.scripts.append((a, ""))
        nodo = {"tag": tag, "cl": cl, "a": a, "txt": []}
        if tag not in ("meta", "link", "br", "img", "input", "hr"):
            self.pila.append(nodo)
        if cl & {"dot", "luz", "bola", "b-rojo", "b-amarillo", "b-verde"}:
            self.indicadores.append((nodo, list(self.pila)))
        if "solo-imprimir" in cl:
            self.solo_imprimir.append(nodo)

    def handle_endtag(self, tag):
        if tag == "style":
            self._en_estilo = False
        if tag == "script":
            self._en_script = False
        for i in range(len(self.pila) - 1, -1, -1):
            if self.pila[i]["tag"] == tag:
                n = self.pila.pop(i)
                if self.pila:
                    self.pila[-1]["txt"].extend(n["txt"])
                n["fin"] = True
                break

    def handle_data(self, d):
        if self._en_estilo:
            self.estilos[-1] += d
        elif self._en_script:
            pass
        elif self.pila:
            self.pila[-1]["txt"].append(d)


def analiza(t: str) -> _Dom:
    d = _Dom()
    d.feed(t)
    return d


def _texto(n) -> str:
    return " ".join(" ".join(n["txt"]).split())


def bloques_print(css: str) -> str:
    """Contenido de todos los `@media print{...}` (con llaves balanceadas)."""
    out = []
    for m in re.finditer(r"@media\s+print\s*\{", css):
        prof, i = 1, m.end()
        while i < len(css) and prof:
            prof += {"{": 1, "}": -1}.get(css[i], 0)
            i += 1
        out.append(css[m.end():i - 1])
    return "\n".join(out)


def tamanos_pt(css: str) -> list[float]:
    """Tamaños de letra declarados (font-size y atajo font) en pt; px se convierte (1 px = 0,75 pt); em/rem/% se ignoran."""
    res = []
    for m in re.finditer(r"font(?:-size)?\s*:\s*([^;}]+)", css):
        v = m.group(1).strip()
        mm = re.match(r"(?:(?:italic|bold|\d{3})\s+)*([\d.]+)(pt|px)\b", v)
        if mm:
            n = float(mm.group(1))
            res.append(n if mm.group(2) == "pt" else n * 0.75)
    return res


# ------------------------------------------------------------------ generar los reportes del dueño
def _pqc(*args, cwd):
    return subprocess.run([sys.executable, "-m", "tepantli", *map(str, args)], capture_output=True, text=True, encoding="utf-8", cwd=ESCANER,
                          env=entorno_minimo(PYTHONPATH=str(ESCANER), PATH="/usr/bin:/bin", HOME=str(cwd)))


@pytest.fixture(scope="module")
def reportes(tmp_path_factory):
    d = tmp_path_factory.mktemp("imprimir")
    proy = d / "proy"
    proy.mkdir()
    (proy / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\nimport hashlib\nhashlib.md5(b'x')\n")
    (proy / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1;\n")
    out = d / "out"
    out.mkdir()
    _pqc("codigo", proy, "--json", out / "r.json", cwd=d)
    r = out / "r.json"
    assert r.is_file()
    hist = d / "historial"
    _pqc("historial", "guardar", r, "--carpeta", hist, cwd=d)
    for i in ("es", "en"):
        _pqc("panel", "--carpeta", hist, "--salida", out / f"panel-{i}.html", "--idioma", i, cwd=d)
        _pqc("junta", "--resultados", r, "--salida", out / f"junta-{i}.html", "--idioma", i, cwd=d)
        _pqc("guia-proveedores", "--resultados", r, "--idioma", i, "--html", out / f"guia-{i}.html", cwd=d)
        _pqc("resumen", r, "--html", out / f"resumen-{i}.html", "--idioma", i, cwd=d)
        _pqc("avance", "--historial", hist, "--idioma", i, "--salida", out / f"avance-{i}.html", cwd=d)
        _pqc("app", "--resultados", r, "--historial", hist, "--salida", out / f"app-{i}", "--idioma", i, cwd=d)
    lista = []
    for f in sorted(out.rglob("*.html")):
        rel = f.relative_to(out).as_posix()
        if "/eua/" in rel or rel.startswith("eua/"):
            continue   # el reporte EUA es técnico y tiene su propio formato de impresión
        lista.append((rel, f, "en" if rel.endswith("-en.html") or rel.startswith("app-en/") else "es"))
    return lista


def test_se_generaron_todos_los_reportes_del_dueno(reportes):
    nombres = {r[0] for r in reportes}
    for base in ("panel", "junta", "guia", "resumen"):
        assert f"{base}-es.html" in nombres and f"{base}-en.html" in nombres, nombres
    for p in ("index.html", "carta-junta.html", "resumen-dueno.html", "avance.html"):
        assert f"app-es/{p}" in nombres, nombres


def test_reglas_de_impresion_en_cada_reporte(reportes):
    for rel, f, lang in reportes:
        dom = analiza(f.read_text(encoding="utf-8"))
        css = "\n".join(dom.estilos)
        pr = bloques_print(css)
        assert pr, f"{rel}: sin @media print"
        # sin menús ni botones
        assert re.search(r"(nav|button)[^{]*\{[^}]*display:\s*none", pr), f"{rel}: no oculta menús y botones"
        # cortes de página: ni tablas ni tarjetas partidas, y encabezados con su contenido
        assert re.search(r"table[^{]*\{[^}]*break-inside:\s*avoid", pr), rel
        assert re.search(r"\.p\b[^{]*\{[^}]*break-inside:\s*avoid", pr) and "break-after:avoid" in pr.replace(" ", ""), rel
        assert "table-header-group" in pr, rel
        # ligas como texto
        assert 'a[href^="http"]::after' in pr and "attr(href)" in pr, rel
        # encabezado con nombre, fecha y página; sin tamaño fijo de papel (carta y A4)
        assert re.search(r"@page\{[^}]*margin", css), rel
        assert "size:letter" not in css and "size:a4" not in css.lower(), rel
        assert "@top-left" in css and "counter(page)" in css, rel
        assert dom.solo_imprimir and _texto(dom.solo_imprimir[0]), f"{rel}: sin encabezado impreso"
        assert "display:none" in css.split(".solo-imprimir{", 1)[1].split("}", 1)[0], rel
        # letra de 11 pt o más al imprimir
        assert re.search(r"body\{[^}]*font-size:\s*11pt", pr), rel
        assert min(tamanos_pt(pr), default=11) >= 11, f"{rel}: letra menor de 11 pt al imprimir {tamanos_pt(pr)}"


def test_encabezado_impreso_con_nombre_y_fecha_de_escaneo(reportes):
    for rel, f, lang in reportes:
        dom = analiza(f.read_text(encoding="utf-8"))
        cab = _texto(dom.solo_imprimir[0])
        assert len(cab) > 8
        if rel.startswith(("panel", "resumen", "junta")) or rel.endswith(("resumen-dueno.html", "carta-junta.html")):
            assert re.search(r"\d{4}-\d{2}-\d{2}", cab) or re.search(r"\b20\d\d\b", cab), f"{rel}: sin fecha en {cab!r}"
        if lang == "en":
            assert "Page " in "".join(dom.estilos), rel


def test_semaforo_con_texto_visible_en_blanco_y_negro(reportes):
    vistos = 0
    for rel, f, lang in reportes:
        dom = analiza(f.read_text(encoding="utf-8"))
        for nodo, ancestros in dom.indicadores:
            vistos += 1
            # el indicador (círculo, cuadro o punto) siempre va junto a una palabra de nivel (rojo/amarillo/verde)
            contexto = " ".join([_texto(nodo), nodo["a"].get("aria-label", ""), nodo["a"].get("title", "")] + [_texto(a) for a in ancestros[-3:-1]])
            assert NIVELES.search(contexto), f"{rel}: indicador de color sin texto de nivel ({sorted(nodo['cl'])})"
    assert vistos >= 6


def test_sin_javascript_nuevo(reportes):
    for rel, f, lang in reportes:
        t = f.read_text(encoding="utf-8")
        for m in re.finditer(r"@media\s+print", t):
            pass
        pr = bloques_print("\n".join(analiza(t).estilos))
        assert "javascript" not in pr.lower() and "expression(" not in pr
    # el módulo de impresión es solo CSS y HTML estático
    fuente = (ESCANER / "tepantli" / "reportes" / "imprimir.py").read_text(encoding="utf-8")
    assert "<script" not in fuente and "onclick" not in fuente


def test_preparar_es_idempotente_y_quita_el_tamano_fijo():
    sys.path.insert(0, str(ESCANER))
    from tepantli.reportes import imprimir
    doc = "<html><head><style>@page{size:letter;margin:.4in}</style></head><body><main><h1>x</h1></main></body></html>"
    a = imprimir.preparar(doc, "Nombre", "2026-12-12", "es")
    assert "size:letter" not in a and "Escaneo: 2026-12-12" in a and a.count("solo-imprimir") >= 2
    assert imprimir.preparar(a, "Nombre", "2026-12-12", "es") == a
    en = imprimir.preparar(doc, "Name", None, "en")
    assert "Page " in en and "Scan:" not in en
    # las comillas del nombre no rompen el CSS
    mal = imprimir.preparar(doc, 'a"}b{', "2026-12-12", "es")
    assert 'a"}b' not in mal.split("</style>")[0]


def test_detector_de_tamano_de_letra():
    assert tamanos_pt("body{font-size:11pt} p{font:14px/1.4 x}") == [11.0, 10.5]
    assert tamanos_pt("a{font-size:.8em} b{font:inherit}") == []
