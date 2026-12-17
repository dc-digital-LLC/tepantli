"""R41 (O-082): reportes HTML accesibles e imprimibles. Solo biblioteca estándar, sin red ni navegador.

Revisa, sobre los HTML generados (ES y EN) y las muestras de ventas/muestras: contraste AA con una función
propia de luminancia relativa, encabezados en orden, tablas con <caption> y <th scope>, lang, texto alterno,
semáforo con palabra o símbolo, y reglas de impresión para carta y A4.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys
from html.parser import HTMLParser

import pytest

from _entorno import entorno_minimo

ESCANER = pathlib.Path(__file__).resolve().parents[1]
MUESTRAS = ESCANER.parent / "ventas" / "muestras"
NIVEL = re.compile(r"\b(rojo|amarillo|verde|red|yellow|green|alto|medio|bajo|high|medium|low)\b|[●▲✓✔■◆▼✗✖!]", re.I)


# ------------------------------------------------------------------ contraste (función propia)
def luminancia_relativa(rgb):
    def canal(v):
        v /= 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = map(canal, rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def razon(a, b):
    x, y = sorted((luminancia_relativa(a), luminancia_relativa(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def rgb(c):
    c = (c or "").strip().lower()
    c = {"white": "#fff", "black": "#000"}.get(c, c)
    m = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", c)
    if not m:
        return None
    h = m.group(1)
    h = "".join(x * 2 for x in h) if len(h) == 3 else h
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def test_luminancia_conocida():
    assert razon((0, 0, 0), (255, 255, 255)) == pytest.approx(21.0)
    assert razon((119, 119, 119), (255, 255, 255)) == pytest.approx(4.48, abs=0.02)   # #777 no pasa AA


# ------------------------------------------------------------------ analizador
class P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lang = None
        self.titulo = ""
        self.en_titulo = False
        self.niveles = []
        self.estilos = []
        self.en_estilo = False
        self.pila = []          # (tag, attrs, texto acumulado, tiene_caption)
        self.tablas = []        # dicts
        self.fallas = []
        self.print_css = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "html":
            self.lang = a.get("lang")
        elif tag == "title":
            self.en_titulo = True
        elif tag == "style":
            self.en_estilo = True
            self.estilos.append("")
        elif re.fullmatch(r"h[1-6]", tag):
            self.niveles.append(int(tag[1]))
        elif tag == "table":
            self.tablas.append({"caption": False, "th": 0, "th_sin_scope": 0, "aria": bool(a.get("aria-label") or a.get("aria-labelledby"))})
        elif tag == "caption" and self.tablas:
            self.tablas[-1]["caption"] = True
        elif tag == "th" and self.tablas:
            self.tablas[-1]["th"] += 1
            if a.get("scope") not in ("col", "row", "colgroup", "rowgroup"):
                self.tablas[-1]["th_sin_scope"] += 1
        elif tag == "img" and "alt" not in a:
            self.fallas.append("img sin alt")
        elif tag == "svg" and a.get("aria-hidden") != "true":
            self.svg = {"etiqueta": bool(a.get("aria-label") or a.get("aria-labelledby"))}
        elif tag == "title" and getattr(self, "svg", None) is not None:
            self.svg["etiqueta"] = True

    def handle_endtag(self, tag):
        if tag == "title":
            self.en_titulo = False
        elif tag == "style":
            self.en_estilo = False
        elif tag == "svg" and getattr(self, "svg", None) is not None:
            if not self.svg["etiqueta"]:
                self.fallas.append("svg sin title ni aria-label")
            self.svg = None

    def handle_data(self, d):
        if self.en_titulo:
            self.titulo += d
        elif self.en_estilo:
            self.estilos[-1] += d


def parse(t):
    p = P()
    p.svg = None
    p.feed(t)
    p.close()
    return p


def bloques(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    out, i = [], 0
    while True:
        j = css.find("{", i)
        if j < 0:
            return out
        sel, prof, k = css[i:j].strip(), 1, j + 1
        while k < len(css) and prof:
            prof += {"{": 1, "}": -1}.get(css[k], 0)
            k += 1
        out.append((sel, css[j + 1:k - 1]))
        i = k


def decl(c):
    return {m.group(1): m.group(2).strip() for m in re.finditer(r"([-\w]+)\s*:\s*([^;{}]+)", c)}


def contrastes(css):
    """Pares color/fondo declarados en la misma regla, o contra el fondo del body. Fuera de @media print."""
    sin_print = re.sub(r"@media\s+print\s*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", re.sub(r"/\*.*?\*/", "", css, flags=re.S))
    res, vars_ = [], {}
    bl = []
    oscuro = re.search(r"prefers-color-scheme\s*:\s*dark", sin_print)
    for sel, cuerpo in bloques(sin_print):
        if sel.startswith("@media") and oscuro and "dark" in sel:
            continue
        bl.append((sel, cuerpo))
    for sel, cuerpo in bl:
        if sel == ":root":
            vars_.update({k: v for k, v in decl(cuerpo).items() if k.startswith("--")})

    def val(v):
        m = re.fullmatch(r"var\((--[-\w]+)(?:,\s*([^)]+))?\)", (v or "").strip())
        if m:
            v = vars_.get(m.group(1), m.group(2) or "")
        return rgb(v)
    fondo = (255, 255, 255)
    for sel, cuerpo in bl:
        if sel in ("body", "html,body", "html, body"):
            d = decl(cuerpo)
            fondo = val(d.get("background", d.get("background-color"))) or fondo
    for sel, cuerpo in bl:
        if sel.startswith("@") or sel == ":root":
            continue
        d = decl(cuerpo)
        fg = val(d.get("color"))
        if not fg:
            continue
        bg = val(d.get("background", d.get("background-color"))) or fondo
        if bg == fg:
            continue   # muestra de color sin texto (el nivel va escrito al lado)
        res.append((sel, razon(fg, bg)))
    return res


# ------------------------------------------------------------------ generar
def _pqc(*args, cwd):
    return subprocess.run([sys.executable, "-m", "tepantli", *map(str, args)], capture_output=True, text=True, encoding="utf-8", cwd=ESCANER,
                          env=entorno_minimo(PYTHONPATH=str(ESCANER), PATH="/usr/bin:/bin", HOME=str(cwd)))


@pytest.fixture(scope="module")
def documentos(tmp_path_factory):
    d = tmp_path_factory.mktemp("a11y41")
    proy = d / "proy"
    proy.mkdir()
    (proy / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\nimport hashlib\nhashlib.md5(b'x')\n")
    (proy / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1;\n")
    out = d / "out"
    out.mkdir()
    r = out / "r.json"
    _pqc("codigo", proy, "--json", r, cwd=d)
    hist = d / "hist"
    _pqc("historial", "guardar", r, "--carpeta", hist, cwd=d)
    for i in ("es", "en"):
        _pqc("panel", "--carpeta", hist, "--salida", out / f"panel-{i}.html", "--idioma", i, cwd=d)
        _pqc("junta", "--resultados", r, "--salida", out / f"junta-{i}.html", "--idioma", i, cwd=d)
        _pqc("resumen", r, "--html", out / f"resumen-{i}.html", "--idioma", i, cwd=d)
        _pqc("guia-proveedores", "--resultados", r, "--idioma", i, "--html", out / f"guia-{i}.html", cwd=d)
        _pqc("app", "--resultados", r, "--historial", hist, "--salida", out / f"app-{i}", "--idioma", i, cwd=d)
    docs = []
    for f in sorted(out.rglob("*.html")):
        rel = f.relative_to(out).as_posix()
        docs.append((rel, f.read_text(encoding="utf-8"), "en" if ("-en" in rel or "/eua/" in rel) else "es"))
    for f in sorted(MUESTRAS.glob("*.html")):
        docs.append(("muestra/" + f.name, f.read_text(encoding="utf-8"), "en" if ".en." in f.name else "es"))
    return docs


def test_hay_documentos(documentos):
    nombres = {n for n, _, _ in documentos}
    assert len(documentos) >= 20
    for esperado in ("panel-es.html", "panel-en.html", "junta-en.html", "muestra/reporte-dueno.es.html", "muestra/resumen-junta.en.html"):
        assert esperado in nombres, sorted(nombres)


def test_reglas(documentos):
    fallas = []
    for nombre, t, lang in documentos:
        p = parse(t)
        f = fallas.append
        if p.lang != lang:
            f(f"{nombre}: lang {p.lang!r} != {lang!r}")
        if not p.titulo.strip():
            f(f"{nombre}: sin title")
        if p.niveles.count(1) != 1:
            f(f"{nombre}: h1 = {p.niveles.count(1)}")
        prev = 0
        for n in p.niveles:
            if n > prev + 1:
                f(f"{nombre}: salto h{prev}->h{n}")
            prev = n
        for i, tb in enumerate(p.tablas):
            if not (tb["caption"] or tb["aria"]):
                f(f"{nombre}: tabla {i} sin caption")
            if tb["th_sin_scope"]:
                f(f"{nombre}: tabla {i} con {tb['th_sin_scope']} th sin scope")
        for x in p.fallas:
            f(f"{nombre}: {x}")
        for sel, c in contrastes("\n".join(p.estilos)):
            if c < 4.5:
                f(f"{nombre}: contraste {c:.2f} en {sel}")
    assert not fallas, "\n".join(sorted(set(re.sub(r"^[^:]*: ", "", x) for x in fallas)))+"\n"+"\n".join(fallas)


def test_semaforo_con_palabra_o_simbolo(documentos):
    """Cada elemento con clase de nivel de color (rojo/amarillo/verde...) lleva una palabra o símbolo en su texto o en el de su fila/tarjeta."""
    class S(HTMLParser):
        def __init__(s):
            super().__init__(convert_charrefs=True)
            s.pila, s.luces, s.visto = [], [], 0

        def handle_starttag(s, tag, attrs):
            a = dict(attrs)
            cl = set((a.get("class") or "").split())
            luz = bool(cl & {"dot", "luz", "bola", "b-rojo", "b-amarillo", "b-verde"})
            s.pila.append({"tag": tag, "luz": luz, "txt": a.get("aria-label", "") + " " + a.get("title", ""), "cl": cl})
            if luz:
                s.luces.append(s.pila[-4:])

        def handle_endtag(s, tag):
            for i in range(len(s.pila) - 1, -1, -1):
                if s.pila[i]["tag"] == tag:
                    del s.pila[i:]
                    break

        def handle_data(s, d):
            for n in s.pila[-4:]:
                n["txt"] += " " + d

        @property
        def malos(s):
            return [c[-1]["cl"] for c in s.luces if not any(NIVEL.search(n["txt"]) for n in c)]

        @property
        def visto(s):
            return len(s.luces)

        @visto.setter
        def visto(s, v):
            pass
    total = 0
    for nombre, t, _ in documentos:
        s = S()
        s.feed(t)
        total += s.visto
        # el indicador solo pasa si el texto que lo rodea (hasta 3 niveles) trae palabra de nivel
        assert not s.malos, f"{nombre}: {s.malos[:3]}"
    assert total >= 6


def test_impresion_carta_y_a4(documentos):
    fallas = []
    for nombre, t, _ in documentos:
        css = "\n".join(parse(t).estilos)
        sc = re.sub(r"\s+", "", css)
        if "@mediaprint" not in sc:
            fallas.append(f"{nombre}: sin @media print")
            continue
        if re.search(r"(?<![-\w])size:(letter|a4|\d)", sc, re.I):
            fallas.append(f"{nombre}: @page con tamaño fijo")
        m = re.search(r"@page\{([^}]*)", sc)
        if not m or "margin" not in m.group(1):
            fallas.append(f"{nombre}: @page sin margen")
        if not re.search(r"(tr|\.p|\.card|table)[^{]*\{[^}]*break-inside:avoid", sc):
            fallas.append(f"{nombre}: sin break-inside:avoid")
        if "print-color-adjust:exact" not in sc:
            fallas.append(f"{nombre}: sin print-color-adjust")
    assert not fallas, "\n".join(sorted(set(re.sub(r"^[^:]*: ", "", x) for x in fallas)))+"\n"+"\n".join(fallas)
