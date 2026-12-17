"""Los textos no dicen ni insinúan que somos «los únicos» o «los primeros» con MCP, sin salida a la red o código abierto.

Ya hay otros escáneres abiertos con MCP y sin salida a la red (datos/COMPETENCIA.md). Lo que nos distingue está en
el español sencillo para el dueño, los proveedores de México, el ciclo completo y el semáforo para empresas chicas.
"""
from __future__ import annotations

import pathlib
import re
from html.parser import HTMLParser

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
PAGINA = RAIZ / "pagina"
ARCHIVOS = sorted([*PAGINA.rglob("*.html"), *PAGINA.rglob("*.md"), PAGINA / "llms.txt", RAIZ / "README.md", RAIZ / "CHANGELOG.md"])

# marcas de exclusividad o primacía (y sus formas en inglés)
UNICO = (r"(?:únic[oa]s?|primer[oa]?s?|first|only|unique|uniquely|pionero\w*|pioneer\w*|sin igual|nadie más|ningún otro|no one else|"
         r"nobody else|no other|el mejor|la mejor|best)")
# tema donde no podemos presumir exclusividad
TEMA = (r"(?:MCP|abiert[oa]s?|código\s+abierto|open[- ]?source|open\s+source|salida\s+a\s+(?:la\s+)?red|a\s+internet|"
        r"(?:to|on|over)\s+the\s+internet|zero\s+network|cero\s+red|offline|sin\s+red|no\s+network|"
        r"no\s+manda\s+nada|sends?\s+nothing|never\s+leaves|nunca\s+sale)")
# un uso legítimo de «solo/only» como límite técnico ("only the summary", "solo lo que escribes") no es una afirmación
# de exclusividad; por eso solo se revisan las construcciones de exclusividad de verdad:
CLAIMS = [
    rf"\b(?:the\s+)?(?:{UNICO})\s+(?:\w+\s+){{0,3}}(?:{TEMA})",         # "the only open-source ...", "primer escáner con MCP"
    rf"(?:{TEMA})[^.!?\n]{{0,40}}?\b(?:el|la|los|las|the)\s+(?:{UNICO})\s+(?:en|to|que|that|con|with|one|uno|escáner|scanner|herramienta|tool|proyecto|project|solución|solution|opción|option)\b",   # "MCP: el único que ..."
    rf"\b(?:{UNICO})\s+(?:\w+\s+){{0,1}}(?:escáner|scanner|herramienta|tool|proyecto|project|solución|solution)s?\b",
    r"\b(?:no\s+hay|there\s+is\s+no|ninguno?\s+(?:más|otro)|no\s+other)\s+(?:\w+\s+){0,3}(?:escáner|scanner|herramienta|tool)",
    r"\b(?:somos|we\s+are|we're)\s+(?:los|las|el|la|the)?\s*(?:\w+\s+){0,2}(?:" + UNICO + r")\b",
]
PERMITIDOS = [
    r"\bsolo\s+mira\b",
]


class _T(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.p, self.s = [], 0

    def handle_starttag(self, tag, a):
        if tag in ("script", "style", "code", "pre"):
            self.s += 1
        if tag in ("p", "li", "h1", "h2", "h3", "div", "section", "br", "dd", "dt", "tr"):
            self.p.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "code", "pre") and self.s:
            self.s -= 1

    def handle_data(self, d):
        if not self.s:
            self.p.append(d)


def frases(ruta: pathlib.Path) -> list[str]:
    t = ruta.read_text(encoding="utf-8")
    if ruta.suffix == ".html":
        x = _T()
        x.feed(t)
        t = "".join(x.p)
    else:
        t = re.sub(r"```.*?```|`[^`\n]*`", " ", t, flags=re.S)
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n", t) if s.strip()]


def afirmaciones_de_exclusividad(texto: str) -> list[str]:
    mal = []
    for s in re.split(r"(?<=[.!?])\s+|\n", texto):
        for patron in CLAIMS:
            m = re.search(patron, s, re.I)
            if m and not any(re.search(p, m.group(0), re.I) for p in PERMITIDOS):
                mal.append(s.strip()[:160])
                break
    return mal


@pytest.mark.parametrize("ruta", ARCHIVOS, ids=lambda r: str(r.relative_to(RAIZ)))
def test_sin_exclusividad_en_mcp_red_ni_codigo_abierto(ruta):
    mal = [m for f in frases(ruta) for m in afirmaciones_de_exclusividad(f)]
    assert mal == [], f"{ruta.name}: {mal}"


def test_el_detector_encuentra_las_afirmaciones_que_prohibimos():
    for texto in (
        "Somos los únicos con servidor MCP.",
        "El primer escáner de código abierto para PyMEs.",
        "The only scanner that sends nothing to the internet.",
        "We are the first open-source tool with an MCP server.",
        "Somos el único que no manda nada a internet.",
        "MCP: el único que lo hace en español.",
        "The first to offer MCP in Spanish.",
        "No hay otro escáner como este.",
    ):
        assert afirmaciones_de_exclusividad(texto), texto


def test_el_detector_deja_pasar_los_limites_tecnicos():
    for texto in (
        "Solo sale el resumen, nunca el código.",
        "Only the summary can go to the paid app.",
        "Lo único que usa internet es pip, una vez.",
        "Empieza por los rojos; la primera vez solo mira.",
        "Cambia el primero siguiendo la guía.",
        "Gratis y de código abierto: cualquiera puede revisar cómo funciona.",
        "By default it sends nothing to the internet.",
    ):
        assert afirmaciones_de_exclusividad(texto) == [], texto


# ------------------------------------------------------------------ el mensaje principal
def _visible(ruta: pathlib.Path) -> str:
    return " ".join(frases(ruta)).lower()


def test_el_mensaje_principal_se_apoya_en_lo_que_nos_distingue():
    pares = [("index.html", "es"), ("en/index.html", "en")]
    claves = {
        "es": ("español sencillo", "e.firma", "pac", "banco", "correo", "qué pedirle", "ciclo completo", "arreglo guiado", "aprobar",
               "volver a revisar", "prueba", "semáforo"),
        "en": ("plain language", "e.firma", "pac", "bank", "email", "what to ask", "full cycle", "guided fix", "approve",
               "re-check", "proof", "traffic light"),
    }
    for f, lang in pares:
        t = _visible(PAGINA / f)
        assert 'id="distingue"' in (PAGINA / f).read_text(encoding="utf-8")
        for k in claves[lang]:
            assert k in t, f"{f}: falta «{k}»"
    r = _visible(RAIZ / "README.md")
    for k in ("español sencillo", "proveedores de méxico", "ciclo completo", "semáforo", "plain-language", "full cycle", "traffic light"):
        assert k in r, k
    for f, k in (("notas-0.1.md", "ciclo completo"), ("en/release-notes-0.1.md", "full cycle")):
        assert k in _visible(PAGINA / f), f


def test_sin_competidores_ni_precios_ni_certificado_en_el_mensaje():
    nombres = ("sandboxaq", "qusecure", "pqshield", "keyfactor", "zerocbom", "cryptosweep", "quantakrypto", "cbomkit", "sslq", "qscout", "pqblocks")
    for f in ("index.html", "en/index.html", "notas-0.1.md", "en/release-notes-0.1.md"):
        t = _visible(PAGINA / f)
        assert not [n for n in nombres if n in t], f
        assert "$" not in t and "precio" not in t and not re.search(r"\bprice|pricing\b", t), f
        assert not re.search(r"\bcertificado\b|certified|garantizado|guaranteed", t.replace("certificado digital", "")), f
    r = _visible(RAIZ / "README.md")
    assert not [n for n in nombres if n in r]
