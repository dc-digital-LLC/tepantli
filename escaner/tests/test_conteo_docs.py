"""Los números de reglas escritos a mano en los documentos coinciden con el catálogo real."""
from __future__ import annotations

import pathlib
import re

import pytest

from tepantli.reportes import reglas

RAIZ = pathlib.Path(__file__).resolve().parents[2]
DOCS = [
    "README.md", "CHANGELOG.md", "escaner/README.md",
    "pagina/notas-0.1.md", "pagina/en/release-notes-0.1.md",
    "pagina/primeros-pasos.html", "pagina/en/getting-started.html",
    "pagina/index.html", "pagina/en/index.html",
    "pagina/que-revisa.html", "pagina/en/what-we-scan.html",
]
# «358 reglas», «las 358 fichas», «358 rules», «the 358 cards»: el conteo TOTAL del catálogo.
PATRON = re.compile(r"\b(\d{3})\s+(?:<[^>]+>)?\s*(?:reglas|fichas|rules|cards)\b", re.I)


@pytest.mark.parametrize("ruta", DOCS)
def test_conteo_de_reglas_coincide_con_el_catalogo(ruta):
    total = len(reglas.catalogo())
    texto = (RAIZ / ruta).read_text(encoding="utf-8")
    # Las notas de rondas viejas del CHANGELOG pueden decir un conteo de su época.
    if ruta == "CHANGELOG.md":
        texto = texto.split("### Añadido (ronda 20)")[0]
    for m in PATRON.finditer(texto):
        assert int(m.group(1)) == total, f"{ruta}: dice {m.group(1)} y el catálogo tiene {total}"
