"""Vigila CHANGELOG y notas de la versión: solo comandos que existen, sin precios ni promesas."""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
ARCHIVOS = [RAIZ / "CHANGELOG.md", RAIZ / "pagina" / "notas-0.1.md", RAIZ / "pagina" / "en" / "release-notes-0.1.md"]


def _comandos_reales():
    ayuda = subprocess.run([sys.executable, "-m", "tepantli", "--help"], capture_output=True, text=True, encoding="utf-8",
                           cwd=RAIZ / "escaner").stdout
    m = re.search(r"\{([a-z\-,]+)\}", ayuda)
    return set(m.group(1).split(","))


def test_changelog_lista_todos_los_subcomandos():
    ch = ARCHIVOS[0].read_text(encoding="utf-8")
    faltan = [c for c in sorted(_comandos_reales()) if f"`pqc-scan {c}" not in ch]
    assert not faltan, f"Falta en CHANGELOG.md: {faltan}"


def test_changelog_solo_comandos_existentes():
    reales = _comandos_reales()
    usados = set(re.findall(r"`pqc-scan ([a-z\-]+)", "".join(a.read_text(encoding="utf-8") for a in ARCHIVOS)))
    assert usados and usados <= reales, usados - reales


@pytest.mark.parametrize("ruta", ARCHIVOS, ids=lambda r: r.name)
def test_sin_precios_ni_promesas(ruta):
    t = ruta.read_text(encoding="utf-8")
    low = t.lower()
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    sin_codigo = re.sub(r"`[^`]*`", "", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", sin_codigo)
    assert "clienteprueba" not in low
    assert not re.search(r"https?://(?!keepachangelog)", t)


def test_notas_borrador_y_privacidad():
    es = ARCHIVOS[1].read_text(encoding="utf-8")
    en = ARCHIVOS[2].read_text(encoding="utf-8")
    assert es.startswith("# BORRADOR — publicar espera al dueño")
    assert "publishing waits for the owner" in en.splitlines()[0]
    assert "Tu código nunca sale de tu computadora" in es and "Your code never leaves your computer" in en
    assert "no es una certificación" in es.lower() and "not a certification" in en.lower()
    assert "0.1.0" in ARCHIVOS[0].read_text(encoding="utf-8") and "sin publicar" in ARCHIVOS[0].read_text(encoding="utf-8")


GLOSARIO = [RAIZ / "pagina" / "glosario.html", RAIZ / "pagina" / "en" / "glossary.html"]


@pytest.mark.parametrize("ruta", GLOSARIO, ids=lambda r: r.name)
def test_glosario_limpio(ruta):
    t = ruta.read_text(encoding="utf-8")
    low = t.lower()
    assert 30 <= low.count("<dt>") <= 50   # R20.7: +TI, DNSSEC, HTTPS, SHA-1 y MD5
    assert not re.search(r"https?://|<script|<form|@import", low)
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    # "certificado digital" / "digital certificate" son términos técnicos definidos; se quitan antes de buscar promesas.
    sin_termino = low.replace("certificado digital", "").replace("digital certificate", "")
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", sin_termino)
    assert "no es una certificación" in low or "not a certification" in low
    assert "clienteprueba" not in low


def test_glosario_enlazado():
    llms = (RAIZ / "pagina" / "llms.txt").read_text(encoding="utf-8")
    assert "(glosario.html)" in llms and "(en/glossary.html)" in llms
    assert "glosario.html" in (RAIZ / "pagina" / "como-leer-tu-reporte.html").read_text(encoding="utf-8")
    assert "glossary.html" in (RAIZ / "pagina" / "en" / "how-to-read-your-report.html").read_text(encoding="utf-8")
