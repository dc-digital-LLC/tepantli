"""Vigila el README raíz: privacidad, comando de instalación, sin precios ni promesas."""
from __future__ import annotations

import pathlib
import re

RAIZ = pathlib.Path(__file__).resolve().parents[2]
T = (RAIZ / "README.md").read_text(encoding="utf-8")


def test_privacidad_y_aviso():
    assert "Tu código nunca sale de tu computadora" in T and "Your code never leaves your computer" in T
    assert "no es una certificación ni garantía de cumplimiento legal" in T
    assert "not a certification or a guarantee of legal compliance" in T


def test_sin_precios_ni_promesas():
    low = T.lower()
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
    assert "clienteprueba" not in low


def test_instalacion_y_mcp():
    assert "bash instalar.sh" in T and (RAIZ / "instalar.sh").is_file()
    assert "pipx install tepantli" in T and "NO está activo" in T and "NOT active" in T
    assert "claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz ." in T


def test_enlaces_relativos_del_readme_existen():
    enlaces = re.findall(r"\]\(([^)\s]+)\)", T)
    assert enlaces
    for e in enlaces:
        if e.startswith(("#", "http")):
            continue
        assert (RAIZ / e.split("#")[0]).exists(), e


GUIA = [RAIZ / "pagina" / "como-leer-tu-reporte.html", RAIZ / "pagina" / "en" / "how-to-read-your-report.html"]


def test_guia_reporte_limpia_y_en_llms():
    for ruta in GUIA:
        t = ruta.read_text(encoding="utf-8")
        low = t.lower()
        assert not re.search(r"https?://", t) and "<script" not in low and "<form" not in low and "@import" not in low
        assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
        assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
        assert "no es una certificación" in low or "not a certification" in low
    llms = (RAIZ / "pagina" / "llms.txt").read_text(encoding="utf-8")
    assert "(como-leer-tu-reporte.html)" in llms and "(en/how-to-read-your-report.html)" in llms
