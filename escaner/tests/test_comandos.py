"""COMANDOS.md se genera de la ayuda real; si un comando cambia y no se regenera, esta prueba falla."""
from __future__ import annotations

import pathlib
import re

from tepantli import ayuda
from tepantli.cli import construir_parser

RAIZ = pathlib.Path(__file__).resolve().parents[2]
COMANDOS = RAIZ / "escaner" / "COMANDOS.md"


def test_comandos_md_al_dia():
    actual = ayuda.generar_md(construir_parser())
    guardado = COMANDOS.read_text(encoding="utf-8") if COMANDOS.exists() else ""
    assert guardado == actual, (
        "escaner/COMANDOS.md no coincide con la ayuda actual de los comandos. Regenéralo con:\n    "
        + ayuda.COMO_REGENERAR
    )


def test_cada_comando_tiene_ejemplo():
    faltan = ayuda.comandos_sin_ejemplo(construir_parser())
    assert not faltan, f"Agrega un ejemplo en EJEMPLOS de tepantli/ayuda.py para: {faltan}"


def test_incluye_subsubcomandos():
    t = COMANDOS.read_text(encoding="utf-8")
    for c in ("arreglar tls", "arreglar ssh", "arreglar pendientes", "arreglar certificado", "seguimiento marcar", "historial guardar"):
        assert f"## `pqc-scan {c}`".replace("## ", "### ") in t, c


def test_sin_precios_ni_promesas():
    low = COMANDOS.read_text(encoding="utf-8").lower()
    assert "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    sin_codigo = re.sub(r"`[^`]*`", "", low)
    assert not re.search(r"\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", sin_codigo)
    assert "clienteprueba" not in low and not re.search(r"https?://", low)


def test_enlazado_desde_readme_y_primeros_pasos():
    assert "escaner/COMANDOS.md" in (RAIZ / "README.md").read_text(encoding="utf-8")
    for f in ("primeros-pasos.html", "en/getting-started.html"):
        assert "COMANDOS.md" in (RAIZ / "pagina" / f).read_text(encoding="utf-8")
