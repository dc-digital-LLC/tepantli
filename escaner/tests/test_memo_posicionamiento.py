"""El memo para el titular del proyecto no promete cumplimiento, no trae montos y cita sus fuentes."""
import re
from pathlib import Path

MEMO = Path(__file__).resolve().parents[2] / "datos" / "MEMO-POSICIONAMIENTO.md"
PROHIBIDAS = re.compile(r"\bcertificado\b|\bcertified\b|\bcomplies\b|garantizado|guaranteed|\bprecios?\b|\bpricing\b|[$€]\s?\d|\b(?:MXN|USD)\b", re.I)


def test_sin_palabras_prohibidas_ni_precios():
    t = MEMO.read_text(encoding="utf-8")
    assert not PROHIBIDAS.search(t)
    # "cumple" solo en la frase que dice que NO se promete
    for linea in t.splitlines():
        if re.search(r"\bcumple\b", linea, re.I):
            assert "no" in linea.lower() or "ningún" in linea.lower()


def test_estructura_y_largo():
    t = MEMO.read_text(encoding="utf-8")
    for n in range(1, 5):
        assert re.search(rf"^## {n}\. ", t, re.M)
    assert "COMPETENCIA.md" in t
    assert len(t.split()) <= 1200  # unas 2 páginas
