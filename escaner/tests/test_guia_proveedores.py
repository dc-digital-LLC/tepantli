"""Guía de proveedores de México (R6.6): ES/EN, MD/HTML, sin red, sin promesas ni precios."""
from __future__ import annotations

import json
import pathlib
import re

import pytest

from tepantli.cli import main
from tepantli.reportes import guia_proveedores as g

RAIZ = pathlib.Path(__file__).resolve().parents[2]
BASE = json.loads((RAIZ / "escaner" / "tepantli" / "datos" / "proveedores-mx.json").read_text(encoding="utf-8"))
PROHIBIDAS = re.compile(r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcomplies\b|\bguaranteed\b|"
                        r"\bprecios?\b|\bpricing\b|[$€]\s?\d|\b(?:MXN|USD)\b", re.I)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_seis_tipos_con_preguntas_y_respuestas(idioma):
    d = g.datos(BASE, None, idioma)
    assert [x["id"] for x in d["grupos"]] == ["efirma", "pac", "banco", "correo", "software", "nube"]
    for x in d["grupos"]:
        assert 3 <= len(x["preguntas"]) <= 5
        assert x["buena"] and x["dudosa"] and x["mala"] and x["si_no_contesta"]
    for md in (g.a_markdown(d), g.a_html(d)):
        assert not PROHIBIDAS.search(md)
        assert "certificación" in md or "certification" in md      # aviso fijo
        assert not re.search(r"\b20[3-9]\d\b", md)                 # sin fechas inventadas


def test_html_sin_recursos_externos():
    h = g.a_html(g.datos(BASE, None, "en"))
    assert not re.search(r"(src|href)=|url\(|@import|<script|<link", h)


def test_lo_desconocido_se_dice_desconocido():
    d = g.datos(BASE, None, "es")
    for x in d["grupos"]:
        for c in x["conocidos"]:
            if not c["fuente"]:
                assert c["estado"] == "desconocido"


def test_detectados_van_primero_con_semaforo(tmp_path):
    det = [{"nombre": "SAT", "tipo": "gobierno", "estado": "desconocido", "semaforo": "rojo", "fuentes": []}]
    md = g.a_markdown(g.datos(BASE, det, "es"))
    assert md.index("Proveedores detectados") < md.index("## e.firma")
    assert "ROJO" in md


def test_cli_y_clienteprueba(tmp_path, capsys):
    prov = RAIZ / "pruebas" / "clienteprueba" / "proveedores-detectados.json"
    md, ht = tmp_path / "g.md", tmp_path / "g.html"
    assert main(["guia-proveedores", "--resultados", str(prov), "--idioma", "en", "--md", str(md), "--html", str(ht)]) == 0
    assert "RED" in md.read_text(encoding="utf-8") and "<html lang=\"en\">" in ht.read_text(encoding="utf-8")
    assert main(["guia-proveedores"]) == 0
    assert "## Hosting y nube" in capsys.readouterr().out
    for n in ("GUIA-PROVEEDORES.md", "GUIA-PROVEEDORES.html", "GUIA-PROVEEDORES-EN.md", "GUIA-PROVEEDORES-EN.html"):
        assert (RAIZ / "pruebas" / "clienteprueba" / n).is_file()


def test_la_guia_muestra_cita_y_pregunta_sugerida_de_la_base_real(tmp_path):
    import json as _json
    from tepantli.reportes import guia_proveedores as G
    base = _json.loads((pathlib.Path(__file__).resolve().parents[1] / "tepantli" / "datos" / "proveedores-mx.json").read_text(encoding="utf-8"))
    for idioma, etiqueta in (("es", "Pregunta sugerida"), ("en", "Suggested question")):
        md = G.a_markdown(G.datos(base, None, idioma))
        assert etiqueta in md and "X25519MLKEM768" in md
        assert "Enable PQC orchestration for Google Workspace" in md
        assert etiqueta in G.a_html(G.datos(base, None, idioma))


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_por_fase_cinco_fases_cuatro_tipos_y_nombres_asd(idioma):
    d = g.datos(BASE, None, idioma, "fase")
    assert len(d["fases"]) == 5 and all(len(f["preguntas"]) == 4 for f in d["fases"])
    for md in (g.a_markdown(d), g.a_html(d)):
        assert not PROHIBIDAS.search(md)
        assert not re.search(r"\b20[3-9]\d\b", md)
        assert "Triage" in md and "Communicate and educate" in md
        assert "LATICE" in md
    assert g.datos(BASE, None, idioma)["fases"] is None          # por defecto sigue por tipo


def test_cli_por_fase_sin_red(capsys):
    assert main(["guia-proveedores", "--por", "fase", "--idioma", "en"]) == 0
    out = capsys.readouterr().out
    assert "Phase 1" in out and "Phase 5" in out and "Other vendor types" in out


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_por_fase_cita_orientacion_pqca_con_fuente(idioma):
    d = g.datos(BASE, None, idioma, "fase")
    assert all(f["pqca"] and f["pqca_url"] == "https://github.com/pqca/wg-readiness-tracking" for f in d["fases"])
    for md in (g.a_markdown(d), g.a_html(d)):
        assert md.count("github.com/pqca/wg-readiness-tracking") == 5
        assert "PQCA" in md and not PROHIBIDAS.search(md) and not re.search(r"\b20[3-9]\d\b", md)
    assert "pqca" not in g.datos(BASE, None, idioma)["grupos"][0]


def test_aviso_pqca_en_third_party_notices():
    raiz = pathlib.Path(__file__).resolve().parents[2]
    txt = (raiz / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "wg-readiness-tracking" in txt and "a6223ea6858bc8896eed730e2f2ef35e14ad05f9" in txt
