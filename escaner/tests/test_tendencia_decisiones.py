import json
import re
import xml.etree.ElementTree as ET

import pytest

from tepantli.cli import main
from tepantli.historial import tendencia as TD
from tepantli.historial.panel import generar

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bcomplies\b|\bguaranteed\b"


def _h(nivel, archivo="a.py", contexto=None):
    h = {"regla": "PQC-RSA-001", "nivel": nivel, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": archivo,
         "linea": 1, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "explicacion_en": "Uses RSA.",
         "arreglo_en": "Switch."}
    if contexto:
        h["contexto"] = contexto
    return h


def _esc(fecha, hs):
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": fecha, "hallazgos": hs}


ESC = [_esc("2026-10-01T10:00:00+00:00", [_h("rojo"), _h("rojo", "b.py"), _h("amarillo", "c.py")]),
       _esc("2026-11-01T10:00:00+00:00", [_h("rojo"), _h("amarillo", "c.py"), _h("rojo", "t.py", "prueba")]),
       _esc("2026-12-01T10:00:00+00:00", [_h("verde", "d.py")])]
SEG = {"proveedores": {"banco": {"nombre": "Banco", "estado_correo": "contesto", "fecha_respuesta": "2026-11-15"},
                       "pac": {"nombre": "PAC", "estado_correo": "enviado"}}}


def _svg(t):
    m = re.search(r"<svg.*?</svg>", t, re.S)
    return ET.fromstring(m.group(0))


def test_puntos_solo_produccion_y_proveedores():
    pts = TD.puntos([(ESC, SEG)])
    assert [(p["rojo"], p["amarillo"], p["verde"]) for p in pts] == [(2, 1, 0), (1, 1, 0), (0, 0, 1)]
    assert [p["contestaron"] for p in pts] == [0, 0, 1]    # el rojo de pruebas no cuenta
    assert TD.puntos([(ESC, None)])[0]["contestaron"] is None


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_svg_valido_y_accesible(idioma):
    t = TD.grafica(TD.puntos([(ESC, SEG)]), idioma)
    svg = _svg(t)
    assert svg.get("role") == "img" and svg.get("{http://www.w3.org/2000/svg}x") is None
    ns = "{http://www.w3.org/2000/svg}"
    ids = svg.get("aria-labelledby").split()
    assert len(ids) == 2
    assert {x.get("id") for x in svg.iter() if x.get("id")} >= set(ids)
    # forma además de color: triángulo, rombo, círculo y cuadro
    assert svg.findall(".//polygon") and svg.findall(".//circle") and svg.findall(".//rect")
    assert any(l.get("class", "").startswith("tl") for l in svg.iter() if l.tag.endswith("polyline"))
    # tabla equivalente oculta
    assert "class='sr-only'" in t and "<caption>" in t and "scope='col'" in t and "scope='row'" in t
    assert t.count("<tr>") == 1 + 3
    for p in ("http://", "https://", "fetch(", "src=", "<link", "@import", "<script"):
        assert p not in t.replace("<svg", "").replace("w3.org", "")


def test_sin_datos():
    assert "vacio" in TD.grafica([], "es") and "No data" in TD.grafica([], "en")
    t = generar([], hoy="2026-12-11")
    assert "Todavía no hay datos para la tendencia" in t


def test_panel_trae_la_tendencia():
    t = generar(ESC, seguimiento=SEG, hoy="2026-12-11", idioma="en")
    assert "Trend: how findings change" in t and "Vendors that answered" in t and "class='sr-only'" in t
    assert "class='tl t-rojo'" in t and ".sr-only{" in t


@pytest.fixture
def carpeta(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    h = tmp_path / "h"
    h.mkdir()
    for i, e in enumerate(ESC):
        (h / f"{i}.json").write_text(json.dumps(e), encoding="utf-8")
    (tmp_path / "exc.json").write_text(json.dumps({"csd.ts": "Depende del SAT"}), encoding="utf-8")
    (tmp_path / "arr.json").write_text(json.dumps([
        {"archivo": "/x/a.py", "fecha": "2026-11-02T10:00:00", "tipo": "tls", "cambios": ["a"], "deshecho": True,
         "fecha_deshecho": "2026-11-05T09:00:00"},
        {"archivo": "/x/d.py", "fecha": "2026-12-02T10:00:00", "tipo": "tls", "cambios": ["b"], "deshecho": False,
         "verificacion": {"resultado": "si", "motivo": "negocia ML-KEM", "fecha": "2026-12-03T10:00:00"}}]), encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("idioma,nombre,titulo", [("es", "decisiones.html", "Decisiones y excepciones"),
                                                  ("en", "decisions.html", "Decisions and exceptions")])
def test_pagina_decisiones(carpeta, idioma, nombre, titulo):
    salida = carpeta / "app"
    assert main(["app", "--idioma", idioma, "--salida", str(salida), "--historial", str(carpeta / "h"),
                 "--excepciones", "exc.json", "--arreglos", "arr.json"]) == 0
    t = (salida / nombre).read_text(encoding="utf-8")
    assert titulo in t and "csd.ts" in t and "Depende del SAT" in t
    assert "2026-11-05" in t and "2026-12-03" in t and "negocia ML-KEM" in t
    assert re.search(r"\d{4}-\d\d-\d\d", t)
    assert nombre in (salida / "index.html").read_text(encoding="utf-8")
    assert not re.search(PROHIBIDAS, re.sub(r"(not a certification[^.<]*|no es una certificación[^.<]*)", "", t, flags=re.I).lower())
    assert "https://" not in t and "http://" not in t


def test_decisiones_sin_datos(carpeta):
    salida = carpeta / "app2"
    assert main(["app", "--salida", str(salida), "--historial", str(carpeta / "vacio")]) == 0
    t = (salida / "decisiones.html").read_text(encoding="utf-8")
    assert "Todavía no hay excepciones" in t and "Todavía no hay arreglos" in t


def test_portada_de_la_empresa_con_tendencia(carpeta):
    salida = carpeta / "emp"
    assert main(["app", "--salida", str(salida), "--proyectos", f"Uno={carpeta / 'h'}"]) == 0
    t = (salida / "index.html").read_text(encoding="utf-8")
    assert "<svg" in t and "class='sr-only'" in t
    _svg(t)
