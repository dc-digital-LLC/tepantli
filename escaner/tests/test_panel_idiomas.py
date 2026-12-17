import json
import pathlib
import re

import pytest

from tepantli.cli import main
from tepantli.historial.panel import generar
from tepantli.historial import textos
from tepantli.modelo import Hallazgo, Resultado

HOY = "2026-12-11"
PROHIBIDAS_EN = r"\bcompliant\b|\bcompliance\b|\bcertified\b|\bcomplies\b|\bguaranteed\b|\bcertificate of\b"
# Palabras testigo del español: no deben salir en una página en inglés.
TESTIGOS_ES = ["Todavía", "hallazgo", "Cómo", "Qué ", "Dónde", "Tus proveedores", "Inventario", "Pruebas", "Hoja de ruta",
               "Riesgo", "escaneo", "computadora", "años", "Sensibilidad", "Criticidad", "Volver", "Verificado",
               "Rojo", "Amarillo", "tu computadora", "Etapa", "Fecha", "Aplicado"]
SECCIONES = ["inventario", "riesgo", "arquitectura", "integracion", "pruebas", "ruta"]


def _res():
    hs = [Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia a ML-KEM.",
                   explicacion_en="Uses RSA.", arreglo_en="Switch to ML-KEM.", archivo=f"f{i}.py", linea=i + 1)
          for i in range(3)]
    hs.append(Hallazgo("PQC-TLS-012", "amarillo", "tls", "TLS 1.2", "Sin híbrido.", "Activa X25519MLKEM768.",
                       explicacion_en="No hybrid key exchange.", arreglo_en="Enable X25519MLKEM768.",
                       objetivo="ejemplo.mx:443"))
    return json.loads(Resultado("codigo", "/repo", hs, fecha="2026-11-05T10:00:00+00:00").a_json())


ARR = [{"archivo": "/x/f0.py", "fecha": "2026-12-01T10:00:00", "tipo": "tls", "cambios": ["a"], "deshecho": False}]


def _sin_aviso(t):
    from tepantli.reportes import resumen_en
    return t.replace(textos.aviso("en"), "").replace(resumen_en.AVISO, "")


def _texto_visible(t):
    t = re.sub(r"<script.*?</script>|<style.*?</style>", "", t, flags=re.S)
    return re.sub(r"<[^>]+>", " ", t)


def _pag(idioma, datos=True):
    return generar([_res()] if datos else [], hoy=HOY, idioma=idioma, arreglos=ARR if datos else None)


@pytest.mark.parametrize("datos", [True, False])
def test_mismas_secciones_es_y_en(datos):
    for idioma in ("es", "en"):
        t = _pag(idioma, datos)
        for s in SECCIONES:
            assert f"id='{s}'" in t and f"href='#{s}'" in t
        for i in ("mosca-x", "mosca-y", "mosca-z", "mosca-resultado"):
            assert f'id="{i}"' in t
        assert f'lang="{idioma}"' in t


def test_en_sin_espanol_sobrante():
    for datos in (True, False):
        t = _texto_visible(_pag("en", datos))
        for w in TESTIGOS_ES:
            assert w not in t, w


def test_en_sin_palabras_prohibidas_y_aviso():
    t = _pag("en")
    assert not re.search(PROHIBIDAS_EN, _sin_aviso(t).lower())
    assert "not a certification or a guarantee" in t
    assert "Uses RSA." in t and "Switch to ML-KEM." in t   # textos de las reglas, no copiados


def test_en_sin_recursos_externos():
    t = _pag("en")
    assert "http://" not in t and "https://" not in t
    for p in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "<link", "src=", "@import"):
        assert p not in t


def test_en_mismos_numeros_que_es():
    from tepantli.historial import estado_actual, etapas
    esc = [_res()]
    es = etapas.datos_plan(estado_actual(esc), None, None, esc, "es")
    en = etapas.datos_plan(estado_actual(esc), None, None, esc, "en")
    assert [(f["etapa"], f["puntos"], f["margen_mosca"]) for f in es["matriz"]] == \
        [(f["etapa"], f["puntos"], f["margen_mosca"]) for f in en["matriz"]]
    assert [(x["id"], x["fecha_objetivo"], x["pendientes"]) for x in es["etapas"]] == \
        [(x["id"], x["fecha_objetivo"], x["pendientes"]) for x in en["etapas"]]


def test_diccionarios_con_las_mismas_claves():
    assert set(textos.ES) == set(textos.EN) - {"app_tecnico"} | {"app_tecnico"}
    faltan = set(textos.ES) ^ set(textos.EN)
    assert not faltan, faltan


def test_escapado_en_ingles():
    mal = "<script>alert(1)</script>"
    h = Hallazgo("PQC-X", "rojo", "codigo", mal, mal, mal, explicacion_en=mal, arreglo_en=mal, archivo=mal, linea=1)
    r = json.loads(Resultado("codigo", mal, [h], fecha="2026-11-05T10:00:00+00:00").a_json())
    t = generar([r], hoy=HOY, idioma="en")
    assert mal not in t


@pytest.mark.parametrize("datos", [True, False])
def test_carpeta_en_ingles(tmp_path, monkeypatch, datos):
    monkeypatch.chdir(tmp_path)
    args = []
    if datos:
        p = tmp_path / "r.json"
        p.write_text(json.dumps(_res()), encoding="utf-8")
        args = ["--resultados", str(p)]
    salida = tmp_path / "app"
    assert main(["app", "--idioma", "en", "--salida", str(salida), "--historial", str(tmp_path / "h"), *args]) == 0
    paginas = sorted(salida.rglob("*.html"))
    nombres = {p.name for p in paginas}
    assert {"index.html", "assistant.html", "owner-summary.html"} <= nombres
    for pag in paginas:
        t = pag.read_text(encoding="utf-8")
        for href in re.findall(r"href=['\"]([^'\"]+)['\"]", t):
            if not href.startswith("#"):
                assert (pag.parent / href.split("#")[0]).exists(), (pag.name, href)
        if pag.parent.name == "eua":
            continue
        vis = _texto_visible(t)
        for w in TESTIGOS_ES:
            assert w not in vis, (pag.name, w)
        assert not re.search(PROHIBIDAS_EN, _sin_aviso(t).lower()), pag.name
        assert "https://" not in t and "http://" not in t
    if datos:
        assert "Am I safe?" in (salida / "assistant.html").read_text(encoding="utf-8")
    else:
        assert "No data yet" in (salida / "assistant.html").read_text(encoding="utf-8")


def test_panel_cli_idioma(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    salida = tmp_path / "p.html"
    assert main(["panel", "--idioma", "en", "--carpeta", str(tmp_path / "h"), "--salida", str(salida)]) == 0
    assert 'lang="en"' in salida.read_text(encoding="utf-8")


@pytest.mark.parametrize("idioma", ["en", "es"])
def test_resumen_de_la_carpeta_igual_a_pqc_scan_resumen(tmp_path, monkeypatch, idioma):
    monkeypatch.chdir(tmp_path)
    p = tmp_path / "r.json"
    p.write_text(json.dumps(_res()), encoding="utf-8")
    salida = tmp_path / "app"
    assert main(["app", "--idioma", idioma, "--salida", str(salida), "--historial", str(tmp_path / "h"),
                 "--resultados", str(p)]) == 0
    esperado = tmp_path / "esperado.html"
    assert main(["resumen", str(p), "--idioma", idioma, "--html", str(esperado)]) == 0
    nombre = "owner-summary.html" if idioma == "en" else "resumen-dueno.html"
    assert (salida / nombre).read_text(encoding="utf-8") == esperado.read_text(encoding="utf-8")
