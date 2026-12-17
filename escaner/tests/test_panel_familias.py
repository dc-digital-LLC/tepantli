"""R16.6: el panel muestra y filtra por el nombre amable de la familia; el CSV lleva la columna."""
import json
import re

from tepantli.historial import etapas
from tepantli.historial.panel import generar
from tepantli.historial.textos import para
from tepantli.modelo import Hallazgo, Resultado
from tepantli.reportes.textos import NOMBRE_FAMILIA, nombre_familia

HOY = "2026-12-11"


def _res():
    hs = [Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "Usa RSA.", "Cambia.", archivo="app.py", linea=3),
          Hallazgo("PQC-JWTC-003", "rojo", "codigo", "HS256", "Llave.", "Cambia.", archivo="c.yml", linea=1),
          Hallazgo("PQC-TLS-012", "amarillo", "tls", "TLS 1.2", "Sin híbrido.", "Activa.", objetivo="ejemplo.mx:443"),
          Hallazgo("PQC-OK-001", "verde", "codigo", "ML-KEM-768", "Bien.", "Nada.", archivo="d.py", linea=1)]
    return json.loads(Resultado("codigo", "/repo", hs, fecha="2026-11-05T10:00:00+00:00").a_json())


def _datos(t):
    m = re.search(r"id='inv-datos'[^>]*>(.*?)</script>", t, re.S)
    from tepantli.historial.etapas import descomprimir
    return descomprimir(json.loads(m.group(1).replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&")))


def test_nombre_amable_en_cada_idioma():
    for idioma in ("es", "en"):
        t = generar([_res()], hoy=HOY, idioma=idioma)
        for cod in ("RSA", "JWTC", "TLS"):
            assert nombre_familia(cod, idioma).replace("&", "&amp;") .replace("/", "/") in t.replace("&#x27;", "'") or \
                   nombre_familia(cod, idioma) in t
        assert "<td>JWTC</td>" not in t


def test_filtro_por_familia_con_nombre_amable():
    for idioma in ("es", "en"):
        t = generar([_res()], hoy=HOY, idioma=idioma)
        assert "id='inv-familia'" in t
        assert f"<label for='inv-familia'>{para(idioma)['inv_f_familia']}</label>" in t
        assert f"<option value='JWTC'>" in t
        d = _datos(t)
        assert {x["familia_cod"] for x in d} == {"RSA", "JWTC", "TLS", "PQ"}
        assert all(x["familia"] == nombre_familia(x["familia_cod"], idioma) for x in d)
        assert "'inv-familia'" in etapas.js(idioma) and "d.familia_cod===val('inv-familia')" in etapas.js(idioma)


def test_csv_columna_al_final_y_sin_codigo():
    for idioma in ("es", "en"):
        cols = para(idioma)["inv_csv_cols"]
        assert cols[:7] == (["Regla", "Nivel", "Algoritmo", "Archivo", "Línea", "Contexto", "Cómo arreglarlo"]
                            if idioma == "es" else ["Rule", "Level", "Algorithm", "File", "Line", "Context", "How to fix it"])
        assert cols[-1] == ("Familia" if idioma == "es" else "Family") and len(cols) == 8
        assert "d.arreglo,d.familia]" in etapas.js(idioma)


def test_familia_desconocida_nunca_es_codigo_crudo():
    h = {"regla": "PQC-ZZZ-001", "nivel": "rojo"}
    assert etapas._familia(h, "es")[1] == nombre_familia("ZZZ", "es") and "ZZZ" not in etapas._familia(h, "en")[1]
    assert etapas._familia({"regla": "PQC-OK-001", "nivel": "verde"}, "es")[0] == "PQ"


def test_sin_recursos_externos():
    t = generar([_res()], hoy=HOY)
    assert not re.search(r"(src|href)=['\"]https?://", t)
    assert set(NOMBRE_FAMILIA) >= {"RSA", "JWTC", "TLS", "PQ"}
