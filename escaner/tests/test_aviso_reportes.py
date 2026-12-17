"""Todos los reportes llevan el aviso fijo de «no es certificación ni garantía de cumplimiento legal»."""
import json
import pathlib

from tepantli.historial.panel import generar as panel
from tepantli.reportes import eua, tecnico
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import resumen_dueno

RAIZ = pathlib.Path(__file__).resolve().parents[2]
import re

ES = re.compile(r"no es una certificaci[oó]n ni (una )?garant[ií]a de cumplimiento legal", re.I)
EN = re.compile(r"not a certification or a guarantee", re.I)


def _tiene(rx, texto) -> bool:
    return bool(rx.search(texto.replace("*", "").replace("_", " ")))


def _res():
    h = {"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA",
         "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x", "arreglo_en": "y",
         "archivo": "a.py", "linea": 3}
    return [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo",
             "fecha": "2026-12-11T10:00:00+00:00", "hallazgos": [h]}]


def test_resumen_es_y_en():
    for idioma, frase in (("es", ES), ("en", EN)):
        r = resumen_dueno(_res(), idioma=idioma)
        assert _tiene(frase, r["aviso"])
        assert _tiene(frase, a_markdown(r)) and _tiene(frase, a_html(r))
        assert r["idioma"] == idioma


def test_resumen_en_mismas_fechas_que_es():
    es = resumen_dueno(_res(), idioma="es")["problemas"]
    en = resumen_dueno(_res(), idioma="en")["problemas"]
    assert [p["fecha_objetivo"] for p in es] == [p["fecha_objetivo"] for p in en]
    assert [p["etapa"] for p in es] == [p["etapa"] for p in en]
    assert en[0]["cuando"].startswith("Before ") and es[0]["cuando"].startswith("Antes de ")
    assert "Semáforo" not in a_markdown(resumen_dueno(_res(), idioma="en"))


def test_reporte_tecnico():
    d = tecnico.datos(_res())
    assert len(ES.findall(tecnico.a_markdown(d))) >= 2


def test_reporte_eua():
    datos = eua.construir(_res())
    assert datos["disclaimer"] == eua.DISCLAIMER and _tiene(EN, eua.DISCLAIMER)
    from tepantli.reportes.eua_html import a_html as html_eua
    assert eua.DISCLAIMER in html_eua(datos)


def test_panel():
    assert _tiene(ES, panel([dict(_res()[0], resumen={"rojo": 1, "amarillo": 0, "verde": 0, "semaforo": "rojo"})]))


def test_reportes_de_clienteprueba_ya_generados():
    clienteprueba = RAIZ / "pruebas" / "clienteprueba"
    for nombre, frase in (("RESUMEN-DUENO.md", ES), ("RESUMEN-DUENO.html", ES), ("REPORTE-CLIENTEPRUEBA.md", ES),
                          ("RESUMEN-DUENO-EN.md", EN), ("RESUMEN-DUENO-EN.html", EN)):
        assert _tiene(frase, (clienteprueba / nombre).read_text(encoding="utf-8")), nombre
    d = json.loads((clienteprueba / "eua" / "report-data.json").read_text(encoding="utf-8"))
    assert _tiene(EN, d["disclaimer"])
    en = (clienteprueba / "RESUMEN-DUENO-EN.md").read_text(encoding="utf-8")
    es = (clienteprueba / "RESUMEN-DUENO.md").read_text(encoding="utf-8")
    assert en.count("**When:**") == es.count("**Cuándo:**") == 3
    assert "June 2027" in en and "junio 2027" in es


def test_resumen_en_sin_promesas_ni_codigo():
    exc = {"a.py": "Is certified and guaranteed by the vendor"}
    r = resumen_dueno(_res(), exc, idioma="en")
    for t in (a_markdown(r), a_html(r)):
        limpio = t.replace(r["aviso"], "")
        assert not eua.PROHIBIDAS.findall(limpio), eua.PROHIBIDAS.findall(limpio)


def test_avance_ES_EN_con_y_sin_comparacion():
    from tepantli.historial import normalizar
    from tepantli.reportes import avance
    h1 = normalizar(dict(_res()[0]))
    h2 = normalizar(dict(_res()[0], fecha="2026-12-20T10:00:00+00:00", hallazgos=[]))
    for idioma, frase in (("es", ES), ("en", EN)):
        for hist in ([h1], [h1, h2]):
            d = avance.datos(hist, idioma=idioma)
            assert _tiene(frase, avance.a_markdown(d)) and _tiene(frase, avance.a_html(d))


def test_reporte_tecnico_en_ingles():
    d = tecnico.datos(_res(), idioma="en")
    assert _tiene(EN, tecnico.a_markdown(d)) and len(EN.findall(tecnico.a_markdown(d))) >= 2
