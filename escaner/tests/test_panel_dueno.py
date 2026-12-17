"""R20.10: el panel y los resúmenes muestran al dueño el texto sencillo de la ficha (dueno_es/dueno_en) y quién lo arregla."""
import html
import re

import pytest

from tepantli.historial import etapas
from tepantli.historial.panel import generar
from tepantli.historial.textos import para
from tepantli.reportes.fichas_dueno import para_hallazgo
from tepantli.reportes.resumen import resumen_dueno

REGLAS = [("PQC-RSA-001", "rojo"), ("PQC-TLS-012", "amarillo"), ("PQC-MALLA-001", "rojo"), ("PQC-PQ-001", "verde"),
          ("PQC-JWTC-003", "rojo"), ("PQC-DNS-001", "amarillo")]


def _esc():
    hs = [{"regla": r, "nivel": n, "categoria": "codigo", "algoritmo": "X", "archivo": f"a{i}.py", "linea": i + 1,
           "explicacion_es": "Texto técnico ES con RSA-2048.", "arreglo_es": "Cambia a ML-KEM-768.",
           "explicacion_en": "Technical text EN with RSA-2048.", "arreglo_en": "Switch to ML-KEM-768."}
          for i, (r, n) in enumerate(REGLAS)]
    return [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": hs}]


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_cada_hallazgo_muestra_su_ficha_en_su_idioma(idioma):
    t = generar(_esc(), hoy="2026-12-11", idioma=idioma)
    otro = "en" if idioma == "es" else "es"
    L = para(idioma)
    assert "Quién lo arregla" in t if idioma == "es" else "Who fixes it" in t
    filas = re.findall(r"<tr data-nivel='\w+'>.*?</tr>", t, re.S)
    assert len(filas) == len(REGLAS)
    for fila, (regla, nivel) in zip(filas, REGLAS):
        f = para_hallazgo(regla, nivel, idioma)
        g = para_hallazgo(regla, nivel, otro)
        assert f and html.escape(f["texto"]) in fila, regla
        assert f"<td>{html.escape(f['quien'])}</td>" in fila
        assert html.escape(g["texto"]) not in fila                 # nunca el texto del otro idioma
        # el técnico queda como detalle desplegable, no como texto principal
        assert f"<details><summary>{L['inv_detalle_tec']}</summary>" in fila
        assert fila.index(html.escape(f["texto"])) < fila.index("<details>")
    # los datos del JS traen lo mismo
    raw = re.search(r"id='inv-datos'[^>]*>(.*?)</script>", t, re.S).group(1)
    for regla, nivel in REGLAS:
        f = para_hallazgo(regla, nivel, idioma)
        assert html.escape(f["texto"], quote=False).replace("<", "\\u003c") in raw or f["texto"] in raw.replace("\\u0026", "&")


def test_sin_ficha_cae_al_texto_de_la_regla():
    esc = _esc()
    esc[0]["hallazgos"] = [{"regla": "ZZZ-999", "nivel": "rojo", "categoria": "codigo", "algoritmo": "X", "archivo": "a.py",
                            "explicacion_es": "Explicación propia <b>x</b>.", "arreglo_es": "Hazlo."}]
    t = generar(esc, hoy="2026-12-11")
    assert "Explicación propia &lt;b&gt;x&lt;/b&gt;." in t and "<b>x</b>" not in t       # escapado (R19.47)


def test_resumen_generico_usa_la_ficha_y_su_quien():
    esc = [dict(_esc()[0], hallazgos=[h for h in _esc()[0]["hallazgos"] if h["regla"] == "PQC-MALLA-001"])]
    for idioma in ("es", "en"):
        r = resumen_dueno(esc, None, None, idioma)
        f = para_hallazgo("PQC-MALLA-001", "rojo", idioma)
        p = r["problemas"][0]
        assert f["texto"] in p["que_pasa"] and p["quien"] == f["quien"]
        assert "RSA-2048" not in p["que_pasa"] and "ML-KEM-768" not in p["que_hacer"]       # nada del texto técnico


def test_la_app_completa_lleva_la_ficha(tmp_path):
    from tepantli.app.cli import construir
    for idioma in ("es", "en"):
        construir(_esc(), tmp_path / idioma, hoy="2026-12-11", idioma=idioma)
        index = (tmp_path / idioma / "index.html").read_text(encoding="utf-8")
        f = para_hallazgo("PQC-RSA-001", "rojo", idioma)
        assert html.escape(f["texto"]) in index
        resumen = next((tmp_path / idioma).glob("*dueno*.html")) if idioma == "es" else tmp_path / idioma / "owner-summary.html"
        assert "Texto técnico" not in resumen.read_text(encoding="utf-8") and "Technical text" not in resumen.read_text(encoding="utf-8")
