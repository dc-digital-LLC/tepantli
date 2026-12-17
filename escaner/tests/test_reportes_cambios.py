"""R16.4: sección «Qué cambió desde el último escaneo» en el resumen del dueño y en el avance (ES/EN)."""
import json
import re

from tepantli.cli import main
from tepantli.historial import regreso
from tepantli.reportes import avance, pagina, textos
from tepantli.reportes.resumen import resumen_dueno

SECRETO = "SECRETO_DE_CODIGO = rsa.generate(2048)"


def _esc(fecha, hs, objetivo="/repo"):
    def h(r, a, ln, nivel="rojo"):
        return {"regla": r, "nivel": nivel, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": a,
                "linea": ln, "explicacion": "x", "arreglo": "y", "fragmento": SECRETO,
                "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x", "arreglo_en": "y"}
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": objetivo, "fecha": fecha,
            "hallazgos": [h(*x) for x in hs]}


A = ("PQC-RSA-001", "a.py", 1, "rojo")
B = ("PQC-DSA-001", "b.py", 2, "amarillo")
C = ("PQC-RSA-001", "c.py", 3, "rojo")
D = ("PQC-ECC-001", "d.py", 4, "amarillo")

# 1: A,B  2: B (A se arregló)  3: A,B,D (A regresó, D nuevo)
HIST = [_esc("2026-12-01T10:00:00", [A, B]), _esc("2026-12-05T10:00:00", [B]),
        _esc("2026-12-10T10:00:00", [A, B, D])]


def test_sin_historial_o_un_escaneo_no_sale_nada():
    assert regreso.cambios([]) is None
    assert regreso.cambios(HIST[:1]) is None
    assert regreso.lineas_cambios(None) == []
    r = resumen_dueno([HIST[0]], historial=HIST[:1])
    assert r["cambios"] is None
    assert "Qué cambió" not in pagina.a_markdown(r)
    assert "Qué cambió" not in avance.a_markdown(avance.datos(HIST[:1]))


def test_conteos_regresaron_nuevos_arreglados():
    c = regreso.cambios(HIST)
    assert c["conteo"]["regreso"] == {"rojo": 1, "amarillo": 0}
    assert c["conteo"]["nuevo"] == {"rojo": 0, "amarillo": 1}
    assert c["conteo"]["arreglado"] == {"rojo": 0, "amarillo": 0}
    c2 = regreso.cambios(HIST[:2])
    assert c2["conteo"]["arreglado"] == {"rojo": 1, "amarillo": 0}


def test_resumen_es_y_en():
    r = resumen_dueno([HIST[-1]], historial=HIST)
    md = pagina.a_markdown(r)
    assert "## Qué cambió desde el último escaneo" in md
    assert "Regresaron" in md and "RSA (cifrado y firmas)" in md and "a.py:1" in md
    assert "Nuevo (amarillo)" in md
    en = pagina.a_markdown(resumen_dueno([HIST[-1]], idioma="en", historial=HIST))
    assert "## What changed since the last scan" in en
    assert "Came back" in en and "RSA (encryption / signatures)" in en and "Regresaron" not in en
    assert "What changed since the last scan" in pagina.a_html(resumen_dueno([HIST[-1]], idioma="en", historial=HIST))


def test_maximo_5_renglones_y_mas():
    nuevos = [("PQC-RSA-001", f"n{i}.py", i + 1, "rojo") for i in range(8)]
    h = [_esc("2026-12-01T10:00:00", [B]), _esc("2026-12-10T10:00:00", [B] + nuevos)]
    c = regreso.cambios(h)
    for idioma, mas in (("es", "y 3 más"), ("en", "and 3 more")):
        L = regreso.lineas_cambios(c, idioma)
        assert L[-1] == mas
        assert sum(1 for x in L if re.search(r"n\d\.py", x)) == 5


def test_sin_codigo_ni_promesas_ni_precios():
    for idioma in ("es", "en"):
        r = resumen_dueno([HIST[-1]], idioma=idioma, historial=HIST)
        for t in (pagina.a_markdown(r), pagina.a_html(r),
                  avance.a_markdown(avance.datos(HIST, idioma=idioma)), avance.a_html(avance.datos(HIST, idioma=idioma))):
            assert "SECRETO_DE_CODIGO" not in t and "rsa.generate" not in t
        L = "\n".join(regreso.lineas_cambios(regreso.cambios(HIST), idioma)) + json.dumps(textos.CAMBIOS[idioma])
        assert not re.search(textos.PROHIBIDAS_ES if idioma == "es" else textos.PROHIBIDAS_EN, L, re.I)
        assert not re.search(r"\$|USD|MXN|precio|price", L, re.I)


def test_catalogo_pares_es_en():
    es, en = textos.CAMBIOS["es"], textos.CAMBIOS["en"]
    assert es.keys() == en.keys()
    for k in es:
        if isinstance(es[k], dict):
            assert es[k].keys() == en[k].keys()
        for f in re.findall(r"\{(\w+)\}", str(es[k])) + re.findall(r"\{(\w+)\}", str(en[k])):
            assert f in str(es[k]) and f in str(en[k]), (k, f)


def test_avance_incluye_seccion_es_y_en():
    assert "## Qué cambió desde el último escaneo" in avance.a_markdown(avance.datos(HIST))
    assert "## What changed since the last scan" in avance.a_markdown(avance.datos(HIST, idioma="en"))


def test_cli_resumen_con_historial(tmp_path, capsys):
    hist = tmp_path / "h"
    hist.mkdir()
    for i, e in enumerate(HIST):
        (hist / f"{i}.json").write_text(json.dumps(e), encoding="utf-8")
    res = tmp_path / "r.json"
    res.write_text(json.dumps(HIST[-1]), encoding="utf-8")
    assert main(["resumen", str(res), "--historial", str(hist)]) == 0
    assert "Qué cambió desde el último escaneo" in capsys.readouterr().out
    assert main(["resumen", str(res), "--historial", str(tmp_path / "no")]) == 0
    assert "Qué cambió" not in capsys.readouterr().out
