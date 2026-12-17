"""R15.5: aviso "Regresó criptografía vieja" en el panel (ES/EN)."""
import re

from tepantli.historial.panel import generar
from tepantli.historial import regreso


def _esc(fecha, hs, objetivo="/repo"):
    def h(r, a, ln, nivel="rojo"):
        return {"regla": r, "nivel": nivel, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": a,
                "linea": ln, "explicacion": "x", "arreglo": "y", "fragmento": "SECRETO = rsa.generate()"}
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": objetivo, "fecha": fecha,
            "hallazgos": [h(*x) for x in hs]}


ANTES = _esc("2026-12-01T10:00:00", [("PQC-RSA-001", "a.py", 1)])
HOY = "2026-12-12"


def _con_regreso(n=2):
    nuevos = [("PQC-RSA-001", f"n{i}.py", i + 1) for i in range(n)]
    return [ANTES, _esc("2026-12-10T10:00:00", [("PQC-RSA-001", "a.py", 1)] + nuevos)]


def test_con_regreso_es():
    t = generar(_con_regreso(), hoy=HOY)
    assert "Regresó criptografía vieja" in t
    assert "role='alert'" in t
    assert "2026-12-10" in t and "2026-12-01" in t
    assert "n0.py" in t and "PQC-RSA-001" in t
    assert t.index("Regresó") < t.index("<h2>Cómo va bajando")  # arriba


def test_con_regreso_en():
    t = generar(_con_regreso(), hoy=HOY, idioma="en")
    assert "Old cryptography came back" in t
    assert "Regresó" not in t and "role='alert'" in t
    assert "and " not in regreso.seccion_html(_con_regreso(2), "en")


def test_maximo_diez_y_n_mas():
    s = regreso.seccion_html(_con_regreso(13), "es")
    assert s.count("<tr>") == 1 + 10
    assert "y 3 más" in s
    assert "and 3 more" in regreso.seccion_html(_con_regreso(13), "en")


def test_sin_regreso():
    iguales = [ANTES, _esc("2026-12-10T10:00:00", [("PQC-RSA-001", "a.py", 1)])]
    arreglado = [ANTES, _esc("2026-12-10T10:00:00", [])]
    amarillo = [ANTES, _esc("2026-12-10T10:00:00", [("PQC-RSA-001", "a.py", 1), ("PQC-X", "b.py", 2, "amarillo")])]
    for esc in (iguales, arreglado, amarillo):
        for idioma in ("es", "en"):
            t = generar(esc, hoy=HOY, idioma=idioma)
            assert "Regresó" not in t and "came back" not in t and "class='regreso'" not in t


def test_un_solo_escaneo():
    t = generar([_esc("2026-12-10T10:00:00", [("PQC-RSA-001", "a.py", 1)])], hoy=HOY)
    assert "Regresó" not in t and regreso.detectar([ANTES]) is None


def test_reaparecido_tras_arreglo():
    # arreglado en el escaneo anterior y de vuelta en el último
    esc = [ANTES, _esc("2026-12-05T10:00:00", []), _esc("2026-12-10T10:00:00", [("PQC-RSA-001", "a.py", 1)])]
    r = regreso.detectar(esc)
    assert r and r["total"] == 1 and r["antes"].startswith("2026-12-05")


def test_sin_recursos_externos_ni_codigo():
    for idioma in ("es", "en"):
        t = generar(_con_regreso(), hoy=HOY, idioma=idioma)
        assert "SECRETO" not in t and "rsa.generate" not in t
        assert not re.search(r"(src|href)\s*=\s*['\"]?(https?:)?//", t)
        assert "@import" not in t and "url(http" not in t
        assert "cumple" not in regreso.seccion_html(_con_regreso(), idioma).lower()
