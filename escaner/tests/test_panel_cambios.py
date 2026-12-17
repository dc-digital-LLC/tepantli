"""R25.4: sección «Qué cambió desde el último escaneo» del panel: mismos números que el resumen del dueño y el MCP `comparar`."""
import html
import re

import pytest

from tepantli.historial import normalizar, regreso
from tepantli.historial.panel import generar
from tepantli.reportes.resumen import resumen_dueno
from test_mcp_comparar import _con, _historial, sin_red  # noqa: F401  (sin_red es fixture)

HOY = "2026-12-12"
SECRETO = "SECRETO_PANEL_CAMBIOS"


def _h(regla, nivel, archivo, linea):
    return {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": archivo,
            "linea": linea, "explicacion": "x", "arreglo": "y", "fragmento": SECRETO}


def _e(fecha, hs, tipo="codigo", objetivo="app"):
    return {"herramienta": "pqc-scan", "tipo": tipo, "objetivo": objetivo, "fecha": fecha, "hallazgos": list(hs)}


A, B, C = _h("PQC-RSA-001", "rojo", "a.py", 3), _h("PQC-MD5-001", "amarillo", "b.py", 9), _h("PQC-ECC-001", "rojo", "c.py", 5)
R1, R2 = _h("PQC-TLS-012", "rojo", "srv1", None), _h("PQC-TLS-012", "amarillo", "srv2", None)
HIST = [_e("2026-01-01T10:00:00", [A, B]), _e("2026-02-01T10:00:00", [B]), _e("2026-03-01T10:00:00", [A, C]),
        _e("2026-01-05T10:00:00", [R1], "red", "web"), _e("2026-03-05T10:00:00", [R1, R2], "red", "web")]


def _seccion(t):
    return re.search(r"<section class='cambios'.*?</section>", t, re.S).group(0)


def test_menos_de_dos_escaneos_lo_dice_sin_numeros():
    for idioma, frase in (("es", "Todavía no hay con qué comparar"), ("en", "Nothing to compare yet")):
        for esc in ([], [HIST[0]], [HIST[0], HIST[3]]):   # 0, 1 y 2 de objetivos distintos
            s = _seccion(generar(esc, hoy=HOY, idioma=idioma))
            assert frase in s and f"{len(esc)} " in s and "<table" not in s and "rojo /" not in s and "red /" not in s


def test_cantidades_por_tipo_no_se_mezclan():
    c = regreso.cambios([normalizar(dict(e)) for e in HIST])
    assert c["por_tipo"]["codigo"]["conteo"]["regreso"] == {"rojo": 1, "amarillo": 0}
    assert c["por_tipo"]["codigo"]["conteo"]["nuevo"] == {"rojo": 1, "amarillo": 0}
    assert c["por_tipo"]["codigo"]["conteo"]["arreglado"] == {"rojo": 0, "amarillo": 1}
    assert c["por_tipo"]["red"]["conteo"]["nuevo"] == {"rojo": 0, "amarillo": 1}
    s = _seccion(generar(HIST, hoy=HOY))
    assert "<th scope='row'>Código</th>" in s and "<th scope='row'>Red</th>" in s
    assert "2026-02-01 a 2026-03-01" in s and "2026-01-05 a 2026-03-05" in s
    en = _seccion(generar(HIST, hoy=HOY, idioma="en"))
    assert "<th scope='row'>Code</th>" in en and "Came back" in en and "1 red / 0 yellow" in en and "Regresaron" not in en


def test_mismos_numeros_panel_resumen_y_mcp(tmp_path, sin_red):  # noqa: F811
    esc = [normalizar(dict(e)) for e in HIST]
    r = resumen_dueno(esc, historial=esc)["cambios"]
    panel = regreso.cambios(esc)
    assert r == panel                                    # el resumen del dueño y el panel usan la misma función
    s = _seccion(generar(HIST, hoy=HOY))
    _historial(tmp_path, HIST)
    d = _con(tmp_path, lambda c: c.llamar("comparar"))["datos"]
    por_tipo = {}
    for x in d["comparaciones"]:
        t = por_tipo.setdefault(x["tipo_escaneo"], {k: {"rojo": 0, "amarillo": 0} for k in ("nuevos", "resueltos", "regresaron")})
        for k in t:
            for n in ("rojo", "amarillo"):
                t[k][n] += x[k][n]
    for tipo, pt in panel["por_tipo"].items():
        cn = pt["conteo"]
        assert por_tipo[tipo] == {"nuevos": cn["nuevo"], "resueltos": cn["arreglado"], "regresaron": cn["regreso"]}
        for k in ("nuevo", "arreglado", "regreso"):
            assert f"{cn[k]['rojo']} rojo / {cn[k]['amarillo']} amarillo" in s
    assert d["total_detalle"] == len(panel["detalle"])


def test_escape_html_sin_codigo_y_accesible():
    mal = _h("PQC-<b>X</b>", "rojo", "<script>alert(1)</script>.py", 1)
    t = generar([_e("2026-01-01T10:00:00", []), _e("2026-02-01T10:00:00", [mal])], hoy=HOY)
    s = _seccion(t)
    assert "<script>alert" not in s and html.escape("<script>alert(1)</script>.py") in s
    assert SECRETO not in t and "http" not in s
    assert "<caption" in s and "scope='col'" in s and "aria-labelledby='cambios-t'" in s
    assert t.index("<h1>") < t.index("id='cambios-t'")
    assert "Nuevo (Código)" in s            # el texto dice qué pasó, no solo el color


def test_tope_de_filas_con_diez_mil_hallazgos_y_bajo_1mb():
    reglas = [("PQC-RSA-001", "rojo"), ("PQC-ECC-001", "amarillo"), ("PQC-MD5-001", "rojo")]
    grande = [{"regla": r, "nivel": n, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": f"src/m{i % 300}/f_{i}.py",
               "linea": i % 900 + 1, "contexto": "produccion", "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.",
               "explicacion_en": "Uses RSA.", "arreglo_en": "Change.", "fragmento": SECRETO}
              for i, (r, n) in ((i, reglas[i % 3]) for i in range(10_000))]
    esc = [_e("2026-11-01T10:00:00", [A]), _e("2026-12-01T10:00:00", grande)]
    for idioma, frase in (("es", "Se muestran 10 de 10001."), ("en", "Showing 10 of 10001.")):
        t = generar(esc, hoy=HOY, idioma=idioma)
        s = _seccion(t)
        assert frase in s and s.count("<tr>") <= regreso.MAX_FILAS + 3
        assert len(t.encode()) < 1_000_000 and SECRETO not in t
