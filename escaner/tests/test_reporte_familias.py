"""Sección «Por tipo de hallazgo» del reporte técnico ES/EN (R18.5): mismos números que el panel."""
import html
import json
import re

import pytest

from tepantli.app.cli import construir
from tepantli.historial import estado_actual
from tepantli.historial.etapas import descomprimir, seccion_inventario
from tepantli.reportes import familias, tecnico
from tepantli.reportes import textos as T

CODIGO = "SECRETO_DE_CODIGO = rsa.generate()"


def _h(regla, nivel, archivo, linea=1, contexto=None, categoria="codigo", algoritmo="RSA", **extra):
    h = {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": algoritmo, "archivo": archivo, "linea": linea,
         "explicacion_es": "x", "arreglo_es": "Cambie a ML-KEM.", "arreglo_en": "Switch to ML-KEM.", "fragmento": CODIGO}
    if contexto:
        h["contexto"] = contexto
    h.update(extra)
    return h


def _escaneo(*hs, objetivo="repo"):
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": objetivo,
            "fecha": "2026-12-11T10:00:00+00:00", "hallazgos": list(hs)}


def _caso():
    return [_escaneo(
        _h("PQC-RSA-001", "rojo", "src/a.py", 3), _h("PQC-RSA-001", "rojo", "src/a.py", 9), _h("PQC-RSA-001", "rojo", "src/b.py", 4),
        _h("PQC-RSA-001", "rojo", "tests/t.py", 2, contexto="prueba"),                      # no cuenta: no es producción
        _h("PQC-MD5-001", "rojo", "h.py", 7, algoritmo="MD5"), _h("PQC-MD5-001", "amarillo", "h.py", 8, algoritmo="MD5"),
        _h("PQC-KMS-001", "amarillo", "infra/kms.tf", 12, algoritmo="RSA_2048"),
        _h("PQC-VPN-001", "rojo", "vpn/ipsec.conf", 5, algoritmo="IKEv1"),
        _h("PQC-TLS-012", "amarillo", "nginx.conf", 20, algoritmo="TLS 1.2"),
        _h("PQC-OK-001", "verde", "ok.py", 1, algoritmo="ML-KEM-768"),
        _h("PQC-SIM-001", "rojo", "sim/apdu.java", 30, algoritmo="DES"),
        _h("PQC-SCR-001", "amarillo", "scripts/k.sh", 2, algoritmo="RSA"),
    )]


def _panel(actuales, idioma):
    """Conteos por familia del inventario del panel (el JSON que usa su buscador), solo producción."""
    m = re.search(r"<script type='application/json' id='inv-datos'[^>]*>(.*?)</script>", seccion_inventario(actuales, idioma), re.S)
    filas = descomprimir(json.loads(html.unescape(m.group(1))))
    cuenta: dict[str, dict] = {}
    for f in filas:
        if f["contexto"] != "produccion":
            continue
        c = cuenta.setdefault(f["familia_cod"], {"rojo": 0, "amarillo": 0, "verde": 0})
        c[f["nivel"]] += 1
    return cuenta


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_mismos_numeros_que_el_panel(idioma):
    res = _caso()
    d = tecnico.datos(res, None, None, None, None, idioma)
    panel = _panel(estado_actual(res), idioma)
    mio = {f["familia"]: {n: f[n] for n in ("rojo", "amarillo", "verde")} for f in d["familias"]}
    assert mio == panel and len(mio) >= 6
    assert mio["RSA"] == {"rojo": 3, "amarillo": 0, "verde": 0}                  # la prueba (tests/t.py) no cuenta
    for f in d["familias"]:
        assert f["nombre"] == T.nombre_familia(f["familia"], idioma)


def test_mismos_numeros_que_la_pagina_del_panel_de_la_app(tmp_path):
    res = _caso()
    rutas = construir(res, tmp_path / "app")
    index = rutas["index"].read_text(encoding="utf-8")
    m = re.search(r"<script type='application/json' id='inv-datos'[^>]*>(.*?)</script>", index, re.S)
    assert m
    panel = {}
    for f in descomprimir(json.loads(html.unescape(m.group(1)))):
        if f["contexto"] == "produccion":
            panel.setdefault(f["familia_cod"], {"rojo": 0, "amarillo": 0, "verde": 0})[f["nivel"]] += 1
    d = tecnico.datos(res, None, None, None, None, "es")
    assert {f["familia"]: {n: f[n] for n in ("rojo", "amarillo", "verde")} for f in d["familias"]} == panel


def test_los_cinco_archivos_con_mas_hallazgos_sin_codigo():
    hs = [_h("PQC-RSA-001", "rojo", f"src/f{i}.py", n) for i in range(7) for n in range(1, i + 2)]
    fam = familias.por_familia(hs, "es")[0]
    assert [a["ruta"] for a in fam["archivos"]] == ["src/f6.py", "src/f5.py", "src/f4.py", "src/f3.py", "src/f2.py"]
    assert fam["archivos"][0]["hallazgos"] == 7 and fam["archivos"][0]["lineas"] == [1, 2, 3] and fam["archivos"][0]["lineas_mas"] == 4
    md = "\n".join(familias.a_markdown([fam], "es"))
    assert CODIGO not in md and "`src/f6.py` (línea 1, línea 2, línea 3 +4): 7 hallazgo(s)" in md


def test_arreglo_y_comando_de_arreglar_solo_donde_existe():
    d = {f["familia"]: f for f in tecnico.datos(_caso(), None, None, None, None, "es")["familias"]}
    assert d["TLS"]["comando"] == "pqc-scan arreglar tls nginx.conf --copia ./prueba"
    assert d["RSA"]["comando"] is None and d["RSA"]["arreglo"] == "Cambie a ML-KEM."
    en = {f["familia"]: f for f in tecnico.datos(_caso(), None, None, None, None, "en")["familias"]}
    assert en["RSA"]["arreglo"] == "Switch to ML-KEM."


@pytest.mark.parametrize("idioma,titulo,sub", [("es", "## Por tipo de hallazgo", "Archivos con más pendientes:"),
                                                ("en", "## By finding type", "Files with the most open items:")])
def test_seccion_en_el_reporte_sin_promesas_ni_enlaces(idioma, titulo, sub):
    md = tecnico.a_markdown(tecnico.datos(_caso(), None, None, None, None, idioma))
    assert titulo in md and sub in md and md.count("### ") >= 6
    assert CODIGO not in md and "SECRETO" not in md
    assert not re.search(r"(?i)https?://", md)
    antes_firma = md.split("---")[0]
    assert not re.search(r"(?i)\b(cumple|certificado|garantiza\w*|compliant|certified|guarantee\w*)\b", _sin_aviso(antes_firma))
    assert [l for l in md.splitlines() if l.startswith("## ")].index(titulo) < [l for l in md.splitlines() if l.startswith("## ")].index("## Roadmap" if idioma == "en" else "## Hoja de ruta")


def _sin_aviso(txt):
    """Quita el aviso fijo (que dice justo que no es certificación ni garantía)."""
    return "\n".join(l for l in txt.splitlines() if not re.search(r"(?i)no es una certificaci|not a certification|is not a certification", l))


def test_sin_produccion_dice_que_no_hay():
    d = tecnico.datos([_escaneo(_h("PQC-RSA-001", "rojo", "tests/x.py", contexto="prueba"))], None, None, None, None, "es")
    assert d["familias"] == []
    assert "No hay hallazgos de producción por tipo." in tecnico.a_markdown(d)


def test_claves_es_en_de_familias():
    assert set(T.FAMILIAS["es"]) == set(T.FAMILIAS["en"])
    assert set(T.COMANDO_FAMILIA) <= set(T.NOMBRE_FAMILIA)
