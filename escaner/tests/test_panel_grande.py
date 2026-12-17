"""R18.4: el panel aguanta 10 000+ hallazgos: datos compactos, tabla por páginas, resumen sin JavaScript."""
import json
import re
import shutil
import subprocess
import time

import pytest

from tepantli.historial import etapas
from tepantli.historial.panel import generar
from test_buscador_inventario import SHIM

SECRETO = "SECRETO_GRANDE_555"
N = 10_000
TOPE_BYTES = 1_000_000      # tope del HTML con 10 000 hallazgos (medido en R20.10: 0.95 MB ES, 0.89 MB EN)
TOPE_SEG = 8.0              # generar el panel completo


def _sintetico(n=N):
    hs = []
    reglas = [("PQC-RSA-001", "rojo", "RSA-2048"), ("PQC-ECC-001", "amarillo", "ECDSA P-256"), ("PQC-TLS-012", "amarillo", "TLS 1.2"),
              ("PQC-MD5-001", "rojo", "MD5"), ("PQC-JWTC-003", "rojo", "HS256"), ("PQC-OK-001", "verde", "ML-KEM-768")]
    for i in range(n):
        regla, nivel, alg = reglas[i % len(reglas)]
        hs.append({"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": alg,
                   "archivo": f"src/modulo{i % 300}/archivo_{i}.py", "linea": i % 900 + 1,
                   "contexto": "prueba" if i % 7 == 0 else "produccion",
                   "explicacion_es": f"Usa {alg}.", "arreglo_es": "Cambia a un algoritmo postcuántico.",
                   "explicacion_en": f"Uses {alg}.", "arreglo_en": "Switch to a post-quantum algorithm.",
                   "fragmento": f"k = x()  # {SECRETO}"})
    return [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": hs}]


@pytest.fixture(scope="module")
def grande():
    esc = _sintetico()
    t0 = time.perf_counter()
    es = generar(esc, hoy="2026-12-11")
    seg = time.perf_counter() - t0
    en = generar(esc, hoy="2026-12-11", idioma="en")
    return es, en, seg


def test_tamano_y_tiempo_acotados(grande):
    es, en, seg = grande
    print(f"\nR18.4: HTML {len(es.encode()):,} bytes (ES), {len(en.encode()):,} (EN); generar: {seg:.2f} s")
    assert len(es.encode()) < TOPE_BYTES and len(en.encode()) < TOPE_BYTES
    assert seg < TOPE_SEG


def test_sin_js_hay_resumen_y_no_diez_mil_filas(grande):
    es, en, _ = grande
    for t in (es, en):
        assert t.count("<tr data-nivel=") == etapas.PAGINA
        assert "id='tabla-familias'" in t and "id='inv-truncado'" in t
        # tabla "por lugar": tope de filas + una fila que resume el resto
        resumen = re.search(r"<table>(?:<caption[^>]*>[^<]*</caption>)?<thead><tr><th scope='col'>(?:Dónde|Where)</th>.*?</table>", t, re.S).group(0)
        assert resumen.count("<tr>") <= etapas.MAX_ACTIVOS + 2
    assert "Por familia" in es and "By family" in en
    # los más graves primero en la página que se ve sin JS
    filas = re.findall(r"<tr data-nivel='(\w+)'>", es)
    assert filas == sorted(filas, key=lambda x: ("rojo", "amarillo", "verde").index(x))


def test_datos_una_vez_y_sin_codigo(grande):
    es, _, _ = grande
    assert SECRETO not in es
    assert es.count("id='inv-datos'") == 1
    m = re.search(r"id='inv-datos'[^>]*>(.*?)</script>", es, re.S)
    raw = json.loads(m.group(1).replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&"))
    assert len(raw["F"]) == N and len(raw["S"]) < N * 2          # los textos repetidos se guardan una vez
    filas = etapas.descomprimir(raw)
    assert filas[0]["archivo"].startswith("src/modulo") and "fragmento" not in filas[0]
    for p in ("fetch(", "XMLHttpRequest", "sendBeacon", "<link", "src=", "@import", "http://", "https://"):
        assert p not in es, p


def test_accesibilidad_intacta(grande):
    es, en, _ = grande
    for t, idioma in ((es, "es"), (en, "en")):
        assert f"<html lang=\"{idioma}\"" in t
        assert "id='inv-cuenta' role='status' aria-live='polite'" in t
        assert "id='inv-pagina' role='status' aria-live='polite'" in t
        assert "<button type='button' id='inv-ant'>" in t and "<button type='button' id='inv-sig'>" in t
        assert "id='inv-paginas' class='acciones' hidden" in t        # sin JS no hay controles que no funcionan
        for i in ("inv-q", "inv-nivel", "inv-familia"):
            assert f"<label for='{i}'>" in t
        assert t.count("<th scope='col'>") >= 12 and "<th scope='row'>" in t


@pytest.mark.skipif(shutil.which("node") is None, reason="sin node")
def test_paginas_y_csv_con_node(grande, tmp_path):
    es, _, _ = grande
    js = next(x for x in re.findall(r"<script>(.*?)</script>", es, re.S) if "inv-datos" in x)
    raw = json.loads(re.search(r"id='inv-datos'[^>]*>(.*?)</script>", es, re.S).group(1)
                     .replace("\\u003c", "<").replace("\\u003e", ">").replace("\\u0026", "&"))
    cabeza = SHIM.split("eval(CODIGO);")[0]
    final = r"""
eval(CODIGO);
const sal = {};
sal.fila1 = tbody.children.length; sal.pag1 = els['inv-pagina'].textContent; sal.ant1 = els['inv-ant'].disabled;
els['inv-sig'].click(); sal.pag2 = els['inv-pagina'].textContent; sal.fila2 = tbody.children.length;
els['inv-q'].value='modulo7/archivo_7'; els['inv-q'].l.input.forEach(f=>f()); sal.busca = els['inv-cuenta'].textContent;
els['inv-q'].value=''; els['inv-nivel'].value='verde'; els['inv-nivel'].l.change.forEach(f=>f());
sal.verde = els['inv-cuenta'].textContent;
els['inv-csv'].click(); sal.csv_filas = descargado.split('\r\n').length - 2; sal.csv_codigo = descargado.indexOf('SECRETO') >= 0;
els['inv-limpiar'].click(); els['inv-familia'].value='RSA'; els['inv-familia'].l.change.forEach(f=>f()); sal.familia = els['inv-cuenta'].textContent;
console.log(JSON.stringify(sal));
"""
    (tmp_path / "t.js").write_text("const RAW=" + json.dumps(raw) + ";const TAM=100;const CODIGO=" + json.dumps(js) + ";" + cabeza + final,
                                   encoding="utf-8")
    t0 = time.perf_counter()
    r = subprocess.run(["node", str(tmp_path / "t.js")], capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 0, r.stderr
    s = json.loads(r.stdout)
    assert time.perf_counter() - t0 < 20
    assert s["fila1"] == 100 and s["pag1"] == "P1/100" and s["ant1"] is True
    assert s["pag2"] == "P2/100" and s["fila2"] == 100
    assert s["busca"].startswith("1/") or s["busca"].startswith("11/") or "/10000" in s["busca"]
    assert s["verde"] == f"{N // 6 if N % 6 == 0 else sum(1 for i in range(N) if i % 6 == 5)}/{N}"
    assert s["csv_codigo"] is False and s["csv_filas"] == sum(1 for i in range(N) if i % 6 == 5)
    assert s["familia"].endswith(f"/{N}")


def test_app_completa_con_10000(tmp_path):
    """La carpeta de la app con 10 000 hallazgos: tiempo acotado y ninguna página enorme."""
    from tepantli.app.cli import construir
    t0 = time.perf_counter()
    rutas = construir(_sintetico(), tmp_path / "app", hoy="2026-12-11")
    seg = time.perf_counter() - t0
    tam = {p.name: p.stat().st_size for p in (tmp_path / "app").rglob("*") if p.is_file()}
    print(f"\nR18.4 app: {seg:.2f} s; mayor archivo: {max(tam, key=tam.get)} {max(tam.values()):,} bytes; total {sum(tam.values()):,}")
    assert rutas["index"].exists()
    assert seg < 40
    assert tam["index.html"] < TOPE_BYTES
    assert tam["plan-de-cambio.html"] < 300_000 and tam["plan-de-cambio.md"] < 300_000
    assert max(tam.values()) < 7_000_000 and sum(tam.values()) < 14_000_000     # lo más grande es eua/report-data.json (reportes)
    for p in (tmp_path / "app").rglob("*"):
        if p.is_file() and p.suffix in (".html", ".md", ".csv", ".ics", ".json"):
            assert SECRETO not in p.read_text(encoding="utf-8"), p.name
