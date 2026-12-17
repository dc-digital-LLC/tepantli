"""R18.6: el reporte EUA con 10 000 hallazgos pesa poco; el detalle completo sigue en report-data.json."""
import json
import re
import time

import pytest

from tepantli.reportes import eua, eua_html
from test_panel_grande import SECRETO, _sintetico

N = 10_000
RAIZ = __import__("pathlib").Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def grande(tmp_path_factory):
    out = tmp_path_factory.mktemp("eua")
    res = _sintetico()
    t0 = time.perf_counter()
    rutas = eua.generar(res, str(out))
    seg = time.perf_counter() - t0
    tam = {k: __import__("os").path.getsize(v) for k, v in rutas.items()}
    print(f"\nR18.6 EUA: {seg:.2f} s; html {tam['html']:,}; datos {tam['datos']:,}; cbom {tam['cbom']:,}")
    return res, rutas, seg, tam


def test_tamano_y_tiempo_acotados(grande):
    _, _, seg, tam = grande
    assert seg < 15
    assert tam["html"] < 250_000          # antes: 2 MB
    assert tam["datos"] < 2_000_000       # antes: 6.5 MB


def test_html_con_tope_conteos_por_familia_y_nota(grande):
    _, rutas, _, _ = grande
    t = open(rutas["html"], encoding="utf-8").read()
    assert t.count("<tr>") < 3 * eua_html.MAX_FILAS + 200
    assert "Findings by family" in t and f"The {eua_html.MAX_FILAS} most severe findings" in t
    assert f"Showing the {eua_html.MAX_FILAS} most severe of {N}" in t
    assert "report-data.json" in t and "cbom.cdx.json" in t
    assert SECRETO not in t and not re.search(r"https?://", t)
    # los más graves primero: la primera fila del apéndice es roja
    ap = t[t.index("The 200 most severe findings"):]
    assert "<td>rojo</td>" in ap.split("</tr>")[1]


def test_json_sin_perdida_y_sin_codigo(grande):
    res, rutas, _, _ = grande
    d = json.load(open(rutas["datos"], encoding="utf-8"))
    assert len(d["findings"]) == N and "finding_tables" in d
    completo = eua.construir(res)["findings"]
    assert eua.expandir(d) == completo
    assert SECRETO not in open(rutas["datos"], encoding="utf-8").read()
    # los textos no se repiten por hallazgo
    assert len(d["finding_tables"]["explanation_en"]) < 20 and len(d["finding_tables"]["risk"]) < 50
    assert d["executive_summary"]["findings"]["total"] == N


def test_los_conteos_del_json_y_del_html_coinciden(grande):
    _, rutas, _, _ = grande
    d = json.load(open(rutas["datos"], encoding="utf-8"))
    f = d["executive_summary"]["findings"]
    t = open(rutas["html"], encoding="utf-8").read()
    for n in (f["red"], f["yellow"], f["green"]):
        assert f"<b>{n}</b>" in t


def test_pocos_hallazgos_el_html_no_cambia():
    """Con menos hallazgos que el tope no hay nota ni resumen: el reporte sale como antes (ClientePrueba)."""
    res = _sintetico(50)
    d = eua.construir(res)
    t = eua_html.a_html({**d, "cbom_summary": None})
    assert "Findings by family" not in t and "Showing the" not in t and "Appendix A. All findings" in t


def test_clienteprueba_mismos_datos_en_json_compacto():
    c = RAIZ / "pruebas" / "clienteprueba" / "eua" / "report-data.json"
    d = json.loads(c.read_text(encoding="utf-8"))
    assert len(eua.expandir(d)) == len(d["findings"]) >= 10
    assert all("fragmento" not in h for h in eua.expandir(d))
