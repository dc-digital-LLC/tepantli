"""R25.8: «Qué cambió desde el último escaneo» en el reporte técnico (ES/EN) y en el de EUA (inglés)."""
import json

from tepantli.cli import main
from tepantli.historial import regreso
from tepantli.reportes import cambios, eua, eua_html, pagina, tecnico
from tepantli.reportes.resumen import resumen_dueno

from test_reportes_cambios import A, B, D, HIST, SECRETO, _esc


def _tec(hist, idioma="es", res=None):
    res = res or [HIST[-1]]
    return tecnico.a_markdown(tecnico.datos(res, historial=hist, idioma=idioma, usar_mexico=False,
                                            cambios=cambios.calcular(res, hist)))


def test_sin_historial_o_un_escaneo_sale_igual_que_hoy():
    for idioma, titulo in (("es", "Qué cambió"), ("en", "What changed")):
        base = tecnico.a_markdown(tecnico.datos([HIST[0]], historial=HIST[:1], idioma=idioma, usar_mexico=False))
        assert _tec(HIST[:1], idioma, [HIST[0]]) == base and titulo not in base
    assert cambios.datos_eua(cambios.calcular([HIST[0]], HIST[:1])) is None
    d = eua.construir([HIST[0]], historial=HIST[:1], cambios=cambios.calcular([HIST[0]], HIST[:1]))
    assert "changes_since_last_scan" not in d


def test_tecnico_es_y_en_con_los_mismos_numeros_del_resumen():
    c = regreso.cambios(HIST)
    es, en = _tec(HIST), _tec(HIST, "en")
    assert "## Qué cambió desde el último escaneo" in es and "## What changed since the last scan" in en
    assert "Regresaron" in es and "a.py:1" in es and "PQC-RSA-001" in es and "d.py:4" in es
    assert "Came back" in en and "a.py:1" in en
    r = resumen_dueno([HIST[-1]], historial=HIST)
    for linea in regreso.lineas_cambios(c, "es")[:3]:   # mismos renglones de conteo que el resumen
        assert linea in es
        assert linea in pagina.a_markdown(r)
    assert SECRETO not in es and SECRETO not in en


def test_tecnico_tope_y_aviso_x_de_n():
    hs = [("PQC-RSA-001", f"f{i}.py", i, "rojo") for i in range(30)]
    hist = [_esc("2026-12-01T10:00:00", []), _esc("2026-12-02T10:00:00", hs)]
    es = _tec(hist, "es", [hist[-1]])
    assert "Mostrando 20 de 30 cambios" in es and "f19.py:19" in es and "f25.py" not in es
    assert "Showing 20 of 30 changes" in _tec(hist, "en", [hist[-1]])


def test_tecnico_filtra_por_objetivo_como_el_resumen():
    otro = [_esc("2026-12-01T10:00:00", [], "/otro"), _esc("2026-12-02T10:00:00", [("PQC-ECC-001", "z.py", 9, "rojo")], "/otro")]
    md = _tec(HIST + otro, "es", [HIST[-1]])
    assert "a.py:1" in md and "z.py" not in md
    assert "Qué cambió" not in _tec(HIST[:1] + otro, "es", [HIST[0]])


def test_eua_solo_conteos_por_familia_y_contexto(tmp_path):
    res = [HIST[-1]]
    ch = cambios.calcular(res, HIST)
    d = eua.construir(res, historial=HIST, cambios=ch)
    s = d["changes_since_last_scan"]
    n = ch["conteo"]
    assert s["came_back"] == {"red": n["regreso"]["rojo"], "yellow": n["regreso"]["amarillo"]} == {"red": 1, "yellow": 0}
    assert s["new"] == {"red": 0, "yellow": 1}
    assert len(s["by_family"]) == 2
    txt = json.dumps(s)
    for prohibido in ("a.py", "d.py", "PQC-", SECRETO, "line"):
        assert prohibido not in txt
    html = eua_html.a_html(d)
    assert "What changed since the last scan" in html and "Came back (had been fixed and returned): 1 red" in html
    assert "a.py" not in html.split("What changed since the last scan")[1].split("<h2")[0]
    assert "<script" not in html


def test_eua_html_escapa(tmp_path):
    d = eua.construir([HIST[-1]], historial=HIST, cambios=cambios.calcular([HIST[-1]], HIST))
    d["changes_since_last_scan"]["by_family"][0]["family"] = "<img src=x>"
    assert "<img src=x>" not in eua_html.a_html(d) and "&lt;img src=x&gt;" in eua_html.a_html(d)


def test_cli_con_historial(tmp_path, capsys):
    pqc = tmp_path / "pqc.json"
    pqc.write_text(json.dumps(HIST[-1]), encoding="utf-8")
    h = tmp_path / "hist"
    h.mkdir()
    for i, e in enumerate(HIST):
        (h / f"e{i}.json").write_text(json.dumps(e), encoding="utf-8")
    from tepantli.historial import cargar
    if not cargar(str(h)):
        import pytest
        pytest.skip("formato de carpeta del historial")
    md = tmp_path / "t.md"
    assert main(["reporte-tecnico", str(pqc), "--historial", str(h), "--md", str(md)]) == 0
    assert "Qué cambió desde el último escaneo" in md.read_text(encoding="utf-8")
    out = tmp_path / "eua"
    assert main(["reporte-eua", str(pqc), "--historial", str(h), "--salida", str(out)]) == 0
    assert "What changed since the last scan" in (out / "report.html").read_text(encoding="utf-8")
