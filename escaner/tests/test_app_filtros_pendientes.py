"""R23.8: filtros (responsable, solo vencidos) y CSV seguro en «Mis pendientes» y en tareas.html."""
import csv
import io
import re

from tepantli.app import tareas as TA
from tepantli.app.cli import construir

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bguaranteed\b"


def _esc():
    hs = [{"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": f"a{i}.py",
           "linea": 3, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "fragmento": "SECRETO_CODIGO_XYZ"}
          for i in range(3)]
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p",
            "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": hs}


def _tareas(extra=None):
    d = TA.vacio()
    TA.sincronizar(d, [_esc()], "2026-12-01")
    ts = sorted(d["tareas"].values(), key=lambda t: t["numero"])
    ts[0].update(responsable="Ana <b>", fecha_meta="2026-12-05")      # vencida
    ts[1].update(responsable="Luis", fecha_meta="2027-01-01")         # futura
    ts[2].update(responsable="=HYPERLINK(\"http://x\")", fecha_meta="2026-11-01", estado="hecho")  # hecha: no vence
    return d


def test_html_trae_controles_con_etiquetas_y_lista_completa_sin_js(tmp_path):
    for idioma, nom in (("es", "tareas.html"), ("en", "tasks.html")):
        construir([_esc()], tmp_path / idioma, idioma=idioma, hoy="2026-12-10", tareas=_tareas())
        for pag in (nom, "index.html"):
            h = (tmp_path / idioma / pag).read_text(encoding="utf-8")
            assert "<label for='filtro-resp'>" in h and "<label for='filtro-venc'>" in h
            assert "id='filtros-pend'" in h and "hidden" in h          # ocultos hasta que el JS propio los activa
            assert h.count("<tr data-resp=") == 3                      # la lista completa está en el HTML
            assert "role='status'" in h and "aria-live='polite'" in h
            assert h.count("data-vencida='1'") == 1                    # solo la no hecha y pasada de fecha
            assert "Ana &lt;b&gt;" in h and "Ana <b>" not in h
            assert "eval(" not in h and "Function(" not in h and "unsafe-eval" not in h
            assert not re.search(r"(?:src|href)\s*=\s*['\"]?(?:https?:)?//", h, re.I)
            assert "SECRETO_CODIGO_XYZ" not in h
            assert not re.search(PROHIBIDAS, h, re.I)
            m = re.search(r'Content-Security-Policy" content="([^"]+)"', h)
            assert m and re.search(r"script-src 'sha256-[A-Za-z0-9+/=]+'", m.group(1))
            assert "download" in h


def test_vencida_lleva_texto_ademas_del_color(tmp_path):
    construir([_esc()], tmp_path, hoy="2026-12-10", tareas=_tareas())
    assert "<strong>Vencida</strong>" in (tmp_path / "tareas.html").read_text(encoding="utf-8")
    construir([_esc()], tmp_path / "en", idioma="en", hoy="2026-12-10", tareas=_tareas())
    assert "<strong>Overdue</strong>" in (tmp_path / "en" / "tasks.html").read_text(encoding="utf-8")


def test_csv_sin_formulas_ni_codigo(tmp_path):
    construir([_esc()], tmp_path, hoy="2026-12-10", tareas=_tareas())
    crudo = (tmp_path / "tareas.csv").read_text(encoding="utf-8-sig")
    assert "SECRETO_CODIGO_XYZ" not in crudo
    celdas = [c for fila in csv.reader(io.StringIO(crudo)) for c in fila]
    assert any("HYPERLINK" in c for c in celdas)
    for c in celdas:
        assert not c.lstrip(" ").startswith(("=", "+", "-", "@", "\t", "\r")), c
    for ini in ("=1+1", "+1", "-1", "@x", "\tx", "\rx"):
        d = _tareas()
        next(iter(d["tareas"].values()))["responsable"] = ini
        out = TA.a_csv(d)
        assert ini not in [c for f in csv.reader(io.StringIO(out)) for c in f]


def test_paridad_es_en_y_tope_de_tamano(tmp_path):
    claves = [k for k in TA.T["es"] if k.startswith("f_") or k == "vencida"]
    assert claves and all(k in TA.T["en"] for k in claves)
    assert "{n}" in TA.T["es"]["f_cuenta"] and "{total}" in TA.T["es"]["f_cuenta"]
    assert "{n}" in TA.T["en"]["f_cuenta"] and "{total}" in TA.T["en"]["f_cuenta"]
    d = TA.vacio()
    for i in range(300):
        d["tareas"][f"h{i}"] = {"numero": i + 1, "estado": "pendiente", "responsable": f"R{i % 7}", "fecha_meta": "2020-01-01",
                                "regla": "PQC-RSA-001", "nivel": "rojo", "algoritmo": "RSA-2048", "archivo": f"f{i}.py"}
    construir([_esc()], tmp_path, hoy="2026-12-10", tareas=d)
    assert (tmp_path / "index.html").stat().st_size < 1_000_000
    assert (tmp_path / "index.html").read_text(encoding="utf-8").count("<tr data-resp=") == 25
