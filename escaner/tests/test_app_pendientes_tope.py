"""R24.6: «Mis pendientes» del index.html con más de 25 tareas: aviso honesto, conteos sobre todas, tareas.html con filtros."""
import re

from tepantli.app.cli import MAX_PENDIENTES_INDEX, construir

N = 32


def _esc(n=N):
    h = {"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": "a.py",
         "linea": 3, "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "fragmento": "SECRETO_CODIGO_XYZ"}
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p",
            "fecha": "2026-12-01T10:00:00+00:00",
            "hallazgos": [dict(h, archivo=f"f{i}.py") for i in range(n)]}


def _tareas_guardadas(esc):
    """Reparte responsables y fechas: las últimas tareas (que NO caben en el índice) son de Ana y vencidas."""
    datos = {"version": 1, "siguiente": 1, "tareas": {}}
    from tepantli.app import tareas as TA
    TA.sincronizar(datos, [esc], "2026-12-02")
    for i, t in enumerate(sorted(datos["tareas"].values(), key=lambda t: t["numero"])):
        if t["numero"] > MAX_PENDIENTES_INDEX:
            t["responsable"] = "Ana"
            t["fecha_meta"] = "2026-11-01"
        elif t["numero"] <= 2:
            t["responsable"] = "Luis"
    return datos


def test_aviso_enlace_y_conteos_sobre_todas(tmp_path):
    esc = _esc()
    tareas = _tareas_guardadas(esc)
    for idioma, nom, aviso, venc, resp in (
            ("es", "tareas.html", f"Se muestran {MAX_PENDIENTES_INDEX} de {N}; la lista completa (con los mismos filtros) está en",
             f"Vencidas (todas las tareas): {N - MAX_PENDIENTES_INDEX}.", f"Ana: {N - MAX_PENDIENTES_INDEX}"),
            ("en", "tasks.html", f"Showing {MAX_PENDIENTES_INDEX} of {N}; the full list (with the same filters) is in",
             f"Overdue (all tasks): {N - MAX_PENDIENTES_INDEX}.", f"Ana: {N - MAX_PENDIENTES_INDEX}")):
        d = tmp_path / idioma
        construir([esc], d, idioma=idioma, hoy="2026-12-02", tareas=tareas)
        idx = (d / "index.html").read_text(encoding="utf-8")
        assert aviso in idx and f"<a href='{nom}'>{nom}</a>" in idx
        assert venc in idx and resp in idx and "Luis: 2" in idx
        # ninguna fila de Ana cabe en el índice, pero el conteo la cuenta
        assert idx.count("data-resp='Ana'") == 0 and f"T{MAX_PENDIENTES_INDEX + 1}<" not in idx
        # la página completa trae las filas, los mismos filtros y el CSV
        t = (d / nom).read_text(encoding="utf-8")
        assert f"T{N}<" in t and "id='filtros-pend'" in t and "id='filtro-resp'" in t and "id='filtro-venc'" in t
        assert t.count("data-resp='Ana'") == N - MAX_PENDIENTES_INDEX and "<option value='rAna'>" in t
        assert (d / ("tareas.csv" if idioma == "es" else "tasks.csv")).exists() and ".csv'" in t
        assert aviso not in t
        assert "SECRETO_CODIGO_XYZ" not in idx + t
        assert not re.search(r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bguaranteed\b", idx + t, re.I)


def test_sin_aviso_con_25_o_menos(tmp_path):
    construir([_esc(MAX_PENDIENTES_INDEX)], tmp_path, hoy="2026-12-02")
    idx = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "la lista completa (con los mismos filtros)" not in idx and "Vencidas (todas las tareas): 0." in idx


def test_tope_de_1mb_con_muchos_hallazgos(tmp_path):
    construir([_esc(10500)], tmp_path, hoy="2026-12-02")
    assert (tmp_path / "index.html").stat().st_size < 1_000_000
    idx = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "Se muestran 25 de 10500;" in idx
