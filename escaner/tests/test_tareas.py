"""R21.5: «Mi lista de pendientes» (app/tareas.py)."""
import csv
import io
import json
import re

from tepantli.app import tareas as TA
from tepantli.app.cli import construir
from tepantli.cli import main

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bguaranteed\b"


def _h(regla="PQC-RSA-001", nivel="rojo", archivo="a.py", linea=1, alg="RSA-2048", **kw):
    h = {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": alg, "archivo": archivo, "linea": linea,
         "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "fragmento": "=cmd|' /C calc'!A0"}
    h.update(kw)
    return h


def _esc(hs, fecha="2026-12-01T10:00:00+00:00"):
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p", "fecha": fecha, "hallazgos": hs}


def _nuevo(hs, datos=None, hoy="2026-12-02"):
    datos = datos if datos is not None else TA.vacio()
    return TA.sincronizar(datos, [_esc(hs)], hoy)


def test_crea_tareas_solo_de_rojo_y_amarillo_de_produccion():
    d = _nuevo([_h(), _h("PQC-X", "amarillo", "b.py"), _h("PQC-V", "verde", "c.py"), _h(archivo="tests/t.py", contexto="prueba")])
    assert len(d["tareas"]) == 2
    assert {t["estado"] for t in d["tareas"].values()} == {"pendiente"}
    assert sorted(t["numero"] for t in d["tareas"].values()) == [1, 2]


def test_cambiar_estado_responsable_y_fecha():
    d = _nuevo([_h()])
    t = TA.cambiar(d, "1", estado="en_curso", responsable="  Ana\x1b[31m López ", fecha_meta="2027-01-31", hoy="2026-12-03")
    assert t["estado"] == "en_curso" and t["fecha_meta"] == "2027-01-31" and t["responsable"].endswith("López")
    assert "\x1b" not in t["responsable"]
    assert TA.cambiar(d, "T1", estado="hecho")["estado"] == "hecho"
    for malo, kw in (("1", {"estado": "ya_no_aparece"}), ("1", {"fecha_meta": "31/01/2027"}), ("1", {}), ("9", {"estado": "hecho"})):
        try:
            TA.cambiar(d, malo, **kw)
        except TA.ErrorTareas:
            pass
        else:
            raise AssertionError(kw)


def test_reescaneo_con_linea_movida_es_la_misma_tarea():
    d = _nuevo([_h(linea=10), _h(linea=50)])
    TA.cambiar(d, "1", estado="en_curso", responsable="Ana")
    huellas1 = set(d["tareas"])
    TA.sincronizar(d, [_esc([_h(linea=14), _h(linea=77)], "2026-12-05T10:00:00+00:00")], "2026-12-06")
    assert set(d["tareas"]) == huellas1 and len(d["tareas"]) == 2
    t1 = next(t for t in d["tareas"].values() if t["numero"] == 1)
    assert t1["estado"] == "en_curso" and t1["responsable"] == "Ana"


def test_hallazgo_desaparecido_no_se_marca_hecho_y_si_vuelve_regresa():
    d = _nuevo([_h(), _h("PQC-X", "amarillo", "b.py")])
    TA.cambiar(d, "1", estado="en_curso")
    TA.sincronizar(d, [_esc([_h("PQC-X", "amarillo", "b.py")], "2026-12-05T10:00:00+00:00")], "2026-12-06")
    t1 = next(t for t in d["tareas"].values() if t["numero"] == 1)
    assert t1["estado"] == TA.AUTOMATICO != "hecho" and t1["aparece"] is False
    assert any(f["estado_txt"] == "Ya no aparece (verifica)" for f in TA.filas(d, "es"))
    TA.sincronizar(d, [_esc([_h(), _h("PQC-X", "amarillo", "b.py")], "2026-12-07T10:00:00+00:00")], "2026-12-08")
    assert next(t for t in d["tareas"].values() if t["numero"] == 1)["estado"] == "en_curso"


def test_sin_escaneos_no_marca_nada_y_hecho_que_sigue_apareciendo_avisa():
    d = _nuevo([_h()])
    TA.sincronizar(d, [], "2026-12-09")
    assert next(iter(d["tareas"].values()))["estado"] == "pendiente"
    TA.cambiar(d, "1", estado="hecho")
    TA.sincronizar(d, [_esc([_h()])], "2026-12-10")
    assert TA.filas(d)[0]["sigue"] is True


def test_csv_sin_formulas_ni_codigo():
    d = _nuevo([_h(archivo="=HYPERLINK(\"x\").py")])
    TA.cambiar(d, "1", responsable="=1+1", estado="pendiente")
    TA.cambiar(d, "1", responsable="@cmd")
    texto = TA.a_csv(d, "es")
    assert "calc" not in texto and "fragmento" not in texto
    filas = list(csv.reader(io.StringIO(texto)))
    assert len(filas) == 2 and len(filas[0]) == len(filas[1]) == 10
    for fila in filas[1:]:
        assert not any(c[:1] in "=+-@\t" for c in fila if c)
    assert filas[1][7] == "'@cmd"


def test_pares_es_en():
    assert set(TA.T["es"]) == set(TA.T["en"])
    for k, v in TA.T["es"].items():
        w = TA.T["en"][k]
        assert type(v) is type(w), k
        if isinstance(v, (dict, list)):
            assert len(v) == len(w), k
        assert re.findall(r"\{\w+\}", str(v)) == re.findall(r"\{\w+\}", str(w)), k
        assert not re.search(PROHIBIDAS, str(v) + str(w), re.I), k
    d = _nuevo([_h()])
    assert "Pendiente" in TA.seccion_html(d, "es") and "To do" in TA.seccion_html(d, "en")


def test_panel_con_ficha_sencilla_y_sin_recursos_externos(tmp_path):
    d = _nuevo([_h(), _h("PQC-X", "amarillo", "<b>.py")])
    TA.cambiar(d, "1", responsable="<script>alert(1)</script>")
    for idioma, nombre, csv_n in (("es", "tareas.html", "tareas.csv"), ("en", "tasks.html", "tasks.csv")):
        salida = tmp_path / idioma
        construir([_esc([_h(), _h("PQC-X", "amarillo", "<b>.py")])], salida, tareas=d, idioma=idioma, hoy="2026-12-02")
        pagina = (salida / nombre).read_text(encoding="utf-8")
        assert (salida / csv_n).exists() and f"href='{csv_n}'" in pagina
        assert not re.search(r"(?:src|href)\s*=\s*['\"]?(?:https?:)?//", pagina, re.I)
        assert "<script>alert" not in pagina and "&lt;script&gt;" in pagina
        assert "Si no se arregla" in pagina if idioma == "es" else "If it is not fixed" in pagina
        assert nombre in (salida / "index.html").read_text(encoding="utf-8")


def test_cli_listar_cambiar_csv(tmp_path, capsys):
    hist = tmp_path / "h"
    hist.mkdir()
    (hist / "1.json").write_text(json.dumps(_esc([_h()])), encoding="utf-8")
    base = ["--historial", str(hist), "--archivo", str(tmp_path / "t.json")]
    assert main(["tareas", "listar", *base]) == 0
    assert "T1 [Pendiente]" in capsys.readouterr().out
    assert main(["tareas", "cambiar", "1", "--estado", "hecho", "--responsable", "Ana", "--fecha-meta", "2027-01-31", *base]) == 0
    assert main(["tareas", "cambiar", "1", "--estado", "x", *base]) == 2
    assert main(["tareas", "listar", "--estado", "hecho", "--idioma", "en", *base]) == 0
    out = capsys.readouterr().out
    assert "[Done]" in out and "Ana" in out
    assert main(["tareas", "csv", "--salida", str(tmp_path / "x.csv"), *base]) == 0
    assert (tmp_path / "x.csv").read_text(encoding="utf-8-sig").startswith("numero,")
    assert (tmp_path / "t.json").exists() and "calc" not in (tmp_path / "t.json").read_text(encoding="utf-8")
