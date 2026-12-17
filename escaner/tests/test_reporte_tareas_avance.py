"""R22.8: sección «Avance de tus pendientes» del resumen del dueño (reportes/tareas_avance.py)."""
import json
import re

from tepantli.app import tareas as TA
from tepantli.cli import main
from tepantli.reportes import tareas_avance as AV
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import resumen_dueno

PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bguaranteed\b"
HOY = "2026-12-13"


def _h(regla="PQC-RSA-001", nivel="rojo", archivo="a.py", linea=1, alg="RSA-2048"):
    return {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": alg, "archivo": archivo, "linea": linea,
            "explicacion_es": "Usa RSA.", "arreglo_es": "Cambia.", "fragmento": "SECRETO_CODIGO()"}


def _esc(hs, fecha="2026-12-01T10:00:00+00:00"):
    return {"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p", "fecha": fecha, "hallazgos": hs}


def _montar(tmp_path):
    """4 tareas: T1 en curso vencida (Ana), T2 hecha pero el escaneo la ve (Luis, vencida), T3 pendiente sin dueño,
    T4 hecha y ya no aparece en el escaneo nuevo."""
    hist = tmp_path / "hist"
    hist.mkdir()
    esc1 = _esc([_h(archivo="a.py"), _h(archivo="b.py"), _h("PQC-X", "amarillo", "c.py"), _h(archivo="d.py")])
    d = TA.vacio()
    TA.sincronizar(d, [esc1], "2026-12-02")
    TA.cambiar(d, "1", estado="en_curso", responsable="Ana", fecha_meta="2026-12-05")
    TA.cambiar(d, "2", estado="hecho", responsable="Luis", fecha_meta="2026-12-06")
    TA.cambiar(d, "4", estado="hecho", fecha_meta="2027-01-31")
    esc2 = _esc([_h(archivo="a.py"), _h(archivo="b.py"), _h("PQC-X", "amarillo", "c.py")], "2026-12-10T10:00:00+00:00")
    (hist / "1.json").write_text(json.dumps(esc2), encoding="utf-8")
    ruta = tmp_path / "tareas.json"
    TA.guardar(d, ruta)
    return ruta, hist, [esc2]


def test_sin_archivo_no_hay_seccion_ni_falla(tmp_path):
    assert AV.calcular(None, []) is None
    assert AV.calcular(tmp_path / "no.json", []) is None
    r = resumen_dueno([_esc([_h()])], tareas=AV.calcular(tmp_path / "no.json", []))
    assert r["tareas"] is None
    assert "Avance de tus pendientes" not in a_markdown(r) and "Avance de tus pendientes" not in a_html(r)


def test_archivo_vacio_o_danado_no_rompe(tmp_path):
    (tmp_path / "t.json").write_text("{no es json", encoding="utf-8")
    assert AV.calcular(tmp_path / "t.json", []) is None
    TA.guardar(TA.vacio(), tmp_path / "v.json")
    assert AV.calcular(tmp_path / "v.json", []) is None


def test_conteos_vencidas_y_responsables(tmp_path):
    ruta, _, esc = _montar(tmp_path)
    antes = ruta.read_text(encoding="utf-8")
    av = AV.calcular(ruta, esc, "es", HOY)
    assert ruta.read_text(encoding="utf-8") == antes            # solo lee, no modifica el archivo
    assert av["total"] == 4
    e = av["estados"]
    # T4 «hecho» desapareció del escaneo: sigue siendo hecho (lo decidió el dueño); T2 hecho pero se ve
    assert (e["pendiente"], e["en_curso"], e["hecho"], e["hecho_pero_se_ve"], e["ya_no_aparece"]) == (1, 1, 1, 1, 0)
    assert [v["numero"] for v in av["vencidas"]] == [1, 2]       # T2 no cuenta como hecha: vence igual
    assert av["vencidas"][1]["sigue"] is True
    quien = {r["responsable"]: (r["sin_terminar"], r["vencidas"]) for r in av["responsables"]}
    assert quien == {"Ana": (1, 1), "Luis": (1, 1), "": (1, 0)}


def test_texto_es_y_en_sin_codigo_ni_promesas(tmp_path):
    ruta, _, esc = _montar(tmp_path)
    for idioma, titulo, marca in (("es", "Avance de tus pendientes", "Marcada hecha, pero el escaneo aún la ve"),
                                  ("en", "Progress on your to-dos", "Marked done, but the scan still sees it")):
        av = AV.calcular(ruta, esc, idioma, HOY)
        r = resumen_dueno([_esc([_h()])], idioma=idioma, tareas=av)
        md, html = a_markdown(r), a_html(r)
        for doc in (md, html):
            assert titulo in doc and marca in doc and "Ana" in doc
            assert "SECRETO_CODIGO" not in doc
            assert not re.search(PROHIBIDAS, doc, re.I)
        assert "@media print" in html                             # versión para imprimir (la misma del resumen)


def test_pares_de_textos_es_en():
    assert set(AV.TEXTOS["es"]) == set(AV.TEXTOS["en"])
    for k in AV.TEXTOS["es"]:
        assert AV.TEXTOS["es"][k].count("{") == AV.TEXTOS["en"][k].count("{")


def test_ya_no_aparece_sin_hecho_y_sin_vencidas(tmp_path):
    d = TA.vacio()
    TA.sincronizar(d, [_esc([_h()])], "2026-12-02")
    TA.guardar(d, tmp_path / "t.json")
    nuevo = _esc([_h("PQC-X", "amarillo", "z.py")], "2026-12-10T10:00:00+00:00")
    av = AV.calcular(tmp_path / "t.json", [nuevo], "es", HOY)
    assert av["estados"]["ya_no_aparece"] == 1 and av["estados"]["hecho"] == 0 and av["vencidas"] == []
    assert "Ninguno está vencido." in AV.lineas(av, "es")


def test_numeros_coinciden_con_pqc_scan_tareas(tmp_path, capsys):
    ruta, hist, esc = _montar(tmp_path)
    base = ["--historial", str(hist), "--archivo", str(ruta), "--hoy", HOY]
    assert main(["tareas", "listar", *base]) == 0
    salida = capsys.readouterr().out
    n_listar = len(re.findall(r"^\s+T\d+ \[", salida, re.M))
    por_estado = {k: len(re.findall(rf"\[{re.escape(v)}\]", salida)) for k, v in TA.T["es"]["estado"].items()}
    sigue = len(re.findall(re.escape(TA.T["es"]["sigue"]), salida))
    av = AV.calcular(ruta, esc, "es", HOY)
    assert av["total"] == n_listar
    e = av["estados"]
    assert e["pendiente"] == por_estado["pendiente"] and e["en_curso"] == por_estado["en_curso"]
    assert e["hecho"] + e["hecho_pero_se_ve"] == por_estado["hecho"] and e["hecho_pero_se_ve"] == sigue
    assert e["ya_no_aparece"] == por_estado["ya_no_aparece"]


def test_cli_resumen_con_y_sin_tareas(tmp_path, capsys):
    ruta, hist, _ = _montar(tmp_path)
    res = tmp_path / "r.json"
    res.write_text(json.dumps(_esc([_h()])), encoding="utf-8")
    md = tmp_path / "r.md"
    assert main(["resumen", str(res), "--historial", str(hist), "--tareas", str(ruta), "--md", str(md)]) == 0
    assert "Avance de tus pendientes" in md.read_text(encoding="utf-8")
    assert main(["resumen", str(res), "--historial", str(hist), "--tareas", str(tmp_path / "nada.json"),
                 "--md", str(md), "--idioma", "en"]) == 0
    assert "Progress on your to-dos" not in md.read_text(encoding="utf-8")
