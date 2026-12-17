"""O-057: letra A–E, calendario de certificados, tiempo estimado y preguntas de entrada (reportes)."""
import itertools

import pytest

from tepantli.reportes import entrada, estimacion, letra, vencimientos
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import resumen_dueno

AMBAS = ["codigo", "red"]


def _h(regla="PQC-RSA-001", nivel="rojo", archivo="a.py", linea=1, **ev):
    return {"regla": regla, "nivel": nivel, "categoria": "codigo", "algoritmo": "RSA-2048", "archivo": archivo,
            "linea": linea, "evidencia": ev, "explicacion_es": "x", "arreglo_es": "y"}


def _res(hs, tipo="codigo", fecha="2026-12-01T00:00:00+00:00", objetivo="."):
    return {"tipo": tipo, "objetivo": objetivo, "fecha": fecha, "hallazgos": hs}


# --- letra -------------------------------------------------------------------------------------
def test_limpio_con_todo_escaneado_es_a():
    assert letra.calcular(0, 0, 0, 0, 0, AMBAS)["letra"] == "A"


def test_sin_ningun_escaneo_no_hay_letra():
    d = letra.calcular(0, 0, 0, 0, 0, [])
    assert d["letra"] is None and d["puntos"] is None
    assert "sin evidencia" in letra.lineas(d, "es")[0].lower() or "evidencia" in letra.lineas(d, "es")[0]


def test_con_un_rojo_no_pasa_de_c():
    d = letra.calcular(1, 0, 1, 1, 0, AMBAS)
    assert d["puntos"] == 12 and letra.letra_de_puntos(12) == "B" and d["letra"] == "C" and "rojo" in d["topes"]


def test_sin_evidencia_nunca_mejora_la_letra():
    for r, a, ab, ar, t in itertools.product((0, 1, 3), (0, 2, 8), (0, 4), (0, 2), (0, 2)):
        ab2, ar2, t2 = ab, min(ar, ab), min(t, ab)
        completo = letra.calcular(r, a, ab2, ar2, t2, AMBAS)["letra"]
        for con in (["codigo"], ["red"]):
            parcial = letra.calcular(r, a, ab2, ar2, t2, con)["letra"]
            assert parcial >= completo, (r, a, ab, ar, t, con)     # A < B < ... : letra "peor" o igual
        assert parcial >= "B"


def test_monotonia_mas_riesgo_no_mejora():
    base = letra.calcular(1, 1, 4, 2, 1, AMBAS)["puntos"]
    assert letra.calcular(2, 1, 4, 2, 1, AMBAS)["puntos"] >= base
    assert letra.calcular(1, 2, 4, 2, 1, AMBAS)["puntos"] >= base
    assert letra.calcular(1, 1, 4, 1, 1, AMBAS)["puntos"] >= base      # menos arreglos guiados
    assert letra.calcular(1, 1, 4, 2, 2, AMBAS)["puntos"] >= base      # más dependencia de terceros


def test_limites_y_tope_de_exposicion():
    assert [letra.letra_de_puntos(p) for p in (0, 10, 11, 25, 26, 45, 46, 65, 66)] == list("AABBCCDDE")
    assert letra.calcular(50, 50, 10, 10, 0, AMBAS)["desglose"]["exposicion"] == 60


def test_formula_escrita_en_ambos_idiomas_con_los_numeros_reales():
    for idi in ("es", "en"):
        f = letra.formula(idi)
        for n in (letra.PESO_ROJO, letra.PESO_AMARILLO, letra.TOPE_EXPOSICION, letra.PUNTOS_SIN_EVIDENCIA):
            assert str(n) in f
    assert "promesa" in letra.formula("es") and "promise" in letra.formula("en")


def test_el_reporte_lleva_letra_y_formula_es_en():
    res = [_res([_h(), _h("PQC-TLS-VER-001", "amarillo", "n.conf")])]
    for idi, palabra in (("es", "Calificación"), ("en", "Grade")):
        r = resumen_dueno(res, idioma=idi)
        assert r["letra"]["letra"] in "ABCDE" and r["letra"]["sin_evidencia"] == ["red"]
        for t in (a_markdown(r), a_html(r)):
            assert palabra in t and letra.formula(idi)[:40] in t.replace("&#x27;", "'")


def test_terceros_cuentan_como_dependencia():
    res = [_res([_h("PQC-CERT-RSA-001", "amarillo", "pac.pem")])]
    r = resumen_dueno(res, {"pac.pem": "lo emite el PAC"})
    assert r["letra"]["desglose"]["dependencia"] == 20


# --- certificados --------------------------------------------------------------------------------
def test_renovaciones_por_anio_200_100_47():
    assert [vencimientos.renovaciones_por_anio(v) for v in (398, 200, 100, 47)] == [1, 2, 4, 8]
    assert vencimientos.renovaciones_por_anio(47, 10) == 80
    with pytest.raises(ValueError):
        vencimientos.renovaciones_por_anio(0)


def test_calendario_grupos_30_60_90():
    hs = [_h("PQC-CERT-RSA-001", "amarillo", None, dias_restantes=d, sujeto=f"CN={d}", vence=str(d)) for d in (-3, 10, 45, 80, 200)]
    for h in hs:
        h["categoria"] = "certificado"
    c = vencimientos.calendario(hs)
    assert c == {"total": 5, "vencidos": 1, "en_30": 1, "en_60": 1, "en_90": 1, "mas": 1}
    assert vencimientos.calendario([_h()]) is None


def test_calendario_cita_fuente_con_fecha():
    t = " ".join(vencimientos.lineas(None, "en"))
    assert "SC-081v3" in t and "2026-12-17" in t and "cabforum.org" in t and "47 days" in t


# --- estimación --------------------------------------------------------------------------------------
def _serie():
    a = [_h(linea=i) for i in range(10)]
    return [_res(a, fecha="2026-10-01T00:00:00+00:00"), _res(a[:4], fecha="2026-11-12T00:00:00+00:00")]


def test_estimacion_por_ritmo_y_siempre_dice_estimacion():
    e = estimacion.calcular(_serie())
    assert e["estado"] == "ritmo" and e["abiertos"] == 4 and e["semanas"] >= 1
    for idi, pal in (("es", "Estimación"), ("en", "Estimate")):
        assert estimacion.lineas(e, idi)[0].startswith(pal) and "estim" in estimacion.lineas(e, idi)[-1].lower()


def test_estimacion_sin_datos_o_sin_avance_no_inventa():
    assert estimacion.calcular([_serie()[0]])["estado"] == "sin_datos"
    mismo = [_res([_h()], fecha="2026-10-01T00:00:00+00:00"), _res([_h()], fecha="2026-11-20T00:00:00+00:00")]
    assert estimacion.calcular(mismo)["estado"] == "sin_avance"
    assert estimacion.calcular([]) is None


def test_estimacion_lo_aceptado_no_cuenta_y_metas():
    e = estimacion.calcular(_serie(), {"PQC-RSA-001": "aceptado"})
    assert e["estado"] == "listo" and e["abiertos"] == 0
    e = estimacion.calcular(_serie())
    assert e["metas"]["rojo"]["vencidos"] == 4      # llevan 42 días > meta de 30
    assert "[----------]" in " ".join(estimacion.lineas(e, "es"))


def test_reporte_con_historial_trae_estimacion():
    s = _serie()
    r = resumen_dueno([s[1]], historial=s, idioma="en")
    assert "Estimated time" in a_markdown(r)


# --- entrada ---------------------------------------------------------------------------------------
def test_entrada_clasifica_y_avisa():
    d = entrada.evaluar({"salud": 25, "firmas": None, "fiscal": None}, "es", anio=2026)
    tipos = {c["clase"]: c["tipo"] for c in d["clases"]}
    assert tipos == {"salud": "secreto", "firmas": "firma", "fiscal": "secreto"}
    assert d["clases"][0]["clase"] == "salud" and d["clases"][0]["mosca"] == 3
    md = entrada.a_markdown(d)
    assert "no es consejo legal" in md.lower() and "pqc-scan codigo" in md and "falsificar después" in md
    assert "not legal advice" in entrada.a_markdown(entrada.evaluar({}, "en", anio=2026)).lower()


def test_entrada_valida_y_es_local():
    with pytest.raises(ValueError):
        entrada.evaluar({"inventada": None})
    with pytest.raises(ValueError):
        entrada.evaluar({"salud": -1})
    assert len(entrada.preguntas()) <= 10
    src = open(entrada.__file__, encoding="utf-8").read()
    assert not any(m in src for m in ("urllib", "socket", "smtplib", "requests", "http.client"))


# --- R35.6: fórmula en REGLAS.md y --fallar-con ---------------------------------------------------
def test_regla_md_lleva_la_formula_es_en():
    from tepantli.reportes import reglas
    md = reglas.a_markdown()
    assert letra.formula("es") in md and letra.formula("en") in md


@pytest.mark.parametrize("letra_real,umbral,codigo", [("D", "D", 1), ("E", "D", 1), ("C", "D", 0), ("A", "e", 0), ("E", "E", 1)])
def test_evaluar_fallar_con(letra_real, umbral, codigo):
    assert letra.evaluar_fallar_con({"letra": letra_real}, umbral)[0] == codigo


def test_fallar_con_sin_letra_no_falla_y_avisa_es_en():
    for idi, palabra in (("es", "no hay letra"), ("en", "no grade")):
        c, aviso = letra.evaluar_fallar_con({"letra": None}, "D", idi)
        assert c == 0 and palabra in aviso
    assert letra.evaluar_fallar_con(None, "D")[0] == 0
    assert letra.evaluar_fallar_con({"letra": "E"}, None) == (0, None)


def test_fallar_con_resumen_cli(tmp_path, capsys):
    import json
    from tepantli import cli
    rojo = [_h("PQC-RSA-001", "rojo", f"a{i}.py") for i in range(6)]
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_res(rojo)), encoding="utf-8")
    base = ["resumen", str(f), "--md", str(tmp_path / "o.md"), "--historial", str(tmp_path / "h"),
            "--tareas", str(tmp_path / "t.json")]
    assert cli.main(base) == 0
    d = resumen_dueno([_res(rojo)])["letra"]["letra"]
    assert cli.main(base + ["--fallar-con", d]) == 1
    assert cli.main(base + ["--fallar-con", "e" if d != "E" else "E"]) == (1 if d == "E" else 0)
    vacio = tmp_path / "v.json"
    vacio.write_text(json.dumps({"tipo": "otro", "objetivo": ".", "fecha": "2026-12-01T00:00:00+00:00", "hallazgos": []}),
                     encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["resumen", str(vacio), "--md", str(tmp_path / "o2.md"), "--historial", str(tmp_path / "h"),
                     "--tareas", str(tmp_path / "t.json"), "--fallar-con", "A"]) == 0
    assert "no hay letra" in capsys.readouterr().err


def test_fallar_con_codigo_cli(tmp_path):
    from tepantli import cli
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert cli.main(["codigo", str(tmp_path), "--fallar-con", "A"]) in (0, 1)
    with pytest.raises(SystemExit):
        cli.main(["codigo", str(tmp_path), "--fallar-con", "Z"])
