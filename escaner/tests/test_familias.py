"""R15.6: toda familia de reglas (PQC-<FAMILIA>-NNN) tiene nombre amable en español y en inglés."""
import re

from tepantli.reportes import eua, plan, reglas, tecnico, textos


def _familias():
    return {plan.familia(r["id"]) for r in reglas.catalogo()}


def test_toda_familia_real_tiene_nombre_es_y_en():
    fams = _familias()
    assert len(fams) >= 30
    for f in sorted(fams):
        assert f in textos.NOMBRE_FAMILIA, f"familia {f} sin nombre en textos.NOMBRE_FAMILIA"
        es, en = textos.NOMBRE_FAMILIA[f]
        for n in (es, en):
            assert n.strip() and n.strip().upper() != f, f"{f}: nombre vacío o código crudo"
        assert textos.nombre_familia(f, "es") == es and textos.nombre_familia(f, "en") == en


def test_nombres_sin_frases_de_promesa():
    for f, (es, en) in textos.NOMBRE_FAMILIA.items():
        assert not re.search(textos.PROHIBIDAS_ES, es, re.I), (f, es)
        assert not re.search(textos.PROHIBIDAS_EN, en, re.I), (f, en)


def test_nombres_sin_duplicar_catalogos():
    for f, d in eua._FAM.items():
        assert d["nombre"] == textos.NOMBRE_FAMILIA[f][1]
    for f, (nombre, _) in tecnico._FAM_ES.items():
        assert nombre == textos.NOMBRE_FAMILIA[f][0]


def test_resumen_y_avance_no_muestran_codigo_crudo():
    from tepantli.reportes import avance, resumen
    for fam in ("JWTC", "MALLA", "SCR", "MOV", "SVC", "IAC"):
        h = {"regla": f"PQC-{fam}-001", "nivel": "rojo", "archivo": "a.yml", "linea": 1,
             "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x", "arreglo_en": "y"}
        for idioma in ("es", "en"):
            r = resumen.resumen_dueno([{"hallazgos": [h]}], idioma=idioma)
            tit = r["problemas"][0]["titulo"]
            assert tit == textos.nombre_familia(fam, idioma) and fam not in tit.split()
            assert avance._agrupar([h], idioma)[0]["titulo"] == textos.nombre_familia(fam, idioma)
