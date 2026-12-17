"""Pruebas del cálculo común (plan.py): mismos números en el reporte de EUA y en los de español (R4.8)."""
import datetime as dt
import json
import pathlib
import re

from tepantli.cli import main
from tepantli.reportes import eua, plan, tecnico
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import AVISO, cuando, mes_anio, resumen_dueno

RAIZ = pathlib.Path(__file__).resolve().parents[2]
CODIGO = "SECRETO_DE_CODIGO = rsa.generate()"


def _h(regla, nivel, archivo=None, linea=1, categoria="codigo", algoritmo="RSA", objetivo=None):
    h = {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": algoritmo,
         "explicacion_es": "x", "arreglo_es": "y", "fragmento": CODIGO}
    if archivo:
        h.update(archivo=archivo, linea=linea)
    if objetivo:
        h["objetivo"] = objetivo
    return h


def _caso(fecha="2026-12-11T10:00:00+00:00"):
    return [{"herramienta": "pqc-scan", "fecha": fecha, "tipo": "codigo", "objetivo": "repo", "hallazgos": [
        _h("PQC-RSA-001", "rojo", "src/pagos.py", 3),
        _h("PQC-RSA-001", "rojo", "src/cfdi/csd.ts", 7),
        _h("PQC-MD5-001", "rojo", "src/h.ts", 9, algoritmo="MD5"),
        _h("PQC-PEM-004", "amarillo", "test/k.pem", 1),
        _h("PQC-TLS-012", "amarillo", categoria="tls", algoritmo="TLS 1.2", objetivo="ejemplo.mx:443"),
    ]}]


EXC = {"csd.ts": "Depende del SAT"}


def _sin_aviso(t):
    return t.replace(AVISO, "")


def test_mismos_numeros_en_eua_y_en_espanol():
    ing = eua.construir(_caso(), EXC)
    esp = tecnico.datos(_caso(), EXC)
    a = [(f["rule"], f["risk"], f["score"], f["stage"], f["findings"], f["mosca_margin_years"]) for f in ing["risk_matrix"]]
    b = [(f["regla"], {"Alto": "High", "Medio": "Medium", "Bajo": "Low"}[f["nivel"]], f["puntos"], f["etapa"],
          f["hallazgos"], f["margen_mosca"]) for f in esp["matriz"]]
    assert a == b and a
    assert [(e["id"], e["target_date"][:10], e["open_findings"]) for e in ing["migration_plan"]["stages"]] == \
        [(e["id"], e["fecha_objetivo"], e["pendientes"]) for e in esp["etapas"]]
    assert ing["executive_summary"]["progress"]["percent_resolved"] == esp["avance"]["porcentaje"]


def test_resumen_usa_las_mismas_etapas_que_la_hoja_de_ruta():
    an = plan.analizar(_caso(), EXC)
    fechas = {e["id"]: str(e["target_date"])[:10] for e in an["etapas"]}
    r = resumen_dueno(_caso(), EXC)
    for p in r["problemas"]:
        assert p["fecha_objetivo"] == fechas[p["etapa"]]
        assert p["cuando"].startswith("Antes de ") and mes_anio(p["fecha_objetivo"]) in p["cuando"]


def test_cuando_en_tres_problemas_y_sin_tecnicismos():
    r = resumen_dueno(_caso(), EXC)
    assert len(r["problemas"]) == 3 and all(p.get("cuando") for p in r["problemas"])
    md, html = a_markdown(r), a_html(r)
    assert md.count("**Cuándo:**") == 3 and html.count("<dt>Cuándo</dt>") == 3
    assert "Antes de junio 2027" in md          # plan por defecto: 6 meses desde 2026-12-11
    for p in r["problemas"]:
        assert not re.search(r"(?i)\b(mosca|etapa|S[0-4]|X\+Y|puntos)\b", p["cuando"])


def test_cuando_respeta_el_plan_editado():
    r = resumen_dueno(_caso(), EXC, {"stages": [{"id": "S1", "target_date": "2028-03-01"}]})
    assert any(p["cuando"] == "Antes de marzo 2028" for p in r["problemas"])
    assert cuando("2030-12-31", "2026-12-11", proveedor=True).startswith("Cuando su proveedor")
    assert cuando("2026-12-11", "2026-12-11") == "Ahora"


def test_plan_en_espanol_editable():
    d = tecnico.datos(_caso(), EXC, {"stages": [{"id": "S2", "name_es": "Mi etapa", "owner_role_es": "Ana (dirección)",
                                                  "target_date": "2029-01-15"}]})
    s2 = next(e for e in d["etapas"] if e["id"] == "S2")
    assert s2["nombre"] == "Mi etapa" and s2["responsable"] == "Ana (dirección)" and s2["fecha_objetivo"] == "2029-01-15"
    assert next(e for e in d["etapas"] if e["id"] == "S3")["proveedores"] == ["Depende del SAT"]


def test_avance_contra_historial_en_espanol():
    viejo = [{"tipo": "codigo", "objetivo": "repo", "fecha": "2026-10-01T00:00:00+00:00", "hallazgos": [
        _h("PQC-RSA-001", "rojo", "a.py"), _h("PQC-MD5-001", "rojo", "c.py"), _h("PQC-SHA1-001", "rojo", "d.py"),
        _h("PQC-RSA-001", "rojo", "src/pagos.py", 3)]}]
    d = tecnico.datos(_caso(), None, historial=viejo)
    assert d["avance"]["hay_historial"] and d["avance"]["resueltos"] == 3 and d["avance"]["fecha_base"] == "2026-10-01"
    assert "Se resolvieron 3" in tecnico.a_markdown(d)
    assert not tecnico.datos(_caso())["avance"]["hay_historial"]


def test_reporte_tecnico_tiene_matriz_y_hoja_de_ruta(tmp_path):
    ent = tmp_path / "r.json"
    ent.write_text(json.dumps(_caso()[0]), encoding="utf-8")
    exc = tmp_path / "e.json"
    exc.write_text(json.dumps(EXC), encoding="utf-8")
    out = tmp_path / "t.md"
    assert main(["reporte-tecnico", str(ent), "--excepciones", str(exc), "--historial", str(tmp_path / "no"),
                 "--md", str(out)]) == 0
    md = out.read_text(encoding="utf-8")
    for sec in ("## Matriz de riesgo", "## Hoja de ruta", "## Avance", "Cuenta de Mosca"):
        assert sec in md
    assert "src/pagos.py:3" in md and "S0" in md and "S4" in md and AVISO in md
    assert md.count(AVISO) >= 2


def test_palabras_prohibidas_y_sin_codigo():
    exc = {"csd.ts": "Está certificado y cumple; garantizado por el SAT (certificación)"}
    d = tecnico.datos(_caso(), exc, {"organization": "Empresa certificada", "stages": [
        {"id": "S1", "name_es": "Garantía de cumplimiento"}]})
    md = tecnico.a_markdown(d)
    r = resumen_dueno(_caso(), exc)
    for texto in (md, a_markdown(r), a_html(r), json.dumps(d, ensure_ascii=False)):
        assert not tecnico.PROHIBIDAS.findall(_sin_aviso(texto)), tecnico.PROHIBIDAS.findall(_sin_aviso(texto))
        assert CODIGO not in texto and "rsa.generate" not in texto


def test_eua_sigue_sin_codigo_ni_promesas():
    t = json.dumps(eua.construir(_caso(), EXC), ensure_ascii=False)
    assert CODIGO not in t


def test_fecha_invalida_en_el_plan_falla():
    import pytest
    with pytest.raises(ValueError):
        plan.cargar_plan({"stages": [{"id": "S1", "target_date": "mañana"}]}, dt.date(2026, 12, 11))


def test_reportes_de_clienteprueba_regenerados():
    md = (RAIZ / "pruebas" / "clienteprueba" / "REPORTE-CLIENTEPRUEBA.md").read_text(encoding="utf-8")
    assert "## Matriz de riesgo" in md and "## Hoja de ruta" in md
    res = (RAIZ / "pruebas" / "clienteprueba" / "RESUMEN-DUENO.md").read_text(encoding="utf-8")
    assert res.count("**Cuándo:**") == 3
    for texto in (md, res, (RAIZ / "pruebas" / "clienteprueba" / "RESUMEN-DUENO.html").read_text(encoding="utf-8")):
        assert "rsa.generate" not in texto and not re.search(r"(?i)\bgarantizad[oa]\b", texto)
