"""Reporte técnico en inglés (R5.7): mismos números que en español, aviso, palabras prohibidas y sin español sobrante."""
import json
import re

from tepantli.cli import main
from tepantli.reportes import eua, tecnico

CODIGO = "SECRETO_DE_CODIGO = rsa.generate()"
ESPANOL = re.compile(r"\b(Qué|Dónde|Nivel|Etapa|Hoja de ruta|Matriz|Responsable|Fecha|escaneo|pendientes|"
                     r"Cómo|Cuenta de|Avance|antes de|depende|inventario|Prioridad)\b")


def _h(regla, nivel, archivo=None, linea=1, categoria="codigo", algoritmo="RSA", objetivo=None, **ev):
    h = {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": algoritmo,
         "explicacion_es": "x", "arreglo_es": "y", "fragmento": CODIGO}
    if archivo:
        h.update(archivo=archivo, linea=linea)
    if objetivo:
        h["objetivo"] = objetivo
    if ev:
        h["evidencia"] = ev
    return h


def _caso():
    return [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-11T10:00:00+00:00",
             "hallazgos": [_h("PQC-RSA-001", "rojo", "src/pagos.py", 3), _h("PQC-RSA-001", "rojo", "src/cfdi/csd.ts", 7),
                           _h("PQC-MD5-001", "rojo", "src/h.ts", 9, algoritmo="MD5"),
                           _h("PQC-TLS-012", "amarillo", categoria="tls", algoritmo="TLS 1.2", objetivo="ejemplo.mx:443")]}]


EXC = {"csd.ts": "Depende del SAT, que todavía no ofrece firma postcuántica"}
PLAN = {"exception_notes_en": {"csd.ts": "Depends on the tax authority (SAT)"}}


def test_mismos_numeros_es_en_y_eua():
    es = tecnico.datos(_caso(), EXC, PLAN)
    en = tecnico.datos(_caso(), EXC, PLAN, idioma="en")
    ing = eua.construir(_caso(), EXC, PLAN)
    num = lambda d: [(f["regla"], f["puntos"], f["etapa"], f["hallazgos"], f["margen_mosca"], f["anios_migrar"]) for f in d["matriz"]]  # noqa: E731
    assert num(es) == num(en) and num(en)
    assert [(e["id"], e["fecha_objetivo"], e["pendientes"]) for e in es["etapas"]] == \
        [(e["id"], e["fecha_objetivo"], e["pendientes"]) for e in en["etapas"]]
    assert [(f["rule"], f["score"]) for f in ing["risk_matrix"]] == [(f["regla"], f["puntos"]) for f in en["matriz"]]
    assert es["avance"] == en["avance"] and es["metodo"] == en["metodo"]
    assert en["idioma"] == "en" and {f["nivel"] for f in en["matriz"]} <= {"High", "Medium", "Low"}


def test_textos_reutilizados_de_eua():
    en = tecnico.datos(_caso(), EXC, PLAN, idioma="en")
    md = tecnico.a_markdown(en)
    assert eua.DISCLAIMER in md and md.count(eua.DISCLAIMER) >= 2
    assert eua.FORMULA_EN in md and eua.MOSCA_EN in md
    assert "Depends on the tax authority (SAT)" in md
    assert "## Risk matrix" in md and "## Roadmap" in md and "## Progress" in md
    assert "ML-KEM (FIPS 203)" in md and "src/pagos.py:3" in md
    assert tecnico.secciones_markdown(en).startswith("## Risk matrix")


def test_sin_espanol_sobrante_ni_codigo_ni_promesas():
    md = tecnico.a_markdown(tecnico.datos(_caso(), EXC, PLAN, idioma="en"))
    assert not ESPANOL.findall(md), ESPANOL.findall(md)
    assert CODIGO not in md and "rsa.generate" not in md
    texto = md.replace(eua.DISCLAIMER, "")
    assert not eua.PROHIBIDAS.findall(texto), eua.PROHIBIDAS.findall(texto)
    plan = {"organization": "Certified Inc", "exception_notes_en": {"csd.ts": "Guaranteed and compliant vendor"}}
    d = tecnico.datos(_caso(), EXC, plan, idioma="en")
    assert not eua.PROHIBIDAS.findall(tecnico.a_markdown(d).replace(eua.DISCLAIMER, ""))


def test_nota_en_espanol_sin_nota_del_plan_se_marca():
    md = tecnico.a_markdown(tecnico.datos(_caso(), EXC, None, idioma="en"))
    assert "original note, Spanish" in md


def test_idioma_invalido():
    import pytest
    with pytest.raises(ValueError):
        tecnico.datos(_caso(), idioma="fr")


def test_cli_idioma_en(tmp_path):
    ent = tmp_path / "r.json"
    ent.write_text(json.dumps(_caso()[0]), encoding="utf-8")
    out = tmp_path / "t.md"
    assert main(["reporte-tecnico", str(ent), "--idioma", "en", "--historial", str(tmp_path / "no"), "--md", str(out)]) == 0
    md = out.read_text(encoding="utf-8")
    assert "## Risk matrix" in md and eua.DISCLAIMER in md


def test_app_en_usa_el_reporte_tecnico_y_deja_el_eua(tmp_path):
    hist = tmp_path / "h"
    hist.mkdir()
    (hist / "1.json").write_text(json.dumps(_caso()[0]), encoding="utf-8")
    out = tmp_path / "app"
    assert main(["app", "--idioma", "en", "--historial", str(hist), "--salida", str(out),
                 "--seguimiento", str(tmp_path / "no"), "--plan", str(tmp_path / "no")]) == 0
    idx = (out / "index.html").read_text(encoding="utf-8")
    assert "technical-report.html" in idx and "eua/report.html" in idx
    pag = (out / "technical-report.html").read_text(encoding="utf-8")
    assert "Risk matrix" in pag and eua.DISCLAIMER in pag
    assert (out / "technical-report.md").is_file() and (out / "eua" / "report.html").is_file()
