"""Respuestas para el cuestionario de seguridad (R21.6): con datos citan su fuente, sin datos dicen «No lo sabemos»."""
import json
import re

import pytest

from tepantli.cli import main
from tepantli.reportes import cuestionario as q
from tepantli.reportes import textos as tx

CODIGO = "SECRETO_DE_CODIGO = rsa.generate(1024)"
PROHIBIDAS = re.compile(tx.PROHIBIDAS_ES + "|" + tx.PROHIBIDAS_EN + r"|\bcumple\b|\bprecios?\b|\bpricing\b|[$€]\s?\d", re.I)


def _h(regla, nivel, cat, alg, **kw):
    return {"regla": regla, "nivel": nivel, "categoria": cat, "algoritmo": alg, "explicacion_es": "x", "arreglo_es": "y",
            "fragmento": CODIGO, **kw}


def _codigo():
    hs = [_h("PQC-RSA-002", "rojo", "codigo", "RSA-1024", archivo="a.py", linea=3),
          _h("PQC-RSA-001", "rojo", "codigo", "RSA-2048", archivo="b.py", linea=5),
          _h("PQC-MD5-001", "rojo", "codigo", "MD5", archivo="c.py", linea=7),
          _h("PQC-SIM-002", "rojo", "codigo", "3DES", archivo="d.py", linea=9),
          _h("PQC-DEP-001", "amarillo", "dependencia", "pycrypto", archivo="req.txt", linea=1)]
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-11T10:00:00+00:00", "hallazgos": hs}


def _red():
    hs = [_h("PQC-TLS-VER-003", "rojo", "tls", "TLS 1.0 aceptado", objetivo="viejo.ejemplo:443"),
          _h("PQC-TLS-VER-005", "verde", "tls", "sin TLS 1.0/1.1", objetivo="bien.ejemplo:443"),
          _h("PQC-TLS-KEX-001", "verde", "tls", "X25519MLKEM768", objetivo="bien.ejemplo:443"),
          _h("PQC-TLS-KEX-002", "amarillo", "tls", "TLS 1.2", objetivo="viejo.ejemplo:443"),
          _h("PQC-CERT-RSA-001", "rojo", "certificado", "RSA-2048", objetivo="viejo.ejemplo:443",
             evidencia={"dias_restantes": 10})]
    return {"herramienta": "pqc-scan", "tipo": "red", "objetivo": "viejo.ejemplo:443", "fecha": "2026-12-12T10:00:00+00:00",
            "hallazgos": hs}


PROV = {"herramienta": "pqc-scan", "tipo": "proveedores", "objetivo": "repo", "fecha": "2026-12-11T10:00:00+00:00",
        "hallazgos": [_h("PQC-PROV-001", "rojo", "proveedor", "Banco Ejemplo", archivo="x.py", linea=1,
                         evidencia={"proveedor_id": "banco-ejemplo", "estado_pq": "desconocido", "tipo": "banco"})]}


def _reglas(x):
    """Las fuentes que son reglas o etapas (lo que no cambia con el idioma)."""
    return [f for f in x["fuentes"] if f.startswith(("PQC-", "S", "plan"))]


def _por_id(d):
    return {r["id"]: r for r in d["respuestas"]}


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_con_datos_cada_respuesta_cita_su_fuente(idioma):
    d = q.datos([_codigo(), _red(), PROV], None, None, None, idioma)
    r = _por_id(d)
    assert len(d["respuestas"]) == 12 and set(r) == set(q.ORDEN)
    assert r["rsa_corta"]["respuesta"] == "si" and any("PQC-RSA-002" in f and "a.py:3" in f for f in r["rsa_corta"]["fuentes"])
    assert r["hash"]["respuesta"] == "si" and r["roto"]["respuesta"] == "si" and r["dependencias"]["respuesta"] == "si"
    assert r["cuantica"]["respuesta"] == "si" and r["proveedores"]["respuesta"] == "si"
    assert r["tls"]["respuesta"] == "parcial" and any("PQC-TLS-VER-003" in f for f in r["tls"]["fuentes"])
    assert r["hibrido"]["respuesta"] == "parcial" and r["vencimientos"]["respuesta"] == "si"
    assert r["inventario"]["respuesta"] == "si" and r["plan"]["respuesta"] == "parcial"
    assert r["frecuencia"]["respuesta"] == "parcial"
    for x in d["respuestas"]:
        assert x["respuesta"] in ("si", "no", "parcial", "nose")
        if x["respuesta"] != "nose":
            assert x["fuentes"], x["id"]
        if x["respuesta"] in ("parcial", "nose"):
            assert x["revisar"], x["id"]


def test_sin_datos_no_lo_sabemos():
    d = q.datos([], None, None, None, "es")
    assert all(x["respuesta"] == "nose" and not x["fuentes"] and x["revisar"] for x in d["respuestas"])
    assert all("No lo sabemos" in x["frase"] for x in d["respuestas"])
    md = q.a_markdown(d)
    assert md.count("No lo sabemos con este escaneo") >= 12 and "No hay escaneos" in md
    en = q.a_markdown(q.datos([], None, None, None, "en"))
    assert en.count("We do not know from this scan") >= 12


def test_solo_codigo_no_inventa_lo_de_la_red():
    d = q.datos([_codigo()], None, None, None, "es")
    r = _por_id(d)
    assert r["tls"]["respuesta"] == "nose" and r["hibrido"]["respuesta"] == "nose"
    assert r["vencimientos"]["respuesta"] == "nose" and r["proveedores"]["respuesta"] == "nose"
    assert r["inventario"]["respuesta"] == "parcial" and "servidores" in r["inventario"]["frase"]


def test_no_cuando_se_reviso_y_no_hay_y_pruebas_no_cuentan():
    limpio = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "r", "fecha": "2026-12-11T10:00:00+00:00",
              "hallazgos": [_h("PQC-RSA-002", "rojo", "codigo", "RSA-1024", archivo="tests/t.py", linea=2, contexto="prueba")]}
    r = _por_id(q.datos([limpio], None, None, None, "es"))
    assert r["rsa_corta"]["respuesta"] == "no" and "pruebas o ejemplos" in r["rsa_corta"]["frase"]
    assert r["rsa_corta"]["fuentes"] and r["hash"]["respuesta"] == "no" and r["hash"]["fuentes"]


def test_plan_con_archivo_y_frecuencia_con_historial():
    plan = {"report_date": "2026-12-11"}
    hist = [{"fecha": "2026-10-01T00:00:00"}, {"fecha": "2026-11-01T00:00:00"}, {"fecha": "2026-12-01T00:00:00"}]
    r = _por_id(q.datos([_codigo()], plan, None, hist, "es"))
    assert r["plan"]["respuesta"] == "si" and r["plan"]["fuentes"][0] == "plan.json" and any(f.startswith("S4") for f in r["plan"]["fuentes"])
    assert r["frecuencia"]["respuesta"] == "si"
    viejo = [{"fecha": "2026-01-01T00:00:00"}, {"fecha": "2026-02-01T00:00:00"}]
    assert _por_id(q.datos([_codigo()], None, None, viejo, "es"))["frecuencia"]["respuesta"] == "parcial"


def test_tls_si_y_no():
    bien = {"tipo": "red", "fecha": "2026-12-12T10:00:00+00:00",
            "hallazgos": [_h("PQC-TLS-VER-005", "verde", "tls", "x", objetivo="a:443"), _h("PQC-TLS-KEX-001", "verde", "tls", "x", objetivo="a:443")]}
    r = _por_id(q.datos([bien], None, None, None, "es"))
    assert r["tls"]["respuesta"] == "si" and r["hibrido"]["respuesta"] == "si"
    mal = {"tipo": "red", "fecha": "2026-12-12T10:00:00+00:00", "hallazgos": [_h("PQC-TLS-PLANO-001", "rojo", "tls", "x", objetivo="a:21")]}
    assert _por_id(q.datos([mal], None, None, None, "es"))["tls"]["respuesta"] == "no"


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_sin_palabras_prohibidas_ni_codigo_ni_recursos_externos(idioma):
    d = q.datos([_codigo(), _red(), PROV], None, None, None, idioma)
    for salida in (q.a_markdown(d), q.a_html(d)):
        limpio = salida.replace(d["aviso"], "").replace(tx.AVISO["resumen"][idioma], "")
        limpio = re.sub(r"(?i)no es una certificaci[oó]n[^.]*\.|not a certification[^.]*\.|ni (un )?dictamen", "", limpio)
        assert not PROHIBIDAS.search(limpio), PROHIBIDAS.search(limpio).group()
        assert CODIGO not in salida and "SECRETO_DE_CODIGO" not in salida and "rsa.generate" not in salida
    h = q.a_html(d)
    assert not re.search(r"(src|href)=|url\(|@import|<script|<link|https?://", h)
    assert f'<html lang="{idioma}">' in h


def test_pares_es_en_misma_estructura():
    es, en = tx.CUESTIONARIO["es"], tx.CUESTIONARIO["en"]
    assert set(es) == set(en) and set(es["q"]) == set(en["q"]) == set(q.ORDEN)
    for k in es["q"]:
        assert set(es["q"][k]) == set(en["q"][k]), k
        for c in es["q"][k]:
            assert sorted(re.findall(r"\{\w+\}", es["q"][k][c])) == sorted(re.findall(r"\{\w+\}", en["q"][k][c])), (k, c)
            quitar = lambda x: re.sub(r"HOST:\w+", "HOST", x)  # noqa: E731  (PUERTO / PORT)
            assert sorted(re.findall(r"`[^`]*`", quitar(es["q"][k][c]))) == sorted(re.findall(r"`[^`]*`", quitar(en["q"][k][c]))), (k, c)
    d_es, d_en = q.datos([_codigo(), _red()], None, None, None, "es"), q.datos([_codigo(), _red()], None, None, None, "en")
    assert [(x["id"], x["respuesta"], _reglas(x)) for x in d_es["respuestas"]] == [(x["id"], x["respuesta"], _reglas(x)) for x in d_en["respuestas"]]


def test_cli(tmp_path, capsys):
    cod, red = tmp_path / "c.json", tmp_path / "r.json"
    cod.write_text(json.dumps(_codigo()), encoding="utf-8")
    red.write_text(json.dumps(_red()), encoding="utf-8")
    md, ht = tmp_path / "q.md", tmp_path / "q.html"
    assert main(["cuestionario", str(cod), str(red), "--idioma", "en", "--md", str(md), "--html", str(ht),
                 "--historial", str(tmp_path / "no")]) == 0
    assert "Where it comes from" in md.read_text(encoding="utf-8") and "<html lang=\"en\">" in ht.read_text(encoding="utf-8")
    assert main(["cuestionario", "--historial", str(tmp_path / "no")]) == 0
    assert "No lo sabemos con este escaneo" in capsys.readouterr().out
    assert main(["cuestionario", str(cod), "--historial", str(tmp_path / "no")]) == 0
    assert "PQC-RSA-002" in capsys.readouterr().out
