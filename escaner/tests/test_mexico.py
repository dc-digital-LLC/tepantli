"""Normas de México (R5.9): datos con fuente, sección «México» del reporte técnico y línea del resumen del dueño."""
import json
import pathlib
import re

from tepantli.reportes import mexico, tecnico
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.resumen import AVISO, resumen_dueno

RAIZ = pathlib.Path(__file__).resolve().parents[2]
DATOS = RAIZ / "escaner" / "tepantli" / "datos" / "normas-mx.json"
DOMINIOS = ("gob.mx", "banxico.org.mx", "sat.gob.mx", "cnbv.gob.mx", "dof.gob.mx", "asociaciondeinternet.mx", "amipci.org.mx")


def _res():
    h = {"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA", "explicacion_es": "x",
         "arreglo_es": "y", "archivo": "a.py", "linea": 3}
    return [{"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "repo", "fecha": "2026-12-11T10:00:00+00:00",
             "hallazgos": [h]}]


def test_datos_con_fuente_oficial_y_formato():
    d = json.loads(DATOS.read_text(encoding="utf-8"))
    assert d["resumen_busqueda"]["obligacion_publica_postcuantica"] is False
    assert d["requisitos"]
    ids = [r["id"] for r in d["requisitos"]]
    assert len(ids) == len(set(ids))
    for r in d["requisitos"]:
        for campo in ("id", "nombre", "autoridad", "que_pide", "estado", "fuentes", "por_confirmar"):
            assert campo in r, (r["id"], campo)
        assert r["estado"] in ("verificado", "por confirmar")
        assert r["fuentes"], r["id"]
        for f in r["fuentes"]:
            assert f["url"].startswith("https://") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", f["fecha_consulta"])
            host = re.match(r"https://([^/]+)", f["url"]).group(1)
            assert host.endswith(DOMINIOS) or host.endswith("atdt.gob.mx"), host    # solo oficiales o de la organización
        if r["estado"] != "verificado":
            assert r["por_confirmar"], r["id"]
    texto = DATOS.read_text(encoding="utf-8").lower()
    assert not re.search(r"\b(usd|mxn|precio|\$)\b", texto)


def test_por_confirmar_lista_las_url_pendientes():
    lista = (RAIZ / "datos" / "POR-CONFIRMAR.md").read_text(encoding="utf-8")
    assert "datos/normas-mx.json" in lista and "datos/NORMAS-MX.md" in lista
    for r in json.loads(DATOS.read_text(encoding="utf-8"))["requisitos"]:
        if r["estado"] != "verificado" or r["por_confirmar"]:
            assert r["id"] in lista, r["id"]


def test_reporte_tecnico_tiene_seccion_mexico_sin_promesas_ni_enlaces():
    md = tecnico.a_markdown(tecnico.datos(_res()))
    assert "## México: lo que dicen las autoridades" in md
    assert "no se encontró" in md and "Consejo" in md and "por confirmar" in md
    assert "SAT" in md and "Banco de México" in md and "CNBV" in md
    limpio = md.replace(AVISO, "")
    assert not tecnico.PROHIBIDAS.findall(limpio), tecnico.PROHIBIDAS.findall(limpio)
    assert "http://" not in md and "https://" not in md                   # los reportes no llevan enlaces
    assert md.count(AVISO) >= 2


def test_sin_datos_dice_que_no_hay_obligacion_y_que_depende_de_proveedores(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(mexico, "buscar", lambda ruta=None: None)
    md = tecnico.a_markdown(tecnico.datos(_res()))
    assert mexico.SIN_OBLIGACION in md and "dependen de lo que ofrezcan sus proveedores" in md
    assert mexico.linea_dueno(mexico.seccion(None)) is None


def test_item_sin_fuente_no_se_afirma():
    s = mexico.seccion({"requisitos": [{"id": "x", "nombre": "Algo", "autoridad": "Alguien", "que_pide": "Cumple todo"}]})
    assert not s["hay_fuentes"] and s["items"] == [] and not s["obligacion"]


def test_resumen_del_dueno_tiene_la_linea():
    r = resumen_dueno(_res())
    assert r["mexico"] and "no encontramos una obligación pública" in r["mexico"]
    md, html = a_markdown(r), a_html(r)
    assert "## Lo que dicen las autoridades en México" in md and "Lo que dicen las autoridades en México" in html
    for t in (md, html, r["mexico"]):
        assert not re.search(r"(?i)\b(cumple|certificad[oa]|garantiz)\w*", t.replace(AVISO, ""))
        assert "criptografía" not in r["mexico"].lower() and "algoritmo" not in r["mexico"].lower()   # sin palabras técnicas
    assert "https://" not in html
    assert resumen_dueno(_res(), idioma="en")["mexico"] is None            # la línea es solo en español


def test_sat_algoritmo_verificado_con_fuente_oficial():
    d = json.loads(DATOS.read_text(encoding="utf-8"))
    sat = next(r for r in d["requisitos"] if r["id"].startswith("sat-"))
    assert sat["estado"] == "verificado"
    assert "RSA" in sat["que_pide"] and "SHA256" in sat["que_pide"] and "2048" in sat["que_pide"]
    assert any("dof.gob.mx" in f["url"] or "sidof.segob.gob.mx" in f["url"] for f in sat["fuentes"])
    assert "decide el SAT" in sat["que_pide"] or "decide el SAT" in sat["dueno"]


def test_resumen_dueno_dice_que_el_sat_depende_de_rsa():
    linea = resumen_dueno(_res())["mexico"]
    assert "RSA" in linea and "SAT" in linea
    assert not re.search(r"\b(cumple|certificad[oa])\b", linea.lower())


def test_guia_proveedores_efirma_trae_el_dato_oficial():
    from tepantli.reportes import guia_proveedores as g
    assert "RSA con SHA-256" in str(g._T["es"]["efirma"]) and "RSA with SHA-256" in str(g._T["en"]["efirma"])
