"""Valida el formato de datos/normas-eua.json (hueco 4, tarea 4.1)."""
import json
import re
from pathlib import Path
from urllib.parse import urlparse

RUTA = Path(__file__).resolve().parents[1] / "tepantli" / "datos" / "normas-eua.json"
TIPOS = {"estándar", "memo", "ley", "guía"}
ESTADOS = {"final", "borrador", "derogado", "por_confirmar"}
CAMPOS = {"id", "nombre", "emisor", "tipo", "estado", "que_pide", "aplica_a", "fechas_clave", "por_confirmar", "fuentes"}
DOMINIOS = ("nist.gov", "whitehouse.gov", "nsa.gov", "defense.gov", "cisa.gov", "federalregister.gov", "govinfo.gov", "congress.gov", "content.govdelivery.com")  # govdelivery: solo el boletín oficial de CISA (cuenta USDHSCISA)
ISO = re.compile(r"^\d{4}(-\d{2}(-\d{2})?)?$")
OBLIGATORIOS = {"fips-203", "fips-204", "fips-205", "nist-ir-8547", "nsm-10", "omb-m-23-02", "qccpa", "cnsa-2-0"}


def _cargar():
    return json.loads(RUTA.read_text(encoding="utf-8"))


def _oficial(url):
    p = urlparse(url)
    h = p.hostname or ""
    return p.scheme == "https" and any(h == d or h.endswith("." + d) for d in DOMINIOS)


def test_estructura_e_ids():
    d = _cargar()
    assert d["version"] == 1 and len(d["actualizado"]) == 10
    ids = [r["id"] for r in d["requisitos"]]
    assert len(ids) == len(set(ids))
    assert OBLIGATORIOS <= set(ids)


def test_campos_tipos_estados():
    for r in _cargar()["requisitos"]:
        assert CAMPOS <= set(r), r["id"]
        assert r["tipo"] in TIPOS, r["id"]
        assert r["estado"] in ESTADOS, r["id"]
        assert r["que_pide"].strip() and r["aplica_a"].strip(), r["id"]
        assert isinstance(r["por_confirmar"], list)


def test_fuentes_oficiales_https():
    for r in _cargar()["requisitos"]:
        assert r["fuentes"], r["id"]
        for f in r["fuentes"]:
            assert _oficial(f["url"]), (r["id"], f["url"])
            assert f["titulo"].strip()
            assert re.match(r"^\d{4}-\d{2}-\d{2}$", f["fecha_consulta"]), r["id"]


def test_fechas_iso():
    for r in _cargar()["requisitos"]:
        assert r["fechas_clave"], r["id"]
        for k in r["fechas_clave"]:
            assert ISO.match(k["fecha"]), (r["id"], k["fecha"])
            assert k["que"].strip()


def test_estado_por_confirmar_exige_nota():
    for r in _cargar()["requisitos"]:
        if r["estado"] == "por_confirmar":
            assert r["por_confirmar"], r["id"]


def test_sin_palabras_prohibidas():
    texto = RUTA.read_text(encoding="utf-8").lower()
    assert "certificada" not in texto and "cumple con" not in texto


def test_revision_r19_34():
    d = _cargar()
    assert d["actualizado"] == "2026-12-13"
    por_id = {r["id"]: r for r in d["requisitos"]}
    for i in ("fips-206-fn-dsa", "hqc-fips-207"):
        r = por_id[i]
        assert r["estado"] == "por_confirmar" and "obligatori" not in json.dumps(r, ensure_ascii=False).lower()
    for i in ("nist-ir-8547", "cnsa-2-0", "nsa-accion-inmediata-2026", "cisa-categorias-producto", "far-contratistas-pqc"):
        assert any("R19.34" in x and "2026-12-13" in x for x in por_id[i]["por_confirmar"]), i
    assert any("federalregister.gov" in f["url"] for f in por_id["far-contratistas-pqc"]["fuentes"])
    mx = json.loads((RUTA.parent / "normas-mx.json").read_text(encoding="utf-8"))
    assert mx["actualizado"] == "2026-12-13"
    for r in mx["requisitos"]:
        assert any("R19.34" in x for x in r["por_confirmar"]), r["id"]
