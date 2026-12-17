"""Valida el formato de datos/proveedores-mx.json (hueco 2, tarea 2.1)."""
import json
from pathlib import Path

RUTA = Path(__file__).resolve().parents[1] / "tepantli" / "datos" / "proveedores-mx.json"
TIPOS = {"pac", "banco", "erp", "hosting", "correo", "nube", "gobierno", "pagos", "otro"}
ESTADOS = {"listo", "en_camino", "sin_plan", "desconocido"}
CAMPOS = {"id", "nombre", "tipo", "dominios", "paquetes", "palabras", "estado_pq", "resumen_pq", "fuentes"}


def _cargar():
    return json.loads(RUTA.read_text(encoding="utf-8"))


def test_estructura_general():
    d = _cargar()
    assert d["version"] == 1
    assert len(d["actualizado"]) == 10
    assert len(d["proveedores"]) > 0


def test_ids_unicos_y_minusculas():
    ids = [p["id"] for p in _cargar()["proveedores"]]
    assert len(ids) == len(set(ids))
    assert all(i == i.lower() and i.strip() == i for i in ids)


def test_campos_tipos_y_estados():
    for p in _cargar()["proveedores"]:
        assert CAMPOS <= set(p), p["id"]
        assert p["tipo"] in TIPOS, p["id"]
        assert p["estado_pq"] in ESTADOS, p["id"]
        for k in ("dominios", "paquetes", "palabras", "fuentes"):
            assert isinstance(p[k], list), (p["id"], k)
        assert p["dominios"], p["id"]


def test_listo_o_en_camino_exige_fuente_https():
    for p in _cargar()["proveedores"]:
        for f in p["fuentes"]:
            assert f["url"].startswith("https://"), p["id"]
            assert f["titulo"].strip(), p["id"]
            assert len(f["fecha"]) == 10 and f["fecha"][4] == "-", p["id"]
        if p["estado_pq"] in ("listo", "en_camino"):
            assert any(f["url"].startswith("https://") for f in p["fuentes"]), p["id"]


def test_sin_datos_personales():
    texto = RUTA.read_text(encoding="utf-8")
    assert "@" not in texto.replace("@aws-sdk", "").replace("@google-cloud", "").replace("@azure", "")


def _por_id():
    return {p["id"]: p for p in _cargar()["proveedores"]}


def test_revision_r19_37_todos_revisados_con_pregunta_amable():
    d = _cargar()
    assert d["actualizado"] == "2026-12-13"
    for p in d["proveedores"]:
        assert p["revisado"] == "2026-12-13", p["id"]
        for k, gracias in (("pregunta_sugerida", "gracias"), ("pregunta_sugerida_en", "thank")):
            q = p[k]
            assert 40 < len(q) < 450 and q.strip().endswith((".", "?")), (p["id"], k)
            assert gracias in q.lower() or "agradeceríamos" in q.lower() or "appreciate" in q.lower(), (p["id"], k)
            assert "obligatori" not in q.lower() and "$" not in q, (p["id"], k)


def test_fuentes_nuevas_traen_cita_corta_y_fecha():
    for pid in ("google-workspace", "microsoft-365", "bbva-mexico"):
        p = _por_id()[pid]
        nuevas = [f for f in p["fuentes"] if f.get("cita")]
        assert nuevas, pid
        for f in nuevas:
            assert 10 < len(f["cita"]) <= 300 and f["url"].startswith("https://"), (pid, f["url"])
            assert len(f["fecha"]) == 10


def test_correo_google_y_microsoft_con_alcance_y_sin_afirmar_de_mas():
    por = _por_id()
    g, m = por["google-workspace"], por["microsoft-365"]
    assert g["estado_pq"] == "en_camino" and m["estado_pq"] == "en_camino"
    assert any("cloud.google.com" in f["url"] for f in g["fuentes"])
    assert any("microsoft.com" in f["url"] for f in m["fuentes"])
    assert "Alcance limitado" in g["resumen_pq"] and "Alcance limitado" in m["resumen_pq"]
    # sin fuente oficial de que Exchange Online o Gmail ya lo ofrezcan, el texto no lo afirma
    assert "no hay fuente de que el correo de Microsoft 365" in m["resumen_pq"]
    assert "no se encontró una fuente oficial de Google" in g["resumen_pq"]


def test_sin_fuente_no_hay_afirmacion_de_postcuantico():
    for p in _cargar()["proveedores"]:
        if not p["fuentes"]:
            assert p["estado_pq"] == "desconocido", p["id"]
            assert "Sin fuente pública" in p["resumen_pq"] or "sin fuente pública" in p["resumen_pq"].lower(), p["id"]


def test_hosting_mexicano_en_la_base():
    por = _por_id()
    assert por["neubox"]["tipo"] == "hosting" and por["neubox"]["estado_pq"] == "desconocido"
