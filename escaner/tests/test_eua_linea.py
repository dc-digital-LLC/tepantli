"""Línea de tiempo SVG y resumen del CBOM por tipo en el reporte EUA (R17.8)."""
import json
import pathlib
import re
import xml.dom.minidom as minidom

from tepantli.reportes import eua, eua_linea as L
from test_reporte_eua import _caso, _generar

RAIZ = pathlib.Path(__file__).resolve().parents[2]
NORMAS = json.loads((RAIZ / "escaner" / "tepantli" / "datos" / "normas-eua.json").read_text(encoding="utf-8"))


def _html(tmp_path):
    out = tmp_path / "out"
    return (out / "report.html").read_text(encoding="utf-8"), json.loads((out / "report-data.json").read_text(encoding="utf-8"))


def _svg(h):
    return re.search(r"<svg.*?</svg>", h, re.S).group(0)


def test_datos_en_ingles_y_etiquetas_para_todas_las_fechas():
    assert all(r.get("etiqueta") for r in NORMAS["requisitos"])
    for r in NORMAS["requisitos"]:
        for e in r["fechas_clave"]:
            assert e.get("que_en") and not re.search(r"\b(compliant|compliance|certified|certification|guarantee\w*)\b", e["que_en"], re.I)
    ev = L.eventos(NORMAS)
    assert len(ev) == sum(len(r["fechas_clave"]) for r in NORMAS["requisitos"])
    assert [e["plot"] for e in ev] == sorted(e["plot"] for e in ev)


def test_por_confirmar_y_calculadas_quedan_huecas():
    ev = {(e["label"], e["date"]): e for e in L.eventos(NORMAS)}
    assert ev[("FAR rule", "2030-12-31")]["confirmed"] is False         # la norma está por confirmar
    assert ev[("EO 14412", "2026-12-19")]["confirmed"] is False         # fecha calculada
    assert ev[("FIPS 203", "2024-08-13")]["confirmed"] is True
    assert ev[("CNSA 2.0", "2030")]["year_only"] is True and ev[("CNSA 2.0", "2030")]["confirmed"] is True


def test_svg_valido_accesible_y_sin_recursos_externos(tmp_path):
    _generar(tmp_path)
    h, datos = _html(tmp_path)
    svg = _svg(h)
    doc = minidom.parseString(svg).documentElement          # XML bien formado
    assert doc.getAttribute("role") == "img" and doc.getAttribute("viewBox")
    ids = doc.getAttribute("aria-labelledby").split()
    nodos = {n.getAttribute("id"): n for n in doc.getElementsByTagName("*") if n.getAttribute("id")}
    assert [nodos[i].tagName for i in ids] == ["title", "desc"] and all(nodos[i].firstChild.data.strip() for i in ids)
    assert svg.count('data-marker="solid"') + svg.count('data-marker="hollow"') == len(datos["timeline"]["events"])
    assert svg.count('data-marker="hollow"') == sum(1 for e in datos["timeline"]["events"] if not e["confirmed"]) >= 1
    assert "<script" not in svg and "http://www.w3.org/2000/svg" in svg and "href" not in svg
    assert not re.search(r"(?i)\bhttps?://(?!www\.w3\.org/2000/svg)", svg)
    assert not re.search(r"(?i)<(script|link|img|iframe)\b|\bsrc=|url\(", h)         # nada se carga de afuera
    for m in re.finditer(r'font-size="(\d+)"', svg):
        assert int(m.group(1)) >= 11
    # cada marca tiene su texto alternativo (<title>) y la leyenda explica sólida/hueca
    assert all("<title>" in c for c in re.findall(r"<circle[^>]*data-marker.*?</circle>", svg))
    assert "to be verified or calculated" in svg and "published date" in svg


def test_tabla_equivalente_con_las_mismas_fechas_y_las_etapas_del_plan(tmp_path):
    _generar(tmp_path)
    h, datos = _html(tmp_path)
    i = h.index("Table equivalent of the timeline")
    tabla = h[i:h.index("</table>", i)]
    filas = re.findall(r"<tr>(.*?)</tr>", tabla, re.S)[1:]
    assert len(filas) == len(datos["timeline"]["events"]) + len(datos["migration_plan"]["stages"])
    assert tabla.count("hollow (to be verified or calculated)") == sum(1 for e in datos["timeline"]["events"] if not e["confirmed"])
    for e in datos["migration_plan"]["stages"]:                      # mismas fechas que el plan
        assert f"Your plan: {e['id']}" in tabla and e["target_date"][:10] in tabla
    assert [s["date"] for s in datos["timeline"]["stages"]] == [e["target_date"][:10] for e in datos["migration_plan"]["stages"]]
    assert "<th scope='col'>Marker</th>" in tabla
    assert "not a statement that any requirement is met" in h


def test_sin_normas_no_hay_linea_pero_el_reporte_sale(tmp_path):
    res = tmp_path / "r.json"
    res.write_text(json.dumps(_caso()), encoding="utf-8")
    r = eua.generar([_caso()], str(tmp_path / "o"), normas=None, historial=[])
    h = pathlib.Path(r["html"]).read_text(encoding="utf-8")
    assert "<svg" not in h and "Timeline of public dates" not in h


def test_resumen_del_cbom_por_tipo(tmp_path):
    _generar(tmp_path)
    h, datos = _html(tmp_path)
    cb = json.loads((tmp_path / "out" / "cbom.cdx.json").read_text(encoding="utf-8"))
    r = datos["cbom_by_type"]
    assert r["total"] == sum(x["count"] for x in r["rows"]) == len(cb["components"])
    tipos = {x["type"] for x in r["rows"]}
    assert {"Algorithm", "Protocol", "Certificate", "Library"} <= tipos
    assert all(x["post_quantum"] + x["not_post_quantum"] == x["count"] for x in r["rows"])
    assert "Inventory summary by asset type" in h and "<b>Total</b>" in h


def test_cuenta_los_postcuanticos():
    cb = {"components": [
        {"type": "cryptographic-asset", "name": "ML-KEM-768", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "kem"}}},
        {"type": "cryptographic-asset", "name": "RSA-2048", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke", "nistQuantumSecurityLevel": 0}}},
        {"type": "cryptographic-asset", "name": "ECDSA", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "nistQuantumSecurityLevel": 0}}},
        {"type": "cryptographic-asset", "name": "SLH-DSA", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "nistQuantumSecurityLevel": 1}}},
        {"type": "library", "name": "liboqs"}, {"type": "library", "name": "pycrypto"},
        {"type": "cryptographic-asset", "name": "TLS 1.3", "cryptoProperties": {"assetType": "protocol"}}]}
    r = L.resumen_cbom(cb)
    por = {x["type"]: x for x in r["rows"]}
    assert por["Algorithm"]["count"] == 4 and por["Algorithm"]["post_quantum"] == 2
    assert por["Library"]["count"] == 2 and por["Protocol"]["count"] == 1 and por["Protocol"]["post_quantum"] == 0
    assert r["total"] == 7 and r["post_quantum_total"] == 2
