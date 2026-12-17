"""Pruebas del reporte en inglés para EUA (tareas 4.2, 4.3 y 4.4)."""
import json
import pathlib
import re

import pytest

from tepantli.cli import main
from tepantli.reportes import eua

RAIZ = pathlib.Path(__file__).resolve().parents[2]
CLIENTEPRUEBA = RAIZ / "pruebas" / "clienteprueba"
UUID = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
PRIMITIVAS = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
              "key-agree", "kem", "ae", "combiner", "other", "unknown"}


def _h(regla, nivel, archivo=None, linea=1, categoria="codigo", algoritmo="RSA", objetivo=None, **ev):
    h = {"regla": regla, "nivel": nivel, "categoria": categoria, "algoritmo": algoritmo,
         "explicacion_es": "x", "arreglo_es": "y", "fragmento": "SECRETO_DE_CODIGO = rsa.generate()"}
    if archivo:
        h.update(archivo=archivo, linea=linea)
    if objetivo:
        h["objetivo"] = objetivo
    if ev:
        h["evidencia"] = ev
    return h


def _res(*hs, fecha="2026-12-11T10:00:00+00:00", objetivo="repo"):
    return {"herramienta": "pqc-scan", "version": "0.1.0", "tipo": "codigo", "fecha": fecha,
            "objetivo": objetivo, "hallazgos": list(hs)}


def _caso():
    return _res(
        _h("PQC-RSA-001", "rojo", "src/pagos.py", 3, primitiva="pke"),
        _h("PQC-RSA-001", "rojo", "src/cfdi/csd.ts", 7, primitiva="signature"),
        _h("PQC-MD5-001", "rojo", "src/h.ts", 9, algoritmo="MD5", primitiva="hash"),
        _h("PQC-PEM-004", "amarillo", "test/k.pem", 1, algoritmo="PEM (algoritmo no visible)"),
        _h("PQC-TLS-012", "amarillo", categoria="tls", algoritmo="TLS 1.2", objetivo="ejemplo.mx:443",
           primitiva="protocol"),
        _h("PQC-CERT-002", "amarillo", categoria="certificado", algoritmo="RSA-2048", objetivo="ejemplo.mx:443"),
        _h("PQC-DEP-001", "rojo", "requirements.txt", 2, categoria="dependencia", algoritmo="pycrypto",
           ecosistema="pypi", paquete="pycrypto", version="2.6"),
    )


def _generar(tmp_path, resultados=None, **kw):
    datos = tmp_path / "r.json"
    datos.write_text(json.dumps(resultados or _caso()), encoding="utf-8")
    args = ["reporte-eua", str(datos), "--salida", str(tmp_path / "out"), "--historial", str(tmp_path / "nohay")]
    for k, v in kw.items():
        f = tmp_path / f"{k}.json"
        f.write_text(json.dumps(v), encoding="utf-8")
        args += [f"--{k}", str(f)]
    assert main(args) == 0
    out = tmp_path / "out"
    return (out / "report.html").read_text(encoding="utf-8"), \
        json.loads((out / "report-data.json").read_text(encoding="utf-8")), \
        json.loads((out / "cbom.cdx.json").read_text(encoding="utf-8"))


def _sin_aviso(texto):
    return texto.replace(eua.DISCLAIMER, "")


def test_genera_los_tres_formatos(tmp_path):
    html, datos, cbom = _generar(tmp_path)
    assert html.startswith("<!doctype html>") and eua.TITULO in html
    assert datos["title"] == eua.TITULO and datos["cbom_summary"]["components"] == len(cbom["components"])
    assert (tmp_path / "out" / "plan-effective.json").is_file()
    for sec in ("Executive summary", "Cryptographic inventory", "Risk assessment", "Migration plan",
                "Mapping to public U.S. requirements", "Expert review and signature"):
        assert sec in html


def test_palabras_prohibidas(tmp_path):
    normas = {"normas": [{"id": "X-1", "titulo": "Guaranteed compliance", "requisito":
                          "Systems must be certified and compliant", "fuente": "ejemplo"}]}
    plan = {"organization": "Certified Inc", "scope_note": "We guarantee compliance"}
    html, datos, _ = _generar(tmp_path, normas=normas, plan=plan)
    texto = _sin_aviso(html) + _sin_aviso(json.dumps(datos, ensure_ascii=False))
    encontrado = eua.PROHIBIDAS.findall(texto)
    assert not encontrado, encontrado
    assert "inventory and migration plan" in html.lower()


def test_aviso_presente(tmp_path):
    html, datos, _ = _generar(tmp_path)
    assert eua.DISCLAIMER == ("This is an inventory and migration plan. It is not a certification or a guarantee "
                              "of regulatory compliance until reviewed and signed by a qualified security expert.")
    assert html.count(eua.DISCLAIMER) >= 2          # arriba y al pie de cada impresión
    assert datos["disclaimer"] == eua.DISCLAIMER


def test_firma_en_blanco(tmp_path):
    # Aunque el plan intente llenar la firma, sale en blanco.
    html, datos, _ = _generar(tmp_path, plan={"expert_review": {"name": "Alguien", "signature": "x"}})
    assert datos["expert_review"] == {"name": "", "title": "", "date": "", "signature": ""}
    for campo in ("name", "title", "date", "signature"):
        assert re.search(rf'<i data-field="{campo}"></i>', html)
    assert "Alguien" not in html.split("Expert review and signature")[1].split("Appendix")[0]


def test_cbom_valido(tmp_path):
    _, _, cbom = _generar(tmp_path)
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.7" and cbom["version"] == 1
    assert UUID.match(cbom["serialNumber"])
    refs = [c["bom-ref"] for c in cbom["components"]]
    assert len(refs) == len(set(refs))
    tipos = set()
    for c in cbom["components"]:
        assert c["type"] in ("cryptographic-asset", "library") and c["name"]
        if c["type"] == "cryptographic-asset":
            cp = c["cryptoProperties"]
            assert cp["assetType"] in ASSET_TYPES
            tipos.add(cp["assetType"])
            if cp["assetType"] == "algorithm":
                assert cp["algorithmProperties"]["primitive"] in PRIMITIVAS
        for oc in c["evidence"]["occurrences"]:
            assert isinstance(oc["location"], str) and oc["location"]
        assert all(set(p) == {"name", "value"} for p in c["properties"])
    assert {"algorithm", "certificate", "protocol", "related-crypto-material"} <= tipos
    assert any(c["type"] == "library" and c.get("version") == "2.6" for c in cbom["components"])
    assert "SECRETO_DE_CODIGO" not in json.dumps(cbom)


def test_nunca_incluye_codigo(tmp_path):
    html, datos, cbom = _generar(tmp_path)
    for t in (html, json.dumps(datos), json.dumps(cbom)):
        assert "SECRETO_DE_CODIGO" not in t and "fragmento" not in t


def test_html_sin_recursos_externos_y_escapado(tmp_path):
    malo = "src/<script>alert(1)</script>.py"
    res = _res(_h("PQC-RSA-001", "rojo", malo, 1), _h("PQC-ECC-001", "rojo", "a.py", 2, algoritmo='"><img src=x>'))
    html, _, _ = _generar(tmp_path, resultados=res,
                          plan={"organization": "<u>Org</u>", "stages": [{"id": "S1", "name": "<iframe>"}]})
    assert "<script" not in html and "<iframe" not in html and "<img" not in html and "<u>Org" not in html
    assert "&lt;script&gt;" in html
    assert not re.search(r"""(src|href)\s*=\s*["']?\s*(https?:)?//""", html, re.I)
    assert not re.search(r"url\(\s*['\"]?(https?:)?//", html, re.I)
    assert "@import" not in html and "fetch(" not in html and "<link" not in html


def test_fechas_y_roles_editables(tmp_path):
    plan = {"stages": [{"id": "S1", "target_date": "2027-02-28", "owner_role": "Platform team"},
                       {"id": "S9", "name": "Extra stage", "target_date": "2029-01-01", "owner_role": "QA lead",
                        "depends_on": ["S1"]}],
            "quantum_threat_year": 2040}
    html, datos, _ = _generar(tmp_path, plan=plan)
    etapas = {e["id"]: e for e in datos["migration_plan"]["stages"]}
    assert etapas["S1"]["target_date"] == "2027-02-28" and etapas["S1"]["owner_role"] == "Platform team"
    assert etapas["S9"]["target_date"] == "2029-01-01"
    assert "2027-02-28" in html and "Platform team" in html
    assert datos["risk_method"]["z_years"] == 14
    efectivo = json.loads((tmp_path / "out" / "plan-effective.json").read_text(encoding="utf-8"))
    assert {s["id"]: s for s in efectivo["stages"]}["S1"]["target_date"] == "2027-02-28"


def test_fecha_invalida_falla(tmp_path):
    datos = tmp_path / "r.json"
    datos.write_text(json.dumps(_caso()))
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"stages": [{"id": "S1", "target_date": "pronto"}]}))
    assert main(["reporte-eua", str(datos), "--plan", str(plan), "--salida", str(tmp_path / "o")]) == 2


def test_riesgo_mosca_y_overrides(tmp_path):
    _, datos, _ = _generar(tmp_path, plan={"overrides": {"src/pagos.py": {"sensitivity": 1, "criticality": 1,
                                                                          "stage": "S2"}}})
    por = {(f.get("archivo") or f.get("objetivo"), f["regla"]): f["risk"] for f in eua.expandir(datos)}
    pagos = por[("src/pagos.py", "PQC-RSA-001")]
    assert pagos["stage"] == "S2" and pagos["score"] == 1 * 1 * pagos["mosca_factor"]
    tls = por[("ejemplo.mx:443", "PQC-TLS-012")]
    assert tls["public_facing"] and tls["criticality"] == 3 and tls["stage"] == "S1"
    assert por[("test/k.pem", "PQC-PEM-004")]["criticality"] == 1     # ruta de pruebas
    md5 = por[("src/h.ts", "PQC-MD5-001")]
    assert md5["secrecy_years"] == 0 and md5["mosca_factor"] == 1


def test_excepciones_van_a_proveedor(tmp_path):
    _, datos, _ = _generar(tmp_path, excepciones={"csd.ts": "Depends on the tax authority (SAT)"})
    f = next(x for x in eua.expandir(datos) if x.get("archivo") == "src/cfdi/csd.ts")
    assert f["risk"]["stage"] == "S3" and f["risk"]["difficulty"] == "hard"
    s3 = next(e for e in datos["migration_plan"]["stages"] if e["id"] == "S3")
    assert "Depends on the tax authority (SAT)" in s3["vendor_dependencies"]


def test_avance_contra_primer_escaneo(tmp_path):
    hist = tmp_path / "hist"
    hist.mkdir()
    viejo = _res(_h("PQC-RSA-001", "rojo", "a.py", 1), _h("PQC-RSA-001", "rojo", "b.py", 1),
                 _h("PQC-MD5-001", "rojo", "c.py", 1), _h("PQC-SHA1-001", "rojo", "d.py", 1),
                 fecha="2026-10-01T00:00:00+00:00")
    (hist / "1.json").write_text(json.dumps(viejo))
    hoy = _res(_h("PQC-RSA-001", "rojo", "a.py", 5))      # misma regla y archivo, otra línea: sigue abierto
    datos_p = tmp_path / "hoy.json"
    datos_p.write_text(json.dumps(hoy))
    assert main(["reporte-eua", str(datos_p), "--historial", str(hist), "--salida", str(tmp_path / "o")]) == 0
    d = json.loads((tmp_path / "o" / "report-data.json").read_text())
    p = d["executive_summary"]["progress"]
    assert p["baseline_open"] == 4 and p["resolved"] == 3 and p["percent_resolved"] == 75.0
    assert p["baseline_date"].startswith("2026-10-01")


def test_normas_desde_archivo_y_por_verificar(tmp_path):
    normas = {"requisitos": [
        {"id": "FIPS 203", "titulo": "ML-KEM", "fuente": "https://csrc.nist.gov/pubs/fips/203/final",
         "verificado": True, "fechas": ["2024-08-13"]},
        {"id": "CNSA 2.0", "titulo": "CNSA", "estado": "pendiente"}]}
    html, datos, _ = _generar(tmp_path, normas=normas)
    items = {r["id"]: r for r in datos["requirements"]["items"]}
    assert items["FIPS 203"]["verification"].startswith("verified")
    assert items["CNSA 2.0"]["verification"] == eua.POR_VERIFICAR
    assert "Latest stage target date" in items["CNSA 2.0"]["evidence_in_report"]
    assert "ML-KEM" in items["FIPS 203"]["evidence_in_report"]
    assert "<a " not in html          # las fuentes se muestran como texto, no como enlace


def test_sin_normas_lista_minima_por_verificar():
    reqs, origen = eua.requisitos(None, eua.cargar_plan(None, __import__("datetime").date(2026, 12, 11)))
    assert origen == "built-in minimal list"
    ids = " ".join(r["id"] for r in reqs)
    for x in ("FIPS 203", "FIPS 204", "FIPS 205", "NSM-10", "M-23-02", "CNSA 2.0", "NIST IR 8547"):
        assert x in ids
    assert all(r["verification"] == eua.POR_VERIFICAR for r in reqs)


@pytest.mark.skipif(not (CLIENTEPRUEBA / "eua" / "report.html").exists(), reason="sin reporte de ClientePrueba")
def test_reporte_de_clienteprueba_sin_codigo_y_listo_para_firma():
    html = (CLIENTEPRUEBA / "eua" / "report.html").read_text(encoding="utf-8")
    datos = json.loads((CLIENTEPRUEBA / "eua" / "report-data.json").read_text(encoding="utf-8"))
    assert eua.DISCLAIMER in html and not eua.PROHIBIDAS.findall(_sin_aviso(html))
    assert datos["expert_review"] == {"name": "", "title": "", "date": "", "signature": ""}
    assert all("fragmento" not in f for f in eua.expandir(datos))
    assert datos["organization"] == "ClientePrueba"


def test_verificado_segun_por_confirmar():
    from tepantli.reportes.eua import _verificado
    assert _verificado({"estado": "final", "por_confirmar": []}) is True
    assert _verificado({"estado": "final", "por_confirmar": ["falta algo"]}) is False
    assert _verificado({"estado": "por_confirmar", "por_confirmar": []}) is False
