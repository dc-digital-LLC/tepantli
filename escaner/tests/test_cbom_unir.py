"""`pqc-scan cbom --unir` (R9.6): unión sin duplicados, referencias válidas y validación con el esquema oficial."""
import copy
import json
import pathlib

import pytest

from tepantli.cli import main
from tepantli.reportes import cbom_unir as U
from test_reporte_eua import _caso, _generar

RAIZ = pathlib.Path(__file__).resolve().parents[2]
EJEMPLO = RAIZ / "ejemplos" / "repo-prueba"


def _alg(ref, nombre, prim="signature", param="2048", ocurre="a.py"):
    c = {"type": "cryptographic-asset", "bom-ref": ref, "name": nombre,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties":
                                 {"primitive": prim, "parameterSetIdentifier": param, "nistQuantumSecurityLevel": 0}},
            "properties": [{"name": "pqc-scan:nivel", "value": "rojo"}],
            "evidence": {"occurrences": [{"location": ocurre, "line": 3}]}}
    if param is None:
        del c["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"]
    return c


def _bom(comps, fecha="2026-12-11T10:00:00+00:00", **extra):
    d = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
         "metadata": {"timestamp": fecha, "tools": {"components": [{"type": "application", "name": "x", "version": "1"}]},
                      "component": {"type": "application", "bom-ref": "objetivo", "name": "yo"}},
         "components": comps}
    d.update(extra)
    return d


def _red():
    """Como el CBOM de red: protocolo -> algoritmos, certificado -> llave y algoritmo, un servicio."""
    return _bom([
        _alg("crypto/algorithm/rsa-2048", "RSA-2048", ocurre="ejemplo.mx:443"),
        _alg("crypto/algorithm/x25519", "X25519", "key-agree", None, "ejemplo.mx:443"),
        {"type": "cryptographic-asset", "bom-ref": "crypto/protocol/tls-1.2", "name": "TLS 1.2",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
             "type": "tls", "version": "1.2", "cryptoRefArray": ["crypto/algorithm/x25519"]}}},
        {"type": "cryptographic-asset", "bom-ref": "crypto/key/aaa", "name": "llave pública de ejemplo.mx",
         "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties":
                              {"type": "public-key", "algorithmRef": "crypto/algorithm/rsa-2048"}}},
        {"type": "cryptographic-asset", "bom-ref": "crypto/certificate/aaa", "name": "ejemplo.mx",
         "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
             "subjectName": "ejemplo.mx", "issuerName": "CA", "notValidAfter": "2027-01-01T00:00:00Z",
             "subjectPublicKeyRef": "crypto/key/aaa", "signatureAlgorithmRef": "crypto/algorithm/rsa-2048"}}},
    ], services=[{"bom-ref": "service/ejemplo-mx", "name": "ejemplo.mx:443", "endpoints": ["ejemplo.mx:443"]}])


def _codigo():
    return _bom([_alg("crypto/algorithm/rsa-2048", "RSA-2048", ocurre="src/pagos.py"),
                 {"type": "library", "bom-ref": "lib/pypi-pycrypto", "name": "pycrypto", "version": "2.6",
                  "purl": "pkg:pypi/pycrypto@2.6"}])


def test_une_activos_iguales_sin_duplicar_refs_y_conserva_origen():
    u = U.unir([("codigo.cdx.json", _codigo()), ("red.cdx.json", _red())])
    nombres = [c["name"] for c in u["components"]]
    assert nombres.count("RSA-2048") == 1 and len(nombres) == len(set(nombres))
    rsa = next(c for c in u["components"] if c["name"] == "RSA-2048")
    assert {p["value"] for p in rsa["properties"] if p["name"] == U.ORIGEN} == {"codigo.cdx.json", "red.cdx.json"}
    assert {o["location"] for o in rsa["evidence"]["occurrences"]} == {"src/pagos.py", "ejemplo.mx:443"}
    assert U.referencias_validas(u) == []
    refs = [c["bom-ref"] for c in u["components"]]
    assert len(refs) == len(set(refs))


def test_mismo_ref_con_activos_distintos_se_renombra_y_las_referencias_siguen():
    a = _bom([_alg("crypto/algorithm/x", "RSA-2048")])
    b = _bom([_alg("crypto/algorithm/x", "ECDSA-P256", param="256"),
              {"type": "cryptographic-asset", "bom-ref": "crypto/protocol/p", "name": "TLS 1.3",
               "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                   "type": "tls", "version": "1.3", "cryptoRefArray": ["crypto/algorithm/x"]}}}])
    u = U.unir([("a", a), ("b", b)])
    por_nombre = {c["name"]: c for c in u["components"]}
    assert por_nombre["RSA-2048"]["bom-ref"] == "crypto/algorithm/x"
    nuevo = por_nombre["ECDSA-P256"]["bom-ref"]
    assert nuevo != "crypto/algorithm/x"
    assert por_nombre["TLS 1.3"]["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"] == [
        {"type": "algorithm", "ref": nuevo}]
    assert U.referencias_validas(u) == []


def test_certificado_y_protocolo_apuntan_a_refs_que_existen():
    u = U.unir([("red", _red()), ("codigo", _codigo())])
    assert U.referencias_validas(u) == []
    assert u["services"] and u["services"][0]["name"] == "ejemplo.mx:443"


def test_idempotente_y_determinista():
    docs = [("a", _codigo()), ("b", _red())]
    u1, u2 = U.unir(copy.deepcopy(docs)), U.unir(copy.deepcopy(docs))
    assert u1 == u2
    otra = U.unir([("a", _codigo()), ("b", _red()), ("c", _codigo())])
    assert len(otra["components"]) == len(u1["components"])      # repetir un CBOM no suma activos


def test_metadata_de_empresa_sin_datos_personales():
    u = U.unir([("a.cdx.json", _codigo())], nombre="Mi empresa")
    m = u["metadata"]
    assert m["component"]["name"] == "Mi empresa" and u["specVersion"] == "1.7"
    texto = json.dumps(m)
    for malo in ("/home", "/Users", "@", "C:\\"):
        assert malo not in texto


def test_rechaza_lo_que_no_es_cyclonedx():
    with pytest.raises(ValueError):
        U.unir([("x", {"hola": 1})])


def test_comando_y_validacion_con_esquema(tmp_path, capsys):
    pytest.importorskip("jsonschema")
    pytest.importorskip("referencing")
    _, _, eua_cbom = _generar(tmp_path)
    (tmp_path / "eua.cdx.json").write_text(json.dumps(eua_cbom), encoding="utf-8")
    (tmp_path / "red.cdx.json").write_text(json.dumps(_red()), encoding="utf-8")
    (tmp_path / "cod.cdx.json").write_text(json.dumps(_codigo()), encoding="utf-8")
    salida = tmp_path / "empresa.cdx.json"
    assert main(["cbom", "--unir", str(tmp_path / "eua.cdx.json"), str(tmp_path / "red.cdx.json"),
                 str(tmp_path / "cod.cdx.json"), "--salida", str(salida)]) == 0
    assert "Validación contra el esquema CycloneDX 1.7: ok" in capsys.readouterr().out
    doc = json.loads(salida.read_text(encoding="utf-8"))
    assert U.validar(doc) == "ok" and U.referencias_validas(doc) == []
    assert main(["cbom", "--unir", str(tmp_path / "eua.cdx.json"), "--salida", str(tmp_path / "x.cdx.json")]) == 0
    assert main(["cbom"]) != 0                                    # falta --unir: error claro, no escribe nada


def test_el_cbom_unido_es_invalido_si_se_rompe_el_esquema():
    pytest.importorskip("jsonschema")
    pytest.importorskip("referencing")
    with pytest.raises(ValueError):
        U.validar({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "nada"}]})


def test_app_proyectos_escribe_el_cbom_de_la_empresa(tmp_path, monkeypatch):
    from test_app_multi import _escaneo, _h
    args = []
    for nombre, hs in {"Tienda": [_h("PQC-RSA-001", "rojo", "pagos.py")],
                       "Interno": [_h("PQC-RSA-001", "rojo", "viejo.py"), _h("PQC-MD5-001", "rojo", "h.py", "MD5")]}.items():
        h = tmp_path / nombre / ".pqc" / "historial"
        h.mkdir(parents=True)
        (h / "a.json").write_text(json.dumps(_escaneo(hs, nombre)), encoding="utf-8")
        args.append(f"{nombre}={tmp_path / nombre}")
    monkeypatch.chdir(tmp_path)
    assert main(["app", "--salida", str(tmp_path / "app"), "--proyectos", *args]) == 0
    doc = json.loads((tmp_path / "app" / "cbom-empresa.cdx.json").read_text(encoding="utf-8"))
    assert U.referencias_validas(doc) == []
    rsa = [c for c in doc["components"] if "RSA" in c["name"]]
    assert len(rsa) == 1                                         # RSA de los dos proyectos: un solo activo
    assert {p["value"] for p in rsa[0]["properties"] if p["name"] == U.ORIGEN} == {"tienda", "interno"}
    assert "cbom-empresa.cdx.json" in (tmp_path / "app" / "index.html").read_text(encoding="utf-8")
