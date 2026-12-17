"""R19.31: el CBOM 1.7 usa los campos nuevos (algorithmFamily, ellipticCurve, tlsGroups, relatedCryptographicAssets)
y ninguno de los obsoletos; el 1.6 no cambia. Los nombres salen de cryptography-defs (copia del esquema 1.7.2)."""
import json
import pathlib

import pytest

pytest.importorskip("jsonschema")
pytest.importorskip("referencing")

from tepantli.cbom_campos import a_1_6, a_1_7, curva_de, familia_de
from tepantli.cli import main
from tepantli.reportes import cbom_unir
from test_cbom_esquema import CLIENTEPRUEBA, DIR, validar
from test_reporte_eua import _caso

DEFS = json.loads((DIR / "cryptography-defs.schema.json").read_text(encoding="utf-8"))["definitions"]
FAMILIAS = set(DEFS["algorithmFamiliesEnum"]["enum"])
CURVAS = set(DEFS["ellipticCurvesEnum"]["enum"])
OBSOLETOS = {"curve", "cryptoRefArray", "signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef", "certificateExtension"}


def _claves(o, hallados=None):
    hallados = set() if hallados is None else hallados
    if isinstance(o, dict):
        for k, v in o.items():
            hallados.add(k)
            _claves(v, hallados)
    elif isinstance(o, list):
        for v in o:
            _claves(v, hallados)
    return hallados


def _revisar_17(doc):
    assert doc["specVersion"] == "1.7"
    assert not (_claves(doc.get("components")) & OBSOLETOS), _claves(doc.get("components")) & OBSOLETOS
    for c in doc["components"]:
        alg = (c.get("cryptoProperties") or {}).get("algorithmProperties") or {}
        if "algorithmFamily" in alg:
            assert alg["algorithmFamily"] in FAMILIAS
        if "ellipticCurve" in alg:
            assert alg["ellipticCurve"] in CURVAS
    validar(doc, "1.7")


def _sintetico():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [
        {"type": "cryptographic-asset", "bom-ref": "a/kem", "name": "X25519MLKEM768", "cryptoProperties": {
            "assetType": "algorithm", "algorithmProperties": {"primitive": "kem", "nistQuantumSecurityLevel": 3}}},
        {"type": "cryptographic-asset", "bom-ref": "a/ecdh", "name": "secp256r1", "cryptoProperties": {
            "assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree", "nistQuantumSecurityLevel": 0}}},
        {"type": "cryptographic-asset", "bom-ref": "a/rsa", "name": "RSA-2048", "cryptoProperties": {
            "assetType": "algorithm", "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"}}},
        {"type": "cryptographic-asset", "bom-ref": "a/mldsa", "name": "ML-DSA-65", "cryptoProperties": {
            "assetType": "algorithm", "algorithmProperties": {"primitive": "signature"}}},
        {"type": "cryptographic-asset", "bom-ref": "k/1", "name": "llave", "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "public-key", "algorithmRef": "a/rsa"}}},
        {"type": "cryptographic-asset", "bom-ref": "c/1", "name": "cert", "cryptoProperties": {
            "assetType": "certificate", "certificateProperties": {
                "subjectName": "CN=x", "subjectPublicKeyRef": "k/1", "signatureAlgorithmRef": "a/rsa"}}},
        {"type": "cryptographic-asset", "bom-ref": "p/tls", "name": "TLS 1.3", "cryptoProperties": {
            "assetType": "protocol", "protocolProperties": {
                "type": "tls", "version": "1.3", "cryptoRefArray": ["a/kem", "a/ecdh", "a/rsa"]}}}]}


def test_campos_nuevos_en_un_cbom_sintetico():
    doc = a_1_7(_sintetico())
    _revisar_17(doc)
    por = {c["bom-ref"]: c for c in doc["components"]}
    assert por["a/kem"]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "ML-KEM"
    assert por["a/mldsa"]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "ML-DSA"
    assert por["a/rsa"]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "RSASSA-PKCS1"
    ecdh = por["a/ecdh"]["cryptoProperties"]["algorithmProperties"]
    assert ecdh["algorithmFamily"] == "ECDH" and ecdh["ellipticCurve"] == "nist/P-256"
    proto = por["p/tls"]["cryptoProperties"]["protocolProperties"]
    assert proto["cipherSuites"][0]["tlsGroups"] == ["X25519MLKEM768", "secp256r1"]
    assert {"type": "algorithm", "ref": "a/rsa"} in proto["relatedCryptographicAssets"]
    cert = por["c/1"]["cryptoProperties"]["certificateProperties"]
    assert {"type": "publicKey", "ref": "k/1"} in cert["relatedCryptographicAssets"]
    assert {"type": "algorithm", "ref": "a/rsa"} in cert["relatedCryptographicAssets"]
    assert a_1_7(doc) == doc    # idempotente


def test_referencia_que_no_existe_no_se_enlaza():
    doc = _sintetico()
    doc["components"][5]["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"] = "sha256WithRSAEncryption"
    out = a_1_7(doc)
    cert = next(c for c in out["components"] if c["bom-ref"] == "c/1")
    assert {"name": "pqc-scan:algoritmo-de-firma", "value": "sha256WithRSAEncryption"} in cert["properties"]
    _revisar_17(out)


def test_vuelta_a_1_6_valida_y_con_campos_viejos():
    doc = a_1_6(a_1_7(_sintetico()))
    assert doc["specVersion"] == "1.6"
    assert "algorithmFamily" not in _claves(doc) and "relatedCryptographicAssets" not in _claves(doc)
    assert doc["components"][-1]["cryptoProperties"]["protocolProperties"]["cryptoRefArray"] == ["a/kem", "a/ecdh", "a/rsa"] \
        or set(doc["components"][-1]["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]) == {"a/kem", "a/ecdh", "a/rsa"}
    assert "cipherSuites" not in doc["components"][-1]["cryptoProperties"]["protocolProperties"]
    validar(doc, "1.6")


def test_nombres_de_familia_y_curva_existen_en_cryptography_defs():
    nombres = ["ML-KEM-768", "X25519MLKEM768", "ML-DSA-65", "SLH-DSA-SHA2-128s", "RSA-2048", "RSA-PSS", "RSA-OAEP",
               "ECDSA-P256", "ECDH", "x25519", "Ed25519", "AES-128-CBC", "3DES", "DES", "RC4", "MD5", "SHA-1", "SHA-256",
               "HMAC-SHA1", "ChaCha20", "DSA", "DHE", "secp384r1"]
    for n in nombres:
        for prim in ("signature", "pke", "key-agree", "kem", "unknown", None):
            f = familia_de(n, prim)
            assert f is None or f in FAMILIAS, (n, f)
        c = curva_de(n)
        assert c is None or c in CURVAS, (n, c)
    assert familia_de("RSA-2048", "unknown") is None      # sin primitiva clara no se adivina
    assert familia_de("RSA-2048", "signature") == "RSASSA-PKCS1"
    assert familia_de("ECDSA-P256", "signature") == "ECDSA" and curva_de("ECDSA-P256") == "nist/P-256"
    assert curva_de("X25519MLKEM768") is None


def _codigo(tmp_path, *extra):
    (tmp_path / "a.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"
                                   "import hashlib\nhashlib.md5(b'x')\n")
    cb = tmp_path / "c.cdx.json"
    main(["codigo", str(tmp_path), "--cbom", str(cb), *extra])
    return json.loads(cb.read_text())


def test_codigo_17_sin_campos_obsoletos_y_16_igual(tmp_path, capsys):
    d17 = _codigo(tmp_path)
    _revisar_17(d17)
    fams = {c["cryptoProperties"]["algorithmProperties"].get("algorithmFamily") for c in d17["components"]
            if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    assert "MD5" in fams
    d16 = _codigo(tmp_path, "--version-cbom", "1.6")
    assert d16["specVersion"] == "1.6"
    assert not (_claves(d16) & {"algorithmFamily", "ellipticCurve", "tlsGroups", "relatedCryptographicAssets"})
    validar(d16, "1.6")


def test_eua_17_y_16(tmp_path):
    datos = tmp_path / "r.json"
    datos.write_text(json.dumps(_caso()), encoding="utf-8")
    for v in ("1.6", "1.7"):
        assert main(["reporte-eua", str(datos), "--salida", str(tmp_path / v), "--historial", str(tmp_path / "no"),
                     "--version-cbom", v]) == 0
        doc = json.loads((tmp_path / v / "cbom.cdx.json").read_text(encoding="utf-8"))
        if v == "1.7":
            _revisar_17(doc)
        else:
            assert not (_claves(doc) & {"algorithmFamily", "relatedCryptographicAssets"})
            validar(doc, "1.6")


def test_clienteprueba_guardado_cumple_1_7():
    doc = json.loads(CLIENTEPRUEBA.read_text(encoding="utf-8"))
    _revisar_17(doc)
    assert any("algorithmFamily" in (c.get("cryptoProperties", {}).get("algorithmProperties") or {})
               for c in doc["components"])
    texto = json.dumps(doc)
    for pista in ("def ", "import ", "BEGIN PRIVATE", "BEGIN RSA", "snippet"):
        assert pista not in texto, pista


@pytest.mark.parametrize("version", ("1.6", "1.7"))
def test_unir_mezcla_entradas_16_y_17(tmp_path, version):
    a = tmp_path / "a.json"
    a.write_text(json.dumps(_sintetico()), encoding="utf-8")
    b = tmp_path / "b.json"
    b.write_text(json.dumps(a_1_7(_sintetico())), encoding="utf-8")
    doc, estado = cbom_unir.unir_archivos([str(a), str(b)], str(tmp_path / "u.json"), version=version)
    assert estado == "ok" and doc["specVersion"] == version
    assert cbom_unir.referencias_validas(doc) == []
    if version == "1.7":
        _revisar_17(doc)
    else:
        validar(doc, "1.6")


def test_red_17_pone_los_grupos_negociados_en_tlsgroups():
    from tepantli.modelo import Hallazgo, Resultado
    from tepantli.red import cbom_red
    from tepantli.red.inventario import Objetivo
    o = Objetivo("tls", "ejemplo.mx", 443)
    hs = [Hallazgo("PQC-TLS-KEX-001", "verde", "tls", "X25519MLKEM768", "es", "", evidencia={"version": "TLSv1.3", "grupo_tipo": "hibrido"}),
          Hallazgo("PQC-TLS-VER-000", "verde", "tls", "TLS 1.3", "es", "", evidencia={"version": "TLSv1.3"})]
    res = Resultado("red", "inventario", hs)
    d17 = cbom_red.cbom_red(res, [(o, hs)])
    _revisar_17(d17)
    proto = next(c for c in d17["components"] if (c.get("cryptoProperties") or {}).get("assetType") == "protocol")
    assert proto["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]["tlsGroups"] == ["X25519MLKEM768"]
    alg = next(c for c in d17["components"] if c["name"] == "X25519MLKEM768")
    assert alg["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "ML-KEM"
    d16 = cbom_red.cbom_red(res, [(o, hs)], "1.6")
    assert "tlsGroups" not in _claves(d16) and "cryptoRefArray" in _claves(d16)
    validar(d16, "1.6")


def test_referencia_suelta_de_protocolo_se_guarda_como_propiedad():
    from tepantli.cbom_campos import a_1_7
    doc = {"specVersion": "1.6", "components": [{"type": "cryptographic-asset", "name": "TLS", "bom-ref": "p",
           "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "cryptoRefArray": ["no-existe"]}}}]}
    out = a_1_7(doc)["components"][0]
    assert "cryptoRefArray" not in out["cryptoProperties"]["protocolProperties"]
    assert {"name": "pqc-scan:referencia-del-protocolo", "value": "no-existe"} in out["properties"]
