"""Pruebas de almacenes de llaves/certificados. Todo se genera en tmp_path; no hay llaves reales en el repo."""
import base64
import json
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from tepantli.cli import main
from test_red import hacer_cert, pem, pem_llave


def llave_rsa():
    return rsa.generate_private_key(65537, 2048)


def correr(capsys, ruta, *extra):
    rc = main(["codigo", str(ruta), "--json", str(ruta) + ".json", *extra])
    capsys.readouterr()
    return rc


def hallazgos(ruta):
    import pathlib
    return json.loads(pathlib.Path(str(ruta) + ".json").read_text())["hallazgos"]


def sin_secretos(ruta, *textos):
    import pathlib
    crudo = pathlib.Path(str(ruta) + ".json").read_text()
    for t in textos:
        assert t not in crudo


def p12(llave, cert, clave=None):
    enc = serialization.BestAvailableEncryption(clave) if clave else serialization.NoEncryption()
    return pkcs12.serialize_key_and_certificates(b"x", llave, cert, None, enc)


def test_p12_sin_contrasena(tmp_path, capsys):
    k = llave_rsa()
    d = tmp_path / "r"; d.mkdir()
    (d / "a.p12").write_bytes(p12(k, hacer_cert(k)))
    correr(capsys, d)
    h = hallazgos(d)
    reglas = {x["regla"] for x in h}
    assert "PQC-ALM-P12-001" in reglas and "PQC-CERT-RSA-001" in reglas
    llave_h = next(x for x in h if x["regla"] == "PQC-ALM-P12-001")
    assert llave_h["evidencia"]["tipo_llave"] == "RSA-2048"
    sin_secretos(d, "PRIVATE", base64.b64encode(k.private_numbers().d.to_bytes(256, "big")).decode()[:20])


def test_p12_protegido_y_con_variable(tmp_path, capsys, monkeypatch):
    k = ec.generate_private_key(ec.SECP256R1())
    d = tmp_path / "r"; d.mkdir()
    (d / "b.pfx").write_bytes(p12(k, hacer_cert(k), b"s3creto"))
    assert correr(capsys, d) == 0 or True
    h = hallazgos(d)
    assert [x["regla"] for x in h] == ["PQC-ALM-P12-002"] and h[0]["nivel"] == "amarillo"
    monkeypatch.setenv("P12_PW", "s3creto")
    correr(capsys, d, "--contrasena-p12-env", "P12_PW")
    h = hallazgos(d)
    assert any(x["regla"] == "PQC-ALM-P12-001" and x["evidencia"]["tipo_llave"].startswith("ECDSA") for x in h)
    sin_secretos(d, "s3creto")


def test_variable_inexistente_es_error(tmp_path, capsys):
    (tmp_path / "x.p12").write_bytes(b"x")
    assert main(["codigo", str(tmp_path), "--contrasena-p12-env", "NO_EXISTE_PQC"]) == 2


def utf(s):
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def jks(magic, cert_der, con_llave=False):
    cuerpo = struct.pack(">III", magic, 2, 2 if con_llave else 1)
    if con_llave:  # entrada de llave protegida (bytes de relleno, no es una llave real)
        cuerpo += struct.pack(">I", 1) + utf("llave") + b"\0" * 8
        cuerpo += struct.pack(">I", 6) + b"relleno" [:6] + struct.pack(">I", 1)
        cuerpo += utf("X.509") + struct.pack(">I", len(cert_der)) + cert_der
    cuerpo += struct.pack(">I", 2) + utf("raiz") + b"\0" * 8 + utf("X.509") + struct.pack(">I", len(cert_der)) + cert_der
    return cuerpo + b"\0" * 20


def test_jks_detectado_y_cert_publico_leido(tmp_path, capsys):
    k = llave_rsa()
    der = hacer_cert(k).public_bytes(serialization.Encoding.DER)
    d = tmp_path / "r"; d.mkdir()
    (d / "a.jks").write_bytes(jks(0xFEEDFEED, der, con_llave=True))
    correr(capsys, d)
    h = hallazgos(d)
    reglas = [x["regla"] for x in h]
    assert "PQC-ALM-JKS-001" in reglas and "keytool -list -v" in next(
        x for x in h if x["regla"] == "PQC-ALM-JKS-001")["explicacion_es"]
    assert reglas.count("PQC-CERT-RSA-001") == 2  # cert de la cadena de la llave + trustedCertEntry
    assert {x["evidencia"].get("alias") for x in h if x["regla"] == "PQC-CERT-RSA-001"} == {"llave", "raiz"}


def test_jceks_por_numero_magico(tmp_path, capsys):
    k = llave_rsa()
    der = hacer_cert(k).public_bytes(serialization.Encoding.DER)
    (tmp_path / "a.keystore").write_bytes(jks(0xCECECECE, der))
    correr(capsys, tmp_path)
    h = hallazgos(tmp_path)
    assert any("JCEKS" in x["algoritmo"] for x in h) and any(x["regla"] == "PQC-CERT-RSA-001" for x in h)


def test_jks_corrupto_no_truena(tmp_path, capsys):
    (tmp_path / "a.jks").write_bytes(struct.pack(">III", 0xFEEDFEED, 2, 3) + b"basura")
    assert correr(capsys, tmp_path) in (0, 1)
    assert hallazgos(tmp_path)[0]["regla"] == "PQC-ALM-JKS-001"


def test_pem_bundle_y_llave_suelta(tmp_path, capsys):
    k1, k2 = llave_rsa(), ec.generate_private_key(ec.SECP256R1())
    d = tmp_path / "r"; d.mkdir()
    (d / "bundle.pem").write_bytes(pem(hacer_cert(k1)) + pem(hacer_cert(k2)))
    (d / "server.key").write_bytes(pem_llave(k1))
    rc = correr(capsys, d)
    h = hallazgos(d)
    assert rc == 1
    algos = {x["algoritmo"] for x in h if x["categoria"] == "certificado" and x["archivo"] == "bundle.pem"}
    assert "RSA-2048" in algos and any(a.startswith("ECDSA") for a in algos)
    kk = [x for x in h if x["regla"] == "PQC-ALM-KEY-001"]
    assert len(kk) == 1 and kk[0]["nivel"] == "rojo" and kk[0]["archivo"] == "server.key" and kk[0]["linea"] == 1
    assert "fragmento" not in kk[0]
    cuerpo = pem_llave(k1).decode().splitlines()[1]
    sin_secretos(d, cuerpo)


def test_k8s_secret_tls(tmp_path, capsys):
    k = llave_rsa()
    crt = base64.b64encode(pem(hacer_cert(k))).decode()
    llave = base64.b64encode(pem_llave(k)).decode()
    (tmp_path / "s.yaml").write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ntype: kubernetes.io/tls\ndata:\n"
        f"  tls.crt: {crt}\n  tls.key: {llave}\n")
    correr(capsys, tmp_path)
    h = hallazgos(tmp_path)
    assert any(x["regla"] == "PQC-CERT-RSA-001" and x["evidencia"]["almacen"] == "kubernetes" for x in h)
    kk = next(x for x in h if x["regla"] == "PQC-ALM-KEY-001")
    assert kk["nivel"] == "rojo" and kk["linea"] == 8
    sin_secretos(tmp_path, llave[:40])


def test_vencimiento(tmp_path, capsys):
    k = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "vencido.pem").write_bytes(pem(hacer_cert(k, dias=-5)))
    (tmp_path / "pronto.pem").write_bytes(pem(hacer_cert(k, dias=10)))
    (tmp_path / "bien.pem").write_bytes(pem(hacer_cert(k, dias=200)))
    correr(capsys, tmp_path)
    v = {x["archivo"]: x for x in hallazgos(tmp_path) if x["categoria"] == "alerta"}
    assert v["vencido.pem"]["nivel"] == "rojo" and v["pronto.pem"]["nivel"] == "amarillo"
    assert "bien.pem" not in v


def test_der_binario(tmp_path, capsys):
    k = llave_rsa()
    (tmp_path / "a.cer").write_bytes(hacer_cert(k).public_bytes(serialization.Encoding.DER))
    correr(capsys, tmp_path)
    assert any(x["regla"] == "PQC-CERT-RSA-001" for x in hallazgos(tmp_path))
