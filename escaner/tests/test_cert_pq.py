"""Certificados postcuánticos (R19.32): ML-DSA, SLH-DSA, llave ML-KEM, mezcla en la cadena y lectura por OID.

Los certificados son DER armados a mano en la prueba (relleno en llave y firma; no son válidos criptográficamente).
Fuentes de los OID: registro de OpenSSL (`crypto/objects/objects.txt`, sigAlgs 17-46 y nistKems 1-3) y
pyca/cryptography (`cryptography-x509/src/oid.rs`).
"""
import base64

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tepantli.cli import main
from tepantli.red import certificados
from test_red import hacer_cert, pem


def L(n):
    return bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + n.to_bytes(2, "big"))


def T(t, c):
    return bytes([t]) + L(len(c)) + c


def oid(s):
    p = [int(x) for x in s.split(".")]
    b = bytes([40 * p[0] + p[1]])
    for x in p[2:]:
        r = [x & 127]
        x >>= 7
        while x:
            r.append(128 | (x & 127))
            x >>= 7
        b += bytes(reversed(r))
    return T(6, b)


def nombre(cn):
    return T(0x30, T(0x31, T(0x30, oid("2.5.4.3") + T(0x0C, cn.encode()))))


def alg(o):
    return T(0x30, oid(o))


def der_cert(firma, llave, emisor="Raiz", sujeto="Hoja", largo=64):
    tbs = T(0x30, T(0xA0, T(2, b"\x02")) + T(2, b"\x01\x02") + alg(firma) + nombre(emisor)
            + T(0x30, T(0x17, b"260101000000Z") + T(0x17, b"360101000000Z")) + nombre(sujeto)
            + T(0x30, alg(llave) + T(3, b"\x00" + b"\x01" * largo)))
    return T(0x30, tbs + alg(firma) + T(3, b"\x00" + b"\x02" * 64))


def cert_clasico_der(cn, emisor=None):
    k = rsa.generate_private_key(65537, 2048)
    c = hacer_cert(k)
    return c.public_bytes(serialization.Encoding.DER)


ML_DSA = {"44": "2.16.840.1.101.3.4.3.17", "65": "2.16.840.1.101.3.4.3.18", "87": "2.16.840.1.101.3.4.3.19"}
SLH = {
    "SHA2-128s": 20, "SHA2-128f": 21, "SHA2-192s": 22, "SHA2-192f": 23, "SHA2-256s": 24, "SHA2-256f": 25,
    "SHAKE-128s": 26, "SHAKE-128f": 27, "SHAKE-192s": 28, "SHAKE-192f": 29, "SHAKE-256s": 30, "SHAKE-256f": 31,
}
KEM = {"512": "2.16.840.1.101.3.4.4.1", "768": "2.16.840.1.101.3.4.4.2", "1024": "2.16.840.1.101.3.4.4.3"}
ARCO = "2.16.840.1.101.3.4.3."


def hallazgos(der, pos="hoja"):
    return certificados.analizar_certificado(x509.load_der_x509_certificate(der), objetivo="t", posicion=pos)


@pytest.mark.parametrize("n,o", list(ML_DSA.items()))
def test_mldsa_firma_y_llave_verde(n, o):
    h = hallazgos(der_cert(o, o))
    assert [(x.regla, x.nivel, x.algoritmo) for x in h] == [("PQC-CERT-PQ-001", "verde", f"ML-DSA-{n}")]


@pytest.mark.parametrize("n,k", list(SLH.items()))
def test_slhdsa_todas_las_variantes_verde(n, k):
    o = ARCO + str(k)
    h = hallazgos(der_cert(o, o, largo=64))
    assert [(x.regla, x.nivel, x.algoritmo) for x in h] == [("PQC-CERT-PQ-001", "verde", f"SLH-DSA-{n}")]


@pytest.mark.parametrize("n,o", list(KEM.items()))
def test_llave_mlkem_verde_y_aviso_si_la_firma_es_clasica(n, o):
    # llave ML-KEM firmada por un emisor ML-DSA: todo verde
    h = hallazgos(der_cert(ML_DSA["65"], o))
    assert [(x.regla, x.nivel, x.algoritmo) for x in h] == [("PQC-CERT-PQ-002", "verde", f"ML-KEM-{n}")]
    # firmada con RSA (sha256WithRSAEncryption): la llave es PQC pero el emisor es clásico
    h = hallazgos(der_cert("1.2.840.113549.1.1.11", o))
    assert {x.regla for x in h} == {"PQC-CERT-PQ-002", "PQC-CERT-PQ-003"}
    assert [x.nivel for x in h if x.regla == "PQC-CERT-PQ-003"] == ["amarillo"]


def test_llave_mldsa_con_firma_clasica_avisa():
    h = hallazgos(der_cert("1.2.840.10045.4.3.2", ML_DSA["44"]))
    assert {x.regla: x.nivel for x in h} == {"PQC-CERT-PQ-001": "verde", "PQC-CERT-PQ-003": "amarillo"}


def test_llave_clasica_con_firma_pq_sigue_roja():
    h = hallazgos(der_cert(ML_DSA["65"], "1.2.840.113549.1.1.1"))
    assert [x.nivel for x in h if x.regla.startswith("PQC-CERT-RSA") or x.regla == "PQC-CERT-000"] in (["rojo"], ["amarillo"])
    assert not any(x.nivel == "verde" for x in h)


def test_prehash_se_reconoce_por_oid():
    assert certificados.OID_PQ[ARCO + "32"] == "HashML-DSA-44-SHA512" and len(certificados.OID_PQ) == 15 + 15
    assert [x.nivel for x in hallazgos(der_cert(ARCO + "34", ARCO + "34"))] == ["verde"]


def test_oid_desconocido_o_compuesto_es_por_confirmar_amarillo_nunca_verde():
    """Sin OID confirmado en fuente oficial, un certificado compuesto/híbrido no se marca verde."""
    h = hallazgos(der_cert("1.3.6.1.5.5.7.6.99", "1.3.6.1.5.5.7.6.99"))
    assert [(x.regla, x.nivel) for x in h] == [("PQC-CERT-000", "amarillo")]
    assert "1.3.6.1.5.5.7.6.99" in h[0].explicacion_es and "por confirmar" in h[0].explicacion_es


# ------------------------------------------------------------------ OID leído a mano
def test_oids_der_sin_libreria():
    assert certificados.oids_der(der_cert(ML_DSA["87"], KEM["768"])) == (KEM["768"], ML_DSA["87"])


def test_der_que_la_libreria_no_carga_se_lee_por_oid(tmp_path, monkeypatch):
    der = der_cert(ML_DSA["44"], ML_DSA["44"])

    def rota(*a, **k):
        raise ValueError("la librería no entiende este certificado")
    monkeypatch.setattr(x509, "load_der_x509_certificate", rota)
    monkeypatch.setattr(x509, "load_pem_x509_certificates", rota)
    f = tmp_path / "pq.der"
    f.write_bytes(der)
    h = certificados.analizar_archivo(str(f))
    assert [(x.regla, x.nivel, x.algoritmo) for x in h] == [("PQC-CERT-PQ-001", "verde", "ML-DSA-44")]
    assert h[0].evidencia["lectura"] == "OID leído a mano"
    pem_txt = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    g = tmp_path / "pq.pem"
    g.write_bytes(pem_txt)
    assert [x.nivel for x in certificados.analizar_archivo(str(g))] == ["verde"]
    h = certificados.analizar_cadena_der([der_cert("1.3.6.1.5.5.7.6.99", "1.3.6.1.5.5.7.6.99")], "t")
    assert [(x.regla, x.nivel) for x in h] == [("PQC-CERT-000", "amarillo")]


@pytest.mark.parametrize("basura", [b"", b"\x30", b"\x30\x03\x01\x01\x01", b"hola mundo", b"\x30\x84\xff\xff\xff\xff"])
def test_basura_no_revienta_con_error_feo(basura):
    with pytest.raises(ValueError):
        certificados.oids_der(basura)


# ------------------------------------------------------------------ cadena de red: nivel por eslabón y mezcla
def test_cadena_pq_completa_sin_aviso():
    cad = [der_cert(ML_DSA["65"], ML_DSA["65"], "Int", "Hoja"), der_cert(ML_DSA["87"], ML_DSA["87"], "Raiz", "Int"),
           der_cert(ML_DSA["87"], ML_DSA["87"], "Raiz", "Raiz")]
    h = certificados.analizar_cadena_der(cad, "srv:443")
    assert [x.nivel for x in h] == ["verde"] * 3 and not any(x.regla.startswith("PQC-CERT-CADENA") for x in h)
    assert [x.evidencia["posicion"] for x in h] == ["hoja", "intermedio", "raiz"] and [x.evidencia["eslabon"] for x in h] == [0, 1, 2]


def test_hoja_pq_con_raiz_clasica_avisa():
    clasica = x509.load_der_x509_certificate(cert_clasico_der("Raiz")).subject  # solo para tener un nombre
    raiz = cert_clasico_der("Raiz")
    h = certificados.analizar_cadena_der([der_cert(ML_DSA["65"], ML_DSA["65"], "Raiz", "Hoja"), raiz], "srv:443")
    av = [x for x in h if x.regla == "PQC-CERT-CADENA-001"]
    assert len(av) == 1 and av[0].nivel == "amarillo" and clasica is not None
    assert [e["nivel"] for e in av[0].evidencia["eslabones"]] == ["verde", "amarillo"]  # O-074: la raíz clásica firma
    assert [e["posicion"] for e in av[0].evidencia["eslabones"]] == ["hoja", "raiz"]


def test_hoja_clasica_con_raiz_pq_avisa_al_reves():
    raiz = der_cert(ML_DSA["87"], ML_DSA["87"], "Raiz", "Raiz")
    h = certificados.analizar_cadena_der([cert_clasico_der("Hoja"), raiz], "srv:443")
    av = [x for x in h if x.regla == "PQC-CERT-CADENA-002"]
    assert len(av) == 1 and av[0].nivel == "amarillo"
    assert [x.nivel for x in h if x.evidencia.get("posicion") == "hoja"] == ["amarillo"]  # O-074: firma


def test_cadena_clasica_o_de_un_solo_eslabon_no_avisa():
    assert not [x for x in certificados.analizar_cadena_der([cert_clasico_der("a"), cert_clasico_der("b")], "t")
                if x.regla.startswith("PQC-CERT-CADENA")]
    assert not [x for x in certificados.analizar_cadena_der([der_cert(ML_DSA["44"], ML_DSA["44"])], "t")
                if x.regla.startswith("PQC-CERT-CADENA")]


def test_archivo_pem_con_cadena_mezclada_avisa(tmp_path):
    k = rsa.generate_private_key(65537, 2048)
    f = tmp_path / "cadena.pem"
    f.write_bytes(b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der_cert(ML_DSA["65"], ML_DSA["65"])) +
                  b"-----END CERTIFICATE-----\n" + pem(hacer_cert(k)))
    h = certificados.analizar_archivo(str(f))
    assert any(x.regla == "PQC-CERT-CADENA-001" for x in h)


def test_cli_certificado_archivo_pq(tmp_path, capsys):
    f = tmp_path / "pq.der"
    f.write_bytes(der_cert(ML_DSA["65"], ML_DSA["65"]))
    rc = main(["red", "--archivo-cert", str(f)])
    out = capsys.readouterr().out
    assert rc == 0 and "ML-DSA-65" in out
