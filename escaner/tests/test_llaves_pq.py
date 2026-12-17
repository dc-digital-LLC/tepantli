"""R38 (#15): llaves postcuánticas (ML-DSA, SLH-DSA, ML-KEM) en PEM/DER reconocidas por su OID.

Todas las estructuras ASN.1 se arman aquí a mano con relleno (no son llaves válidas criptográficamente) y con
los tamaños de cada conjunto de parámetros. Tabla de OIDs portada de cbomkit-theia (Apache-2.0), ver oids_pq.py.
"""
import base64
import json
import pathlib

import pytest

from tepantli.cli import main
from tepantli.codigo import oids_pq
from tepantli.red import certificados


def T(t, c):
    n = len(c)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([t]) + ln + c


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


def spki(o, n):
    return T(0x30, T(0x30, oid(o)) + T(3, b"\x00" + b"\x11" * n))


def pkcs8(a, forma="octetos"):
    if forma == "semilla":
        priv = T(0x80, b"\x22" * a.semilla)
    elif forma == "ambas":
        priv = T(0x30, T(4, b"\x22" * a.semilla) + T(4, b"\x33" * a.llave_privada))
    elif forma == "crudo":
        priv = b"\x33" * a.llave_privada
    else:
        priv = T(4, b"\x33" * a.llave_privada)
    return T(0x30, T(2, b"\x00") + T(0x30, oid(a.oid)) + T(4, priv))


def pem_de(tipo, der):
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {tipo}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\n-----END {tipo}-----\n"


def correr(tmp_path, capsys):
    main(["codigo", str(tmp_path), "--json", str(tmp_path) + ".json"])
    capsys.readouterr()
    return json.loads(pathlib.Path(str(tmp_path) + ".json").read_text())["hallazgos"]


def test_tabla_completa():
    assert len(oids_pq.TABLA) == 3 + 3 + 12
    assert oids_pq.TABLA["2.16.840.1.101.3.4.3.18"].nombre == "ML-DSA-65"
    assert oids_pq.TABLA["2.16.840.1.101.3.4.4.2"].nombre == "ML-KEM-768"
    assert oids_pq.TABLA["2.16.840.1.101.3.4.3.31"].nombre == "SLH-DSA-SHAKE-256f"
    # la tabla de certificados sale de la misma fuente
    assert certificados.OID_PQ["2.16.840.1.101.3.4.3.17"] == "ML-DSA-44"
    assert certificados.OID_KEM["2.16.840.1.101.3.4.4.3"] == "ML-KEM-1024"


@pytest.mark.parametrize("a", list(oids_pq.TABLA.values()), ids=lambda a: a.nombre)
def test_publica_der(a):
    assert oids_pq.describir_llave_publica(spki(a.oid, a.llave_publica)) == a
    assert oids_pq.describir_llave_publica(spki(a.oid, a.llave_publica + 1)) is None   # tamaño equivocado


@pytest.mark.parametrize("a", list(oids_pq.TABLA.values()), ids=lambda a: a.nombre)
def test_privada_der(a):
    formas = ["crudo"] if a.semilla == 0 else ["octetos", "semilla", "ambas"]
    for f in formas:
        assert oids_pq.describir_llave_privada(pkcs8(a, f)) == a, f


def test_rechaza_basura_y_otros_oid():
    assert oids_pq.describir_llave_publica(b"") is None
    assert oids_pq.describir_llave_publica(b"\x30\x03\x01\x01\x00") is None
    assert oids_pq.describir_llave_publica(spki("1.2.840.113549.1.1.1", 1312)) is None
    a = oids_pq.TABLA["2.16.840.1.101.3.4.3.17"]
    con_params = T(0x30, T(0x30, oid(a.oid) + T(5, b"")) + T(3, b"\x00" + b"\x11" * a.llave_publica))
    assert oids_pq.describir_llave_publica(con_params) is None       # los parámetros deben faltar
    assert oids_pq.describir_llave_privada(pkcs8(a)[:-3]) is None


def test_pem_publica_y_privada(tmp_path, capsys):
    dsa = oids_pq.TABLA["2.16.840.1.101.3.4.3.18"]
    kem = oids_pq.TABLA["2.16.840.1.101.3.4.4.2"]
    slh = oids_pq.TABLA["2.16.840.1.101.3.4.3.26"]
    (tmp_path / "firma.pub").write_text(pem_de("PUBLIC KEY", spki(dsa.oid, dsa.llave_publica)))
    (tmp_path / "kem.pem").write_text(pem_de("PUBLIC KEY", spki(kem.oid, kem.llave_publica)))
    sec = pkcs8(slh, "crudo")
    (tmp_path / "slh.key").write_text(pem_de("PRIVATE KEY", sec))
    h = correr(tmp_path, capsys)
    verdes = {x["archivo"]: x for x in h if x["regla"] == "PQC-CERT-PQ-004"}
    assert verdes["firma.pub"]["algoritmo"] == "ML-DSA-65" and verdes["firma.pub"]["nivel"] == "verde"
    assert verdes["kem.pem"]["algoritmo"] == "ML-KEM-768"
    priv = [x for x in h if x["regla"] == "PQC-ALM-KEY-001"]
    assert len(priv) == 1 and priv[0]["nivel"] == "rojo" and priv[0]["evidencia"]["tipo_llave"] == "SLH-DSA-SHAKE-128s"
    assert base64.b64encode(sec)[:60].decode() not in pathlib.Path(str(tmp_path) + ".json").read_text()


def test_der_binario(tmp_path, capsys):
    dsa = oids_pq.TABLA["2.16.840.1.101.3.4.3.19"]
    (tmp_path / "ca.der").write_bytes(spki(dsa.oid, dsa.llave_publica))
    h = correr(tmp_path, capsys)
    x = next(x for x in h if x["regla"] == "PQC-CERT-PQ-004")
    assert x["algoritmo"] == "ML-DSA-87" and x["evidencia"]["formato"] == "der"


def test_pem_rsa_no_se_confunde(tmp_path, capsys):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(65537, 2048).public_key()
    (tmp_path / "r.pub").write_bytes(k.public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo))
    assert not [x for x in correr(tmp_path, capsys) if x["regla"] == "PQC-CERT-PQ-004"]
