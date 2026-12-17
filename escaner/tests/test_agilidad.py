"""R36 (O-065 #22) y R35.5: agilidad (algoritmo fijo) y «desconocido» (algoritmo en una variable)."""
import pytest

from tepantli import cbom_campos
from tepantli.codigo.escaner import escanear_texto


def _ag(texto, rel):
    return [h for h in escanear_texto(texto, rel) if h.regla.startswith("PQC-AGIL")]


def test_literal_pasado_a_la_api_es_agilidad_001():
    hs = _ag('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n', "A.java")
    assert [(h.regla, h.nivel, h.algoritmo) for h in hs] == [("PQC-AGIL-001", "amarillo", "RSA")]
    assert hs[0].explicacion_en and hs[0].arreglo_en and "estado" not in hs[0].evidencia


def test_variable_es_desconocido_y_nunca_verde():
    (h,) = _ag("Signature s = Signature.getInstance(alg);\n", "A.java")
    assert h.regla == "PQC-AGIL-002" and h.evidencia["estado"] == "desconocido" and h.nivel == "amarillo"


@pytest.mark.parametrize("texto,rel", [
    ('Cipher.getInstance("AES/GCM/NoPadding");\n', "A.java"),            # simétrico: no es asunto postcuántico
    ('MessageDigest.getInstance("SHA-256");\n', "A.java"),                # hash, ni siquiera es de estas clases
    ('// KeyPairGenerator.getInstance("RSA")\n', "A.java"),               # comentario
    ('jwt.decode(t, k, algorithms=["HS256"])\n', "b.py"),                 # HMAC
    ('KeyPairGenerator.getInstance("RSA"); // pqc-scan: ignorar\n', "A.java"),
    ('x = KeyPairGenerator.getInstance("RSA")\n', "notas.md"),            # otro tipo de archivo
])
def test_sin_falsas_alarmas(texto, rel):
    assert _ag(texto, rel) == []


def test_python_y_node():
    assert [h.regla for h in _ag('jwt.encode(p, k, algorithm="RS256")\n', "b.py")] == ["PQC-AGIL-001"]
    assert [h.regla for h in _ag("jwt.decode(t, k, algorithms=cfg.ALGS)\n", "b.py")] == ["PQC-AGIL-002"]
    assert [h.regla for h in _ag("crypto.generateKeyPairSync('ec', {})\n", "c.js")] == ["PQC-AGIL-001"]
    assert [h.regla for h in _ag("crypto.createSign(alg)\n", "c.js")] == ["PQC-AGIL-002"]


def test_cbom_campos_compara_por_igualdad_no_por_subcadena():
    assert cbom_campos.familia_de("ML-KEM-768") == "ML-KEM" and cbom_campos.familia_de("X25519MLKEM768", "kem") == "ML-KEM"
    assert cbom_campos.familia_de("SHA256withRSA", "signature") == "RSASSA-PKCS1"
    assert cbom_campos.familia_de("AESX") is None and cbom_campos.familia_de("parsearsa", "signature") is None
    assert cbom_campos.familia_de("ShaMd5Thing") is None and cbom_campos.curva_de("xp256z") is None
