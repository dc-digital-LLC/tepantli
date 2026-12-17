"""Kyber de borrador (X25519Kyber768Draft00, kyber512/768 viejos) = amarillo "obsoleto"; ML-KEM sigue verde."""
import pytest

from tepantli.codigo.dependencias import escanear_manifiesto
from tepantli.codigo.escaner import escanear_texto

MALOS = [
    ("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519Kyber768Draft00:X25519;\n"),
    ("nginx.conf", "ssl_ecdh_curve SecP256r1Kyber768Draft00;\n"),
    ("haproxy.cfg", "global\n  ssl-default-bind-curves X25519Kyber768Draft00:X25519\n"),
    ("a.go", 'cfg.CurvePreferences = []tls.CurveID{tls.X25519Kyber768Draft00}\n'),
    ("a.py", 'kem = oqs.KeyEncapsulation("Kyber512")\n'),
    ("a.py", 'from kyber import Kyber768\n'),
    ("a.c", "OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_kyber_768);\n"),
    ("a.rs", "let (pk, sk) = pqcrypto_kyber::kyber768::keypair();\n"),
    ("a.js", "import { kyber768 } from 'crystals-kyber';\n"),
]

BUENOS = [
    ("nginx.conf", "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"),
    ("a.py", 'kem = oqs.KeyEncapsulation("ML-KEM-768")\n'),
    ("a.go", "k, _ := mlkem.GenerateKey768()\n"),
    ("a.c", "OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n"),
    ("a.rs", "let kem = ml_kem::MlKem768::generate(&mut rng);\n"),
]


@pytest.mark.parametrize("archivo,texto", MALOS)
def test_kyber_es_amarillo_obsoleto(archivo, texto):
    hs = escanear_texto(texto, archivo)
    k = [h for h in hs if h.regla == "PQC-PQ-005"]
    assert k and all(h.nivel == "amarillo" for h in k), [(h.regla, h.nivel) for h in hs]
    assert "X25519MLKEM768 (RFC 10024)" in k[0].arreglo_es and "obsoleto" in k[0].explicacion_es
    assert not [h for h in hs if h.regla in ("PQC-PQ-001", "PQC-PQ-002") and h.linea == k[0].linea], "Kyber no debe salir verde como ML-KEM"
    assert not [h for h in hs if h.regla == "PQC-IAC-004"]


@pytest.mark.parametrize("archivo,texto", BUENOS)
def test_ml_kem_sigue_verde_y_sin_aviso_kyber(archivo, texto):
    hs = escanear_texto(texto, archivo)
    assert not [h for h in hs if h.regla == "PQC-PQ-005"]
    assert [h for h in hs if h.nivel == "verde"], [(h.regla, h.nivel) for h in hs]


def test_mezcla_kyber_y_mlkem_en_la_misma_config():
    hs = escanear_texto("ssl_ecdh_curve X25519MLKEM768:X25519Kyber768Draft00:X25519;\n", "nginx.conf")
    assert any(h.regla == "PQC-IAC-004" and h.nivel == "verde" for h in hs)
    assert any(h.regla == "PQC-PQ-005" and h.nivel == "amarillo" for h in hs)


def man(nombre, texto):
    return [(h.regla, h.nivel, h.evidencia["paquete"]) for h in escanear_manifiesto(nombre, texto, nombre)]


@pytest.mark.parametrize("nombre,texto,paquete", [
    ("requirements.txt", "kyber-py==1.0.1\n", "kyber-py"),
    ("requirements.txt", "crystals-kyber\n", "crystals-kyber"),
    ("package.json", '{"dependencies": {"pqc-kyber": "^1.0.0"}}', "pqc-kyber"),
    ("package.json", '{"dependencies": {"@dashlane/pqc-kem-kyber512-browser": "1.0.0"}}', "@dashlane/pqc-kem-kyber512-browser"),
    ("Cargo.toml", '[dependencies]\npqcrypto-kyber = "0.8"\n', "pqcrypto-kyber"),
])
def test_dependencias_kyber_amarillo(nombre, texto, paquete):
    r = man(nombre, texto)
    assert ("PQC-DEP-004", "amarillo", paquete) in r and not [x for x in r if x[1] == "verde"]


@pytest.mark.parametrize("nombre,texto,paquete", [
    ("requirements.txt", "liboqs-python==0.12\n", "liboqs-python"),
    ("package.json", '{"dependencies": {"mlkem": "^2.0.0"}}', "mlkem"),
    ("Cargo.toml", '[dependencies]\nml-kem = "0.2"\n', "ml-kem"),
])
def test_dependencias_mlkem_siguen_verdes(nombre, texto, paquete):
    assert any(x[1] == "verde" and x[2] == paquete for x in man(nombre, texto))
