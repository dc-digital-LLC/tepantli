"""R20.5: certificados y CA administradas (AWS Private CA, Google CA Service / Certificate Manager, Azure Key Vault)."""
from __future__ import annotations

import pytest

from tepantli.codigo.escaner import escanear_texto, escanear_ruta


def cac(texto: str, rel: str):
    return [h for h in escanear_texto(texto, rel) if h.regla.startswith("PQC-CAC-")]


def tf_aws(extra: str, tipo: str = "aws_acmpca_certificate_authority") -> str:
    return f'resource "{tipo}" "ca" {{\n  type = "ROOT"\n  certificate_authority_configuration {{\n{extra}\n  }}\n}}\n'


MALOS = [
    # (archivo, texto, regla, nivel, algoritmo)
    ("a.tf", tf_aws('    key_algorithm = "RSA_4096"'), "PQC-CAC-001", "amarillo", "RSA-4096"),
    ("a.tf", tf_aws('    key_algorithm = "RSA_2048"'), "PQC-CAC-001", "amarillo", "RSA-2048"),
    ("a.tf", tf_aws('    key_algorithm = "RSA_1024"'), "PQC-CAC-001", "rojo", "RSA-1024"),
    ("a.tf", tf_aws('    key_algorithm = "EC_prime256v1"'), "PQC-CAC-002", "amarillo", "ECC P-256"),
    ("a.tf", tf_aws('    key_algorithm = "EC_secp384r1"'), "PQC-CAC-002", "amarillo", "ECC P-384"),
    ("a.tf", tf_aws('    key_algorithm = "SM2"'), "PQC-CAC-002", "amarillo", "SM2"),
    ("a.tf", tf_aws('    signing_algorithm = "SHA512WITHRSA"'), "PQC-CAC-003", "amarillo", "SHA512WITHRSA"),
    ("a.tf", tf_aws('    signing_algorithm = "SHA384WITHECDSA"'), "PQC-CAC-003", "amarillo", "SHA384WITHECDSA"),
    ("a.tf", tf_aws('    signing_algorithm = "SHA256WITHRSA_PSS"'), "PQC-CAC-003", "amarillo", "SHA256WITHRSA_PSS"),
    ("a.yaml", "Resources:\n  CA:\n    Type: AWS::ACMPCA::CertificateAuthority\n    Properties:\n      Type: ROOT\n      KeyAlgorithm: RSA_4096\n",
     "PQC-CAC-001", "amarillo", "RSA-4096"),
    ("a.yaml", "Resources:\n  CA:\n    Type: AWS::ACMPCA::CertificateAuthority\n    Properties:\n      KeyAlgorithm: EC_secp384r1\n      SigningAlgorithm: SHA384WITHECDSA\n",
     "PQC-CAC-002", "amarillo", "ECC P-384"),
    ("a.yaml", "Resources:\n  CA:\n    Type: AWS::ACMPCA::CertificateAuthority\n    Properties:\n      SigningAlgorithm: SHA384WITHECDSA\n",
     "PQC-CAC-003", "amarillo", "SHA384WITHECDSA"),
    ("a.json", '{\n  "Resources": {\n    "CA": {\n      "Type": "AWS::ACMPCA::CertificateAuthority",\n      "Properties": {\n        "KeyAlgorithm": "RSA_2048",\n        "SigningAlgorithm": "SHA256WITHRSA"\n      }\n    }\n  }\n}\n',
     "PQC-CAC-001", "amarillo", "RSA-2048"),
    ("g.tf", 'resource "google_privateca_certificate_authority" "ca" {\n  key_spec {\n    algorithm = "RSA_PKCS1_4096_SHA256"\n  }\n}\n',
     "PQC-CAC-010", "amarillo", "RSA-4096"),
    ("g.tf", 'resource "google_privateca_certificate_authority" "ca" {\n  key_spec {\n    algorithm = "RSA_PSS_2048_SHA256"\n  }\n}\n',
     "PQC-CAC-010", "amarillo", "RSA-2048"),
    ("g.tf", 'resource "google_privateca_certificate_authority" "ca" {\n  key_spec {\n    algorithm = "EC_P384_SHA384"\n  }\n}\n',
     "PQC-CAC-011", "amarillo", "ECC P-384"),
    ("g.tf", 'resource "google_certificate_manager_certificate_issuance_config" "c" {\n  key_algorithm = "RSA_2048"\n}\n',
     "PQC-CAC-012", "amarillo", "RSA-2048"),
    ("g.tf", 'resource "google_certificate_manager_certificate_issuance_config" "c" {\n  key_algorithm = "ECDSA_P256"\n}\n',
     "PQC-CAC-012", "amarillo", "ECC P-256"),
    ("z.tf", 'resource "azurerm_key_vault_certificate" "c" {\n  certificate_policy {\n    key_properties {\n      key_size = 2048\n      key_type = "RSA"\n    }\n  }\n}\n',
     "PQC-CAC-020", "amarillo", "RSA-2048"),
    ("z.tf", 'resource "azurerm_key_vault_certificate" "c" {\n  certificate_policy {\n    key_properties {\n      key_type = "RSA-HSM"\n      key_size = 4096\n    }\n  }\n}\n',
     "PQC-CAC-020", "amarillo", "RSA-4096"),
    ("z.tf", 'resource "azurerm_key_vault_certificate" "c" {\n  certificate_policy {\n    key_properties {\n      key_type = "EC"\n      curve    = "P-384"\n    }\n  }\n}\n',
     "PQC-CAC-021", "amarillo", "EC P-384"),
]


@pytest.mark.parametrize("archivo,texto,regla,nivel,alg", MALOS)
def test_malos(archivo, texto, regla, nivel, alg):
    r = [h for h in cac(texto, archivo) if h.regla == regla]
    assert r, [(h.regla, h.linea) for h in cac(texto, archivo)]
    assert r[0].nivel == nivel and r[0].algoritmo == alg
    assert r[0].explicacion_es and r[0].arreglo_es and r[0].explicacion_en and r[0].arreglo_en


def test_ml_dsa_en_terraform_es_verde_con_la_version_del_proveedor():
    t = tf_aws('    key_algorithm     = "ML_DSA_65"\n    signing_algorithm = "ML_DSA_65"')
    r = cac(t, "a.tf")
    assert {h.regla for h in r} == {"PQC-CAC-004"} and {h.nivel for h in r} == {"verde"}
    assert "6.21.0" in r[0].explicacion_es and "6.21.0" in r[0].explicacion_en
    assert not [h for h in escanear_texto(t, "a.tf") if h.nivel in ("rojo", "amarillo")]


def test_ml_dsa_en_cloudformation_no_se_da_por_verde():
    t = "Resources:\n  CA:\n    Type: AWS::ACMPCA::CertificateAuthority\n    Properties:\n      KeyAlgorithm: ML_DSA_65\n"
    assert cac(t, "a.yaml") == []


def test_la_ca_no_se_confunde_con_el_certificado_de_acm():
    # Antes, `key_algorithm` de la CA salía como "El certificado de ACM" (PQC-IAC-011).
    t = tf_aws('    key_algorithm = "RSA_4096"')
    r = escanear_texto(t, "a.tf")
    assert not [h for h in r if h.regla == "PQC-IAC-011"]
    assert [h.regla for h in r if h.nivel != "verde"] == ["PQC-CAC-001"]


def test_el_certificado_de_acm_sigue_con_su_regla():
    t = 'resource "aws_acm_certificate" "c" {\n  domain_name = "x.com"\n  key_algorithm = "EC_prime256v1"\n}\n'
    assert "PQC-IAC-011" in {h.regla for h in escanear_texto(t, "a.tf")}
    y = "Resources:\n  C:\n    Type: AWS::CertificateManager::Certificate\n    Properties:\n      KeyAlgorithm: RSA_2048\n"
    assert "PQC-IAC-011" in {h.regla for h in escanear_texto(y, "a.yaml")}


BUENOS = [
    ("a.tf", '# resource "aws_acmpca_certificate_authority" "x" {\n#   key_algorithm = "RSA_4096"\n# }\n'),
    ("a.tf", tf_aws('    key_algorithm = var.algoritmo\n    signing_algorithm = var.firma')),     # variable: no se ve el valor
    ("a.tf", 'resource "aws_s3_bucket" "b" {\n  key_algorithm = "RSA_4096"\n}\n'),                   # otro recurso
    ("g.tf", 'resource "google_privateca_certificate_authority" "ca" {\n  # algorithm = "RSA_PKCS1_4096_SHA256"\n  location = "us"\n}\n'),
    ("g.tf", 'resource "google_kms_crypto_key" "k" {\n  algorithm = "EC_P384_SHA384"\n}\n'),            # KMS, lo ve PQC-KMS
    ("z.tf", 'resource "azurerm_key_vault_certificate" "c" {\n  certificate_policy {\n    key_properties {\n      key_type = "oct"\n    }\n  }\n}\n'),
    ("z.tf", 'resource "azurerm_storage_account" "s" {\n  key_type = "RSA"\n}\n'),
    ("a.yaml", "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      KeyAlgorithm: RSA_4096\n"),
    ("a.yaml", "Resources:\n  CA:\n    Type: AWS::ACMPCA::CertificateAuthority\n    Properties:\n      Type: ROOT\n      # KeyAlgorithm: RSA_4096\n"),
]


@pytest.mark.parametrize("archivo,texto", BUENOS)
def test_buenos(archivo, texto):
    assert cac(texto, archivo) == [], [(h.regla, h.linea) for h in cac(texto, archivo)]


def test_ignorar_en_la_linea():
    t = tf_aws('    key_algorithm = "RSA_4096" # pqc-scan: ignorar')
    assert cac(t, "a.tf") == []


def test_dos_cas_en_el_mismo_archivo_cada_una_con_su_linea():
    t = (tf_aws('    key_algorithm = "RSA_4096"') + tf_aws('    key_algorithm = "ML_DSA_87"') +
         tf_aws('    key_algorithm = "EC_secp521r1"'))
    r = sorted((h.linea, h.regla) for h in cac(t, "a.tf"))
    assert [x[1] for x in r] == ["PQC-CAC-001", "PQC-CAC-004", "PQC-CAC-002"]


def test_se_revisan_los_archivos_de_una_carpeta(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "ca.tf").write_text(tf_aws('    key_algorithm = "RSA_4096"'))
    (tmp_path / "infra" / "ca.yaml").write_text(
        "Resources:\n  CA:\n    Type: AWS::ACMPCA::CertificateAuthority\n    Properties:\n      KeyAlgorithm: EC_prime256v1\n")
    (tmp_path / "infra" / "ca.json").write_text(
        '{"Resources": {"CA": {\n "Type": "AWS::ACMPCA::CertificateAuthority",\n "Properties": {\n  "KeyAlgorithm": "RSA_3072"\n }}}}\n')
    r = {(h.archivo, h.regla) for h in escanear_ruta(tmp_path) if h.regla.startswith("PQC-CAC")}
    assert r == {("infra/ca.tf", "PQC-CAC-001"), ("infra/ca.yaml", "PQC-CAC-002"), ("infra/ca.json", "PQC-CAC-001")}
