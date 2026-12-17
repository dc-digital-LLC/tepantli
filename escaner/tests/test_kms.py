"""Llaves en KMS (PQC-KMS-*): AWS, Google Cloud y Azure en Terraform, CloudFormation, Bicep y ARM. Código inventado."""
from __future__ import annotations

import json

from tepantli.codigo.escaner import escanear_archivo, escanear_texto


def kms(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-KMS")]


def malas(texto, archivo):
    return [h for h in escanear_texto(texto, archivo) if h.nivel != "verde"]


def tf_aws(spec, atributo="customer_master_key_spec", recurso="aws_kms_key"):
    return f'resource "{recurso}" "k" {{\n  description = "x"\n  {atributo} = "{spec}"\n  key_usage = "SIGN_VERIFY"\n}}\n'


# ---------------------------------------------------------------- AWS
def test_aws_terraform_rsa_y_ecc():
    # O-074: criterio único por uso. SIGN_VERIFY firma -> amarillo (también RSA_2048); cifrar -> rojo.
    assert kms(tf_aws("RSA_2048"), "k.tf") == [("PQC-KMS-001", "amarillo")]
    assert kms(tf_aws("RSA_2048").replace("SIGN_VERIFY", "ENCRYPT_DECRYPT"), "k.tf") == [("PQC-KMS-001", "rojo")]
    assert kms(tf_aws("RSA_3072"), "k.tf") == [("PQC-KMS-001", "amarillo")]
    assert kms(tf_aws("RSA_4096"), "k.tf") == [("PQC-KMS-001", "amarillo")]
    for e in ("ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521", "ECC_SECG_P256K1", "ECC_NIST_EDWARDS25519"):
        assert kms(tf_aws(e), "k.tf") == [("PQC-KMS-002", "amarillo")], e


def test_aws_external_key_usa_key_spec():
    assert kms(tf_aws("RSA_2048", "key_spec", "aws_kms_external_key"), "k.tf") == [("PQC-KMS-001", "amarillo")]


def test_aws_ml_dsa_y_ml_kem_en_verde():
    for v in ("ML_DSA_44", "ML_DSA_65", "ML_DSA_87", "ML_KEM_768"):
        assert kms(tf_aws(v), "k.tf") == [("PQC-KMS-003", "verde")], v
    assert not malas(tf_aws("ML_DSA_65"), "k.tf")


def test_cloudformation_ml_kem_es_amarillo_y_ml_dsa_sigue_verde():
    # R18.6: el esquema de AWS::KMS::Key solo lista ML_DSA_*; Terraform con ML_KEM sigue verde (arriba)
    # O-077 (DIRECTOR): ML_KEM_* en CloudFormation es verde PQ con aviso informativo (antes amarillo)
    cfn = lambda v: ("Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: %s\n" % v)
    assert kms(cfn("ML_KEM_768"), "t.yaml") == [("PQC-KMS-003", "verde")]
    assert kms(cfn("ML_DSA_65"), "t.yaml") == [("PQC-KMS-003", "verde")]
    h = [x for x in __import__("tepantli.codigo.kms", fromlist=["x"]).revisar(cfn("ML_KEM_768"), "t.yaml")[0]][0]
    assert "todavía no acepta este valor" in h.explicacion_es and "Terraform" in h.explicacion_en   # O-077: texto del aviso


def test_aws_simetricas_y_hmac_no_marcan():
    for v in ("SYMMETRIC_DEFAULT", "HMAC_256", "HMAC_512"):
        assert not kms(tf_aws(v), "k.tf") and not malas(tf_aws(v), "k.tf")


def test_aws_cloudformation_yaml_y_json():
    y = "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P256\n      KeyUsage: SIGN_VERIFY\n"
    assert kms(y, "t.yaml") == [("PQC-KMS-002", "amarillo")]
    j = json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {"K": {"Type": "AWS::KMS::Key",
                    "Properties": {"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}}}}, indent=2)
    assert kms(j, "t.json") == [("PQC-KMS-001", "amarillo")]
    assert kms(j.replace("SIGN_VERIFY", "ENCRYPT_DECRYPT"), "t.json") == [("PQC-KMS-001", "rojo")]
    assert kms(y.replace("      KeyUsage: SIGN_VERIFY\n", ""), "t.yaml") == [("PQC-KMS-002", "rojo")]  # sin uso escrito
    assert kms(y.replace("ECC_NIST_P256", "ML_DSA_87"), "t.yaml") == [("PQC-KMS-003", "verde")]


def test_aws_comentario_y_ignorar_y_valor_variable():
    assert not kms('# customer_master_key_spec = "RSA_2048"\n', "k.tf")
    assert not kms('  // customer_master_key_spec = "RSA_2048"\n', "k.tf")
    assert not kms(tf_aws("RSA_2048").replace('"RSA_2048"', '"RSA_2048" # pqc-scan: ignorar'), "k.tf")
    assert not kms("resource \"aws_kms_key\" \"k\" {\n  customer_master_key_spec = var.spec\n}\n", "k.tf")


def test_sin_aviso_generico_repetido():
    h = escanear_texto(tf_aws("RSA_2048"), "k.tf")
    assert [x.regla for x in h] == ["PQC-KMS-001"]


# ---------------------------------------------------------------- Google
def tf_gcp(alg):
    return f'resource "google_kms_crypto_key" "k" {{\n  name = "k"\n  version_template {{\n    algorithm = "{alg}"\n  }}\n}}\n'


def test_gcp_malos():
    assert kms(tf_gcp("RSA_SIGN_PKCS1_2048_SHA256"), "g.tf") == [("PQC-KMS-010", "amarillo")]  # firma (O-074)
    assert kms(tf_gcp("RSA_DECRYPT_OAEP_2048_SHA1"), "g.tf") == [("PQC-KMS-010", "rojo")]
    assert kms(tf_gcp("RSA_SIGN_PSS_4096_SHA512"), "g.tf") == [("PQC-KMS-010", "amarillo")]
    for a in ("EC_SIGN_P256_SHA256", "EC_SIGN_P384_SHA384", "EC_SIGN_ED25519", "EC_SIGN_SECP256K1_SHA256"):
        assert kms(tf_gcp(a), "g.tf") == [("PQC-KMS-011", "amarillo")], a


def test_gcp_postcuanticos_y_otros():
    for a in ("ML_KEM_768", "ML_KEM_1024", "KEM_XWING", "PQ_SIGN_ML_DSA_65", "PQ_SIGN_SLH_DSA_SHA2_128S"):
        assert kms(tf_gcp(a), "g.tf") == [("PQC-KMS-012", "verde")], a
    for a in ("GOOGLE_SYMMETRIC_ENCRYPTION", "HMAC_SHA256", "AES_256_GCM"):
        assert not kms(tf_gcp(a), "g.tf")


def test_gcp_algorithm_de_otro_recurso_no_marca():
    assert not kms('resource "otro" "x" {\n  algorithm = "RS256"\n  name = "x"\n}\n', "g.tf")
    assert not kms('# algorithm = "RSA_SIGN_PKCS1_2048_SHA256"\n', "g.tf")


# ---------------------------------------------------------------- Azure
def tf_az(extra):
    return f'resource "azurerm_key_vault_key" "k" {{\n  name = "k"\n  key_vault_id = "x"\n{extra}\n  key_opts = ["sign"]\n}}\n'


def test_azure_terraform():
    assert kms(tf_az('  key_type = "RSA"\n  key_size = 2048'), "a.tf") == [("PQC-KMS-020", "amarillo")]  # solo firma
    assert kms(tf_az('  key_type = "RSA"\n  key_size = 2048').replace('["sign"]', '["sign", "unwrapKey"]'), "a.tf") == [("PQC-KMS-020", "rojo")]
    assert kms(tf_az('  key_type = "RSA-HSM"\n  key_size = 3072'), "a.tf") == [("PQC-KMS-020", "amarillo")]
    assert kms(tf_az('  key_type = "EC"\n  curve = "P-384"'), "a.tf") == [("PQC-KMS-021", "amarillo")]
    assert kms(tf_az('  key_type = "EC-HSM"'), "a.tf") == [("PQC-KMS-021", "amarillo")]


def test_azure_bicep_y_arm():
    b = "resource k 'Microsoft.KeyVault/vaults/keys@2024-11-01' = {\n  name: 'v/k'\n  properties: {\n    kty: 'RSA'\n    keySize: 4096\n  }\n}\n"
    assert kms(b, "a.bicep") == [("PQC-KMS-020", "rojo")]  # sin keyOps: no se sabe el uso (O-074)
    assert kms(b.replace("    keySize: 4096\n", "    keySize: 4096\n    keyOps: [\n      'sign'\n      'verify'\n    ]\n"), "a.bicep") == [("PQC-KMS-020", "amarillo")]
    assert kms(b.replace("keySize: 4096\n", ""), "a.bicep") == [("PQC-KMS-020", "rojo")]  # tamaño por defecto: 2048
    e = "resource k 'Microsoft.KeyVault/vaults/keys@2024-11-01' = {\n  properties: {\n    kty: 'EC'\n    curveName: 'P-256'\n  }\n}\n"
    assert kms(e, "a.bicep") == [("PQC-KMS-021", "rojo")]  # sin keyOps
    arm = json.dumps({"resources": [{"type": "Microsoft.KeyVault/vaults/keys", "name": "v/k",
                                     "properties": {"kty": "RSA", "keySize": 2048}}]}, indent=2)
    assert kms(arm, "a.json") == [("PQC-KMS-020", "rojo")]


def test_azure_dos_llaves_en_el_mismo_archivo():
    t = tf_az('  key_type = "RSA"\n  key_size = 4096') + tf_az('  key_type = "RSA"\n  key_size = 1024')
    assert [n for _, n in kms(t, "a.tf")] == ["amarillo", "rojo"]


def test_azure_sin_aviso_generico_en_la_curva():
    assert [h.regla for h in escanear_texto(tf_az('  key_type = "EC"\n  curve = "P-256"'), "a.tf")] == ["PQC-KMS-021"]


def test_kty_fuera_de_key_vault_no_es_kms():
    assert not kms('{"kty": "RSA", "n": "abc"}\n', "jwks.json")
    assert not kms("key_type = \"RSA\"\n", "otro.tf")


def test_en_carpeta(tmp_path):
    from tepantli.codigo.escaner import escanear_ruta
    (tmp_path / "main.bicep").write_text("resource k 'Microsoft.KeyVault/vaults/keys@2024-11-01' = {\n  properties: {\n    kty: 'RSA'\n    keySize: 2048\n  }\n}\n")
    (tmp_path / "kms.tf").write_text(tf_aws("ML_DSA_44"))
    (tmp_path / "arm.json").write_text(json.dumps({"resources": [{"type": "Microsoft.KeyVault/vaults/keys", "properties": {"kty": "EC", "curveName": "P-521"}}]}, indent=2))
    r = escanear_ruta(str(tmp_path))
    hh = r.hallazgos if hasattr(r, "hallazgos") else r
    assert {h.regla for h in hh if h.regla.startswith("PQC-KMS")} == {"PQC-KMS-020", "PQC-KMS-003", "PQC-KMS-021"}
