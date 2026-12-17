"""PKI de la empresa (PQC-PKI-*): Vault, cert-manager con CA propia y step-ca. Código inventado."""
from __future__ import annotations

import base64
import json

from tepantli.codigo.escaner import escanear_archivo, escanear_texto


def pki(texto, archivo):
    return [(h.regla, h.nivel, h.linea) for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-PKI")]


def todo(texto, archivo):
    return [h.regla for h in escanear_texto(texto, archivo)]


def rol(extra, tipo="role"):
    return f'resource "vault_pki_secret_backend_{tipo}" "x" {{\n  backend = "pki"\n{extra}\n}}\n'


# ---------------------------------------------------------------- Vault Terraform
def test_vault_rsa_tamanos():
    # O-074: la llave de una CA firma -> amarillo; rojo solo si ya es débil hoy (menos de 2048 bits).
    assert pki(rol('  key_type = "rsa"\n  key_bits = 2048'), "v.tf") == [("PQC-PKI-001", "amarillo", 3)]
    assert pki(rol('  key_type = "rsa"\n  key_bits = 1024'), "v.tf") == [("PQC-PKI-001", "rojo", 3)]
    assert pki(rol('  key_type = "rsa"\n  key_bits = 4096'), "v.tf") == [("PQC-PKI-001", "amarillo", 3)]
    assert pki(rol('  key_type = "rsa"'), "v.tf") == [("PQC-PKI-001", "amarillo", 3)]  # Vault: 2048 por defecto


def test_vault_ec_ed25519_y_ml_dsa():
    assert pki(rol('  key_type = "ec"\n  key_bits = 384', "root_cert"), "v.tf") == [("PQC-PKI-002", "amarillo", 3)]
    assert pki(rol('  key_type = "ed25519"', "intermediate_cert_request"), "v.tf") == [("PQC-PKI-002", "amarillo", 3)]
    t = rol('  key_type = "ml-dsa"\n  parameter_set = "ml-dsa-65"', "root_cert")
    assert pki(t, "v.tf") == [("PQC-PKI-003", "verde", 3)]
    assert todo(t, "v.tf").count("PQC-PQ-003") == 0


def test_vault_no_marca_lo_que_no_es():
    assert not pki(rol('  key_type = "any"'), "v.tf")
    assert not pki(rol('  allow_any_name = true'), "v.tf")
    assert not pki(rol('  key_type = var.tipo'), "v.tf")
    assert not pki('# resource "vault_pki_secret_backend_role" "x" {\n#  key_type = "rsa"\n# }\n', "v.tf")
    assert not pki('resource "otra_cosa" "x" {\n  key_type = "rsa"\n}\n', "v.tf")
    assert not pki(rol('  key_type = "rsa" # pqc-scan: ignorar'), "v.tf")


def test_vault_dos_recursos():
    t = rol('  key_type = "rsa"\n  key_bits = 3072') + rol('  key_type = "rsa"\n  key_bits = 1024')
    assert [n for _, n, _ in pki(t, "v.tf")] == ["amarillo", "rojo"]


# ---------------------------------------------------------------- Vault CLI
def test_vault_cli():
    t = ("vault write pki/root/generate/internal common_name=x key_type=rsa key_bits=2048\n"
         "vault write -field=csr pki_int/intermediate/generate/internal \\\n  common_name=y \\\n  key_type=ec key_bits=256\n"
         "vault write pki/roles/web key_type=ml-dsa\n")
    assert pki(t, "boot.sh") == [("PQC-PKI-001", "amarillo", 1), ("PQC-PKI-002", "amarillo", 4), ("PQC-PKI-003", "verde", 5)]


def test_vault_cli_otro_comando_no_marca():
    assert not pki("vault write secret/data/x key_type=rsa\n", "a.sh")
    assert not pki("# vault write pki/roles/web key_type=rsa\n", "a.sh")


# ---------------------------------------------------------------- cert-manager
def ca(alg="", extra=""):
    pk = f"  privateKey:\n    algorithm: {alg}\n{extra}" if alg else ""
    return ("apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: ca\nspec:\n  isCA: true\n"
            "  secretName: ca-secret\n" + pk)


def test_cert_manager_ca():
    assert pki(ca("RSA", "    size: 2048\n"), "c.yaml") == [("PQC-PKI-010", "amarillo", 9)]  # O-074: firma
    assert pki(ca("RSA", "    size: 4096\n"), "c.yaml") == [("PQC-PKI-010", "amarillo", 9)]
    assert pki(ca("ECDSA", "    size: 256\n"), "c.yaml") == [("PQC-PKI-011", "amarillo", 9)]
    assert pki(ca("Ed25519"), "c.yaml") == [("PQC-PKI-011", "amarillo", 9)]
    assert pki(ca("MLDSA"), "c.yaml") == [("PQC-PKI-012", "verde", 9)]


def test_cert_manager_ca_sin_algoritmo_es_rsa_2048():
    assert pki(ca(), "c.yaml") == [("PQC-PKI-010", "amarillo", 6)]  # RSA 2048 de firma (O-074)


def test_cert_manager_sin_duplicado_de_iac():
    assert "PQC-IAC-010" not in todo(ca("RSA", "    size: 4096\n"), "c.yaml")


def test_cert_manager_certificado_normal_no_es_ca():
    t = ca("RSA", "    size: 2048\n").replace("isCA: true", "isCA: false")
    assert not pki(t, "c.yaml")
    assert "PQC-IAC-010" in todo(t, "c.yaml")  # la regla de siempre sigue


def test_cert_manager_issuer_ca_solo():
    t = "apiVersion: cert-manager.io/v1\nkind: ClusterIssuer\nmetadata:\n  name: i\nspec:\n  ca:\n    secretName: s\n"
    assert pki(t, "i.yaml") == [("PQC-PKI-013", "amarillo", 6)]
    junto = t + "---\n" + ca("MLDSA")
    assert [r for r, _, _ in pki(junto, "i.yaml")] == ["PQC-PKI-012"]


def test_cert_manager_issuer_selfsigned_no_marca():
    t = "apiVersion: cert-manager.io/v1\nkind: Issuer\nmetadata:\n  name: i\nspec:\n  selfSigned: {}\n"
    assert not pki(t, "i.yaml")


# ---------------------------------------------------------------- step-ca
def b64(n):
    return base64.urlsafe_b64encode(b"\x01" * n).decode().rstrip("=")


def cajson(jwk):
    return json.dumps({"root": "/r.crt", "crt": "/i.crt", "key": "/i.key",
                       "authority": {"provisioners": [{"type": "JWK", "name": "a", "key": jwk}]}}, indent=2)


def test_step_ca_ec_y_rsa(tmp_path):
    ec = cajson({"use": "sig", "kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB"})
    assert pki(ec, "ca.json") == [("PQC-PKI-031", "amarillo", 12)]
    assert "PQC-JWTC-011" not in todo(ec, "ca.json")
    for nbytes, nivel in ((128, "rojo"), (256, "amarillo"), (512, "amarillo")):  # O-074: firma; < 2048 bits rojo
        p = tmp_path / f"ca{nbytes}.json"
        p.write_text(cajson({"kty": "RSA", "n": b64(nbytes), "e": "AQAB"}))
        h = [x for x in escanear_archivo(p, p.name) if x.regla.startswith("PQC-PKI")]
        assert [(x.regla, x.nivel) for x in h] == [("PQC-PKI-030", nivel)]


def test_step_ca_no_muestra_la_llave(tmp_path):
    p = tmp_path / "ca.json"
    p.write_text(cajson({"kty": "EC", "crv": "P-256", "x": "SECRETOX", "y": "SECRETOY"}))
    for h in escanear_archivo(p, p.name):
        assert "SECRETO" not in h.fragmento and "SECRETO" not in str(h.evidencia)


def test_jwks_normal_sigue_con_jwtc():
    j = json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "x": "A", "y": "B"}]}, indent=2)
    assert not pki(j, "jwks.json")
    assert "PQC-JWTC-011" in todo(j, "jwks.json")


def test_textos_dicen_desde_que_version_existe_ml_dsa():
    """R19.5: cert-manager trae MLDSA desde v1.22 (preliminar, con puerta apagada); Vault desde 2.2.0."""
    cm = [h for h in escanear_texto(ca("RSA", "    size: 2048\n"), "c.yaml") if h.regla == "PQC-PKI-010"][0]
    assert "v1.22" in cm.arreglo_es and "MLDSAPrivateKeys" in cm.arreglo_es
    assert "v1.22" in cm.arreglo_en and "MLDSAPrivateKeys" in cm.arreglo_en
    v = [h for h in escanear_texto(rol('  key_type = "rsa"'), "v.tf") if h.regla == "PQC-PKI-001"][0]
    assert "2.2.0" in v.arreglo_es and "2.2.0" in v.arreglo_en
