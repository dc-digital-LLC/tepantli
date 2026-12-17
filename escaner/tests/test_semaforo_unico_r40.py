"""O-074 (ronda 40): un solo criterio de semáforo para RSA, ECC y DH en código, KMS, PKI y red.

Rojo si protege secretos (cifra o intercambia llaves) o si no se sabe para qué se usa; amarillo si solo firma
(o es un certificado); rojo siempre lo que ya es débil hoy (RSA < 2048). Todos usan `tepantli/semaforo_uso.py`.
"""
from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from tepantli import semaforo_uso as S
from tepantli.codigo import kms, pki
from tepantli.codigo.escaner import escanear_texto
from tepantli.red import certificados, ssh, tls
from tepantli.reportes import reglas as catalogo

RAIZ = Path(__file__).resolve().parents[1]


# ----------------------------------------------------------------------------- la tabla
def test_tabla_unica():
    assert S.nivel(S.SECRETO) == "rojo"
    assert S.nivel(S.FIRMA) == "amarillo"
    assert S.nivel(S.DESCONOCIDO) == "rojo"
    assert S.nivel("otra cosa") == "rojo"
    assert S.nivel(S.FIRMA, bits=1024) == "rojo"
    assert S.nivel(S.FIRMA, bits=2048) == "amarillo"
    assert S.nivel(S.FIRMA, debil_hoy=True) == "rojo"


@pytest.mark.parametrize("valor,uso", [("SIGN_VERIFY", S.FIRMA), ("ENCRYPT_DECRYPT", S.SECRETO),
                                       ("KEY_AGREEMENT", S.SECRETO),
                                       # O-076: sin KeyUsage AWS usa ENCRYPT_DECRYPT -> cifrado (antes «desconocido»; el
                                       # nivel sigue rojo). Lo mal escrito sigue siendo «desconocido» (rojo).
                                       (None, S.SECRETO), ("SIGN_VERFY", S.DESCONOCIDO)])
def test_uso_aws(valor, uso):
    assert S.uso_aws(valor) == uso


# ----------------------------------------------------------------------------- cada escáner
def _kms(texto: str, rel: str = "main.tf") -> list:
    return [h for h in kms.revisar(texto, rel)[0] if h.regla.startswith("PQC-KMS-0")]


def _aws(spec: str, uso: str | None) -> str:
    linea = f'  key_usage                = "{uso}"\n' if uso else ""
    return f'resource "aws_kms_key" "k" {{\n  customer_master_key_spec = "{spec}"\n{linea}}}\n'


def _kms_nivel(uso: str) -> set[str]:
    """Niveles que da KMS (AWS, Google y Azure) para ese uso."""
    if uso == S.FIRMA:
        textos = [_aws("RSA_2048", "SIGN_VERIFY"), _aws("ECC_NIST_P256", "SIGN_VERIFY"),
                  'resource "google_kms_crypto_key" "k" {\n  version_template {\n    algorithm = "EC_SIGN_P256_SHA256"\n  }\n}\n',
                  'resource "azurerm_key_vault_key" "k" {\n  key_type = "RSA"\n  key_size = 2048\n  key_opts = ["sign", "verify"]\n}\n']
    elif uso == S.SECRETO:
        textos = [_aws("RSA_3072", "ENCRYPT_DECRYPT"), _aws("ECC_NIST_P256", "KEY_AGREEMENT"),
                  'resource "google_kms_crypto_key" "k" {\n  version_template {\n    algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"\n  }\n}\n',
                  'resource "azurerm_key_vault_key" "k" {\n  key_type = "RSA"\n  key_size = 4096\n  key_opts = [\n    "decrypt",\n    "encrypt",\n  ]\n}\n']
    else:
        textos = [_aws("RSA_4096", None), _aws("ECC_NIST_P384", None),
                  'resource "azurerm_key_vault_key" "k" {\n  key_type = "EC"\n  curve = "P-256"\n}\n']
    niveles = set()
    for t in textos:
        hs = _kms(t)
        assert hs, t
        niveles |= {h.nivel for h in hs}
    return niveles


def _pki_nivel() -> set[str]:
    t = ('resource "vault_pki_secret_backend_role" "r" {\n  key_type = "rsa"\n  key_bits = 2048\n}\n'
         'resource "vault_pki_secret_backend_root_cert" "c" {\n  key_type = "ec"\n}\n')
    hs = [h for h in pki.revisar(t, "pki.tf")[0] if h.regla.startswith("PQC-PKI-")]
    assert len(hs) == 2
    return {h.nivel for h in hs}


def _codigo(texto: str, rel: str) -> set[str]:
    hs = [h for h in escanear_texto(texto, rel) if h.evidencia.get("familia") in S.FAMILIAS]
    assert hs, texto
    return {h.nivel for h in hs}


def _codigo_nivel(uso: str) -> set[str]:
    if uso == S.FIRMA:
        return (_codigo("from cryptography.hazmat.primitives.asymmetric import padding\nsig = key.sign(m, padding.PSS(mgf, 32), h)\n", "firma.py")
                | _codigo("token = jwt.encode(datos, llave, algorithm='ES256')\n", "token.py")
                | _codigo("ssh-keygen -t ed25519 -f llave\n", "llaves.sh"))
    if uso == S.SECRETO:
        return (_codigo("const c = crypto.publicEncrypt(pub, datos);\n", "cifra.js")
                | _codigo("compartido = privada.exchange(ec.ECDH(), publica)\n", "kx.py")
                | _codigo("from cryptography.hazmat.primitives.asymmetric import dh\nparams = dh.generate_parameters(2, 2048)\n", "dh.py"))
    return (_codigo("usa RSA para algo\n", "notas.py")
            | _codigo("-----BEGIN EC PRIVATE KEY-----\n", "llave.pem"))


def _cert(llave):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prueba")])
    ahora = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(llave.public_key())
            .serial_number(1).not_valid_before(ahora - dt.timedelta(days=1)).not_valid_after(ahora + dt.timedelta(days=400))
            .sign(llave, None if isinstance(llave, ed25519.Ed25519PrivateKey) else hashes.SHA256()))


def _red_cert(llave) -> str:
    hs = [h for h in certificados.analizar_certificado(_cert(llave), objetivo="x")
          if h.regla in ("PQC-CERT-RSA-001", "PQC-CERT-EC-001", "PQC-CERT-ED-001")]
    assert len(hs) == 1, hs
    return hs[0].nivel


def _red_ssh(kex: list[str], hk: list[str]) -> dict:
    return {h.regla: h.nivel for h in ssh.analizar({"kex": kex, "host_key": hk, "banner": "SSH-2.0-x"}, "x:22")}


def _red_nivel(uso: str) -> set[str]:
    """Red, con las funciones reales del escaneo y datos ya leídos (sin conectarse)."""
    if uso == S.FIRMA:
        return {_red_cert(ec.generate_private_key(ec.SECP256R1())),
                _red_cert(rsa.generate_private_key(public_exponent=65537, key_size=2048)),
                _red_cert(ed25519.Ed25519PrivateKey.generate()),
                _red_ssh(["curve25519-sha256"], ["ssh-ed25519"])["PQC-SSH-HOSTKEY-001"],
                _red_ssh(["curve25519-sha256"], ["ecdsa-sha2-nistp256"])["PQC-SSH-HOSTKEY-001"]}
    kex_tls = [h for h in tls.analizar_tls("x:443", {"version": "TLSv1.3", "cifrado": "x", "bits_cifrado": 256},
                                           {"resultado": "no", "motivo": "otro grupo"}) if h.regla == "PQC-TLS-KEX-002"]
    tls12 = [h for h in tls.analizar_tls("x:443", {"version": "TLSv1.2", "cifrado": "x", "bits_cifrado": 256}, None)
             if h.regla == "PQC-TLS-VER-002"]
    assert kex_tls and tls12
    return {kex_tls[0].nivel, tls12[0].nivel, _red_ssh(["curve25519-sha256"], ["ssh-ed25519"])["PQC-SSH-KEX-002"]}


def test_red_usa_la_funcion_unica():
    """La red no copia el criterio: cada decisión de RSA/ECC/DH pasa por `semaforo_uso.nivel`."""
    for mod in (certificados, ssh, tls, kms, pki):
        assert "semaforo_uso" in Path(mod.__file__).read_text(encoding="utf-8"), mod.__name__


@pytest.mark.parametrize("uso", [S.FIRMA, S.SECRETO, S.DESCONOCIDO])
def test_mismo_nivel_para_el_mismo_uso(uso):
    esperado = {S.nivel(uso)}
    assert _kms_nivel(uso) == esperado, ("kms", uso)
    assert _codigo_nivel(uso) == esperado, ("codigo", uso)
    if uso == S.FIRMA:
        assert _pki_nivel() == esperado, "pki"
    if uso != S.DESCONOCIDO:
        assert _red_nivel(uso) == esperado, ("red", uso)


def test_debil_hoy_es_rojo_en_todos():
    t = ('resource "vault_pki_secret_backend_role" "r" {\n  key_type = "rsa"\n  key_bits = 1024\n}\n')
    assert {h.nivel for h in pki.revisar(t, "pki.tf")[0]} == {"rojo"}
    t = 'resource "azurerm_key_vault_key" "k" {\n  key_type = "RSA"\n  key_size = 1024\n  key_opts = ["sign"]\n}\n'
    assert {h.nivel for h in _kms(t)} == {"rojo"}
    assert _red_ssh(["curve25519-sha256"], ["ssh-rsa"])["PQC-SSH-HOSTKEY-001"] == "rojo"
    assert _red_cert(rsa.generate_private_key(public_exponent=65537, key_size=1024)) == "rojo"


def test_regla_md_tiene_el_criterio():
    md = (RAIZ / "REGLAS.md").read_text(encoding="utf-8")
    assert "## " + S.TITULO_ES in md and "## " + S.TITULO_EN in md
    for x in S.CRITERIO_ES + S.CRITERIO_EN:
        assert x in md
    assert md == catalogo.a_markdown(), "REGLAS.md está viejo: " + catalogo.COMO_REGENERAR
