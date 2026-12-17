"""Pruebas de calidad (R4.14): falsos positivos vistos al correr el escáner en proyectos públicos.

Todo el código de estas pruebas está inventado; solo reproduce los patrones.
"""
from __future__ import annotations

import pytest

from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def hs(texto, archivo):
    return escanear_texto(texto, archivo)


def reglas(texto, archivo):
    return [h.regla for h in hs(texto, archivo)]


# ---- comentarios y docstrings: no se marcan ---------------------------------
@pytest.mark.parametrize("texto,archivo", [
    ("# usa sha1 para la firma\nx = 1\n", "a.py"),
    ('def f():\n    """Firma con RSA y MD5.\n\n    Más texto de RSA.\n    """\n    return 1\n', "a.py"),
    ('"""Módulo que habla de DSA."""\nx = 1\n', "a.py"),
    ("// RSA-2048 viejo\nint x = 1;\n", "a.go"),
    ("/**\n * Usa ECDSA con P-256 y SHA-1.\n */\nclass A {}\n", "A.java"),
    ("/* RSA */ int x = 1;\n", "a.c"),
    ("<?php\n// DSA\n# RSA\n/* MD5 */\n$x = 1;\n", "a.php"),
    ("=begin\nusa RSA\n=end\nx = 1\n", "a.rb"),
    ("x = 1  # md5 solo en el comentario\n", "a.py"),
    ("let s = 1; // ECDSA\n", "a.rs"),
])
def test_comentarios_no_se_marcan(texto, archivo):
    assert hs(texto, archivo) == []


@pytest.mark.parametrize("texto,archivo,regla", [
    ("h = hashlib.md5(x)  # comentario\n", "a.py", "PQC-MD5-001"),
    ('url = "https://x.test/rsa"; k = rsa.GenerateKey(r, 2048)\n', "a.go", "PQC-RSA-001"),
    ("int x; /* c */ RSA_generate_key_ex(r, 2048, e, 0);\n", "a.c", "PQC-C-001"),
    ('x = """\n-----BEGIN RSA PRIVATE KEY-----\n"""\n', "a.py", "PQC-PEM-001"),
    ("$k = new RSA();\n#[Attr]\n", "a.php", "PQC-RSA-001"),
])
def test_el_codigo_real_si_se_marca(texto, archivo, regla):
    assert regla in reglas(texto, archivo)


def test_namespace_y_package_no_son_uso():
    assert hs("<?php\nnamespace Mi\\Crypt\\DSA;\n", "a.php") == []
    assert hs("package com.ejemplo.rsa;\n", "A.java") == []


def test_eddsa_no_es_dsa():
    r = reglas('msg = "falla EdDSA";\n', "a.js")
    assert "PQC-DSA-001" not in r


def test_cadena_de_certificados_es_un_solo_aviso():
    pem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n" * 3
    assert reglas(pem, "cadena.pem").count("PQC-PEM-004") == 1


# ---- cifrados: ECDHE-RSA no es una llave RSA suelta --------------------------
@pytest.mark.parametrize("texto,archivo", [
    ("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256;\n", "nginx.conf"),
    ("SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305\n", "ssl.conf"),
    ('    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256"\n', "ing.yaml"),
])
def test_cifrados_buenos_no_dan_rsa_ni_ecc(texto, archivo):
    assert not [h for h in hs(texto, archivo) if h.nivel == "rojo"]


def test_cifrados_malos_siguen_rojos():
    r = hs("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:RC4-SHA;\n", "nginx.conf")
    assert [h.regla for h in r if h.nivel == "rojo"] == ["PQC-IAC-005"]


def test_protocolos_no_duplican_aviso_generico():
    r = hs("ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n", "nginx.conf")
    assert [h.regla for h in r if h.nivel == "amarillo"] == []
    r = hs("ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n", "nginx.conf")
    assert "PQC-TLS-002" not in [h.regla for h in r]


# ---- archivos de servidor sin extensión -----------------------------------------
@pytest.mark.parametrize("ruta", [
    "etc/nginx/sites-available/default", "etc/nginx/sites-enabled/tienda", "etc/nginx/conf.d/app",
    "etc/nginx/nginx.conf", "etc/apache2/sites-available/000-default", "etc/apache2/conf-enabled/ssl.conf",
    "etc/haproxy/haproxy.cfg",
])
def test_config_de_servidor_sin_extension_se_escanea(tmp_path, ruta):
    f = tmp_path / ruta
    f.parent.mkdir(parents=True)
    f.write_text("ssl_protocols TLSv1 TLSv1.2;\nSSLProtocol +TLSv1\nglobal\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n")
    assert any(h.regla == "PQC-IAC-001" for h in escanear_ruta(tmp_path))


def test_archivo_sin_extension_fuera_de_carpetas_de_servidor_no_se_escanea(tmp_path):
    (tmp_path / "default").write_text("ssl_protocols TLSv1;\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "notas").write_text("ssl_protocols TLSv1;\n")
    assert escanear_ruta(tmp_path) == []
