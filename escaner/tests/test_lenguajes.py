"""R3.1: reglas por lenguaje (Rust, C#, PHP, Ruby, Kotlin, Swift, C/C++) y manifiestos nuevos."""
from __future__ import annotations

import re

import pytest

from tepantli.codigo.dependencias import escanear_manifiesto
from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def hs(texto: str, archivo: str):
    return escanear_texto(texto, archivo)


def alg(texto: str, archivo: str, nivel: str = "rojo") -> list[str]:
    return [h.algoritmo for h in hs(texto, archivo) if h.nivel == nivel]


# (archivo, código, algoritmo esperado, regla esperada)
MALOS = [
    ("a.rs", "let k = RsaPrivateKey::new(&mut rng, 2048).unwrap();", "RSA-2048", "PQC-RS-001"),
    ("a.rs", "let k = RsaPrivateKey::new(&mut rng, 1024).unwrap();", "RSA-1024", "PQC-RSA-002"),
    ("a.rs", "let s = signature::RSA_PKCS1_2048_8192_SHA256;", "RSA-2048", "PQC-RS-001"),
    ("a.rs", "let sk = p256::ecdsa::SigningKey::random(&mut rng);", "ECC P-256", "PQC-RS-002"),
    ("a.rs", "let sk = k256::ecdsa::SigningKey::random(&mut rng);", "ECC secp256k1", "PQC-RS-002"),
    ("a.rs", "let sk = ed25519_dalek::SigningKey::generate(&mut rng);", "Ed25519", "PQC-RS-002"),
    ("a.rs", "let s = x25519_dalek::EphemeralSecret::random();", "X25519", "PQC-RS-002"),
    ("a.rs", "static A: &Algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;", "ECC P-256", "PQC-RS-002"),
    ("a.cs", "using var rsa = RSA.Create(2048);", "RSA-2048", "PQC-CS-001"),
    ("a.cs", "var r = new RSACryptoServiceProvider(1024);", "RSA-1024", "PQC-RSA-002"),
    ("a.cs", "var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);", "ECDSA", "PQC-CS-002"),
    ("a.cs", "var d = ECDiffieHellman.Create();", "ECDH", "PQC-CS-002"),
    ("a.cs", "using var h = SHA1.Create();", "SHA-1", "PQC-SHA1-001"),
    ("a.cs", "using var h = MD5.Create();", "MD5", "PQC-MD5-001"),
    ("a.cs", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;", "TLS 1.1", "PQC-CS-004"),
    ("a.php", "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);",
     "RSA-2048", "PQC-PHP-001"),
    ("a.php", "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);",
     "ECC P-256", "PQC-PHP-002"),
    ("a.php", "$key = RSA::createKey(4096);", "RSA-4096", "PQC-PHP-001"),
    ("a.php", "$p = sodium_crypto_sign_keypair();", "Ed25519", "PQC-PHP-002"),
    ("a.php", "$h = md5($password);", "MD5", "PQC-MD5-001"),
    ("a.php", "stream_context_set_option($c, 'ssl', 'crypto_method', STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT);",
     "TLS 1.0", "PQC-PHP-004"),
    ("a.rb", "k = OpenSSL::PKey::RSA.new(2048)", "RSA-2048", "PQC-RB-001"),
    ("a.rb", "k = OpenSSL::PKey::RSA.generate(1024)", "RSA-1024", "PQC-RSA-002"),
    ("a.rb", "e = OpenSSL::PKey::EC.generate('prime256v1')", "ECC P-256", "PQC-RB-002"),
    ("a.rb", "d = Digest::MD5.hexdigest(pw)", "MD5", "PQC-MD5-001"),
    ("a.rb", "d = Digest::SHA1.hexdigest(pw)", "SHA-1", "PQC-SHA1-001"),
    ("a.rb", "ctx.min_version = OpenSSL::SSL::TLS1_VERSION", "TLS 1.0", "PQC-RB-004"),
    ("a.swift", "let k = P256.Signing.PrivateKey()", "ECC P-256", "PQC-SW-002"),
    ("a.swift", "let k = Curve25519.KeyAgreement.PrivateKey()", "X25519", "PQC-SW-002"),
    ("a.swift", "let a = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]", "RSA-2048", "PQC-SW-001"),
    ("a.swift", "let d = Insecure.SHA1.hash(data: x)", "SHA-1", "PQC-SHA1-001"),
    ("a.swift", "let d = Insecure.MD5.hash(data: x)", "MD5", "PQC-MD5-001"),
    ("a.kt", 'val kp = KeyPairGenerator.getInstance("RSA"); kp.initialize(2048)', "RSA-2048", "PQC-RSA-001"),
    ("a.kt", "KeyGenParameterSpec.Builder(a, 3).setKeySize(2048); val t = KeyProperties.KEY_ALGORITHM_RSA",
     "RSA-2048", "PQC-KT-001"),
    ("a.kt", "val t = KeyProperties.KEY_ALGORITHM_EC", "ECC", "PQC-KT-002"),
    ("a.c", "RSA_generate_key_ex(rsa, 2048, e, NULL);", "RSA-2048", "PQC-C-001"),
    ("a.c", "RSA_generate_key_ex(rsa, 1024, e, NULL);", "RSA-1024", "PQC-RSA-002"),
    ("a.c", "EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);", "RSA", "PQC-C-001"),
    ("a.c", "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", "ECC P-256", "PQC-C-002"),
    ("a.c", "EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);", "ECC P-384", "PQC-C-002"),
    ("a.cpp", "SHA1(data, len, out);", "SHA-1", "PQC-SHA1-001"),
    ("a.cpp", "MD5(data, len, out);", "MD5", "PQC-MD5-001"),
    ("a.c", "EVP_PKEY_Q_keygen(NULL, NULL, \"RSA\", 3072);", "RSA-3072", "PQC-C-001"),
    ("a.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);", "TLS 1.0", "PQC-C-004"),
]


FIRMAN = {"Ed25519", "ECDSA"}


@pytest.mark.parametrize("archivo,codigo,esperado,regla", MALOS, ids=[f"{m[0]}-{i}" for i, m in enumerate(MALOS)])
def test_malos(archivo, codigo, esperado, regla):
    # O-074: lo que solo firma (Ed25519, ECDSA) sale amarillo; lo demás de esta lista, rojo.
    nivel = "amarillo" if esperado in FIRMAN or re.search(r"(?i)ecdsa|signing", codigo) else "rojo"
    r = [h for h in hs(codigo + "\n", archivo) if h.nivel == nivel]
    assert esperado in [h.algoritmo for h in r], [(h.algoritmo, h.regla) for h in r]
    assert regla in [h.regla for h in r]


BUENOS = [
    ("a.rs", "let kem = ml_kem::MlKem768::generate(&mut rng);"),
    ("a.rs", "let (pk, sk) = pqcrypto_kyber::kyber768::keypair();"),
    ("a.rs", "use oqs::kem::{Algorithm, Kem};"),
    ("a.rs", "let transversal = 3; let traversal = 4;"),
    ("a.cs", "using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);"),
    ("a.cs", "using var s = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);"),
    ("a.cs", "var transversalPath = Path.Combine(a, b); var universal = 1;"),
    ("a.cs", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls13;"),
    ("a.php", "$h = hash('sha256', $data);"),
    ("a.php", "$transversal = array_map('trim', $x);"),
    ("a.rb", "d = Digest::SHA256.hexdigest(x)"),
    ("a.rb", "transversal = tree.walk"),
    ("a.swift", "let k = try MLKEM768.PrivateKey()"),
    ("a.swift", "let k = try XWingMLKEM768X25519.PrivateKey.generate()"),
    ("a.swift", "let d = SHA256.hash(data: x)"),
    ("a.kt", 'val kpg = KeyPairGenerator.getInstance("ML-DSA-65")'),
    ("a.kt", "val transversal = list.size"),
    ("a.c", 'EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);'),
    ("a.c", "int t = EVP_PKEY_ML_KEM_768;"),
    ("a.c", 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");'),
    ("a.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);"),
    ("a.c", "int transversal = 0; /* ersatz */"),
]


@pytest.mark.parametrize("archivo,codigo", BUENOS, ids=[f"{b[0]}-{i}" for i, b in enumerate(BUENOS)])
def test_buenos_sin_rojos(archivo, codigo):
    assert [h for h in hs(codigo + "\n", archivo) if h.nivel == "rojo"] == []


@pytest.mark.parametrize("archivo,codigo,nombre", [
    ("a.rs", "let kem = ml_kem::MlKem768::generate(&mut rng);", "ML-KEM"),
    ("a.rs", "use pqcrypto_mlkem::mlkem768;", "ML-KEM"),
    ("a.cs", "using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);", "ML-KEM"),
    ("a.cs", "using var s = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);", "ML-DSA"),
    ("a.swift", "let k = try XWingMLKEM768X25519.PrivateKey.generate()", "X-Wing"),
    ("a.c", "int t = EVP_PKEY_ML_KEM_768;", "ML-KEM-768"),
    ("a.c", 'x = "ML-DSA-65";', "ML-DSA-65"),
])
def test_verdes(archivo, codigo, nombre):
    verdes = [h.algoritmo for h in hs(codigo + "\n", archivo) if h.nivel == "verde"]
    assert any(nombre in a for a in verdes), verdes


def test_php_default_openssl_pkey_new_es_rsa_y_tamano_en_otra_linea():
    codigo = "<?php\n$k = openssl_pkey_new([\n    'private_key_bits' => 1024,\n    'private_key_type' => OPENSSL_KEYTYPE_RSA,\n]);\n"
    r = [h for h in hs(codigo, "a.php") if h.nivel == "rojo"]
    assert r and r[0].algoritmo == "RSA-1024" and r[0].regla == "PQC-RSA-002"
    assert alg("$k = openssl_pkey_new();\n", "a.php") == ["RSA"]


def test_c_openssl_tamano_en_otra_linea():
    codigo = ("EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\nEVP_PKEY_keygen_init(c);\n"
              "EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048);\n")
    assert "RSA-2048" in alg(codigo, "a.c")


def test_swift_tamano_en_otra_linea():
    codigo = "let attrs: [String: Any] = [\n  kSecAttrKeyType as String: kSecAttrKeyTypeRSA,\n  kSecAttrKeySizeInBits as String: 4096,\n]\n"
    assert "RSA-4096" in alg(codigo, "a.swift")


def test_hibrido_en_c_tapa_la_curva_clasica():
    assert hs('SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256");\n', "a.c")[0].nivel == "verde"
    assert alg('SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256");\n', "a.c") == []


def test_huellas_por_lenguaje_son_amarillo():
    for archivo, codigo in [("a.php", "$e = md5_file($ruta);"), ("a.php", "$id = md5(uniqid());"),
                            ("a.rb", "Digest::SHA1.file(ruta).hexdigest"), ("a.php", "$h = sha1($file);")]:
        niveles = [h.nivel for h in hs(codigo + "\n", archivo)]
        assert niveles and set(niveles) == {"amarillo"}, (codigo, niveles)


def test_licencia_en_encabezado_no_es_hallazgo():
    c = ("/*\n * Copyright (C) 1991-2, RSA Data Security, Inc. All rights reserved.\n"
         " * License to copy and use this software is granted. RSA MD5 Message-Digest Algorithm.\n */\n"
         "int main(void) { return 0; }\n")
    assert hs(c, "md5.c") == []
    # fuera del encabezado sí se marca
    assert alg(c + "MD5_Init(&ctx);\n", "md5.c") == ["MD5"]
    php = "<?php\n// Licensed under the MIT License\n// uses RSA and SHA-1 examples\n$x = 1;\n"
    assert hs(php, "a.php") == []
    # los comentarios ya no cuentan, con o sin licencia; el código sí
    assert alg("// usa RSA-2048\nint x;\n", "a.c") == []
    assert alg("int x = 1; // usa RSA-2048\nRSA_generate_key_ex(r, 2048, e, 0);\n", "a.c") == ["RSA-2048"]


def test_una_por_familia_por_linea_en_lenguajes():
    r = [h for h in hs("RSA_generate_key_ex(rsa, 2048, e, NULL); RSA_sign(a);\n", "a.c") if h.nivel == "rojo"]
    assert len(r) == 1


# --------------------------------------------------------------------- manifiestos
def _man(nombre: str, texto: str):
    return [(h.nivel, h.linea, h.evidencia["paquete"]) for h in escanear_manifiesto(nombre, texto, nombre)]


def test_cargo_toml():
    t = ('[package]\nname = "x"\n\n[dependencies]\nrsa = "0.9"\nring = { version = "0.17" }\nml-kem = "0.2"\n'
         'pqcrypto-kyber = "0.8"\nserde = "1"\n\n[dependencies.k256]\nversion = "0.13"\n\n[dev-dependencies]\n'
         'ed25519-dalek = "2"\noqs = "0.10"\n')
    r = _man("Cargo.toml", t)
    assert ("amarillo", 5, "rsa") in r and ("amarillo", 6, "ring") in r and ("amarillo", 11, "k256") in r
    assert ("amarillo", 15, "ed25519-dalek") in r
    assert ("verde", 7, "ml-kem") in r and ("amarillo", 8, "pqcrypto-kyber") in r and ("verde", 16, "oqs") in r
    assert all(p != "serde" for _, _, p in r)


def test_csproj():
    t = ('<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>\n<PackageReference Include="Portable.BouncyCastle" Version="1.9.0" />\n'
         '<PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />\n'
         '<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
         '<PackageReference Include="Pqc.MLKem.Net" Version="1.0" />\n</ItemGroup></Project>\n')
    r = _man("App.csproj", t)
    assert ("amarillo", 2, "Portable.BouncyCastle") in r and ("amarillo", 3, "BouncyCastle.Cryptography") in r
    assert ("verde", 5, "Pqc.MLKem.Net") in r
    assert all(p != "Newtonsoft.Json" for _, _, p in r)


def test_composer_gemfile_swiftpm():
    assert _man("composer.json", '{\n "require": {\n  "phpseclib/phpseclib": "^3.0",\n  "monolog/monolog": "^3"\n }\n}\n') \
        == [("amarillo", 3, "phpseclib/phpseclib")]
    r = _man("Gemfile", "source 'https://rubygems.org'\ngem 'jwt', '~> 2.7'\ngem 'rails'\ngem 'oqs'\n")
    assert r == [("amarillo", 2, "jwt"), ("verde", 4, "oqs")]
    r = _man("Package.swift",
             '.package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),\n'
             '.package(url: "https://github.com/x/liboqs-swift.git", from: "1.0.0"),\n'
             '.package(url: "https://github.com/apple/swift-log.git", from: "1.0.0"),\n')
    assert r == [("amarillo", 1, "swift-crypto"), ("verde", 2, "liboqs-swift")]


def test_escanear_carpeta_con_manifiestos_nuevos(tmp_path):
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nrsa = "0.9"\n')
    (tmp_path / "Gemfile").write_text("gem 'jwt'\n")
    (tmp_path / "App.csproj").write_text('<PackageReference Include="BouncyCastle.NetCore" Version="1.9" />\n')
    (tmp_path / "composer.json").write_text('{"require": {"firebase/php-jwt": "^6"}}')
    (tmp_path / "Package.swift").write_text('.package(url: "https://github.com/krzyzanowskim/CryptoSwift.git", from: "1.8.0")\n')
    encontrados = {h.archivo for h in escanear_ruta(tmp_path)}
    assert encontrados == {"Cargo.toml", "Gemfile", "App.csproj", "composer.json", "Package.swift"}
