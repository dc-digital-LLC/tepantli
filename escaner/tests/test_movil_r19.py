"""R19.11: Swift (CryptoKit/Security), Android en Java y Kotlin, Dart/Flutter. Código inventado."""
from __future__ import annotations

from tepantli.codigo.dependencias import escanear_manifiesto, es_manifiesto
from tepantli.codigo.escaner import escanear_texto


def r(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo)]


# ---------------------------------------------------------------- Swift
def test_swift_cryptokit_y_security():
    assert r("let k = P256.Signing.PrivateKey()\n", "A.swift") == [("PQC-SW-002", "amarillo")]  # O-074: firma
    assert r("let k = Curve25519.KeyAgreement.PrivateKey()\n", "A.swift") == [("PQC-SW-002", "rojo")]
    assert r("let k = SecureEnclave.P256.Signing.PrivateKey()\n", "A.swift") == [("PQC-SW-002", "amarillo")]
    assert r("let a = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]\n", "A.swift") == [("PQC-SW-001", "rojo")]
    assert r("let a = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom]\n", "A.swift") == [("PQC-SW-002", "rojo")]


def test_swift_hpke():
    assert r("let s = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AESGCM_128)\n", "A.swift") == [("PQC-SW-004", "rojo")]
    assert r("let s = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)\n", "A.swift") == [("PQC-SW-004", "rojo")]


def test_swift_postcuantico_y_sin_cripto_asimetrica():
    for t in ("let k = try MLKEM768.PrivateKey()\n", "let k = try MLDSA65.PrivateKey()\n",
              "let k = try MLKEM1024.PrivateKey()\n", "let k = try MLDSA87.PrivateKey()\n"):
        assert [n for _, n in r(t, "A.swift")] == ["verde"], t
    assert not r("let h = SHA256.hash(data: d)\nlet b = try AES.GCM.seal(d, using: key)\n", "A.swift")
    assert not r("// let k = P256.Signing.PrivateKey()\n", "A.swift")


# ---------------------------------------------------------------- Android (Java y Kotlin)
def test_android_java_keyproperties():
    j = 'KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");\n'
    assert r(j, "A.java") == [("PQC-AND-002", "rojo")]
    j = 'KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");\n'
    assert r(j, "A.java") == [("PQC-AND-001", "rojo")]
    assert r("b.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP);\n", "A.java") == [("PQC-AND-001", "rojo")]
    assert r("KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_XDH);\n", "A.java") == [("PQC-AND-002", "rojo")]


def test_android_kotlin_keyproperties_y_xdh():
    assert r('val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")\n', "A.kt") == [("PQC-KT-002", "rojo")]
    assert r("KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_XDH)\n", "A.kt") == [("PQC-KT-002", "rojo")]


def test_android_literales_y_ecdsa():
    assert [n for _, n in r('KeyPairGenerator.getInstance("RSA", "AndroidKeyStore");\n', "A.java")] == ["rojo"]
    # R36: además de ECDSA, el consejo amarillo de agilidad (algoritmo escrito literal).
    # O-074: ECDSA solo firma -> amarillo (criterio único por uso).
    assert r('Signature s = Signature.getInstance("SHA256withECDSA");\n', "A.java") == [("PQC-ECC-003", "amarillo"), ("PQC-AGIL-001", "amarillo")]
    assert [n for _, n in r('val s = Signature.getInstance("SHA256withECDSA")\n', "A.kt")] == ["amarillo", "amarillo"]


def test_android_aes_y_hmac_no_marcan():
    for t in ('KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");\n',
              "KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, \"AndroidKeyStore\");\n",
              "// KeyProperties.KEY_ALGORITHM_EC\n"):
        assert not r(t, "A.java"), t


# ---------------------------------------------------------------- Dart / Flutter
def test_dart_pointycastle():
    assert r("final g = RSAKeyGenerator();\n", "a.dart") == [("PQC-DART-001", "rojo")]
    assert r("final s = RSASigner(SHA256Digest(), '0609608648016503040201');\n", "a.dart") == [("PQC-DART-001", "rojo")]
    for t in ("final g = ECKeyGenerator();\n", "final a = ECDHBasicAgreement();\n"):
        assert r(t, "a.dart") == [("PQC-DART-002", "rojo")], t
    assert r("final s = ECDSASigner(SHA256Digest());\n", "a.dart") == [("PQC-DART-002", "amarillo")]  # O-074: firma


def test_dart_cryptography():
    assert r("final a = Ecdsa.p256(Sha256());\n", "a.dart") == [("PQC-DART-002", "amarillo")]  # O-074: firma
    assert r("final a = RsaPss(Sha256());\n", "a.dart") == [("PQC-DART-001", "rojo")]
    assert [n for _, n in r("final a = Ed25519();\n", "a.dart")] == ["amarillo"]  # O-074: firma
    assert [n for _, n in r("final a = X25519();\n", "a.dart")] == ["rojo"]


def test_dart_sin_asimetrica_no_marca():
    assert not r("final a = AesGcm.with256bits();\nfinal h = Sha256();\n", "a.dart")
    assert not r("// final g = RSAKeyGenerator();\n", "a.dart")


def test_pubspec():
    t = "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  pointycastle: ^3.9.1\n  cryptography: ^2.7.0\n  http: ^1.2.0\ndev_dependencies:\n  test: any\n"
    h = escanear_manifiesto("pubspec.yaml", t, "pubspec.yaml")
    assert [(x.regla, x.linea) for x in h] == [("PQC-DEP-001", 5), ("PQC-DEP-001", 6)]
    assert es_manifiesto("pubspec.yaml") and es_manifiesto("pubspec.lock")
    assert not escanear_manifiesto("pubspec.yaml", "name: pointycastle\ndescription: x\nflutter:\n  pointycastle: 1\n", "pubspec.yaml")
    assert not escanear_manifiesto("pubspec.yaml", "dependencies:\n  # pointycastle: ^3.0.0\n  http: any\n", "pubspec.yaml")


def test_pubspec_lock():
    t = 'packages:\n  pointycastle:\n    dependency: "direct main"\n    source: hosted\n    version: "3.9.1"\n  http:\n    version: "1.2.0"\n'
    h = escanear_manifiesto("pubspec.lock", t, "pubspec.lock")
    assert [(x.regla, x.linea) for x in h] == [("PQC-DEP-001", 2)]


# ---------------------------------------------------------------- Revisor (R19.14 y R19.11)
def test_swift_hpke_xwing_es_verde_no_rojo():
    t = "let s = HPKE.Ciphersuite(kem: .XWingMLKEM768X25519_SHA256_AES_GCM_256, kdf: .HKDF_SHA256, aead: .AESGCM_256)\n"
    res = r(t, "A.swift")
    assert res and all(n == "verde" for _, n in res) and ("PQC-SW-004", "rojo") not in res, res


def test_dart_encrypt_y_aes_no_se_marcan():
    # `encrypt` (paquete de AES) y `Encrypter` no son RSA ni curvas: no deben marcarse
    assert not r("final e = Encrypter(AES(key));\nfinal c = e.encrypt('x', iv: iv);\n", "a.dart")
    t = "name: app\ndependencies:\n  encrypt: ^5.0.3\n  http: ^1.2.0\n"
    assert not escanear_manifiesto("pubspec.yaml", t, "pubspec.yaml")
