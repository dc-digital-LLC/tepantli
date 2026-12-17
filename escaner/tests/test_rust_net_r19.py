"""R19.19: Rust (ring, rsa, RustCrypto, rustls, aws-lc-rs) y .NET. Código inventado."""
from __future__ import annotations

from tepantli.codigo.dependencias import escanear_manifiesto
from tepantli.codigo.escaner import escanear_texto


def r(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo)]


def dep(nombre, texto):
    return [(h.regla, h.nivel, h.linea) for h in escanear_manifiesto(nombre, texto, nombre)]


# ---------------------------------------------------------------- Rust
def test_rust_ring_rsa_y_rustcrypto():
    assert r("let k = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &d, &rng)?;\n", "a.rs")[0] == ("PQC-RS-002", "amarillo")  # O-074: firma
    assert r("signature::UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, k);\n", "a.rs") == [("PQC-RS-001", "rojo")]
    assert r("let k = rsa::RsaPrivateKey::new(&mut rng, 2048)?;\n", "a.rs")[0][0] == "PQC-RS-001"
    # O-074: lo que firma (ECDSA, Ed25519) es amarillo; X25519 intercambia llaves: rojo
    assert r("let s = p256::ecdsa::SigningKey::random(&mut rng);\n", "a.rs") == [("PQC-RS-002", "amarillo")]
    assert r("let s = ed25519_dalek::SigningKey::generate(&mut rng);\n", "a.rs") == [("PQC-RS-002", "amarillo")]
    assert r("let s = x25519_dalek::EphemeralSecret::random();\n", "a.rs") == [("PQC-RS-002", "rojo")]
    assert r("let v = signature::UnparsedPublicKey::new(&signature::ED25519, k);\n", "a.rs") == [("PQC-RS-002", "amarillo")]
    assert r("let k = PrivateDecryptingKey::generate(KeySize::Rsa2048)?;\n", "a.rs") == [("PQC-RS-001", "rojo")]


def test_rust_postcuantico_verde():
    for t in ("let (dk, ek) = MlKem768::generate(&mut rng);\n", "let k = aws_lc_rs::kem::DecapsulationKey::generate(&ML_KEM_768)?;\n",
              "let k = MlDsa65::key_gen(&mut rng);\n"):
        assert [n for _, n in r(t, "a.rs")] == ["verde"], t
    assert not r("// let s = p256::ecdsa::SigningKey::random(&mut rng);\n", "a.rs")


RS = "let p = rustls::crypto::CryptoProvider {\n    kx_groups: %s,\n    ..rustls::crypto::ring::default_provider()\n};\n"


def test_rustls_kx_groups_sin_mlkem():
    t = RS % "vec![&rustls::crypto::ring::kx_group::X25519, &rustls::crypto::ring::kx_group::SECP256R1]"
    assert r(t, "a.rs") == [("PQC-RS-010", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert r(RS % "vec![aws_lc_rs::kx_group::X25519]", "a.rs") == [("PQC-RS-010", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert r(RS % "rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec()", "a.rs") == [("PQC-RS-010", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_rustls_kx_groups_multilinea():
    t = "let p = rustls::crypto::CryptoProvider {\n    kx_groups: vec![\n        &kx_group::X25519,\n        &kx_group::SECP384R1,\n    ],\n    ..d\n};\n"
    assert [(a, n) for a, n in r(t, "a.rs")] == [("PQC-RS-010", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_rustls_kx_groups_con_mlkem_o_por_defecto_no_marca():
    ok = RS % "vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519]"
    assert [n for _, n in r(ok, "a.rs")] == ["verde"]
    assert not [x for x in r(RS % "rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec()", "a.rs") if x[0] == "PQC-RS-010"]
    assert "PQC-RS-010" not in [x for x, _ in r("let kx_groups = vec![X25519];\n", "otro.rs")]   # sin rustls no se mira
    assert not r("// kx_groups: vec![X25519]\nuse rustls;\n", "a.rs")
    assert not r(RS % "vec![&X25519] // pqc-scan: ignorar", "a.rs")


def test_cargo_rustls_version():
    assert dep("Cargo.toml", '[dependencies]\nrustls = "0.21"\n') == [("PQC-DEP-022", "amarillo", 2)]
    assert dep("Cargo.toml", '[dependencies]\nrustls = { version = "0.22.4", features = ["ring"] }\n') == [("PQC-DEP-022", "amarillo", 2)]
    assert not dep("Cargo.toml", '[dependencies]\nrustls = "0.23"\n')
    assert not dep("Cargo.toml", '[dependencies]\nrustls = "0.23.10"\n')   # mínimo: puede resolver a una más nueva
    assert not dep("Cargo.toml", '[dependencies]\nrustls = "0.23.27"\n')


def test_cargo_lock_rustls_version():
    lock = '[[package]]\nname = "rustls"\nversion = "0.23.10"\n\n[[package]]\nname = "rustls-pemfile"\nversion = "1.0.0"\n'
    assert dep("Cargo.lock", lock) == [("PQC-DEP-022", "amarillo", 2)]
    assert not dep("Cargo.lock", lock.replace("0.23.10", "0.23.22"))
    assert not dep("Cargo.lock", lock.replace("0.23.10", "0.23.49"))


# ---------------------------------------------------------------- .NET
def test_dotnet_certificados():
    assert r("var k = cert.GetECDsaPrivateKey();\n", "a.cs") == [("PQC-CS-002", "amarillo")]  # O-074: ECDSA firma
    assert r("using var k = cert.GetRSAPublicKey();\n", "a.cs") == [("PQC-CS-001", "rojo")]
    assert r("var a = CngAlgorithm.ECDsaP256;\n", "a.cs")[0] == ("PQC-CS-002", "amarillo")  # O-074: firma
    assert r("var a = CngKey.Create(CngAlgorithm.Rsa);\n", "a.cs")[0] == ("PQC-CS-001", "rojo")
    assert r("var r = RSA.Create(2048);\n", "a.cs") == [("PQC-CS-001", "rojo")]
    assert r("var e = ECDiffieHellman.Create();\n", "a.cs") == [("PQC-CS-002", "rojo")]
    assert r("var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);\n", "a.cs")[0] == ("PQC-CS-002", "amarillo")


def test_dotnet_postcuantico_y_sin_asimetrica():
    for t in ("var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\n", "var k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);\n",
              "var k = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);\n"):
        assert [n for _, n in r(t, "a.cs")] == ["verde"], t
    assert not r("var c = new X509Certificate2(path);\nvar a = Aes.Create();\nvar h = SHA256.Create();\n", "a.cs")
    assert not r("// var k = cert.GetECDsaPrivateKey();\n", "a.cs")


def test_bouncycastle_csharp_version():
    def cs(v, nombre="BouncyCastle.Cryptography"):
        return f'<Project><ItemGroup>\n<PackageReference Include="{nombre}" Version="{v}" />\n</ItemGroup></Project>'
    assert dep("x.csproj", cs("2.4.0")) == [("PQC-DEP-021", "amarillo", 2)]
    assert dep("x.csproj", cs("2.5.0")) == [("PQC-DEP-001", "amarillo", 2)]   # trae PQC, pero se revisa para qué se usa
    assert dep("x.csproj", cs("2.6.2")) == [("PQC-DEP-001", "amarillo", 2)]
    assert dep("x.csproj", cs("1.9.0", "Portable.BouncyCastle")) == [("PQC-DEP-001", "amarillo", 2)]
