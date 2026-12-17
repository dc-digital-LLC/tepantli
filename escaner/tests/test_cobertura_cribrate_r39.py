"""R39 (O-071): huecos de cobertura por librería (RSA, curvas elípticas y DH primero).

Cada regla nueva tiene aquí fragmentos que SÍ deben avisar y fragmentos parecidos que NO. Todos están escritos desde cero.
"""
import pytest

from tepantli.codigo import cobertura
from tepantli.codigo.escaner import escanear_texto


def _ids(texto: str, rel: str) -> set[tuple[str, str]]:
    return {(h.regla, h.nivel) for h in escanear_texto(texto + "\n", rel)}


def _fams(texto: str, rel: str) -> set[str]:
    return {h.categoria for h in escanear_texto(texto + "\n", rel)}


SI = [
    # Java: clases *Spec
    ("var p = new ECParameterSpec(c, g, n, 1);", "A.java", "PQC-JCA-002"),
    ("var p = new ECPrivateKeySpec(s, params);", "A.java", "PQC-JCA-002"),
    ("var p = new ECPublicKeySpec(w, params);", "A.java", "PQC-JCA-002"),
    ("var p = new ECGenParameterSpec(nombre);", "A.java", "PQC-JCA-002"),
    ("var p = new ECFieldF2m(m);", "A.java", "PQC-JCA-002"),
    ("var p = new EdECPrivateKeySpec(NamedParameterSpec.ED25519, b);", "A.java", "PQC-JCA-002"),
    ("val p = ECParameterSpec(c, g, n, 1)", "A.kt", "PQC-KT-002"),
    ("var p = new DHParameterSpec(p, g);", "A.java", "PQC-JCA-003"),
    ("var p = new DHGenParameterSpec(2048, 256);", "A.java", "PQC-JCA-003"),
    ("var k = KEM.getInstance(\"DHKEM\");", "A.java", "PQC-JCA-003"),
    ("var p = new OAEPParameterSpec(\"SHA-256\", \"MGF1\", spec, src);", "A.java", "PQC-JCA-001"),
    ("var p = new PSSParameterSpec(\"SHA-256\", \"MGF1\", spec, 32, 1);", "A.java", "PQC-JCA-001"),
    ("var p = AlgorithmParameters.getInstance(\"PSS\");", "A.java", "PQC-JCA-001"),
    ("var k = new DESKeySpec(b);", "A.java", "PQC-SIM-001"),
    ("var k = new DESedeKeySpec(b);", "A.java", "PQC-SIM-002"),
    ("var p = new RC2ParameterSpec(40);", "A.java", "PQC-SIM-004"),
    # .NET
    ("var h = new HMACSHA1(llave);", "a.cs", "PQC-HMAC-001"),
    ("var h = new HMACMD5(llave);", "a.cs", "PQC-HMAC-002"),
    ("var m = new PKCS1MaskGenerationMethod();", "a.cs", "PQC-CS-001"),
    ("var k = CngKey.Import(b, CngKeyBlobFormat.EccPrivateBlob);", "a.cs", "PQC-CS-002"),
    # pyca
    ("r = padding.OAEP(mgf=padding.MGF1(h), algorithm=h, label=None)", "a.py", "PQC-RSA-003"),
    ("s = k.sign(d, padding.PKCS1v15(), hashes.SHA256())", "a.py", "PQC-RSA-003"),
    ("r = padding.PSS(mgf=padding.MGF1(h), salt_length=32)", "a.py", "PQC-RSA-003"),
    ("n = DHParameterNumbers(p, g)", "a.py", "PQC-DH-001"),
    ("n = EllipticCurvePrivateNumbers(v, pub)", "a.py", "PQC-ECC-003"),
    # Node y Go
    ("const c = crypto.publicEncrypt(k, b);", "a.js", "PQC-RSA-003"),
    ("const c = crypto.privateDecrypt(k, b);", "a.js", "PQC-RSA-003"),
    ("const c = crypto.privateEncrypt(k, b);", "a.js", "PQC-RSA-003"),
    ("const c = crypto.publicDecrypt(k, b);", "a.js", "PQC-RSA-003"),
    ("const k = forge.pki.privateKeyFromPem(pem);", "a.js", "PQC-RSA-003"),
    ("k, _ := x509.ParsePKCS1PrivateKey(der)", "a.go", "PQC-RSA-003"),
    ("k, _ := x509.ParsePKCS1PublicKey(der)", "a.go", "PQC-RSA-003"),
    ("b := x509.MarshalPKCS1PrivateKey(k)", "a.go", "PQC-RSA-003"),
    # OpenSSL C
    ("EC_KEY *k = EC_KEY_new_by_curve_name(nid);", "a.c", "PQC-C-002"),
    ("EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);", "a.c", "PQC-C-002"),
    ("EC_GROUP_set_asn1_flag(g, OPENSSL_EC_NAMED_CURVE);", "a.c", "PQC-C-002"),
    ("EC_KEY_set_private_key(k, bn);", "a.c", "PQC-C-002"),
    ("EC_KEY_set_public_key(k, pt);", "a.c", "PQC-C-002"),
    ("EC_KEY_oct2key(k, buf, n, ctx);", "a.c", "PQC-C-002"),
    ("EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid);", "a.c", "PQC-C-002"),
    ("EVP_PKEY_assign_EC_KEY(pk, k);", "a.c", "PQC-C-002"),
    ("EVP_PKEY *k = EVP_EC_gen(nombre);", "a.c", "PQC-C-002"),
    ("k = PEM_read_bio_ECPrivateKey(b, 0, 0, 0);", "a.c", "PQC-C-002"),
    ("n = i2d_EC_PUBKEY(k, &p);", "a.c", "PQC-C-002"),
    ("EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx, 2048);", "a.c", "PQC-C-003"),
    ("EVP_PKEY_CTX_set0_dh_kdf_oid(ctx, oid);", "a.c", "PQC-C-003"),
    ("DH *d = DH_new_by_nid(NID_ffdhe2048);", "a.c", "PQC-C-003"),
    ("DH_set0_pqg(d, p, q, g);", "a.c", "PQC-C-003"),
    ("EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, 2048);", "a.c", "PQC-C-003"),
    ("EVP_PKEY_assign_DSA(pk, d);", "a.c", "PQC-C-003"),
    ("DH *d = d2i_DHparams(0, &p, n);", "a.c", "PQC-C-003"),
]


@pytest.mark.parametrize("texto,rel,regla", SI)
def test_positivas(texto, rel, regla):
    assert regla in {r for r, _ in _ids(texto, rel)}, (texto, _ids(texto, rel))


NO = [
    # Java: especificaciones sin llave asimétrica ni algoritmo roto
    ("var p = new X509EncodedKeySpec(b);", "A.java"),
    ("var p = new PKCS8EncodedKeySpec(b);", "A.java"),
    ("var p = new GCMParameterSpec(128, iv);", "A.java"),
    ("var p = new IvParameterSpec(iv);", "A.java"),
    ("var p = new SecretKeySpec(b, \"AES\");", "A.java"),
    ("var p = new PBEKeySpec(pw, sal, 600000, 256);", "A.java"),
    ("var p = AlgorithmParameters.getInstance(\"AES\");", "A.java"),
    # .NET
    ("var h = new HMACSHA256(llave);", "a.cs"),
    ("var h = new HMACSHA512(llave);", "a.cs"),
    ("var m = new MaskGenerationMethodNoRelacionado();", "a.cs"),
    ("var f = CngKeyBlobFormat.GenericPrivateBlob;", "a.cs"),
    # pyca
    ("h = hashes.Hash(hashes.SHA256())", "a.py"),
    ("m = mgf1_cache(x)", "a.py"),
    ("c = AESGCM(k).encrypt(n, d, None)", "a.py"),
    # Node y Go
    ("const c = crypto.publicEncryptCount + 1;", "a.js"),
    ("const c = crypto.createCipheriv('aes-256-gcm', k, iv);", "a.js"),
    ("function publicEncrypt(datos) { return datos; }", "a.js"),
    ("def privateDecrypt(self):", "a.py"),
    ("c, _ := x509.ParseCertificate(der)", "a.go"),
    ("h := sha256.New()", "a.go"),
    # OpenSSL C
    ("EC_KEY_free(k);", "a.c"),
    ("EC_KEY_up_ref(k);", "a.c"),
    ("EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256());", "a.c"),
    ("EVP_PKEY_CTX_set_params(ctx, params);", "a.c"),
    ("X509 *c = d2i_X509(0, &p, n);", "a.c"),
]


@pytest.mark.parametrize("texto,rel", NO)
def test_negativas(texto, rel):
    assert not _ids(texto, rel), (texto, _ids(texto, rel))


def test_hmac_sha1_no_toca_hmac_sha256():
    assert not _ids("var h = new HMACSHA256(k); var g = new HMACSHA384(k);", "a.cs")


def test_assign_no_se_nombra_ecdsa():
    algs = {h.algoritmo for h in escanear_texto("EVP_PKEY_assign_EC_KEY(pk, k);\n", "a.c")}
    assert "ECDSA" not in algs


@pytest.mark.parametrize("texto", [
    "var k = CompositeMLDsa.GenerateKey(algoritmo);",
    "var k = CompositeMLKem.GenerateKey(algoritmo);",
    "var a = CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pss;",
    "var a = CompositeMLDsaAlgorithm.MLDsa44WithEd25519;",
    "var a = CompositeMLKemAlgorithm.MLKem768WithX25519;",
])
def test_composite_dotnet_sale_en_verde(texto):
    r = _ids(texto, "a.cs")
    assert r and {n for _, n in r} == {"verde"}, r


def test_composite_no_tapa_el_rsa_de_otra_linea():
    r = _ids("var k = CompositeMLDsa.GenerateKey(a);\nvar r = RSA.Create(2048);", "a.cs")
    assert ("PQC-CS-001", "rojo") in r or any(n == "rojo" for _, n in r)


def test_tabla_de_cobertura_sin_ruido_y_qv_completo():
    for fila in cobertura.calcular():
        assert fila["neutro"][0] == fila["neutro"][1], fila     # ningún neutral con aviso
        assert fila["qv"][0] == fila["qv"][1], fila             # RSA/ECC/DH: sin huecos en esta lista
        assert fila["pq"][0] == fila["pq"][1], fila


def test_ya_no_hay_huecos_conocidos():
    # el único hueco que quedaba (MD2 en Java) se cerró en R40 (O-072, PQC-MD4-001)
    assert cobertura.faltantes() == []
