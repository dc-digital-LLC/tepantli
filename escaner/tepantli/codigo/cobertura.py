"""Cobertura del escáner de código por librería (R39, O-071).

Cada librería tiene una lista de fragmentos de una línea, escritos desde cero para Tepantli a partir de los nombres
públicos de su API (documentación de pyca/cryptography, JCA, Go, .NET, OpenSSL y Node). Cada fragmento dice qué
tipo de cosa es:

  - `qv`: algoritmo que una computadora cuántica rompe (RSA, curvas elípticas, DH, DSA, Ed25519...)
  - `debil`: algoritmo roto hoy (MD5, SHA-1, DES, 3DES, RC2, RC4...) o cifrado mal usado (R40.1: IV/nonce o sal fijos,
    llave escrita en el código)
  - `pq`: algoritmo postcuántico (debe salir en verde)
  - `neutro`: llamada que NO debe avisar nada (AES-GCM, SHA-256, X.509 sin llave...)

`calcular()` corre el propio escáner sobre cada fragmento y cuenta cuántos salieron como se esperaba. La tabla de
`REGLAS.md` sale de aquí: no se escribe a mano. Mide si sale un aviso en esa línea con argumentos de relleno: no mide
falsos positivos en código real ni reemplaza el banco de pruebas. cribrate (Apache-2.0) se usó solo para planear qué
huecos buscar y no entra al paquete.
"""
from __future__ import annotations

# (librería, extensión del archivo, [(tipo, fragmento), ...])
LIBRERIAS: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("pyca/cryptography (Python)", ".py", [
        ("qv", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"),
        ("qv", "k = ec.generate_private_key(ec.SECP256R1())"),
        ("qv", "p = dh.generate_parameters(generator=2, key_size=2048)"),
        ("qv", "k = dsa.generate_private_key(key_size=2048)"),
        ("qv", "k = Ed25519PrivateKey.generate()"),
        ("qv", "k = X25519PrivateKey.generate()"),
        ("qv", "s = k.sign(datos, padding.PKCS1v15(), hashes.SHA256())"),
        ("qv", "c = k.encrypt(m, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))"),
        ("qv", "r = padding.PSS(mgf=padding.MGF1(h), salt_length=32)"),
        ("qv", "m = padding.MGF1(algorithm=hashes.SHA256())"),
        ("qv", "n = DHParameterNumbers(p, g)"),
        ("qv", "n = EllipticCurvePublicNumbers(x, y, curva)"),
        ("qv", "c = k.exchange(ec.ECDH(), otra)"),
        ("debil", "h = hashes.Hash(hashes.MD5())"),
        ("debil", "h = hashes.Hash(hashes.SHA1())"),
        ("debil", "a = algorithms.TripleDES(llave)"),
        ("debil", "a = algorithms.ARC4(llave)"),
        ("debil", "a = algorithms.IDEA(llave)"),
        ("debil", "a = algorithms.CAST5(llave)"),
        ("debil", 'h = hashlib.new("md4")'),
        ("debil", "m = hmac.new(llave, datos, hashlib.sha1)"),
        ("debil", 'c = Cipher(algorithms.AES(llave), modes.GCM(b"\\x00" * 12))'),        # R40.1: mal uso
        ("debil", 'c = Cipher(algorithms.AES(llave), modes.CBC(b"0123456789abcdef"))'),
        ("debil", 'a = AESGCM(b"0123456789abcdef0123456789abcdef")'),
        ("debil", 'k = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"sal-fija", iterations=600000)'),
        ("neutro", "h = hashes.Hash(hashes.SHA256())"),
        ("neutro", "c = AESGCM(llave).encrypt(nonce, datos, None)"),
        ("neutro", "c = Cipher(algorithms.AES(llave), modes.GCM(os.urandom(12)))"),
        ("neutro", "k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'x').derive(m)"),
    ]),
    ("JCA (Java)", ".java", [
        ("qv", 'var g = KeyPairGenerator.getInstance("RSA");'),
        ("qv", 'var g = KeyPairGenerator.getInstance("EC");'),
        ("qv", 'var g = KeyPairGenerator.getInstance("DH");'),
        ("qv", 'var f = KeyFactory.getInstance("RSA");'),
        ("qv", 'var c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'),
        ("qv", 'var s = Signature.getInstance("SHA256withECDSA");'),
        ("qv", 'var a = KeyAgreement.getInstance("ECDH");'),
        ("qv", 'var p = new ECGenParameterSpec(nombre);'),
        ("qv", 'var p = new ECParameterSpec(curva, g, n, 1);'),
        ("qv", 'var p = new ECPrivateKeySpec(s, params);'),
        ("qv", 'var p = new ECPublicKeySpec(w, params);'),
        ("qv", 'var p = new ECFieldFp(primo);'),
        ("qv", 'var p = new DHParameterSpec(p, g);'),
        ("qv", 'var p = new DHPublicKeySpec(y, p, g);'),
        ("qv", 'var p = new DHPrivateKeySpec(x, p, g);'),
        ("qv", 'var p = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);'),
        ("qv", 'var p = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);'),
        ("qv", 'var k = KEM.getInstance("DHKEM");'),
        ("qv", 'var p = AlgorithmParameters.getInstance("OAEP");'),
        ("debil", 'var d = MessageDigest.getInstance("MD5");'),
        ("debil", 'var d = MessageDigest.getInstance("SHA-1");'),
        ("debil", 'var d = MessageDigest.getInstance("MD2");'),
        ("debil", 'var c = Cipher.getInstance("IDEA/CBC/PKCS5Padding");'),
        ("debil", 'var m = Mac.getInstance("HmacSHA1");'),
        ("debil", 'var c = Cipher.getInstance("DESede/CBC/PKCS5Padding");'),
        ("debil", 'var k = new DESKeySpec(bytes);'),
        ("debil", 'var k = new DESedeKeySpec(bytes);'),
        ("debil", 'var p = new RC2ParameterSpec(40);'),
        ("debil", 'var p = new GCMParameterSpec(128, new byte[12]);'),                  # R40.1: mal uso
        ("debil", 'var p = new IvParameterSpec(new byte[16]);'),
        ("debil", 'var k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");'),
        ("debil", 'var s = new PBEKeySpec(pw, "sal".getBytes(), 600000, 256);'),
        ("pq", 'var g = KeyPairGenerator.getInstance("ML-KEM-768");'),
        ("pq", 'var g = KeyPairGenerator.getInstance("ML-DSA-65");'),
        ("neutro", 'var c = Cipher.getInstance("AES/GCM/NoPadding");'),
        ("neutro", 'var d = MessageDigest.getInstance("SHA-256");'),
        ("neutro", 'var p = new GCMParameterSpec(128, iv);'),
        ("neutro", 'var p = new X509EncodedKeySpec(bytes);'),
        ("neutro", 'var p = new SecretKeySpec(bytes, "AES");'),
    ]),
    ("Node.js (node:crypto)", ".js", [
        ("qv", "const p = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });"),
        ("qv", "const p = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });"),
        ("qv", "const p = crypto.generateKeyPairSync('ed25519');"),
        ("qv", "const p = crypto.generateKeyPairSync('x25519');"),
        ("qv", "const d = crypto.createDiffieHellman(2048);"),
        ("qv", "const e = crypto.createECDH('prime256v1');"),
        ("qv", "const c = crypto.publicEncrypt(llave, datos);"),
        ("qv", "const c = crypto.privateDecrypt(llave, datos);"),
        ("qv", "const c = crypto.privateEncrypt(llave, datos);"),
        ("qv", "const c = crypto.publicDecrypt(llave, datos);"),
        ("qv", "const s = crypto.createSign('RSA-SHA256');"),
        ("qv", "const k = forge.pki.privateKeyFromPem(pem);"),
        ("debil", "const h = crypto.createHash('md5');"),
        ("debil", "const h = crypto.createHash('sha1');"),
        ("debil", "const c = crypto.createCipheriv('des-ede3-cbc', llave, iv);"),
        ("debil", "const c = crypto.createCipheriv('cast5-cbc', llave, iv);"),
        ("debil", "const c = crypto.createCipheriv('idea-cbc', llave, iv);"),
        ("debil", "const h = crypto.createHmac('sha1', llave);"),
        ("debil", "const c = crypto.createCipheriv('aes-256-gcm', llave, Buffer.alloc(12));"),   # R40.1: mal uso
        ("debil", "const k = crypto.pbkdf2Sync(pw, 'sal-fija', 600000, 32, 'sha256');"),
        ("pq", "const p = crypto.generateKeyPairSync('ml-dsa-65');"),
        ("neutro", "const h = crypto.createHash('sha256');"),
        ("neutro", "const c = crypto.createCipheriv('aes-256-gcm', llave, iv);"),
        ("neutro", "const r = crypto.randomBytes(32);"),
        ("neutro", "const c = crypto.createCipheriv('aes-256-gcm', llave, crypto.randomBytes(12));"),
    ]),
    ("Go (biblioteca estándar)", ".go", [
        ("qv", "k, _ := rsa.GenerateKey(rand.Reader, 2048)"),
        ("qv", "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)"),
        ("qv", "k, _ := ecdh.P256().GenerateKey(rand.Reader)"),
        ("qv", "pub, priv, _ := ed25519.GenerateKey(nil)"),
        ("qv", "k, _ := x509.ParsePKCS1PrivateKey(der)"),
        ("qv", "k, _ := x509.ParsePKCS1PublicKey(der)"),
        ("qv", "der := x509.MarshalPKCS1PrivateKey(k)"),
        ("qv", "c, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)"),
        ("qv", "s, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, hash)"),
        ("qv", "err := dsa.GenerateParameters(&p, rand.Reader, dsa.L2048N256)"),
        ("debil", "h := md5.New()"),
        ("debil", "h := sha1.New()"),
        ("debil", "c, _ := des.NewCipher(llave)"),
        ("debil", "c, _ := rc4.NewCipher(llave)"),
        ("debil", 'import "golang.org/x/crypto/md4"'),
        ("debil", 'import "golang.org/x/crypto/cast5"'),
        ("debil", "m := hmac.New(sha1.New, llave)"),
        ("debil", "ct := gcm.Seal(nil, make([]byte, 12), datos, nil)"),                  # R40.1: mal uso
        ("debil", 'c, _ := aes.NewCipher([]byte("0123456789abcdef"))'),
        ("pq", "k, _ := mlkem.GenerateKey768()"),
        ("neutro", "h := sha256.New()"),
        ("neutro", "c, _ := aes.NewCipher(llave)"),
        ("neutro", "c, _ := x509.ParseCertificate(der)"),
    ]),
    (".NET (System.Security.Cryptography)", ".cs", [
        ("qv", "var k = RSA.Create(2048);"),
        ("qv", "var k = new RSACryptoServiceProvider(2048);"),
        ("qv", "var k = ECDsa.Create(ECCurve.NamedCurves.nistP256);"),
        ("qv", "var k = ECDiffieHellman.Create();"),
        ("qv", "var k = new DSACryptoServiceProvider();"),
        ("qv", "var m = new PKCS1MaskGenerationMethod();"),
        ("qv", "var k = CngKey.Import(blob, CngKeyBlobFormat.EccPrivateBlob);"),
        ("qv", "var r = k.Encrypt(datos, RSAEncryptionPadding.OaepSHA256);"),
        ("debil", "var h = new HMACSHA1(llave);"),
        ("debil", "var h = new HMACMD5(llave);"),
        ("debil", "var h = MD5.Create();"),
        ("debil", "var h = SHA1.Create();"),
        ("debil", "var c = TripleDES.Create();"),
        ("debil", "var c = DES.Create();"),
        ("debil", "var c = RC2.Create();"),
        ("pq", "var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);"),
        ("pq", "var k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);"),
        ("pq", "var k = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);"),
        ("pq", "var k = CompositeMLDsa.GenerateKey(algoritmo);"),
        ("pq", "var k = CompositeMLKem.GenerateKey(algoritmo);"),
        ("neutro", "var h = new HMACSHA256(llave);"),
        ("neutro", "var c = new AesGcm(llave, 16);"),
        ("neutro", "var h = SHA256.Create();"),
    ]),
    ("OpenSSL (C)", ".c", [
        ("qv", "RSA_generate_key_ex(rsa, 2048, e, NULL);"),
        ("qv", "EVP_PKEY *k = EVP_RSA_gen(2048);"),
        ("qv", "EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);"),
        ("qv", "EC_KEY *k = EC_KEY_new_by_curve_name(nid);"),
        ("qv", "EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);"),
        ("qv", "EC_KEY_set_private_key(k, bn);"),
        ("qv", "EC_KEY_set_public_key(k, punto);"),
        ("qv", "EC_KEY_oct2key(k, buf, largo, ctx);"),
        ("qv", "EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid);"),
        ("qv", "EVP_PKEY_assign_EC_KEY(pk, k);"),
        ("qv", "EVP_PKEY *k = EVP_EC_gen(nombre);"),
        ("qv", "EC_KEY *k = PEM_read_bio_ECPrivateKey(b, NULL, NULL, NULL);"),
        ("qv", "DH *d = DH_new();"),
        ("qv", "DH_generate_parameters_ex(d, 2048, DH_GENERATOR_2, NULL);"),
        ("qv", "EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx, 2048);"),
        ("qv", "DH *d = d2i_DHparams(NULL, &p, largo);"),
        ("qv", "DSA_generate_key(d);"),
        ("qv", "EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, 2048);"),
        ("qv", "EVP_PKEY_assign_DSA(pk, d);"),
        ("qv", "ECDSA_sign(0, hash, largo, sig, &slen, k);"),
        ("qv", "ECDH_compute_key(sal, 32, punto, k, NULL);"),
        ("debil", "const EVP_MD *m = EVP_md5();"),
        ("debil", "const EVP_MD *m = EVP_sha1();"),
        ("debil", "const EVP_CIPHER *c = EVP_des_cbc();"),
        ("debil", "const EVP_CIPHER *c = EVP_rc4();"),
        ("debil", "const EVP_MD *m = EVP_md4();"),
        ("debil", "const EVP_CIPHER *c = EVP_idea_cbc();"),
        ("debil", "const EVP_CIPHER *c = EVP_cast5_cbc();"),
        ("debil", "const EVP_CIPHER *c = EVP_rc5_32_12_16_cbc();"),
        ("pq", 'EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");'),
        ("pq", 'EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);'),
        ("neutro", "const EVP_MD *m = EVP_sha256();"),
        ("neutro", "const EVP_CIPHER *c = EVP_aes_256_gcm();"),
        ("neutro", "EC_KEY_free(k);"),
        ("neutro", "EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256());"),
    ]),
]

TIPOS = ("qv", "debil", "pq", "neutro")


def _acierta(tipo: str, hallazgos) -> bool:
    niveles = {h.nivel for h in hallazgos}
    if tipo == "neutro":
        return not niveles
    if tipo == "pq":
        return niveles == {"verde"}
    return bool(niveles & {"rojo", "amarillo"})


def calcular() -> list[dict]:
    """Corre el escáner sobre cada fragmento. Devuelve, por librería, `{tipo: (aciertos, total)}`."""
    from .escaner import escanear_texto
    salida = []
    for nombre, ext, frags in LIBRERIAS:
        cuenta = {t: [0, 0] for t in TIPOS}
        for tipo, texto in frags:
            cuenta[tipo][1] += 1
            if _acierta(tipo, escanear_texto(texto + "\n", "fragmento" + ext)):
                cuenta[tipo][0] += 1
        salida.append({"libreria": nombre, **{t: tuple(v) for t, v in cuenta.items()}})
    return salida


def faltantes() -> list[tuple[str, str, str]]:
    """Fragmentos que no salieron como se esperaba: (librería, tipo, fragmento). Sirve para ver los huecos."""
    from .escaner import escanear_texto
    return [(n, t, x) for n, ext, fr in LIBRERIAS for t, x in fr
            if not _acierta(t, escanear_texto(x + "\n", "fragmento" + ext))]
