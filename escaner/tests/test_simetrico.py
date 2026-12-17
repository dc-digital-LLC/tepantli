"""R16.1: familia nueva de cifrado simétrico débil (DES, 3DES, RC4, RC2, Blowfish y modo ECB).

Pruebas malas (deben salir con su regla PQC-SIM-*) y buenas (no deben salir) por lenguaje, más
comentarios, mensajes, contexto de prueba, que no se dupliquen las reglas de configuración
(PQC-IAC-005 y PQC-SVC-050) y que reportes, panel, CBOM y guía del conector conozcan la familia.
"""
from __future__ import annotations

import pytest

from tepantli.codigo import simetrico as S
from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def sim(texto: str, archivo: str) -> list:
    return [h for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-SIM-")]


# (archivo, código, regla esperada, algoritmo esperado)
MALOS = [
    # ---------------- Python: PyCryptodome / PyCrypto, cryptography, pyDes, M2Crypto
    ("a.py", "c = DES.new(llave, DES.MODE_CBC, iv)", "PQC-SIM-001", "DES"),
    ("a.py", "c = DES3.new(llave, DES3.MODE_CBC, iv)", "PQC-SIM-002", "3DES"),
    ("a.py", "c = ARC4.new(llave)", "PQC-SIM-003", "RC4"),
    ("a.py", "c = ARC2.new(llave, ARC2.MODE_CBC, iv)", "PQC-SIM-004", "RC2"),
    ("a.py", "c = Blowfish.new(llave, Blowfish.MODE_CBC, iv)", "PQC-SIM-005", "Blowfish"),
    ("a.py", "from Cryptodome.Cipher import AES, DES3", "PQC-SIM-002", "3DES"),
    ("a.py", "import Crypto.Cipher.ARC4", "PQC-SIM-003", "RC4"),
    ("a.py", "c = Cipher(algorithms.TripleDES(llave), modes.CBC(iv))", "PQC-SIM-002", "3DES"),
    ("a.py", "c = Cipher(algorithms.ARC4(llave), mode=None)", "PQC-SIM-003", "RC4"),
    ("a.py", "c = Cipher(algorithms.Blowfish(llave), modes.CBC(iv))", "PQC-SIM-005", "Blowfish"),
    ("a.py", "c = Cipher(algorithms.AES(llave), modes.ECB())", "PQC-SIM-006", "Modo ECB"),
    ("a.py", "c = AES.new(llave, AES.MODE_ECB)", "PQC-SIM-006", "Modo ECB"),
    ("a.py", "k = pyDes.triple_des(llave, pyDes.CBC, iv)", "PQC-SIM-002", "3DES"),
    ("a.py", "k = pyDes.des(llave)", "PQC-SIM-001", "DES"),
    ("a.py", "c = EVP.Cipher(alg='rc4', key=k, iv=b'', op=1)", "PQC-SIM-003", "RC4"),
    ("a.py", "c = EVP.Cipher(alg='des_ede3_cbc', key=k, iv=iv, op=1)", "PQC-SIM-002", "3DES"),
    # ---------------- Java / Kotlin / Scala (JCA y BouncyCastle)
    ("A.java", 'Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");', "PQC-SIM-002", "3DES"),
    ("A.java", 'Cipher c = Cipher.getInstance("TripleDES");', "PQC-SIM-002", "3DES"),
    ("A.java", 'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");', "PQC-SIM-001", "DES"),
    ("A.java", 'SecretKey k = KeyGenerator.getInstance("DES").generateKey();', "PQC-SIM-001", "DES"),
    ("A.java", 'SecretKeySpec s = new SecretKeySpec(bytes, "DESede");', "PQC-SIM-002", "3DES"),
    ("A.java", 'Cipher c = Cipher.getInstance("RC4");', "PQC-SIM-003", "RC4"),
    ("A.java", 'Cipher c = Cipher.getInstance("ARCFOUR");', "PQC-SIM-003", "RC4"),
    ("A.java", 'Cipher c = Cipher.getInstance("RC2/CBC/PKCS5Padding");', "PQC-SIM-004", "RC2"),
    ("A.java", 'Cipher c = Cipher.getInstance("Blowfish/CBC/PKCS5Padding");', "PQC-SIM-005", "Blowfish"),
    ("A.java", 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");', "PQC-SIM-006", "Modo ECB"),
    ("A.java", 'Cipher c = Cipher.getInstance("AES");', "PQC-SIM-006", "Modo ECB"),
    ("A.java", 'SecretKeyFactory f = SecretKeyFactory.getInstance("PBEWithSHA1AndDESede");', "PQC-SIM-002", "3DES"),
    ("A.java", 'SecretKeyFactory f = SecretKeyFactory.getInstance("PBEWithSHA1AndRC2_40");', "PQC-SIM-004", "RC2"),
    ("A.java", "BlockCipher e = new DESedeEngine();", "PQC-SIM-002", "3DES"),
    ("A.java", "StreamCipher e = new RC4Engine();", "PQC-SIM-003", "RC4"),
    ("A.java", "BlockCipher e = new BlowfishEngine();", "PQC-SIM-005", "Blowfish"),
    ("a.kt", 'val c = Cipher.getInstance("DESede/ECB/PKCS5Padding")', "PQC-SIM-002", "3DES"),
    ("a.scala", 'val c = Cipher.getInstance("RC4")', "PQC-SIM-003", "RC4"),
    # ---------------- C# y VB.NET
    ("a.cs", "using var t = TripleDES.Create();", "PQC-SIM-002", "3DES"),
    ("a.cs", "var t = new TripleDESCryptoServiceProvider();", "PQC-SIM-002", "3DES"),
    ("a.cs", "var d = new DESCryptoServiceProvider();", "PQC-SIM-001", "DES"),
    ("a.cs", "var d = DES.Create();", "PQC-SIM-001", "DES"),
    ("a.cs", "var r = RC2.Create();", "PQC-SIM-004", "RC2"),
    ("a.cs", "var r = new RC2CryptoServiceProvider();", "PQC-SIM-004", "RC2"),
    ("a.cs", "aes.Mode = CipherMode.ECB;", "PQC-SIM-006", "Modo ECB"),
    ("a.cs", "var c = aes.EncryptEcb(datos, PaddingMode.PKCS7);", "PQC-SIM-006", "Modo ECB"),
    ("a.cs", 'var c = CipherUtilities.GetCipher("DESede/CBC/PKCS7Padding");', "PQC-SIM-002", "3DES"),
    ("a.cs", "var e = new DesEdeEngine();", "PQC-SIM-002", "3DES"),
    ("a.vb", "Dim t = TripleDES.Create()", "PQC-SIM-002", "3DES"),
    ("a.vb", "Dim d As New DESCryptoServiceProvider()", "PQC-SIM-001", "DES"),
    ("a.vb", "aes.Mode = CipherMode.ECB", "PQC-SIM-006", "Modo ECB"),
    # ---------------- JavaScript / TypeScript (Node crypto, crypto-js, node-forge)
    ("a.js", "const c = crypto.createCipheriv('des-ede3-cbc', llave, iv);", "PQC-SIM-002", "3DES"),
    ("a.js", "const c = crypto.createCipheriv('des-ede-cbc', llave, iv);", "PQC-SIM-002", "3DES (2 llaves)"),
    ("a.js", "const c = crypto.createCipheriv('des-cbc', llave, iv);", "PQC-SIM-001", "DES"),
    ("a.js", "const c = crypto.createCipheriv('rc4', llave, null);", "PQC-SIM-003", "RC4"),
    ("a.js", "const c = crypto.createDecipheriv('rc2-cbc', llave, iv);", "PQC-SIM-004", "RC2"),
    ("a.js", "const c = crypto.createCipheriv('bf-cbc', llave, iv);", "PQC-SIM-005", "Blowfish"),
    ("a.js", "const c = crypto.createCipheriv('aes-128-ecb', llave, null);", "PQC-SIM-006", "Modo ECB"),
    ("a.ts", "const c = crypto.createCipheriv(`aes-256-ecb`, llave, null);", "PQC-SIM-006", "Modo ECB"),
    ("a.js", "const t = CryptoJS.TripleDES.encrypt(msg, llave);", "PQC-SIM-002", "3DES"),
    ("a.js", "const t = CryptoJS.DES.encrypt(msg, llave);", "PQC-SIM-001", "DES"),
    ("a.js", "const t = CryptoJS.RC4.encrypt(msg, llave);", "PQC-SIM-003", "RC4"),
    ("a.js", "const t = CryptoJS.AES.encrypt(msg, k, { mode: CryptoJS.mode.ECB });", "PQC-SIM-006", "Modo ECB"),
    ("a.js", "const c = forge.cipher.createCipher('3DES-CBC', llave);", "PQC-SIM-002", "3DES"),
    # ---------------- Go
    ("a.go", "b, err := des.NewTripleDESCipher(llave)", "PQC-SIM-002", "3DES"),
    ("a.go", "b, err := des.NewCipher(llave)", "PQC-SIM-001", "DES"),
    ("a.go", "c, err := rc4.NewCipher(llave)", "PQC-SIM-003", "RC4"),
    ("a.go", "b, err := blowfish.NewCipher(llave)", "PQC-SIM-005", "Blowfish"),
    ("a.go", 'import "crypto/rc4"', "PQC-SIM-003", "RC4"),
    # ---------------- C / C++ / Objective-C (OpenSSL, CryptoAPI/CNG, CommonCrypto)
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, k, iv);", "PQC-SIM-002", "3DES"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, k, iv);", "PQC-SIM-001", "DES"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, k, NULL);", "PQC-SIM-003", "RC4"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_rc2_cbc(), NULL, k, iv);", "PQC-SIM-004", "RC2"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), NULL, k, iv);", "PQC-SIM-005", "Blowfish"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, k, NULL);", "PQC-SIM-006", "Modo ECB"),
    ("a.cpp", 'EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "DES-EDE3-CBC", NULL);', "PQC-SIM-002", "3DES"),
    ("a.c", 'const EVP_CIPHER *c = EVP_get_cipherbyname("rc4");', "PQC-SIM-003", "RC4"),
    ("a.c", "DES_ede3_cbc_encrypt(in, out, len, &k1, &k2, &k3, &iv, DES_ENCRYPT);", "PQC-SIM-002", "3DES"),
    ("a.c", "DES_set_key_checked(&llave, &horario);", "PQC-SIM-001", "DES"),
    ("a.c", "RC4_set_key(&k, 16, datos);", "PQC-SIM-003", "RC4"),
    ("a.c", "BF_set_key(&k, 16, datos);", "PQC-SIM-005", "Blowfish"),
    ("a.c", "AES_ecb_encrypt(in, out, &k, AES_ENCRYPT);", "PQC-SIM-006", "Modo ECB"),
    ("a.c", "CryptGenKey(hProv, CALG_3DES, 0, &hKey);", "PQC-SIM-002", "3DES"),
    ("a.c", "CryptGenKey(hProv, CALG_RC4, 0, &hKey);", "PQC-SIM-003", "RC4"),
    ("a.c", "BCryptOpenAlgorithmProvider(&h, BCRYPT_DES_ALGORITHM, NULL, 0);", "PQC-SIM-001", "DES"),
    ("a.c", "BCryptOpenAlgorithmProvider(&h, BCRYPT_3DES_112_ALGORITHM, NULL, 0);", "PQC-SIM-002", "3DES (2 llaves)"),
    ("a.c", "BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, n, 0);", "PQC-SIM-006", "Modo ECB"),
    ("a.m", "CCCrypt(kCCEncrypt, kCCAlgorithm3DES, kCCOptionPKCS7Padding, k, n, iv, d, l, o, ol, &m);", "PQC-SIM-002", "3DES"),
    ("a.m", "CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, k, n, NULL, d, l, o, ol, &m);", "PQC-SIM-006", "Modo ECB"),
    # ---------------- Swift (CommonCrypto)
    ("a.swift", "let st = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), opc, k, n, iv, d, l, o, ol, &m)",
     "PQC-SIM-001", "DES"),
    ("a.swift", "let a = CCAlgorithm(kCCAlgorithmBlowfish)", "PQC-SIM-005", "Blowfish"),
    # ---------------- PHP (openssl, mcrypt, phpseclib)
    ("a.php", "<?php\n$c = openssl_encrypt($d, 'des-ede3-cbc', $k, 0, $iv);", "PQC-SIM-002", "3DES"),
    ("a.php", "<?php\n$c = openssl_encrypt($d, 'rc4', $k);", "PQC-SIM-003", "RC4"),
    ("a.php", "<?php\n$c = openssl_encrypt($d, \"bf-cbc\", $k, 0, $iv);", "PQC-SIM-005", "Blowfish"),
    ("a.php", "<?php\n$c = openssl_encrypt($d, 'aes-256-ecb', $k);", "PQC-SIM-006", "Modo ECB"),
    ("a.php", "<?php\n$n = openssl_cipher_iv_length('des');", "PQC-SIM-001", "DES"),
    ("a.php", "<?php\n$c = mcrypt_encrypt(MCRYPT_3DES, $k, $d, MCRYPT_MODE_CBC, $iv);", "PQC-SIM-002", "3DES"),
    ("a.php", "<?php\n$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_ECB);", "PQC-SIM-006", "Modo ECB"),
    ("a.php", "<?php\n$c = new TripleDES('cbc');", "PQC-SIM-002", "3DES"),
    ("a.php", "<?php\n$c = new \\phpseclib3\\Crypt\\RC4();", "PQC-SIM-003", "RC4"),
    ("a.php", "<?php\n$c = new AES('ecb');", "PQC-SIM-006", "Modo ECB"),
    # ---------------- Ruby (OpenSSL)
    ("a.rb", "c = OpenSSL::Cipher.new('des-ede3-cbc')", "PQC-SIM-002", "3DES"),
    ("a.rb", "c = OpenSSL::Cipher.new('rc4')", "PQC-SIM-003", "RC4"),
    ("a.rb", "c = OpenSSL::Cipher.new('bf-cbc')", "PQC-SIM-005", "Blowfish"),
    ("a.rb", "c = OpenSSL::Cipher.new('aes-128-ecb')", "PQC-SIM-006", "Modo ECB"),
    ("a.rb", "c = OpenSSL::Cipher::DES.new(:EDE3, :CBC)", "PQC-SIM-002", "3DES"),
    ("a.rb", "c = OpenSSL::Cipher::RC4.new", "PQC-SIM-003", "RC4"),
    ("a.rb", "c = OpenSSL::Cipher::AES.new(128, :ECB)", "PQC-SIM-006", "Modo ECB"),
    # ---------------- Rust (RustCrypto y crate openssl)
    ("a.rs", "let c = des::TdesEde3::new(&llave.into());", "PQC-SIM-002", "3DES"),
    ("a.rs", "let c = des::Des::new(&llave.into());", "PQC-SIM-001", "DES"),
    ("a.rs", "let mut c = rc4::Rc4::new(&llave.into());", "PQC-SIM-003", "RC4"),
    ("a.rs", "let c = blowfish::Blowfish::new_from_slice(&k).unwrap();", "PQC-SIM-005", "Blowfish"),
    ("a.rs", "let c = Cipher::des_ede3_cbc();", "PQC-SIM-002", "3DES"),
    ("a.rs", "let c = Cipher::aes_128_ecb();", "PQC-SIM-006", "Modo ECB"),
    ("a.rs", "type Enc = ecb::Encryptor<aes::Aes128>;", "PQC-SIM-006", "Modo ECB"),
    # ---------------- Perl (Crypt::*, CryptX, Crypt::CBC)
    ("a.pl", "use Crypt::DES;", "PQC-SIM-001", "DES"),
    ("a.pl", "my $c = Crypt::DES_EDE3->new($llave);", "PQC-SIM-002", "3DES"),
    ("a.pl", "my $c = Crypt::Blowfish->new($llave);", "PQC-SIM-005", "Blowfish"),
    ("a.pl", "my $c = Crypt::RC4->new($llave);", "PQC-SIM-003", "RC4"),
    ("a.pl", "my $c = Crypt::CBC->new(-key => $k, -cipher => 'Blowfish');", "PQC-SIM-005", "Blowfish"),
    ("a.pl", "my $c = Crypt::CBC->new(-key => $k, -cipher => 'DES');", "PQC-SIM-001", "DES"),
    ("a.pl", "my $m = Crypt::Mode::ECB->new('AES');", "PQC-SIM-006", "Modo ECB"),
    # ---------------- Lua (luaossl, lua-resty-string)
    ("a.lua", 'local c = cipher.new("des-ede3-cbc")', "PQC-SIM-002", "3DES"),
    ("a.lua", 'local c = require("openssl.cipher").new("rc4")', "PQC-SIM-003", "RC4"),
    ("a.lua", 'local a = aes:new(llave, nil, aes.cipher(128, "ecb"))', "PQC-SIM-006", "Modo ECB"),
    # ---------------- Delphi / Object Pascal (OpenSSL de Indy, DCPcrypt, LockBox)
    ("a.pas", "EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), nil, @k, @iv);", "PQC-SIM-002", "3DES"),
    ("a.pas", "Cifrador := TDCP_blowfish.Create(nil);", "PQC-SIM-005", "Blowfish"),
    ("a.pas", "Cifrador := TDCP_rc4.Create(nil);", "PQC-SIM-003", "RC4"),
    ("a.pas", "Codec.CipherDisplayName := 'native.3DES.2';", "PQC-SIM-002", "3DES"),   # LockBox 3 (R17.2)
    ("a.pas", "Codec.StreamCipherId := 'native.DES';", "PQC-SIM-001", "DES"),
    ("a.pas", "Codec.StreamCipherId := 'native.Blowfish';", "PQC-SIM-005", "Blowfish"),
    ("a.pas", "Cifrador.EncryptECB(Entrada, Salida);", "PQC-SIM-006", "Modo ECB"),
    # ---------------- VB6 (CryptoAPI)
    ("a.bas", "r = CryptGenKey(hProv, CALG_RC2, 0, hKey)", "PQC-SIM-004", "RC2"),
    ("a.bas", "r = CryptDeriveKey(hProv, CALG_DES, hHash, 0, hKey)", "PQC-SIM-001", "DES"),
]


@pytest.mark.parametrize("archivo,codigo,regla,algoritmo", MALOS)
def test_malos_salen_con_su_regla(archivo, codigo, regla, algoritmo):
    encontrados = sim(codigo, archivo)
    assert any(h.regla == regla and h.algoritmo == algoritmo for h in encontrados), \
        (archivo, codigo, [(h.regla, h.algoritmo) for h in encontrados])
    nivel = {r.id: r.nivel for r in S.REGLAS}[regla]
    assert all(h.nivel == {r.id: r.nivel for r in S.REGLAS}[h.regla] for h in encontrados)
    assert nivel in ("rojo", "amarillo")


def test_niveles_decididos():
    niveles = {r.algoritmo: r.nivel for r in S.REGLAS}
    assert niveles == {"DES": "rojo", "3DES": "rojo", "RC4": "rojo", "RC2": "rojo",
                       "Blowfish": "amarillo", "Modo ECB": "amarillo",
                       # R40 (O-072)
                       "IDEA": "rojo", "CAST5": "rojo", "RC5": "rojo"}


# (archivo, código) que NO deben dar ningún PQC-SIM
BUENOS = [
    ("a.py", "c = AES.new(llave, AES.MODE_GCM)"),
    ("a.py", "c = Cipher(algorithms.AES(llave), modes.GCM(iv))"),
    ("a.py", "aead = AESGCM(llave)"),
    ("a.py", "import bcrypt\nh = bcrypt.hashpw(clave, bcrypt.gensalt())"),
    ("a.py", "q = 'SELECT * FROM t ORDER BY fecha DESC'"),
    ("a.py", "descripcion = 'des'  # una etiqueta cualquiera"),
    ("a.py", "nombres = ['des', 'rc4', 'bf']"),
    ("a.py", "class Blowfish:\n    pass"),
    ("a.py", "# c = DES.new(llave)  -> ya no se usa"),
    ("a.py", 'def f():\n    """Antes usábamos DES3.new(llave) y modes.ECB()."""\n    return 1'),
    ("a.py", 'raise ValueError("des-ede3-cbc ya no se permite")'),
    ("a.py", "logging.warning('rc4 y aes-128-ecb están prohibidos')"),
    ("A.java", 'Cipher c = Cipher.getInstance("AES/GCM/NoPadding");'),
    ("A.java", 'Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");'),
    ("A.java", 'KeyGenerator g = KeyGenerator.getInstance("AES");'),
    ("A.java", 'Cipher c = Cipher.getInstance("ChaCha20-Poly1305");'),
    ("A.java", 'String descripcion = "DESCUENTO";'),
    ("A.java", '// Cipher.getInstance("DESede/CBC/PKCS5Padding")'),
    ("A.java", 'throw new IllegalArgumentException("DESede no está permitido");'),
    ("a.cs", "using var a = Aes.Create();\na.Mode = CipherMode.CBC;"),
    ("a.cs", "using var g = new AesGcm(llave, 16);"),
    ("a.cs", "var x = Describe(DESIGN);"),
    ("a.vb", "' Dim t = TripleDES.Create()"),
    ("a.js", "const c = crypto.createCipheriv('aes-256-gcm', llave, iv);"),
    ("a.js", "const c = crypto.createCipheriv('chacha20-poly1305', llave, iv, { authTagLength: 16 });"),
    ("a.js", "const hash = await bcrypt.hash(clave, 12);"),
    ("a.js", "/* createCipheriv('des-ede3-cbc') */"),
    ("a.js", "throw new Error('rc4 no soportado');"),
    ("a.go", "b, err := aes.NewCipher(llave)\ng, err := cipher.NewGCM(b)"),
    ("a.go", 'h, err := bcrypt.GenerateFromPassword(clave, bcrypt.DefaultCost)'),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, iv);"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, k, iv);"),
    ("a.c", "BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0);"),
    ("a.php", "<?php\n$h = crypt($clave, '$2y$10$' . $sal);\nif (CRYPT_BLOWFISH == 1) { echo 'ok'; }"),
    ("a.php", "<?php\n$h = password_hash($clave, PASSWORD_BCRYPT);"),
    ("a.php", "<?php\n$c = openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag);"),
    ("a.rb", "c = OpenSSL::Cipher.new('aes-256-gcm')"),
    ("a.rb", "h = BCrypt::Password.create(clave)"),
    ("a.rs", "let c = Aes256Gcm::new(&llave);"),
    ("a.pl", "my $c = Crypt::CBC->new(-key => $k, -cipher => 'Crypt::Cipher::AES');"),
    ("a.pl", "# my $c = Crypt::DES->new($k);"),
    ("a.lua", '-- local c = cipher.new("des-ede3-cbc")'),
    ("a.lua", 'local c = cipher.new("aes-256-gcm")'),
    ("a.pas", "{ Cifrador := TDCP_blowfish.Create(nil); }"),
    ("a.pas", "Cifrador := TDCP_rijndael.Create(nil);"),
]


@pytest.mark.parametrize("archivo,codigo", BUENOS)
def test_buenos_no_salen(archivo, codigo):
    assert sim(codigo, archivo) == [], [(h.regla, h.linea, h.algoritmo) for h in sim(codigo, archivo)]


def test_un_hallazgo_de_cifrado_por_linea_mas_el_modo():
    # "DES/ECB/..." es DES (rojo) y además ECB (amarillo); nunca DES y 3DES a la vez.
    hs = sim('Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");', "A.java")
    assert sorted(h.regla for h in hs) == ["PQC-SIM-001", "PQC-SIM-006"]
    hs = sim("const c = crypto.createCipheriv('des-ede3-cbc', k, iv);", "a.js")
    assert [h.regla for h in hs] == ["PQC-SIM-002"]


def test_import_y_uso_cuentan_una_vez():
    hs = sim("from Crypto.Cipher import DES3\n\nc = DES3.new(k, DES3.MODE_CBC, iv)\n", "a.py")
    assert [(h.regla, h.linea) for h in hs] == [("PQC-SIM-002", 3)]


def test_otras_familias_siguen_igual():
    hs = escanear_texto('SecretKeyFactory.getInstance("PBEWithMD5AndDES");', "A.java")
    assert {h.regla for h in hs} == {"PQC-MD5-001", "PQC-SIM-001"}
    hs = escanear_texto('Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");', "A.java")
    assert [h.regla for h in hs] == ["PQC-RSA-001"]


def test_textos_sin_promesas_ni_precios():
    import re
    from tepantli.reportes import textos
    for r in S.REGLAS:
        for es in (r.explicacion_es, r.arreglo_es):
            assert not re.search(textos.PROHIBIDAS_ES, es, re.I), (r.id, es)
        for en in (r.explicacion_en, r.arreglo_en):
            assert not re.search(textos.PROHIBIDAS_EN, en, re.I), (r.id, en)
        for t in (r.explicacion_es, r.arreglo_es, r.explicacion_en, r.arreglo_en):
            assert "$" not in t and "USD" not in t and "MXN" not in t


# ---------------------------------------------------------------- configuración: no duplicar IAC-005 / SVC-050
def test_no_duplica_cifrados_de_nginx():
    texto = "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ciphers 'RC4-SHA:DES-CBC3-SHA:HIGH';\n}\n"
    hs = escanear_texto(texto, "nginx.conf")
    assert any(h.regla == "PQC-IAC-005" for h in hs)
    assert not any(h.regla.startswith("PQC-SIM-") for h in hs)


def test_no_duplica_java_security():
    texto = ("jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, MD5withRSA, DH keySize < 1024, \\\n"
             "    EC keySize < 224, 3DES_EDE_CBC, anon, NULL\n"
             "jdk.security.legacyAlgorithms=SHA1, RSA keySize < 2048, DSA keySize < 2048, DES, DESede, RC4\n")
    hs = escanear_texto(texto, "java.security")
    assert not any(h.regla.startswith("PQC-SIM-") for h in hs)


def test_openssl_cnf_y_yaml_sin_llamadas_no_salen():
    assert sim("CipherString = DEFAULT:!RC4:!3DES:!DES\n", "openssl.cnf") == []
    assert sim("cifrados_prohibidos: [DES, 3DES, RC4, Blowfish]\n", "app.yml") == []


# ---------------------------------------------------------------- contexto de prueba (nivel_efectivo)
def test_en_pruebas_baja_a_amarillo(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "cifra.py").write_text("c = DES3.new(k, DES3.MODE_CBC, iv)\n", encoding="utf-8")
    (tmp_path / "tests" / "test_cifra.py").write_text("c = ARC4.new(k)\n", encoding="utf-8")
    hs = {h.archivo: h for h in escanear_ruta(tmp_path) if h.regla.startswith("PQC-SIM-")}
    from tepantli.modelo import nivel_efectivo
    prod, prueba = hs["src/cifra.py"], hs["tests/test_cifra.py"]
    assert nivel_efectivo(prod.nivel, prod.contexto) == "rojo"
    assert prueba.contexto and prueba.contexto != "produccion"
    assert nivel_efectivo(prueba.nivel, prueba.contexto) == "amarillo"


def test_ignorar_respeta_el_comentario():
    assert sim("c = ARC4.new(k)  # pqc-scan: ignorar (protocolo viejo del banco)\n", "a.py") == []


def test_salidas_no_llevan_codigo_y_cbom_usa_primitiva():
    from tepantli.codigo import salidas
    from tepantli.modelo import Resultado
    hs = sim("c = ARC4.new(llave_secreta_123)\nd = AES.new(k, AES.MODE_ECB)\n", "a.py")
    res = Resultado(tipo="codigo", objetivo=".", hallazgos=hs)
    cbom = salidas.cbom(res)
    prims = {c["cryptoProperties"]["algorithmProperties"]["primitive"]
             for c in cbom["components"] if c.get("type") == "cryptographic-asset"}
    assert {"stream-cipher", "block-cipher"} <= prims
    import json
    assert "llave_secreta_123" not in json.dumps(salidas.sarif(res))


# ---------------------------------------------------------------- reportes, panel y conector
def test_familia_sim_tiene_nombre_y_catalogos():
    from tepantli.reportes import eua, plan, reglas, resumen, resumen_en, tecnico, textos
    assert {plan.familia(r.id) for r in S.REGLAS} == {"SIM"}
    es, en = textos.NOMBRE_FAMILIA["SIM"]
    assert "DES" in es and "DES" in en
    assert "SIM" in plan.FAM_NUM and "SIM" in tecnico._FAM_ES and eua._FAM["SIM"]["nombre"] == en
    assert "SIM" in resumen._CATALOGO and "SIM" in resumen_en.CATALOGO
    cat = [r for r in reglas.catalogo() if r["id"].startswith("PQC-SIM-")]
    assert len(cat) == len(S.REGLAS) == 9 and {r["grupo"] for r in cat} == {"simetrico"}
    assert all("ML-KEM" not in r["arreglo_es"] for r in cat)


def test_resumen_del_dueno_usa_su_ficha():
    from tepantli.reportes import resumen
    h = {"regla": "PQC-SIM-002", "nivel": "rojo", "archivo": "a.py", "linea": 1, "algoritmo": "3DES",
         "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x", "arreglo_en": "y"}
    for idioma, palabra in (("es", "cifrados"), ("en", "encrypted")):
        p = resumen.resumen_dueno([{"hallazgos": [h]}], idioma=idioma)["problemas"][0]
        assert palabra in p["titulo"].lower() and "SIM" not in p["titulo"].split()
        assert "AES-256" in p["que_hacer"] and ("cuántic" in p["que_hacer"] or "quantum" in p["que_hacer"])


def test_guia_del_conector_no_manda_a_ml_kem():
    from tepantli.mcp import guias
    for regla, fam in (("PQC-SIM-001", "SIM"), ("PQC-SIM-006", "ECB")):
        g = guias.guia(fam, regla, "src/cifra.py")
        texto = " ".join(g["pasos"])
        assert "AES-256" in texto and "GCM" in texto and "ML-KEM" not in texto


def test_reglas_md_al_dia():
    from pathlib import Path
    from tepantli.reportes import reglas
    md = (Path(__file__).resolve().parents[1] / "REGLAS.md").read_text(encoding="utf-8")
    assert md == reglas.a_markdown()
    for r in S.REGLAS:
        assert f"`{r.id}`" in md
