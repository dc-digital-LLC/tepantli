"""R40.1: mal uso de cifrado en el código (PQC-MALUSO-*): IV/nonce fijo, sal fija y llave escrita en el código.

Fragmentos escritos desde cero. Los negativos importan tanto como los positivos: menos falsas alarmas primero.
"""
import pytest

from tepantli.codigo import maluso
from tepantli.codigo.escaner import escanear_texto
from tepantli.reportes import reglas


def _mu(texto, rel):
    return [h for h in escanear_texto(texto, rel) if h.regla.startswith("PQC-MALUSO")]


def _ids(texto, rel):
    return [(h.regla, h.nivel) for h in _mu(texto, rel)]


ROJO_NONCE = ("PQC-MALUSO-001", "rojo")
AMARILLO_IV = ("PQC-MALUSO-002", "amarillo")
SAL = ("PQC-MALUSO-003", "amarillo")
LLAVE = ("PQC-MALUSO-004", "rojo")

SI = [
    # Python: pyca/cryptography
    ('c = Cipher(algorithms.AES(k), modes.GCM(b"\\x00" * 12))\n', "a.py", ROJO_NONCE),
    ('c = Cipher(algorithms.AES(k), modes.CTR(bytes(16)))\n', "a.py", ROJO_NONCE),
    ('c = Cipher(algorithms.AES(k), modes.CBC(b"0123456789abcdef"))\n', "a.py", AMARILLO_IV),
    ('ct = AESGCM(k).encrypt(b"123456789012", datos, None)\n', "a.py", ROJO_NONCE),
    ('aead = ChaCha20Poly1305(k)\nNONCE = bytes(12)\nct = aead.encrypt(NONCE, datos, None)\n', "a.py", ROJO_NONCE),
    ('a = AESGCM(b"0123456789abcdef0123456789abcdef")\n', "a.py", LLAVE),
    ('c = Cipher(algorithms.AES("0123456789abcdef".encode()), modo)\n', "a.py", LLAVE),
    ('k = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"sal-fija", iterations=600000)\n', "a.py", SAL),
    ('k = Scrypt(salt=b"sal", length=32, n=2**14, r=8, p=1)\n', "a.py", SAL),
    ('k = hashlib.pbkdf2_hmac("sha256", pw, b"sal", 600000)\n', "a.py", SAL),
    # Python: PyCryptodome
    ('c = AES.new(llave, AES.MODE_CBC, b"0000000000000000")\n', "a.py", AMARILLO_IV),
    ('c = AES.new(llave, AES.MODE_GCM, nonce=bytes(12))\n', "a.py", ROJO_NONCE),
    ('c = ChaCha20_Poly1305.new(key=llave, nonce=b"\\x00" * 12)\n', "a.py", ROJO_NONCE),
    # Java / Kotlin
    ('var p = new GCMParameterSpec(128, new byte[12]);\n', "A.java", ROJO_NONCE),
    ('var c = Cipher.getInstance("AES/CBC/PKCS5Padding");\nvar p = new IvParameterSpec(new byte[16]);\n', "A.java", AMARILLO_IV),
    ('var p = new IvParameterSpec("0123456789abcdef".getBytes());\n', "A.java", AMARILLO_IV),
    ('var c = Cipher.getInstance("ChaCha20-Poly1305");\nvar p = new IvParameterSpec(new byte[12]);\n', "A.java", ROJO_NONCE),
    ('var k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");\n', "A.java", LLAVE),
    ('var k = new SecretKeySpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, "AES");\n', "A.java", LLAVE),
    ('var s = new PBEKeySpec(pw, "sal".getBytes(), 600000, 256);\n', "A.java", SAL),
    ('val p = GCMParameterSpec(128, ByteArray(12))\n', "A.kt", ROJO_NONCE),
    # Node
    ("const c = crypto.createCipheriv('aes-256-gcm', llave, Buffer.alloc(12));\n", "a.js", ROJO_NONCE),
    ("const c = crypto.createCipheriv('chacha20-poly1305', llave, Buffer.from('123456789012'), o);\n", "a.ts", ROJO_NONCE),
    ("const c = crypto.createCipheriv('aes-256-cbc', llave, '0123456789abcdef');\n", "a.js", AMARILLO_IV),
    ("const c = crypto.createCipheriv('aes-256-cbc', 'clave-escrita-de-32-bytes-123456', iv);\n", "a.js", LLAVE),
    ("const k = crypto.pbkdf2Sync(pw, 'sal-fija', 600000, 32, 'sha256');\n", "a.js", SAL),
    ("const k = crypto.scryptSync(pw, Buffer.from('sal'), 32);\n", "a.mjs", SAL),
    # Go
    ("ct := gcm.Seal(nil, make([]byte, 12), datos, nil)\n", "a.go", ROJO_NONCE),
    ("nonce := make([]byte, gcm.NonceSize())\nct := gcm.Seal(nil, nonce, datos, nil)\n", "a.go", ROJO_NONCE),
    ("m := cipher.NewCBCEncrypter(b, make([]byte, aes.BlockSize))\n", "a.go", AMARILLO_IV),
    ('b, _ := aes.NewCipher([]byte("0123456789abcdef"))\n', "a.go", LLAVE),
    ('k := pbkdf2.Key([]byte(pw), []byte("sal"), 600000, 32, sha256.New)\n', "a.go", SAL),
    ('k, _ := pbkdf2.Key(sha256.New, pw, []byte("sal"), 600000, 32)\n', "a.go", SAL),
    ('k := argon2.IDKey([]byte(pw), []byte("sal"), 1, 64*1024, 4, 32)\n', "a.go", SAL),
]


@pytest.mark.parametrize("texto,rel,esperado", SI)
def test_positivos(texto, rel, esperado):
    assert esperado in _ids(texto, rel), (texto, _ids(texto, rel))


NO = [
    # Valores aleatorios: nunca avisan
    ("c = Cipher(algorithms.AES(k), modes.GCM(os.urandom(12)))\n", "a.py"),
    ("c = Cipher(algorithms.AES(k), modes.CBC(secrets.token_bytes(16)))\n", "a.py"),
    ("nonce = os.urandom(12)\nct = AESGCM(k).encrypt(nonce, d, None)\n", "a.py"),
    ("c = AES.new(llave, AES.MODE_GCM)\n", "a.py"),
    ("c = AES.new(llave, AES.MODE_CBC, iv=get_random_bytes(16))\n", "a.py"),
    ("salt = os.urandom(16)\nk = hashlib.pbkdf2_hmac('sha256', pw, salt, 600000)\n", "a.py"),
    ("byte[] iv = new byte[12];\nnew SecureRandom().nextBytes(iv);\nvar p = new GCMParameterSpec(128, iv);\n", "A.java"),
    ("val iv = ByteArray(12)\nSecureRandom().nextBytes(iv)\nval p = GCMParameterSpec(128, iv)\n", "A.kt"),
    ("const c = crypto.createCipheriv('aes-256-gcm', llave, crypto.randomBytes(12));\n", "a.js"),
    ("const iv = Buffer.alloc(16);\ncrypto.randomFillSync(iv);\nconst c = crypto.createCipheriv('aes-256-cbc', k, iv);\n", "a.js"),
    ("nonce := make([]byte, gcm.NonceSize())\nif _, err := io.ReadFull(rand.Reader, nonce); err != nil {\n}\n"
     "ct := gcm.Seal(nonce, nonce, datos, nil)\n", "a.go"),
    ("nonce := make([]byte, 12)\nrand.Read(nonce)\nct := aead.Seal(nil, nonce, datos, nil)\n", "a.go"),
    ("key := make([]byte, 32)\nrand.Read(key)\nb, _ := aes.NewCipher(key)\n", "a.go"),
    # Llaves y sales que llegan de fuera
    ("a = AESGCM(llave)\n", "a.py"),
    ('var k = new SecretKeySpec(bytes, "AES");\n', "A.java"),
    ('var k = new SecretKeySpec("secreto".getBytes(), "HmacSHA256");\n', "A.java"),   # HMAC: no es de este tema
    ("var s = new PBEKeySpec(pw, sal, 600000, 256);\n", "A.java"),
    # HKDF con sal fija o sin sal: RFC 5869 lo acepta
    ('k = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"app-v1", info=b"x").derive(m)\n', "a.py"),
    ("k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'x').derive(m)\n", "a.py"),
    # ECB no lleva IV; secretbox.Seal tiene otra firma
    ("const c = crypto.createCipheriv('aes-128-ecb', llave, null);\n", "a.js"),
    ("out := secretbox.Seal(nil, make([]byte, 10), &nonce, &llave)\n", "a.go"),
    # Comentarios, «ignorar» y otros tipos de archivo
    ('# c = AESGCM(b"0123456789abcdef")\n', "a.py"),
    ('// var p = new GCMParameterSpec(128, new byte[12]);\n', "A.java"),
    ('c = AESGCM(b"0123456789abcdef")  # pqc-scan: ignorar\n', "a.py"),
    ('c = AESGCM(b"0123456789abcdef")\n', "notas.md"),
    # Un nombre fijo que se usa en otra parte (podría rellenarse): conservador, no avisa
    ('IV = bytes(16)\nrellenar(IV)\nc = Cipher(algorithms.AES(k), modes.CBC(IV))\n', "a.py"),
    # Un nombre asignado dos veces no es «fijo»
    ("iv = bytes(16)\niv = os.urandom(16)\nc = Cipher(algorithms.AES(k), modes.CBC(iv))\n", "a.py"),
]


@pytest.mark.parametrize("texto,rel", NO)
def test_negativos(texto, rel):
    assert _mu(texto, rel) == [], (texto, _ids(texto, rel))


@pytest.mark.parametrize("texto,rel", [
    ('a = AESGCM(b"MiLlaveSuperSecreta0123456789AB!")\n', "a.py"),
    ('var k = new SecretKeySpec("MiLlaveSuperSecreta0123456789AB!".getBytes(), "AES");\n', "A.java"),
    ("const c = crypto.createCipheriv('aes-256-cbc', 'MiLlaveSuperSecreta0123456789AB!', iv);\n", "a.js"),
    ('b, _ := aes.NewCipher([]byte("MiLlaveSuperSecreta0123456789AB!"))\n', "a.go"),
    ('var k = new SecretKeySpec(new byte[]{77, 105, 76, 108}, "AES");\n', "A.java"),
])
def test_el_valor_de_la_llave_nunca_sale(texto, rel):
    (h,) = [h for h in _mu(texto, rel) if h.regla == "PQC-MALUSO-004"]
    d = h.a_dict(incluir_fragmento=True)
    todo = repr(d)
    assert "MiLlaveSuperSecreta" not in todo and "77, 105" not in todo, d
    assert "<oculto>" in d.get("fragmento", "")
    assert h.archivo == rel and h.linea == 1


def test_sal_y_nonce_tambien_salen_tapados():
    for t, rel in (('k = hashlib.pbkdf2_hmac("sha256", pw, b"SalSecreta", 1)\n', "a.py"),
                   ('c = Cipher(algorithms.AES(k), modes.GCM(b"NonceSecreto"))\n', "a.py")):
        (h,) = _mu(t, rel)
        assert "Secret" not in repr(h.a_dict(incluir_fragmento=True))


def test_un_aviso_por_regla_y_linea():
    hs = _mu('c = Cipher(algorithms.AES(b"0123456789abcdef"), modes.GCM(bytes(12)))\n', "a.py")
    assert sorted(h.regla for h in hs) == ["PQC-MALUSO-001", "PQC-MALUSO-004"]


def test_textos_es_en_y_catalogo():
    cat = {r["id"]: r for r in reglas.catalogo()}
    for id_, nivel, clave, des, den in maluso.CATALOGO:
        assert cat[id_]["nivel"] == nivel and cat[id_]["grupo"] == "maluso"
        assert des and den and all(t.strip() for t in maluso.T[clave])
    assert [r[0] for r in maluso.CATALOGO] == ["PQC-MALUSO-001", "PQC-MALUSO-002", "PQC-MALUSO-003", "PQC-MALUSO-004"]
    (h,) = _mu('c = Cipher(algorithms.AES(k), modes.GCM(bytes(12)))\n', "a.py")
    assert "GCM" in h.explicacion_es and "GCM" in h.explicacion_en and h.arreglo_es and h.arreglo_en
    assert h.evidencia["familia"] == "MALUSO"


def test_archivo_de_prueba_usa_el_contexto_existente(tmp_path):
    from tepantli.codigo.escaner import escanear_ruta
    (tmp_path / "test_cifra.py").write_text('c = AESGCM(b"0123456789abcdef")\n', encoding="utf-8")
    (tmp_path / "app.py").write_text('c = AESGCM(b"0123456789abcdef")\n', encoding="utf-8")
    hs = {h.archivo: h for h in escanear_ruta(tmp_path) if h.regla == "PQC-MALUSO-004"}
    assert hs["test_cifra.py"].contexto == "prueba" and hs["app.py"].contexto == "produccion"


def test_tapar_cadena_sin_cerrar_r40_revisor():
    from tepantli.codigo.maluso import tapar
    assert "SECRETO" not in tapar('k = AESGCM(b"""SECRETO')
    assert "SECRETO" not in tapar("k = AESGCM(b'SECRETO")


def test_rendimiento_muchos_candidatos_r40_revisor():
    import time
    from tepantli.codigo.maluso import revisar
    t = "\n".join(f"n{i} = b'a'*12\nc{i} = Cipher(algorithms.AES(k), modes.GCM(n{i}))" for i in range(3000))
    ini = time.time()
    assert revisar(t, "a.py")
    assert time.time() - ini < 10
