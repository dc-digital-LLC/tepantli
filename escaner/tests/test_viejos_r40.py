"""Cifrados y hashes viejos que faltaban (R40, O-072): IDEA, CAST5, RC5, MD2, MD4 en rojo; HMAC-SHA1 y HMAC-MD5 en amarillo.

Cada fragmento es mínimo y escrito para esta prueba. Los negativos vigilan que palabras como «idea» o «cast» en texto normal no avisen.
"""
import pytest

from tepantli.codigo.escaner import escanear_texto


def hall(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto + "\n", archivo)]


ROJOS = [
    # IDEA
    ('c = crypto.createCipheriv("idea-cbc", k, iv)', "a.js", "PQC-SIM-007"),
    ('c = Cipher.getInstance("IDEA/CBC/PKCS5Padding");', "A.java", "PQC-SIM-007"),
    ("a = algorithms.IDEA(k)", "a.py", "PQC-SIM-007"),
    ("const EVP_CIPHER *c = EVP_idea_cbc();", "a.c", "PQC-SIM-007"),
    # CAST5
    ('c = crypto.createCipheriv("cast5-cbc", k, iv)', "a.js", "PQC-SIM-008"),
    ("a = algorithms.CAST5(k)", "a.py", "PQC-SIM-008"),
    ("from Crypto.Cipher import CAST", "a.py", "PQC-SIM-008"),
    ('import "golang.org/x/crypto/cast5"', "a.go", "PQC-SIM-008"),
    ("const EVP_CIPHER *c = EVP_cast5_cbc();", "a.c", "PQC-SIM-008"),
    ('c = Cipher.getInstance("CAST5");', "A.java", "PQC-SIM-008"),
    # RC5
    ('c = crypto.createCipheriv("rc5-cbc", k, iv)', "a.js", "PQC-SIM-009"),
    ('c = Cipher.getInstance("RC5");', "A.java", "PQC-SIM-009"),
    ("const EVP_CIPHER *c = EVP_rc5_32_12_16_cbc();", "a.c", "PQC-SIM-009"),
    ("var e = new RC532Engine();", "a.cs", "PQC-SIM-009"),
    # MD2 / MD4
    ('var d = MessageDigest.getInstance("MD2");', "A.java", "PQC-MD4-001"),
    ('h = hashlib.new("md4")', "a.py", "PQC-MD4-001"),
    ("const EVP_MD *m = EVP_md4();", "a.c", "PQC-MD4-001"),
    ('import "golang.org/x/crypto/md4"', "a.go", "PQC-MD4-001"),
    ('$h = hash("md4", $x);', "a.php", "PQC-MD4-001"),
    ("const h = crypto.createHash('md4');", "a.js", "PQC-MD4-001"),
]


@pytest.mark.parametrize("texto,archivo,regla", ROJOS)
def test_viejos_en_rojo(texto, archivo, regla):
    assert (regla, "rojo") in hall(texto, archivo)


AMARILLOS = [
    ("m = hmac.new(k, d, hashlib.sha1)", "a.py", "PQC-HMAC-001"),
    ('m = hmac.new(k, d, digestmod="sha1")', "a.py", "PQC-HMAC-001"),
    ("var h = new HMACSHA1(llave);", "a.cs", "PQC-HMAC-001"),
    ('Mac m = Mac.getInstance("HmacSHA1");', "A.java", "PQC-HMAC-001"),
    ("const h = crypto.createHmac('sha1', k);", "a.js", "PQC-HMAC-001"),
    ('$h = hash_hmac("sha1", $d, $k);', "a.php", "PQC-HMAC-001"),
    ("m := hmac.New(sha1.New, key)", "a.go", "PQC-HMAC-001"),
    ("m = hmac.new(k, d, hashlib.md5)", "a.py", "PQC-HMAC-002"),
    ("var h = new HMACMD5(llave);", "a.cs", "PQC-HMAC-002"),
    ('Mac m = Mac.getInstance("HmacMD5");', "A.java", "PQC-HMAC-002"),
    ("const h = crypto.createHmac('md5', k);", "a.js", "PQC-HMAC-002"),
]


@pytest.mark.parametrize("texto,archivo,regla", AMARILLOS)
def test_hmac_en_amarillo_y_no_en_rojo(texto, archivo, regla):
    hs = hall(texto, archivo)
    assert (regla, "amarillo") in hs
    assert not any(n == "rojo" for _, n in hs), hs      # el mismo renglón no sale también como SHA-1/MD5 rojo


def test_sha1_y_md5_sueltos_siguen_rojos():
    assert ("PQC-SHA1-001", "rojo") in hall("h = hashlib.sha1(x)", "a.py")
    assert ("PQC-MD5-001", "rojo") in hall("h = hashlib.md5(x)", "a.py")
    assert ("PQC-SHA1-001", "rojo") in hall('var d = MessageDigest.getInstance("SHA-1");', "A.java")


NEGATIVOS = [
    ('mensaje = "esa idea no esta mal"', "a.py"),
    ("idea = 3\ncast = 'hola'\nrc5 = 1\nmd2 = 4", "a.py"),
    ('titulo = "Broadcast: the big idea"', "a.js"),
    ("// la idea es usar cast5 pronto", "a.js"),
    ("# cast the value, idea of the day, md4 is old", "a.py"),
    ("var broadcast = podcast.cast(ideaId);", "a.js"),
    ('x = obj.cast("int")', "a.py"),
    ("m = hmac.new(k, d, hashlib.sha256)", "a.py"),
    ("var h = new HMACSHA256(llave);", "a.cs"),
    ('Mac m = Mac.getInstance("HmacSHA256");', "A.java"),
    ("Hola idea cast5 rc5 md2 md4 en un texto normal.", "notas.md"),
]


@pytest.mark.parametrize("texto,archivo", NEGATIVOS)
def test_texto_normal_no_avisa(texto, archivo):
    assert hall(texto, archivo) == []


def test_hmac_y_viejos_en_el_catalogo_con_textos_es_en():
    from tepantli.reportes import reglas as RR
    cat = {r["id"]: r for r in RR.catalogo()}
    for i, nivel in (("PQC-SIM-007", "rojo"), ("PQC-SIM-008", "rojo"), ("PQC-SIM-009", "rojo"),
                     ("PQC-MD4-001", "rojo"), ("PQC-HMAC-001", "amarillo"), ("PQC-HMAC-002", "amarillo")):
        assert cat[i]["nivel"] == nivel
        assert cat[i]["por_que_es"] and cat[i]["por_que_en"] and cat[i]["arreglo_es"] and cat[i]["arreglo_en"]


def test_nombre_de_variable_con_hmac_no_baja_un_sha1_rojo():
    # `hmacKey = sha1(...)` es un SHA-1 suelto (rojo); `hmacsha1` como nombre de variable no avisa HMAC
    assert ("PQC-SHA1-001", "rojo") in hall("hmacKey = hashlib.sha1(x)", "a.py")
    assert hall("kh.hmacsha1.init(salt);", "A.java") == []
