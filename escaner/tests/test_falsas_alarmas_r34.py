"""Falsas alarmas medidas en 20 proyectos públicos (R34, orden O-047).

Cada caso usa un fragmento mínimo escrito para esta prueba (no se copió código de esos proyectos).
Junto a cada arreglo va su control: lo verdadero se sigue encontrando.
"""
from tepantli.codigo.escaner import escanear_texto


def reglas(texto, archivo):
    return [(h.regla, h.nivel, h.algoritmo, h.linea) for h in escanear_texto(texto, archivo)]


def ids(texto, archivo):
    return {h.regla for h in escanear_texto(texto, archivo)}


# 1. Nombres pegados dentro de un blob base64 (no son algoritmos) ----------------------------------------
BLOB = "QmFzZTY0IGRlIHBydWViYQ9xK3/dsaZ7Lm4Md5pQ2wE8rT1yU6iO0pAsDfGhJkL3zXcVbNm"


def test_md5_y_dsa_dentro_de_base64_no_salen():
    texto = f'$cert = "{BLOB}";\n'
    assert not ids(texto, "a.php") & {"PQC-MD5-001", "PQC-DSA-001"}, reglas(texto, "a.php")
    assert not ids(BLOB + "==\n", "a.crt") & {"PQC-MD5-001", "PQC-DSA-001"}


def test_control_base64_pin_y_llave_ssh_siguen():
    # pin de certificado `sha1/...`: el algoritmo va antes de la diagonal
    assert "PQC-SHA1-001" in ids('pins.add("ejemplo.mx", "sha1/Q2FzaTQwQ2FyYWN0ZXJlc0RlUHJ1ZWJhMTIzNDU2Nzg=")\n', "a.kt")
    # llave pública SSH: `ssh-rsa` va separado del blob
    assert "PQC-RSA-001" in ids("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7x9Kp2mQw4Lr8Tz1VbN5yHs3Ju6Wd0Fe user@host\n", "id.pub")
    # identificadores largos con el nombre del algoritmo siguen contando
    assert "PQC-ECC-003" in ids("void testECDSA521UnixDomainSocketFactoryWithLongName2() {}\n", "A.java")


# 2. Texto de un mensaje partido en dos renglones ---------------------------------------------------------
def test_mensaje_de_debug_en_el_renglon_siguiente_no_sale():
    texto = "this._debug && this._debug(\n  'Received DH GEX Group'\n);\n"
    assert "PQC-DH-001" not in ids(texto, "kex.js"), reglas(texto, "kex.js")
    texto = 'raise ValueError(\n    "Unsupported RSA private key"\n)\n'
    assert "PQC-RSA-001" not in ids(texto, "a.py"), reglas(texto, "a.py")


def test_control_lista_de_algoritmos_en_renglones_sigue():
    assert "PQC-DH-001" in ids("algos.push(\n  'diffie-hellman-group14-sha1'\n);\n", "kex.js")
    assert "PQC-RSA-001" in ids('k = load(\n    "RSA"\n)\n', "a.py")


# 3. El número después de RSA que es el hash, no el tamaño ------------------------------------------------
def test_rsa_256_es_el_hash_no_una_llave_de_256_bits():
    for texto in ('SIGNED_RSA_256 = "ab:cd"\n', "alg = 'RSA256'\n", 'verify("rsa-sha2-512", SIGNED_RSA_512)\n',
                  'check("    ssh-rsa1234")\n'):
        r = reglas(texto, "a.py")
        assert not [x for x in r if x[0] == "PQC-RSA-002"], (texto, r)
        assert [x for x in r if x[0] == "PQC-RSA-001"], (texto, r)


def test_control_llaves_rsa_cortas_siguen():
    assert ("PQC-RSA-002", "rojo", "RSA-1024", 1) in reglas("rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)\n", "a.go")
    assert any(x[0] == "PQC-RSA-002" and x[2] == "RSA-1277" for x in reglas("public void Key_RSA_1277() {}\n", "a.cs"))
    assert any(x[0] == "PQC-RSA-002" and x[2] == "RSA-512" for x in reglas('k = "RSA-512"\n', "a.py"))
    assert any(x[0] == "PQC-RSA-002" and x[2] == "RSA-2040" for x in reglas("const rsa2040 = cargar()\n", "a.js"))


# 4. Piezas genéricas de firma que también usa ECDSA -----------------------------------------------------
def test_dsa_digest_signer_con_ecdsa_no_es_dsa():
    texto = "_firma = new DsaDigestSigner(new ECDsaSigner(), resumen, PlainDsaEncoding.Instance);\n"
    r = ids(texto, "Llave.cs")
    assert "PQC-DSA-001" not in r and "PQC-ECC-003" in r, r


def test_control_dsa_real_sigue():
    hs = escanear_texto("_firma = new DsaDigestSigner(new DsaSigner(), resumen);\n", "Llave.cs")
    assert any(h.evidencia.get("familia") == "DSA" for h in hs), [h.regla for h in hs]
    assert "PQC-DSA-001" in ids('KeyPairGenerator.getInstance("DSA");\n', "A.java")


# 5. Maven Wrapper: MD5 de la URL para nombrar una carpeta ------------------------------------------------
LINEA_MVNW = "$Nombre = ([System.Security.Cryptography.MD5]::Create().ComputeHash([byte[]][char[]]$url))\n"


def test_mvnw_md5_es_huella_amarillo():
    h = [x for x in escanear_texto(LINEA_MVNW, "mvnw.cmd") if x.regla == "PQC-MD5-001"]
    assert h and h[0].nivel == "amarillo" and h[0].evidencia.get("contexto") == "huella"


def test_control_md5_en_otro_script_sigue_rojo():
    h = [x for x in escanear_texto(LINEA_MVNW, "instalar.ps1") if x.regla == "PQC-MD5-001"]
    assert h and h[0].nivel == "rojo"


# 6. Terraform `tls_private_key`: un solo aviso por llave --------------------------------------------------
TF = 'resource "tls_private_key" "ca" {\n  algorithm = "RSA"\n  rsa_bits  = 4096\n}\n'


def test_tls_private_key_sin_duplicado_generico():
    r = reglas(TF, "main.tf")
    assert [x for x in r if x[0] == "PQC-IAC-012"], r
    assert not [x for x in r if x[0] in ("PQC-RSA-001", "PQC-RSA-002")], r


def test_control_tls_private_key_corta_y_rsa_suelto():
    r = reglas(TF.replace("4096", "1024"), "main.tf")
    assert ("PQC-IAC-012", "rojo") in {(x[0], x[1]) for x in r}
    assert "PQC-RSA-001" in ids('locals {\n  firma = "RSA"\n}\n', "main.tf")


# 7. `X25519Kyber768Draft00`: ya avisa el Kyber de borrador; su X25519 no es otra curva -------------------
def test_kyber_de_borrador_no_repite_x25519():
    r = ids("$grupos = ['X25519Kyber768Draft00'];\n", "a.php")
    assert "PQC-PQ-005" in r and "PQC-ECC-002" not in r, r


def test_control_x25519_suelto_sigue():
    assert "PQC-ECC-002" in ids("$grupos = ['X25519Kyber768Draft00', 'X25519'];\n", "a.php")
    assert "PQC-ECC-002" in ids("$grupos = ['X25519'];\n", "a.php")
