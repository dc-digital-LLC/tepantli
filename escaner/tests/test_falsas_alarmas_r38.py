"""Falsas alarmas medidas en 20 proyectos públicos DISTINTOS (R38, ronda 2 de la orden O-047).

Cada caso usa un fragmento mínimo escrito para esta prueba (no se copió código de esos proyectos).
Junto a cada arreglo va su control: lo verdadero se sigue encontrando.
"""
from tepantli.codigo.escaner import escanear_texto


def ids(texto, archivo):
    return {h.regla for h in escanear_texto(texto, archivo)}


def lineas(texto, archivo, regla):
    return [h.linea for h in escanear_texto(texto, archivo) if h.regla == regla]


# 1. `x.groups = [...]` de Ruby que no es TLS (Arel, permisos) ----------------------------------------------
def test_ruby_groups_generico_no_es_lista_tls():
    assert "PQC-TLS-GRP-001" not in ids('statement.groups = ["foo"]\ncore.groups = %w[j k l]\n', "a_test.rb")
    assert "PQC-TLS-GRP-001" not in ids("user.groups = [admin_group, staff_group]\n", "a.rb")


def test_control_ruby_groups_tls_sigue():
    # la lista TLS se une al aviso de la curva clásica (evidencia `grupos_tls`) en vez de repetirlo
    hs = escanear_texto('ctx = OpenSSL::SSL::SSLContext.new\nctx.groups = "X25519:prime256v1"\n', "a.rb")
    assert any(h.evidencia.get("grupos_tls") == "PQC-TLS-GRP-001" for h in hs), hs
    hs = escanear_texto("ctx.groups = %w[X25519 secp384r1]\n", "a.rb")
    assert any(h.evidencia.get("grupos_tls") == "PQC-TLS-GRP-001" for h in hs), hs
    assert "PQC-PQ-001" in ids("ctx.groups = 'X25519MLKEM768:X25519'\n", "a.rb")


# 2. Dockerfile con la orden partida en varios renglones: un solo aviso -------------------------------------
DOCKER = (
    "FROM debian\n"
    "RUN useradd -m app && \\\n"
    "\tmkdir -p /home/app && \\\n"
    "\topenssl req -x509 -newkey rsa:4096 \\\n"
    "\t\t-keyout /etc/ssl/k.key -out /etc/ssl/c.crt \\\n"
    "\t\t-subj \"/CN=prueba\"\n"
)


def test_dockerfile_orden_partida_no_repite_rsa():
    h = [x for x in escanear_texto(DOCKER, "Dockerfile") if x.algoritmo == "RSA-4096"]
    assert len(h) == 1 and h[0].regla == "PQC-SCR-001", [(x.regla, x.linea) for x in h]


def test_control_dockerfile_otra_orden_sigue():
    # un RSA en un renglón aparte (otra orden, otro RUN) sigue saliendo por la regla genérica
    texto = DOCKER + "RUN openssl genrsa -out otra.key 4096\nENV LLAVE=rsa:4096\n"
    assert len([x for x in escanear_texto(texto, "Dockerfile") if x.algoritmo == "RSA-4096"]) >= 2


# 3. `dsa_verify_asn1` es el método de ECDSA de Ruby ---------------------------------------------------------
def test_dsa_verify_asn1_no_es_dsa():
    assert "PQC-DSA-001" not in ids("ok = verification_key.dsa_verify_asn1(digest, sig)\n", "a.rb")
    assert "PQC-DSA-001" not in ids("sig = ec_key.dsa_sign_asn1(digest)\n", "a.rb")


def test_control_dsa_de_verdad_sigue():
    assert "PQC-RB-003" in ids("key = OpenSSL::PKey::DSA.new(2048)\n", "a.rb")
    assert "PQC-DSA-001" in ids('Signature.getInstance("SHA256withDSA")\n', "A.java")


# 4. Renglones de YAML que solo nombran carpetas o archivos ----------------------------------------------------
WORKFLOW = (
    "name: ed25519\n"
    "on:\n  pull_request:\n    paths:\n      - \"ed25519/**\"\n      - \".github/workflows/ed25519.yml\"\n"
    "jobs:\n  test:\n    defaults:\n      run:\n        working-directory: ed25519\n"
)


def test_workflow_con_nombre_de_carpeta_no_sale():
    assert not ids(WORKFLOW, ".github/workflows/ed25519.yml"), ids(WORKFLOW, ".github/workflows/ed25519.yml")
    assert not ids('exclude:\n  - "lib/kex/diffie_hellman_group1_sha1.rb"\n', ".rubocop_todo.yml")


def test_control_yaml_con_algoritmo_de_verdad_sigue():
    assert "PQC-OSSL-001" in ids("jobs:\n  a:\n    steps:\n      - run: openssl genrsa -out k.pem 2048\n",
                                ".github/workflows/x.yml")
    assert "PQC-ECC-002" in ids("known_hosts:\n  - github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMq\n",
                                ".github/workflows/x.yml")
    # un archivo de llave en una lista sigue siendo la llave
    assert ids("keys:\n  - certs/ed25519.pem\n", "conf.yml")


# 5. Texto para personas dentro de una cadena de comillas triples (Python) ---------------------------------------
def test_prosa_en_cadena_triple_no_sale():
    texto = (
        'PLANTILLA = """\n'
        "Once you have verified this file, you can use normal MD5, SHA1, or SHA256\n"
        "checksumming applications to generate the checksums of the package\n"
        '"""\n'
    )
    assert not ids(texto, "release.py"), ids(texto, "release.py")


def test_control_codigo_en_cadena_triple_sigue():
    texto = 'SCRIPT = """\nopenssl genrsa -out k.pem 2048\nh = hashlib.md5(datos)\n"""\n'
    assert ids(texto, "release.py")
    assert "PQC-MD5-001" in ids("h = hashlib.md5(datos)\nx = 1\n", "a.py")


# 6. Mensaje de `raise Clase, "texto"` (Ruby/Python 2) ---------------------------------------------------------
def test_raise_con_coma_no_marca_el_texto():
    texto = 'raise ArgumentError, "Expected OpenSSL::Digest::SHA1 or OpenSSL::Digest::MD5, got #{hash_class.name}."\n'
    assert not ids(texto, "uuid.rb"), ids(texto, "uuid.rb")


def test_control_raise_con_coma_y_uso_real_sigue():
    assert "PQC-MD5-001" in ids("digest = OpenSSL::Digest::MD5.new\nraise ArgumentError, 'x' if digest.nil?\n", "a.rb")
    assert "PQC-SHA1-001" in ids('raise ArgumentError, "mala llave" unless Digest::SHA1.hexdigest(x)\n', "a.rb")
