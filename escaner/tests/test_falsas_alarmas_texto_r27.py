"""R27 (O-003): texto descriptivo que solo nombra algoritmos no es un uso. Todo el código es inventado."""
from __future__ import annotations

import pytest

from tepantli.codigo.escaner import escanear_texto, es_prosa


def rojos(texto, rel):
    return [h.regla for h in escanear_texto(texto, rel) if h.nivel == "rojo"]


def test_description_de_yaml_no_marca():
    t = ("- id: pqc-scan\n  name: pqc-scan (criptografía vieja en lo que entra al commit)\n"
         "  description: Bloquea rojos nuevos de criptografía no postcuántica (RSA, curvas elípticas, SHA-1, MD5, TLS viejo) en los archivos.\n")
    assert rojos(t, ".pre-commit-hooks.yaml") == []


def test_description_json_y_toml_no_marca():
    assert rojos('{"description": "Revisa llaves RSA, DSA y huellas MD5 en tus repositorios"}\n', "paquete.json") == []
    assert rojos('summary = "Checks for RSA, DSA and SHA-1 usage in your repositories"\n', "x.toml") == []


def test_cadena_de_prosa_en_python_no_marca():
    t = ('TEXTO = ("RSA, curvas elípticas, DH, DSA, SHA-1, MD5, TLS viejo y llaves PEM en el código.",\n'
         '         "la normativa del SAT usa hoy RSA con SHA-256")\n')
    assert rojos(t, "pagina/gen.py") == []
    assert rojos('d = {"p": "Busca RSA, curvas elípticas y otra criptografía vieja. {com} reglas comunes"}\n', "g.py") == []


@pytest.mark.parametrize("texto,rel,regla", [
    ("import hashlib\nh = hashlib.sha1(datos)\n", "a.py", "PQC-SHA1-001"),
    ('h = hashlib.new("md5")\n', "a.py", "PQC-MD5-001"),
    ('Signature.getInstance("SHA1withRSA");\n', "A.java", "PQC-SHA1-001"),
    ('Cipher.getInstance("RSA/ECB/PKCS1Padding");\n', "A.java", "PQC-RSA-001"),
    ('MessageDigest.getInstance("SHA-1");\n', "A.java", "PQC-SHA1-001"),
    ("spec:\n  privateKey:\n    algorithm: RSA\n    size: 2048\n", "cert.yaml", "PQC-RSA-001"),
    ("ssl_protocols TLSv1 TLSv1.1;\n", "nginx.conf", "PQC-IAC-001"),
    ('ssl_protocols "TLSv1 TLSv1.1 TLSv1.2";\n', "nginx.conf", "PQC-IAC-001"),
    ('run("openssl genrsa -out llave.pem 2048")\n', "a.py", "PQC-OSSL-001"),
    ('cmd = "ssh-keygen -t rsa -b 2048"\n', "a.py", "PQC-SSH-001"),
    ('algs = "RSA, DSA, ECDSA"\n', "a.py", "PQC-RSA-001"),
    ('x = hashlib.md5(b"un texto cualquiera para la prueba")\n', "a.py", "PQC-MD5-001"),
    ('{"algorithm": "RSA", "description": "llave"}\n', "c.json", "PQC-RSA-001"),
    ("description: RSA\n", "c.yaml", "PQC-RSA-001"),
    ('f = f"{hashlib.sha1(x).hexdigest()} es la huella de este archivo"\n', "a.py", "PQC-SHA1-001"),
])
def test_uso_real_sigue_rojo(texto, rel, regla):
    r = rojos(texto, rel)
    # la huella (f-string con "huella") baja a amarillo por otra regla; la llave SSH firma y es amarillo (O-074);
    # el resto debe seguir rojo
    if "huella" in texto:
        assert regla in [h.regla for h in escanear_texto(texto, rel)]
    elif "ssh-keygen" in texto:
        assert [h.nivel for h in escanear_texto(texto, rel) if h.regla == regla] == ["amarillo"]
    else:
        assert regla in r, (texto, r)


def test_es_prosa_conservador():
    assert es_prosa("la normativa del SAT usa hoy RSA con SHA-256")
    assert es_prosa("Bloquea rojos nuevos de criptografía no postcuántica (RSA, curvas elípticas, SHA-1)")
    for no in ("sha1", "RSA, DSA, ECDSA", "openssl genrsa llave", "RSA/ECB/PKCS1Padding", "TLSv1 TLSv1.1 TLSv1.2",
               "ssh-keygen -t rsa", "select md5(x) from t where a = b", "RSA key", "rsa dsa md5"):
        assert not es_prosa(no), no


def test_revisor_llave_ssh_rsa_con_comentario_sigue_roja():
    # REVISOR: una llave pública literal con comentario en palabras no es prosa (el token largo la delata).
    from tepantli.codigo.escaner import escanear_texto
    linea = 'K = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7xabcdef deploy key for ci"\n'
    assert escanear_texto(linea, "a.py")
    yml = "description: ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7xabcdef deploy key for ci\n"
    assert escanear_texto(yml, "a.yaml")
