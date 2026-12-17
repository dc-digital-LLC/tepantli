"""R14.1: correcciones tras confirmar nombres y comportamientos con fuentes oficiales. Todo el código es inventado."""
from __future__ import annotations

import json

from tepantli.codigo.escaner import escanear_archivo, escanear_texto


def reglas(texto, rel):
    return [h.regla for h in escanear_texto(texto, rel)]


def test_ssh_keygen_tipos_postcuanticos_en_verde():
    for t in ("mldsa44-ed25519", "mldsa87-p384"):
        h = [x for x in escanear_texto(f"ssh-keygen -t {t} -f k\n", "a.sh") if x.regla == "PQC-SCR-006"]
        assert h and h[0].nivel == "verde"
    assert reglas("ssh-keygen -t mldsa44-ed25519\n", "a.sh") == ["PQC-SCR-006"]


def test_ssh_rsa_sin_b_no_dice_que_es_corta():
    h = [x for x in escanear_texto("ssh-keygen -t rsa\n", "a.sh") if x.regla == "PQC-SCR-003"][0]
    assert "sin `-b`, OpenSSH usa 3072" in h.explicacion_es and "mldsa44-ed25519" in h.arreglo_es
    assert "depende de la versión" not in h.explicacion_es


def test_ssh_dsa_ya_no_existe_en_openssh_reciente():
    h = [x for x in escanear_texto("ssh-keygen -t dsa\n", "a.sh") if x.regla == "PQC-SCR-004"][0]
    assert "quitó" in h.explicacion_es and "removed" in h.explicacion_en


def cuaderno_v3(codigo):
    return json.dumps({"nbformat": 3, "nbformat_minor": 0, "metadata": {},
                       "worksheets": [{"cells": [{"cell_type": "code", "language": "python", "collapsed": False,
                                                  "input": codigo.splitlines(keepends=True), "outputs": [], "prompt_number": 1}]}]},
                      indent=1)


def test_cuaderno_nbformat_3_usa_input(tmp_path):
    r = tmp_path / "v3.ipynb"
    r.write_text(cuaderno_v3("x = 1\n!ssh-keygen -t dsa -f k\n"))
    hh = escanear_archivo(r, "v3.ipynb")
    assert [h.regla for h in hh] == ["PQC-SCR-004"] and hh[0].evidencia["linea_en_celda"] == 2


def test_cuaderno_script_magic_solo_con_shell(tmp_path):
    def cuaderno(codigo):
        return json.dumps({"nbformat": 4, "nbformat_minor": 5, "metadata": {},
                           "cells": [{"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
                                      "source": codigo.splitlines(keepends=True)}]})
    a = tmp_path / "a.ipynb"
    a.write_text(cuaderno("%%script bash\nssh-keygen -t dsa -f k\n"))
    assert [h.regla for h in escanear_archivo(a, "a.ipynb")] == ["PQC-SCR-004"]
    b = tmp_path / "b.ipynb"
    b.write_text(cuaderno("%%script python\nssh-keygen -t dsa -f k\n"))
    assert not [h for h in escanear_archivo(b, "b.ipynb") if h.regla == "PQC-SCR-004"]


def test_pin_sha1_android_explica_que_solo_acepta_sha256():
    t = '<network-security-config><domain-config><domain>a.com</domain><pin-set><pin digest="SHA-1">abc=</pin></pin-set></domain-config></network-security-config>\n'
    h = [x for x in escanear_texto(t, "res/xml/network_security_config.xml") if x.nivel != "verde"]
    assert h and "solo acepta SHA-256" in h[0].explicacion_es


def test_spring_jws_algorithms_se_detecta():
    t = "spring.security.oauth2.resourceserver.jwt.jws-algorithms=RS256,ES256\n"
    assert {"PQC-JWTC-001", "PQC-JWTC-002"} <= set(reglas(t, "application.properties"))
    y = "spring:\n  security:\n    oauth2:\n      resourceserver:\n        jwt:\n          jws-algorithms: PS256\n"
    assert "PQC-JWTC-001" in reglas(y, "application.yml")


def test_keycloak_rsa_enc_generated_se_nombra(tmp_path):
    d = {"realm": "r", "clients": [], "components": {"org.keycloak.keys.KeyProvider": [
        {"providerId": "rsa-enc-generated", "config": {"keySize": ["2048"]}}]}}
    r = tmp_path / "realm-export.json"
    r.write_text(json.dumps(d, indent=2))
    h = [x for x in escanear_archivo(r, "realm-export.json") if x.regla == "PQC-JWTC-020"]
    assert h and "rsa-enc-generated" in h[0].explicacion_es
