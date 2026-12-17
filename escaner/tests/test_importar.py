"""R36 (O-065 #14): `pqc-scan importar` lee CBOM, testssl.sh, ssh-audit y sslyze con lector propio. Archivos de muestra escritos a mano."""
import json
import pathlib

import pytest

from tepantli.cli import main
from tepantli.red import importar as I

D = pathlib.Path(__file__).parent / "datos" / "importar"


def _correr(nombre, capsys, *extra):
    cod = main(["importar", str(D / nombre), "--json", str(D.parent.parent / "_salida_importar.json"), *extra])
    capsys.readouterr()
    ruta = D.parent.parent / "_salida_importar.json"
    try:
        return cod, json.loads(ruta.read_text(encoding="utf-8"))
    finally:
        ruta.unlink(missing_ok=True)


def test_cbom_niveles_y_origen(capsys):
    cod, r = _correr("cbom_1_7.json", capsys)
    por = {h["algoritmo"]: h for h in r["hallazgos"]}
    assert por["RSA-2048"]["nivel"] == "rojo" and por["SHA-1"]["nivel"] == "rojo"
    assert por["ML-KEM-768"]["nivel"] == "verde" and por["AES-256-GCM"]["nivel"] == "verde"
    raro = por["AlgoRaro-9000"]
    assert raro["nivel"] == "amarillo" and raro["evidencia"]["estado"] == "desconocido" and raro["regla"] == "PQC-IMP-003"
    assert all(h["evidencia"]["origen"] == "importado" and h["evidencia"]["herramienta"] == "CBOM CycloneDX" for h in r["hallazgos"])
    assert "library" not in json.dumps(r) and cod == 1


def test_testssl_versiones_y_certificado(capsys):
    _, r = _correr("testssl.json", capsys)
    reglas = {h["regla"] for h in r["hallazgos"]}
    assert {"PQC-TLS-VER-001", "PQC-TLS-VER-002", "PQC-IMP-001"} <= reglas      # TLS 1.0 ofrecido, TLS 1.2 como mejor, RSA en el certificado
    assert not any(h["algoritmo"] == "SSLv3" for h in r["hallazgos"])           # «not offered» no cuenta
    assert all(h["evidencia"]["herramienta"] == "testssl.sh" for h in r["hallazgos"])


def test_testssl_tls13_sin_grupo_no_se_da_por_bueno(capsys):
    _, r = _correr("testssl_13.json", capsys)
    kex = [h for h in r["hallazgos"] if h["regla"] == "PQC-TLS-KEX-003"]
    assert kex and kex[0]["estado"] == "no_confirmado"
    assert any(h["regla"] == "PQC-IMP-002" and h["algoritmo"] == "ML-DSA-65" for h in r["hallazgos"])


def test_ssh_audit_usa_las_reglas_ssh(capsys):
    _, r = _correr("ssh_audit.json", capsys)
    assert {h["regla"] for h in r["hallazgos"]} == {"PQC-SSH-KEX-002", "PQC-SSH-HOSTKEY-001"}
    assert r["hallazgos"][0]["objetivo"] == "203.0.113.12:22" and r["hallazgos"][0]["evidencia"]["origen"] == "importado"


def test_sslyze_versiones_grupo_pq_y_servidor_caido(capsys):
    _, r = _correr("sslyze.json", capsys)
    reglas = [(h["regla"], h["objetivo"]) for h in r["hallazgos"]]
    assert ("PQC-TLS-VER-001", "ejemplo.test:443") in reglas          # TLS 1.0 aceptado
    assert ("PQC-TLS-KEX-001", "ejemplo.test:443") in reglas          # X25519MLKEM768 leído de supported_groups
    assert ("PQC-RED-CONN-001", "caido.test:443") in reglas           # sin resultados = no se pudo confirmar


@pytest.mark.parametrize("nombre,texto", [("desconocido.json", "no reconozco"), ("cbom_1_3.json", "1.3")])
def test_formato_desconocido_es_error_claro_es_en(nombre, texto, capsys):
    assert main(["importar", str(D / nombre)]) == 2
    err = capsys.readouterr().err
    assert texto in err and " / " in err                     # mensaje en español y en inglés


def test_archivo_no_json_y_enlace_simbolico(tmp_path, capsys):
    malo = tmp_path / "x.json"
    malo.write_text("no es json", encoding="utf-8")
    assert main(["importar", str(malo)]) == 2 and "JSON" in capsys.readouterr().err
    enlace = tmp_path / "enlace.json"
    try:
        enlace.symlink_to(D / "cbom_1_7.json")
    except OSError:
        pytest.skip("sin enlaces simbólicos")
    assert main(["importar", str(enlace)]) == 2 and "enlace" in capsys.readouterr().err


def test_clasificar_por_igualdad_de_tokens():
    assert I.clasificar("ML-KEM-768") == "pq" and I.clasificar("X25519MLKEM768") == "pq"
    assert I.clasificar("SHA256withRSA") == "clasico" and I.clasificar("3DES") == "roto" and I.clasificar("RC4") == "roto"
    assert I.clasificar("AES-256-GCM") == "sin_ataque" and I.clasificar("Kyber768") == "borrador"
    assert I.clasificar("AESX") == "desconocido" and I.clasificar("") == "desconocido"


def test_no_hay_red_ni_codigo_ajeno_en_el_modulo():
    fuente = (pathlib.Path(I.__file__)).read_text(encoding="utf-8")
    assert "import socket" not in fuente and "import ssl" not in fuente and "import testssl" not in fuente and "import sslyze" not in fuente
