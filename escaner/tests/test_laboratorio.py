"""O-062 #21: `pqc-scan laboratorio` (CA ML-DSA de prueba + servidor X25519MLKEM768 en 127.0.0.1, revisado por el escáner).

La parte que de verdad arma el laboratorio necesita OpenSSL 3.5+ (u OpenSSL 3.x con oqs-provider): si no está, se salta
con la razón. Para probar con otro openssl: PQC_OPENSSL_LAB=/ruta/a/openssl. Lo demás (detección, mensajes ES/EN,
127.0.0.1, la sonda que ofrece firmas ML-DSA) se prueba siempre."""
from __future__ import annotations

import os
import stat
import struct
import subprocess
import tempfile

import pytest

from tepantli.cli import main
from tepantli.red import laboratorio as L
from tepantli.modelo import Hallazgo
from tepantli.red import tls


def _falso(tmp_path, salida: str, nombre: str = "openssl"):
    f = tmp_path / nombre
    f.write_text(f"#!/bin/sh\necho '{salida}'\n", encoding="utf-8")
    f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return str(f)


def test_version():
    assert L.version_openssl("OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)") == (3, 5, 4)
    assert L.version_openssl("OpenSSL 3.0.13 30 Jan 2024") == (3, 0, 13)
    assert L.version_openssl("LibreSSL 3.8.2") is None


@pytest.mark.skipif(os.name == "nt", reason="el openssl falso es un script de sh")
def test_openssl_viejo_explica_que_falta_y_sale_limpio(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    exe = _falso(tmp_path, "OpenSSL 3.0.13 30 Jan 2024")
    d = L.detectar(exe)
    assert not d["listo"] and "3.0.13" in d["falta_es"] and "oqs-provider" in d["falta_en"]
    antes = set(os.listdir(tempfile.gettempdir()))
    assert main(["laboratorio", "--openssl", exe]) == 0
    out = capsys.readouterr().out
    assert "No se armó el laboratorio" in out and "OpenSSL 3.5" in out
    assert main(["--idioma", "en", "laboratorio", "--openssl", exe]) == 0
    out = capsys.readouterr().out
    assert "The lab was not set up" in out and "Missing:" in out and "Falta" not in out
    assert not {n for n in set(os.listdir(tempfile.gettempdir())) - antes if n.startswith("tepantli-laboratorio-")}


@pytest.mark.skipif(os.name == "nt", reason="el openssl falso es un script de sh")
def test_libressl_y_sin_programa(tmp_path):
    assert not L.detectar(_falso(tmp_path, "LibreSSL 3.8.2"))["listo"]
    d = L.detectar(str(tmp_path / "no-existe"))
    assert not d["listo"] and "openssl" in d["falta_es"]


def test_json_cuando_falta(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(L, "detectar", lambda ruta=None: {"listo": False, "version": "OpenSSL 3.0.13", "falta_es": "x", "falta_en": "y"})
    assert main(["laboratorio", "--json"]) == 0
    assert '"no_disponible"' in capsys.readouterr().out


def test_valida_opciones(capsys):
    assert main(["laboratorio", "--puerto", "0"]) == 2
    assert main(["laboratorio", "--mantener", "9999"]) == 2


def test_el_servidor_escucha_solo_en_127_0_0_1(monkeypatch, tmp_path):
    """Sin OpenSSL real: se intercepta el arranque de s_server y se mira el comando."""
    visto = {}

    class Alto(Exception):
        pass

    def popen(cmd, **k):
        visto["cmd"] = cmd
        raise Alto()
    monkeypatch.setattr(L, "armar", lambda det, carpeta: {"ca": carpeta / "ca.pem", "cert": carpeta / "s.pem",
                                                          "llave": carpeta / "s.key", "env": {}})
    monkeypatch.setattr(subprocess, "Popen", popen)
    det = {"ruta": "openssl", "proveedor": [], "firma": "ML-DSA-65"}
    with pytest.raises(Alto):
        L.correr_laboratorio(det, puerto=44330)
    cmd = visto["cmd"]
    assert cmd[1] == "s_server" and cmd[cmd.index("-accept") + 1] == "127.0.0.1:44330"
    assert cmd[cmd.index("-groups") + 1] == "X25519MLKEM768" and "-tls1_3" in cmd


def test_la_sonda_ofrece_firmas_ml_dsa():
    """Sin ML-DSA en signature_algorithms, un servidor con certificado solo ML-DSA contesta handshake_failure y la sonda
    lo reportaba como «sin ML-KEM» (falsa alarma que encontró el laboratorio)."""
    ch = tls.construir_client_hello("localhost")
    i = ch.index(b"\x00\x0d")                      # extensión signature_algorithms
    n = struct.unpack(">H", ch[i + 4:i + 6])[0]
    algs = {struct.unpack(">H", ch[i + 6 + k:i + 8 + k])[0] for k in range(0, n, 2)}
    assert {0x0904, 0x0905, 0x0906, 0x0807} <= algs and 0x0804 in algs


# ------------------------------------------------------------------ con OpenSSL de verdad

def _openssl_listo():
    d = L.detectar(os.environ.get("PQC_OPENSSL_LAB"))
    if not d["listo"]:
        pytest.skip(f"sin OpenSSL 3.5+ ni oqs-provider en esta máquina: {d.get('falta_es')}")
    return d


def test_laboratorio_real_sale_verde(capsys, monkeypatch):
    d = _openssl_listo()
    antes = set(os.listdir(tempfile.gettempdir()))
    r = L.correr_laboratorio(d)
    regla = {h.regla: h for h in r["hallazgos"]}
    assert "PQC-TLS-KEX-001" in regla and regla["PQC-TLS-KEX-001"].algoritmo == "X25519MLKEM768"
    assert "PQC-CERT-PQ-001" in regla
    assert all(h.nivel == "verde" for h in r["hallazgos"]), [(h.regla, h.nivel) for h in r["hallazgos"]]
    assert not {n for n in set(os.listdir(tempfile.gettempdir())) - antes if n.startswith("tepantli-laboratorio-")}
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    args = ["laboratorio"] + (["--openssl", d["ruta"]] if os.environ.get("PQC_OPENSSL_LAB") else [])
    assert main(args) == 0
    assert "Semáforo del laboratorio: VERDE" in capsys.readouterr().out


def test_laboratorio_real_con_python_sin_ml_dsa(monkeypatch):
    """Si el OpenSSL de Python no completa el saludo con ML-DSA, la sonda va por red y la cadena se lee del archivo."""
    d = _openssl_listo()
    falla = [Hallazgo(regla="PQC-RED-CONN-001", nivel="amarillo", categoria="tls", algoritmo="sin conexión",
                          explicacion_es="x", arreglo_es="x", explicacion_en="x", arreglo_en="x")]
    monkeypatch.setattr(tls, "escanear", lambda *a, **k: falla)
    r = L.correr_laboratorio(d)
    assert r["modo"] == "sonda+archivo"
    assert all(h.nivel == "verde" for h in r["hallazgos"]) and any(h.regla == "PQC-TLS-KEX-001" for h in r["hallazgos"])


# ------------------------------------------------------------------ R39 (O-070, R35.7): mensajes honestos al detectar

@pytest.mark.skipif(os.name == "nt", reason="el openssl falso es un script de sh")
def test_openssl_que_no_arranca_no_se_llama_no_openssl(tmp_path, capsys, monkeypatch):
    """Un OpenSSL compilado sin rpath sale con error (no encuentra sus bibliotecas): decirlo, no «no es OpenSSL»."""
    f = tmp_path / "openssl"
    f.write_text("#!/bin/sh\necho \"openssl: version \\`OPENSSL_3.5.0' not found (required by openssl)\" >&2\nexit 1\n",
                 encoding="utf-8")
    f.chmod(f.stat().st_mode | stat.S_IXUSR)
    d = L.detectar(str(f))
    assert not d["listo"]
    assert "falló" in d["falta_es"] and "OPENSSL_3.5.0" in d["falta_es"] and "LD_LIBRARY_PATH" in d["falta_es"]
    assert "failed" in d["falta_en"] and "LD_LIBRARY_PATH" in d["falta_en"]
    assert "no es OpenSSL" not in d["falta_es"] and "not OpenSSL" not in d["falta_en"]
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    assert main(["--idioma", "en", "laboratorio", "--openssl", str(f)]) == 0
    out = capsys.readouterr().out
    assert "LD_LIBRARY_PATH" in out and "falló" not in out


def test_openssl_ruta_dada_que_no_existe_no_habla_del_path(tmp_path):
    d = L.detectar(str(tmp_path / "nada"))
    assert not d["listo"] and "PATH" not in d["falta_es"] and "PATH" not in d["falta_en"]
    assert "no existe el archivo" in d["falta_es"] and "(--openssl)" in d["falta_es"]
    assert "does not exist" in d["falta_en"] and "(--openssl)" in d["falta_en"]


def test_sin_ruta_y_sin_openssl_en_path_si_habla_del_path(monkeypatch):
    monkeypatch.setattr(L, "programa_en_path", lambda n: None)
    d = L.detectar()
    assert "PATH" in d["falta_es"] and "PATH" in d["falta_en"]
