"""R40.2 (S38-07 y S38-09 punto 3): laboratorio (señales, stderr, puerto ocupado, carpetas viejas) e importar (limpieza).
Sin OpenSSL real y sin red fuera de 127.0.0.1."""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time

import pytest

from tepantli.red import importar as I
from tepantli.red import laboratorio as L

DET = {"ruta": "openssl", "proveedor": [], "firma": "ML-DSA-65"}


def _falso_armar(monkeypatch):
    monkeypatch.setattr(L, "armar", lambda det, carpeta: {"ca": carpeta / "ca.pem", "cert": carpeta / "s.pem",
                                                          "llave": carpeta / "s.key", "env": {}})


# ---------------------------------------------------------------- S38-07 (a) señales y carpetas viejas
@pytest.mark.skipif(os.name == "nt", reason="señales POSIX")
def test_sigterm_limpia_y_restaura_manejador(monkeypatch, tmp_path):
    monkeypatch.setattr(L.tempfile, "tempdir", str(tmp_path))
    _falso_armar(monkeypatch)
    terminado = {}

    class P:
        stdin = None
        def poll(self): return None
        def terminate(self): terminado["t"] = True
        def wait(self, timeout=None): return 0
        def kill(self): pass
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: P())
    monkeypatch.setattr(L, "_esperar", lambda *a, **k: True)
    monkeypatch.setattr(L, "revisar", lambda *a, **k: ([], "completo"))
    anterior = signal.getsignal(signal.SIGTERM)

    def dormir(s):
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(1)
    monkeypatch.setattr(L.time, "sleep", dormir)
    with pytest.raises(SystemExit) as e:
        L.correr_laboratorio(DET, puerto=_libre(), mantener=5, aviso=lambda *_: None)
    assert e.value.code == 128 + signal.SIGTERM
    assert terminado.get("t")
    assert not [n for n in os.listdir(tmp_path) if n.startswith(L.PREFIJO)]
    assert signal.getsignal(signal.SIGTERM) == anterior


def _libre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_limpiar_viejas_solo_las_propias(tmp_path):
    viejo = tmp_path / (L.PREFIJO + "viejo"); viejo.mkdir(); (viejo / "ca.key").write_text("x")
    nuevo = tmp_path / (L.PREFIJO + "nuevo"); nuevo.mkdir()
    ajeno = tmp_path / "otra-cosa"; ajeno.mkdir()
    destino = tmp_path / "destino"; destino.mkdir(); (destino / "f").write_text("x")
    enlace = tmp_path / (L.PREFIJO + "enlace")
    enlace.symlink_to(destino)
    # R45: en Windows `os.utime(follow_symlinks=False)` no existe. Lo que no es enlace se envejece con utime normal; el
    # destino también, para que seguir el enlace por error lo hiciera ver «viejo» y la prueba lo notara en cualquier sistema.
    for d in (viejo, ajeno, destino):
        os.utime(d, (1, 1))
    if os.utime in os.supports_follow_symlinks:
        os.utime(enlace, (1, 1), follow_symlinks=False)
    assert L.limpiar_viejas(tmp_path, edad=60) == 1
    assert not viejo.exists() and nuevo.exists() and ajeno.exists()
    assert enlace.is_symlink() and (destino / "f").exists()   # no se siguen enlaces


def test_limpiar_viejas_no_borra_de_otro_dueno(tmp_path, monkeypatch):
    if not hasattr(os, "getuid"):
        pytest.skip("sin uid")
    d = tmp_path / (L.PREFIJO + "x"); d.mkdir(); os.utime(d, (1, 1))
    monkeypatch.setattr(os, "getuid", lambda: os.lstat(d).st_uid + 1)
    assert L.limpiar_viejas(tmp_path, edad=60) == 0 and d.exists()


# ---------------------------------------------------------------- S38-07 (b) stderr a archivo, mensaje de error intacto
def test_stderr_va_a_archivo_y_el_error_sale(monkeypatch, tmp_path):
    monkeypatch.setattr(L.tempfile, "tempdir", str(tmp_path))
    _falso_armar(monkeypatch)
    visto = {}

    class P:
        stdin = None
        def poll(self): return 1
        def terminate(self): pass
        def wait(self, timeout=None): return 1
    def popen(cmd, **k):
        visto.update(k)
        k["stderr"].write(b"linea1\nboom \x1b[31mfallo\n"); k["stderr"].flush()
        return P()
    monkeypatch.setattr(subprocess, "Popen", popen)
    with pytest.raises(L.ErrorLaboratorio) as e:
        L.correr_laboratorio(DET, puerto=_libre())
    assert visto["stderr"] is not subprocess.PIPE and hasattr(visto["stderr"], "write")
    assert "boom" in str(e.value) and "\x1b" not in str(e.value)
    with pytest.raises(L.ErrorLaboratorio) as e:
        L.correr_laboratorio(DET, puerto=_libre(), idioma="en")
    assert "did not start" in str(e.value)
    assert not os.listdir(tmp_path)


# ---------------------------------------------------------------- S38-07 (c) puerto ocupado y s_server vivo
def test_puerto_ocupado_error_es_en(monkeypatch):
    _falso_armar(monkeypatch)
    llamado = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: llamado.append(1))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); s.listen(1)
        p = s.getsockname()[1]
        with pytest.raises(L.ErrorLaboratorio, match="ocupado"):
            L.correr_laboratorio(DET, puerto=p)
        with pytest.raises(L.ErrorLaboratorio, match="already in use"):
            L.correr_laboratorio(DET, puerto=p, idioma="en")
    assert not llamado


def test_esperar_exige_s_server_vivo():
    class Muerto:
        def poll(self): return None if not hasattr(self, "n") else 1
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); s.listen(5)
        p = s.getsockname()[1]
        vivo = type("V", (), {"poll": lambda self: None})()
        assert L._esperar(p, vivo, limite=2)
        n = {"i": 0}
        def poll():
            n["i"] += 1
            return None if n["i"] == 1 else 1     # vivo al principio, muerto cuando alguien ya contestó
        raro = type("R", (), {"poll": staticmethod(poll)})()
        assert L._esperar(p, raro, limite=2) is False


# ---------------------------------------------------------------- S38-07 (d) ayuda
def test_ayuda_avisa_de_www():
    from tepantli import textos_cli as TC
    en = next(v for d in vars(TC).values() if isinstance(d, dict) and L.DESCRIPCION in d for v in [d[L.DESCRIPCION]])
    assert "-www" in L.DESCRIPCION and "cualquier usuario local" in L.DESCRIPCION
    assert "-www" in en and "any local user" in en


# ---------------------------------------------------------------- S38-09 (3)
MALO = "RSA\x1b[31m-2048\x07\u202e" + "A" * 500


def _sin_control(hs):
    for h in hs:
        for v in (h.algoritmo, h.objetivo):
            assert not any(c < " " or c == "\x7f" or c == "\u202e" for c in v), repr(v)
            assert len(v) <= 260


def test_importar_limpia_cbom():
    doc = {"specVersion": "1.6", "components": [{"name": MALO, "cryptoProperties": {"assetType": "algorithm",
           "algorithmProperties": {"primitive": "signature"}}}]}
    hs = I.desde_cbom(doc, "x.json")
    assert hs and _sin_control(hs) is None and len(hs[0].algoritmo) <= 81


def test_importar_limpia_ssh_audit():
    doc = {"target": "h\x1b[2Jost:22" + "B" * 500, "kex": [{"algorithm": MALO}], "key": [{"algorithm": "ssh-rsa\x00"}]}
    hs = I.desde_ssh_audit(doc, "x.json")
    assert hs and _sin_control(hs) is None


def test_importar_limpia_testssl_y_sslyze():
    t = [{"id": "cert_signatureAlgorithm", "ip": "1.2.3.4\x1b", "port": "443", "finding": MALO}]
    _sin_control(I.desde_testssl(t, "x.json"))
    sy = {"server_scan_results": [{"server_location": {"hostname": "ex\x1b[1mamp.le", "port": 443},
                                   "scan_result": {"tls_1_0_cipher_suites": {"result": {"accepted_cipher_suites": [1]}}}}]}
    hs = I.desde_sslyze(sy, "x.json")
    assert hs
    for h in hs:
        assert "\x1b" not in h.objetivo
