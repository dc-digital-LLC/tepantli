"""`pqc-scan doctor` y `pqc-scan mcp --probar` (R8.9): sin red; OpenSSL viejo simulado con monkeypatch."""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

from tepantli import doctor
from tepantli.mcp.probar import probar

ESCANER = pathlib.Path(__file__).resolve().parents[1]
PROHIBIDAS = ("certificado", "garantizado", "certified", "guaranteed")


def _niveles(r):
    return {p["id"]: p["nivel"] for p in r["puntos"]}


def test_doctor_todo_bien(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "_version_ssl", lambda: ((3, 5, 1), "OpenSSL 3.5.1 test"))
    monkeypatch.setattr(doctor, "_puede_fijar_grupo", lambda: None)
    monkeypatch.setattr(doctor, "_version_git", lambda: "2.43.0")
    r = doctor.revisar(tmp_path)
    n = _niveles(r)
    assert n["openssl"] == "verde" and n["grupo"] == "verde" and n["git"] == "verde" and n["pqc"] == "verde"
    assert r["semaforo"] in ("verde", "amarillo")  # cryptography/Python del entorno real
    assert not (tmp_path / ".pqc").exists()  # no deja nada atrás


def test_openssl_viejo_simulado(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "_version_ssl", lambda: ((3, 0, 13), "OpenSSL 3.0.13 test"))
    monkeypatch.setattr(doctor, "_puede_fijar_grupo", lambda: None)
    r = doctor.revisar(tmp_path)
    n = _niveles(r)
    assert n["openssl"] == "amarillo" and n["grupo"] == "amarillo"
    assert "no ofrecerá" in {p["id"]: p["que_hacer"] for p in r["puntos"]}["grupo"]
    monkeypatch.setattr(doctor, "_version_ssl", lambda: ((1, 1, 1), "OpenSSL 1.1.1w test"))
    assert _niveles(doctor.revisar(tmp_path))["openssl"] == "rojo"
    assert doctor.revisar(tmp_path)["semaforo"] == "rojo"


def test_grupo_aceptado_por_la_api(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "_version_ssl", lambda: ((3, 2, 0), "OpenSSL 3.2 test"))
    monkeypatch.setattr(doctor, "_puede_fijar_grupo", lambda: True)
    assert _niveles(doctor.revisar(tmp_path))["grupo"] == "verde"


def test_sin_cryptography_ni_git_ni_escritura(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "_version_cryptography", lambda: None)
    monkeypatch.setattr(doctor, "_version_git", lambda: None)
    monkeypatch.setattr(doctor, "_escribe", lambda c: False)
    n = _niveles(doctor.revisar(tmp_path))
    assert n["cryptography"] == "rojo" and n["git"] == "amarillo" and n["pqc"] == "amarillo"
    monkeypatch.setattr(doctor, "_version_cryptography", lambda: "41.0.0")
    assert _niveles(doctor.revisar(tmp_path))["cryptography"] == "amarillo"


def test_python_viejo(tmp_path, monkeypatch):
    class V(tuple):
        major, minor, micro = 3, 8, 0
    monkeypatch.setattr(doctor.sys, "version_info", V((3, 8, 0)))
    assert _niveles(doctor.revisar(tmp_path))["python"] == "rojo"


def test_carpeta_no_escribible(tmp_path):
    assert doctor._escribe(tmp_path / "no-existe") is False


def test_cli_texto_json_y_codigo_de_salida(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    for idioma in ("es", "en"):
        r = subprocess.run([sys.executable, "-m", "tepantli", "doctor", "--idioma", idioma, "--carpeta", str(tmp_path)],
                           env=env, capture_output=True, timeout=60)
        t = r.stdout.decode("utf-8").lower()
        assert r.returncode in (0, 1) and "openssl" in t and "x25519mlkem768" in t
        assert not any(p in t for p in PROHIBIDAS)
    r = subprocess.run([sys.executable, "-m", "tepantli", "doctor", "--json", "--carpeta", str(tmp_path)],
                       env=env, capture_output=True, timeout=60)
    d = json.loads(r.stdout)
    assert d["tipo"] == "doctor" and {p["id"] for p in d["puntos"]} == {"python", "openssl", "grupo", "cryptography", "git", "pqc"}
    assert list(tmp_path.iterdir()) == []


def test_doctor_no_usa_red():
    import inspect
    fuente = inspect.getsource(doctor)
    for palabra in ("socket", "urllib", "http.client", "requests"):
        assert palabra not in fuente


def test_mcp_probar_ok(tmp_path):
    ok, lineas = probar(str(tmp_path))
    texto = "\n".join(lineas)
    assert ok and "Listo para conectar a tu IA" in texto and "initialize: ok" in texto and "tools/list: ok" in texto
    ok, lineas = probar(str(tmp_path), "en")
    assert ok and "Ready to connect to your AI" in "\n".join(lineas)
    assert list(tmp_path.iterdir()) == []


def test_mcp_probar_dice_que_fallo(tmp_path):
    ok, lineas = probar(str(tmp_path / "no-existe"))
    assert not ok and "No está listo" in "\n".join(lineas)


def test_mcp_probar_por_cli(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ESCANER)}
    r = subprocess.run([sys.executable, "-m", "tepantli", "mcp", "--probar", "--raiz", str(tmp_path)],
                       env=env, capture_output=True, timeout=60)
    assert r.returncode == 0 and "Listo para conectar a tu IA" in r.stdout.decode("utf-8")
