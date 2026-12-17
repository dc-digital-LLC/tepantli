"""PRIVACIDAD.md y las páginas de privacidad: cada prueba citada existe y lo guardado por el MCP no lleva código."""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]
RAIZ = ESCANER.parent
TESTS = ESCANER / "tests"
DOCS = [RAIZ / "PRIVACIDAD.md", RAIZ / "pagina" / "privacidad.html", RAIZ / "pagina" / "en" / "privacy.html"]
CITA = re.compile(r"\b(test_[a-z_0-9]+\.py)::(test_[A-Za-z_0-9]+)")


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: d.name)
def test_cada_prueba_citada_existe(doc):
    citas = CITA.findall(doc.read_text(encoding="utf-8"))
    assert len(citas) >= 15, "debe citar las pruebas de cada promesa"
    for archivo, nombre in citas:
        ruta = TESTS / archivo
        assert ruta.is_file(), f"{archivo} no existe"
        assert re.search(rf"^\s*def {nombre}\(", ruta.read_text(encoding="utf-8"), re.M), f"{archivo}::{nombre} no existe"


def test_paginas_citan_las_mismas_pruebas_que_el_documento():
    base = set(CITA.findall(DOCS[0].read_text(encoding="utf-8")))
    for doc in DOCS[1:]:
        assert set(CITA.findall(doc.read_text(encoding="utf-8"))) <= base, doc.name


def test_promesa_sin_prueba_esta_marcada():
    md = DOCS[0].read_text(encoding="utf-8")
    assert "sin prueba todavía" in md
    assert "sin prueba todavía" in DOCS[1].read_text(encoding="utf-8")
    assert "no test yet" in DOCS[2].read_text(encoding="utf-8")


@pytest.mark.parametrize("doc", DOCS[1:], ids=lambda d: d.name)
def test_paginas_limpias(doc):
    t = doc.read_text(encoding="utf-8")
    low = t.lower()
    assert not re.search(r"https?://", t) and "<script" not in low and "<form" not in low and "@import" not in low
    assert "$" not in low and "precio" not in low and not re.search(r"\bprice|pricing\b", low)
    assert not re.search(r"\bcertificado\b|\bcumple\b|certified|\bcomplies\b|garantizado|guaranteed", low)
    assert "clienteprueba" not in low
    assert "no es una certificación" in low or "not a certification" in low
    assert "tu código nunca sale de tu computadora" in low or "your code never leaves your computer" in low


def test_estado_mcp_sin_codigo(tmp_path):
    """Lo que el MCP guarda en .pqc/mcp/ (último escaneo y pruebas) no lleva el texto del código."""
    secreto = "SECRETO_DE_PRUEBA_9981"
    (tmp_path / "app.py").write_text(
        f'k = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # {secreto}\n', encoding="utf-8")
    p = subprocess.Popen([sys.executable, "-m", "tepantli", "mcp", "--raiz", str(tmp_path)], cwd=ESCANER,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")

    def pedir(m):
        p.stdin.write(json.dumps(m) + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    try:
        pedir({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}})
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        p.stdin.flush()
        for i, nombre in enumerate(("escanear", "reverificar"), start=2):
            r = pedir({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": nombre, "arguments": {}}})
            assert secreto not in json.dumps(r)
    finally:
        p.stdin.close()
        p.wait(timeout=10)
    guardados = [f for f in (tmp_path / ".pqc" / "mcp").rglob("*") if f.is_file()]
    assert guardados, "el MCP debía guardar el último escaneo y la prueba"
    for f in guardados:
        t = f.read_text(encoding="utf-8")
        assert secreto not in t and "generate_private_key" not in t and "fragmento" not in t
