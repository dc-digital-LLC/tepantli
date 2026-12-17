"""R8.4: `arreglar codigo ARCHIVO:LINEA` (diff sugerido; nunca escribe el original)."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion.codigo import sugerir

CASOS = {
    "srv.go": ("package main\ncfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}}\n", 2,
               "[]tls.CurveID{tls.X25519MLKEM768, tls.CurveP256, tls.X25519}"),
    "App.java": ('class A {\n  void f() { System.setProperty("jdk.tls.namedGroups", "secp256r1, x25519"); }\n}\n', 2,
                 '"X25519MLKEM768, secp256r1, x25519"'),
    "Ssl.java": ('p.setNamedGroups(new String[]{"secp256r1"});\n', 1, '{"X25519MLKEM768", "secp256r1"}'),
    "srv.js": ("const o = { ecdhCurve: 'prime256v1', key };\n", 1, "ecdhCurve: 'X25519MLKEM768:X25519:prime256v1'"),
    "srv.py": ("import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve('prime256v1')\n", 3,
               'ctx.set_groups("X25519MLKEM768:X25519:prime256v1")'),
}


@pytest.fixture
def en_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize("nombre", list(CASOS))
def test_diff_por_lenguaje_y_no_escribe(en_tmp, capsys, nombre):
    texto, linea, esperado = CASOS[nombre]
    f = en_tmp / nombre
    f.write_text(texto)
    assert main(["arreglar", "codigo", f"{nombre}:{linea}"]) == 0
    s = capsys.readouterr().out
    assert "+++" in s and esperado in s and "No cambié nada ni lo haré" in s
    assert f.read_text() == texto and [p.name for p in en_tmp.iterdir()] == [nombre]  # ni copia ni registro


@pytest.mark.parametrize("nombre", list(CASOS))
def test_copia_no_toca_original(en_tmp, nombre):
    texto, linea, esperado = CASOS[nombre]
    f = en_tmp / nombre
    f.write_bytes(texto.encode())
    antes = f.read_bytes()
    assert main(["arreglar", "codigo", f"{nombre}:{linea}", "--copia", "prueba"]) == 0
    assert f.read_bytes() == antes
    copia = (en_tmp / "prueba" / nombre).read_text()
    assert esperado in copia
    # solo cambió la línea indicada
    assert [l for l in copia.splitlines() if l not in texto.splitlines()] != []
    assert copia.count("\n") >= texto.count("\n")


@pytest.mark.parametrize("nombre", list(CASOS))
def test_idempotente_y_no_hay_aplicar(en_tmp, nombre):
    texto, linea, _ = CASOS[nombre]
    s = sugerir(nombre, linea, texto)
    if nombre == "srv.py":  # la llamada vieja queda como `else` de un set_groups: no se vuelve a envolver
        nuevo = texto.splitlines(keepends=True)
        nuevo[linea - 1] = s.nuevo
        total = "".join(nuevo)
        assert not sugerir(nombre, linea + 1, total).hay_diff
        assert not sugerir(nombre, linea + 3, total).hay_diff
    else:
        nuevo = texto.splitlines(keepends=True)
        nuevo[linea - 1] = s.nuevo
        assert not sugerir(nombre, linea, "".join(nuevo)).hay_diff
    f = en_tmp / nombre
    f.write_text(texto)
    with pytest.raises(SystemExit):
        main(["arreglar", "codigo", f"{nombre}:{linea}", "--aplicar"])
    assert f.read_text() == texto


def test_conserva_crlf():
    s = sugerir("srv.js", 1, "const o = { ecdhCurve: 'prime256v1' };\r\n")
    assert s.nuevo.endswith("\r\n") and "\n" not in s.nuevo.replace("\r\n", "")


def test_dotnet_y_llaves_son_guia_con_versiones_con_fuente():
    s = sugerir("Prog.cs", 1, "var k = RSA.Create(2048);\n")
    assert not s.hay_diff
    texto = " ".join(s.guia)
    assert ".NET 10" in texto and "MLKem" in texto and "OpenSSL 3.5" in texto
    assert "por confirmar" in sugerir("Prog.cs", 1, "x\n").guia[0]
    go = " ".join(sugerir("k.go", 1, "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n").guia)
    assert "Go 1.24" in go and "crypto/mlkem" in go
    java = " ".join(sugerir("K.java", 1, 'KeyPairGenerator.getInstance("RSA");\n').guia)
    assert "JDK 24" in java and "JEP 496" in java and "por confirmar" in java


def test_errores(en_tmp):
    (en_tmp / "a.go").write_text("x\n")
    assert main(["arreglar", "codigo", "a.go"]) == 2          # falta :LINEA
    assert main(["arreglar", "codigo", "a.go:9"]) == 2        # línea fuera de rango


def test_mcp_sugerir_cambio_incluye_diff(tmp_path):
    from tepantli.mcp.herramientas import Conector
    (tmp_path / "srv.go").write_text(CASOS["srv.go"][0])
    c = Conector(tmp_path)
    datos, error = c.llamar("sugerir_cambio", {"archivo": "srv.go", "linea": 2})
    assert not error and datos["diff_sugerido"]["diff"] is None and datos["diff_sugerido"]["cambios"]
    datos, error = c.llamar("sugerir_cambio", {"archivo": "srv.go", "linea": 2, "incluir_fragmento": True})
    assert "X25519MLKEM768" in datos["diff_sugerido"]["diff"] and "srv.go (sugerido)" in datos["diff_sugerido"]["diff"]
    assert (tmp_path / "srv.go").read_text() == CASOS["srv.go"][0]


# ---- R19.16: umbrales con fuente (project docs, R19.16) y guías
def test_notas_con_versiones_confirmadas():
    go = " ".join(sugerir("srv.go", 1, "cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n").notas)
    assert "Go 1.24" in go and "por defecto" in go and "tlsmlkem" in go and "go.mod" in go and "por confirmar" not in go
    nd = " ".join(sugerir("srv.js", 1, "const o = { ecdhCurve: 'prime256v1' };\n").notas)
    assert "22.20.0" in nd and "24.5.0" in nd and "25.0.0" in nd and "línea 20" in nd
    py = " ".join(sugerir("srv.py", 1, "ctx.set_ecdh_curve('x')\n").notas)
    assert "3.15" in py and "set_groups" in py and "3.14" in py
    jv = " ".join(sugerir("A.java", 1, 'p.setNamedGroups(new String[]{"secp256r1"});\n').notas)
    assert "JDK 27" in jv and "JEP 527" in jv and "ignore unknown groups" in jv and "SISTEMA" in jv


def test_python_varias_lineas_o_sin_contexto_solo_guia():
    s = sugerir("srv.py", 1, "ctx.set_ecdh_curve(\n    'prime256v1')\n")
    assert not s.hay_diff and "varias líneas" in " ".join(s.notas)
    s = sugerir("srv.py", 1, "    ctx.set_ecdh_curve('prime256v1')\n")
    assert s.nuevo.startswith('    if hasattr(ctx, "set_groups")') and s.nuevo.rstrip().endswith("    ctx.set_ecdh_curve('prime256v1')")


def test_python_crlf_conserva_los_saltos():
    s = sugerir("srv.py", 1, "ctx.set_ecdh_curve('x')\r\n")
    assert "\n" not in s.nuevo.replace("\r\n", "")
