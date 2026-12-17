"""Pruebas de R4.22: contexto (producción / prueba / ejemplo) y ruido de mensajes. Código inventado."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.codigo.escaner import escanear_ruta, escanear_texto
from tepantli.modelo import Hallazgo, Resultado, contexto_de_ruta, nivel_efectivo, semaforo


# ---- contexto por ruta -------------------------------------------------------------
@pytest.mark.parametrize("ruta,esperado", [
    ("src/app.py", "produccion"), ("lib/tls/server.go", "produccion"), ("contest/app.py", "produccion"),
    ("tests/test_x.py", "prueba"), ("test/a.js", "prueba"), ("web/__tests__/a.js", "prueba"),
    ("spec/rsa_spec.rb", "prueba"), ("pkg/keys_test.go", "prueba"), ("pkg/test_keys.py", "prueba"),
    ("src/KeyTest.java", "prueba"), ("src/app.spec.ts", "prueba"), ("a/testdata/k.pem", "prueba"),
    ("a/fixtures/k.pem", "prueba"), ("src/test/java/A.java", "prueba"),
    ("examples/demo.py", "ejemplo"), ("example/a.js", "ejemplo"), ("samples/a.go", "ejemplo"),
    ("docs/guia.py", "ejemplo"), ("LEEME.md", "ejemplo"),
])
def test_contexto_de_ruta(ruta, esperado):
    assert contexto_de_ruta(ruta) == esperado


def test_escanear_ruta_marca_contexto_sin_cambiar_nivel(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "tests" / "t.py").write_text("h = hashlib.md5(x)\n")
    (tmp_path / "src" / "a.py").write_text("h = hashlib.md5(x)\n")
    hs = {h.archivo: h for h in escanear_ruta(tmp_path)}
    assert hs["tests/t.py"].contexto == "prueba" and hs["tests/t.py"].nivel == "rojo"
    assert hs["src/a.py"].contexto == "produccion" and "contexto" not in hs["src/a.py"].a_dict()
    assert hs["tests/t.py"].a_dict()["contexto"] == "prueba"


# ---- semáforo ------------------------------------------------------------------------
def _h(nivel, ctx):
    return Hallazgo("PQC-X", nivel, "codigo", "RSA", "e", "a", contexto=ctx)


def test_semaforo_rojos_solo_en_pruebas_sale_amarillo():
    hs = [_h("rojo", "prueba"), _h("verde", "produccion")]
    assert semaforo(hs) == "amarillo"
    assert semaforo(hs, incluir_pruebas=True) == "rojo"
    assert semaforo([_h("rojo", "produccion"), _h("rojo", "prueba")]) == "rojo"
    assert semaforo([_h("verde", "prueba")]) == "verde"
    assert nivel_efectivo("rojo", "ejemplo") == "amarillo" and nivel_efectivo("amarillo", "prueba") == "amarillo"


def test_resumen_con_nota(tmp_path):
    r = Resultado("codigo", ".", [_h("rojo", "prueba")])
    s = r.resumen()
    assert s["semaforo"] == "amarillo" and s["rojo"] == 1 and s["nota_contexto"] == "solo en pruebas/ejemplos"
    assert s["en_produccion"]["rojo"] == 0 and s["en_pruebas_ejemplos"]["rojo"] == 1
    assert "nota_contexto" not in Resultado("codigo", ".", [_h("rojo", "produccion")]).resumen()


def test_cli_opcion_incluir_pruebas(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text("h = hashlib.md5(x)\n")
    j1, j2 = tmp_path / "a.json", tmp_path / "b.json"
    assert main(["codigo", str(tmp_path), "--json", str(j1)]) == 0       # amarillo: no falla en rojo
    assert main(["codigo", str(tmp_path), "--json", str(j2), "--incluir-pruebas-en-semaforo"]) == 1
    assert json.loads(j1.read_text())["resumen"]["semaforo"] == "amarillo"
    d2 = json.loads(j2.read_text())
    assert d2["resumen"]["semaforo"] == "rojo" and d2["incluir_pruebas_en_semaforo"] is True


# ---- resumen, plan, EUA y panel coinciden ---------------------------------------------
def _resultado(tmp_path, incluir=False):
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "t.py").write_text("h = hashlib.md5(x)\nk = rsa.generate_private_key(key_size=2048)\n")
    args = ["codigo", str(tmp_path), "--json", str(tmp_path / "r.json")]
    main(args + (["--incluir-pruebas-en-semaforo"] if incluir else []))
    return json.loads((tmp_path / "r.json").read_text())


def test_resumen_plan_eua_y_panel_coinciden(tmp_path):
    from tepantli.historial import normalizar
    from tepantli.reportes import plan as P
    from tepantli.reportes.resumen import resumen_dueno
    for incluir, esperado in ((False, "amarillo"), (True, "rojo")):
        r = _resultado(tmp_path, incluir)
        assert r["resumen"]["semaforo"] == esperado
        dueno = resumen_dueno([r])
        assert dueno["semaforo"] == esperado
        assert normalizar(r)["resumen"]["semaforo"] == esperado
        cuenta = P.analizar([r])["cuenta"]
        assert (cuenta["rojo"] > 0) == (esperado == "rojo")
        if not incluir:
            assert dueno["nota_contexto"] == "solo en pruebas/ejemplos"


def test_produccion_va_primero_en_el_resumen_del_dueno(tmp_path):
    from tepantli.reportes.resumen import resumen_dueno
    (tmp_path / "tests").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "tests" / "t.py").write_text("k = rsa.generate_private_key(key_size=2048)\n")
    (tmp_path / "src" / "a.py").write_text("h = hashlib.md5(x)\n")
    main(["codigo", str(tmp_path), "--json", str(tmp_path / "r.json")])
    d = resumen_dueno([json.loads((tmp_path / "r.json").read_text())])
    assert d["semaforo"] == "rojo"
    assert "nota_contexto" not in d
    assert len(d["problemas"]) == 2 and d["problemas"][0]["nivel"] == "rojo"   # MD5 de producción primero


# ---- mensajes de error y log ---------------------------------------------------------
@pytest.mark.parametrize("codigo,archivo", [
    ('raise ValueError("no soportamos RSA ni ECDSA aquí")\n', "a.py"),
    ('throw new IllegalStateException("clave RSA inválida");\n', "A.java"),
    ('return fmt.Errorf("ssh: curva P-256 no soportada: %w", err)\n', "a.go"),
    ('return errors.New("sha1 no permitido")\n', "a.go"),
    ('panic("ed25519: llave corta")\n', "a.go"),
    ('logger.warning("se usó MD5 en la cabecera")\n', "a.py"),
    ('console.error("DSA key too short")\n', "a.js"),
    ('throw new Error("ECDSA no disponible");\n', "a.js"),
    ('t.Fatalf("falló RSA-2048: %v", err)\n', "a_test.go"),
    ('println!("SHA-1 detectado");\n', "a.rs"),
])
def test_algoritmo_solo_en_mensaje_no_es_hallazgo(codigo, archivo):
    assert escanear_texto(codigo, archivo) == []


@pytest.mark.parametrize("codigo,archivo", [
    ('raise ValueError(f"mala {rsa.generate_private_key(key_size=2048)}")\n', "a.py"),
    ('h = hashlib.md5(x); raise ValueError("fallo")\n', "a.py"),
    ('k, err := rsa.GenerateKey(rand.Reader, 2048); if err != nil { panic("x") }\n', "a.go"),
    ('msg := "usamos RSA-2048"\n', "a.go"),
    ('log.Println(key.Sign(ecdsa.PublicKey{}))\n', "a.go"),
])
def test_uso_real_junto_a_mensajes_sigue_marcado(codigo, archivo):
    assert escanear_texto(codigo, archivo) != []
