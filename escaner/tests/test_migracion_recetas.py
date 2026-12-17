"""O-050 / R27.3: recetas de arreglo en TOML (lector propio, ejemplos obligatorios, sin ejecutar nada, solo por
diff -> copia -> aplicar -> deshacer) y las recetas integradas (sustitución y notas guiadas)."""
from __future__ import annotations

import ast
import os
import sys
import time

import pytest

from tepantli import cli
from tepantli.migracion import recetas as R

BASE = '''
id = "prueba-1"
titulo_es = "Prueba"
titulo_en = "Test"
descripcion_es = "Cambia foo por bar"
descripcion_en = "Changes foo to bar"
licencia = "MIT"
extensiones = [".py"]
buscar = '\\bfoo\\('
reemplazar = "bar("
[[ejemplo]]
antes = "x = foo(1)\\n"
despues = "x = bar(1)\\n"
'''

NOTA = '''
id = "nota-1"
titulo_es = "Nota"
titulo_en = "Note"
descripcion_es = "Nota sobre foo"
descripcion_en = "Note about foo"
licencia = "MIT"
extensiones = [".py"]
buscar = '^(?!\\s*#)[^#]*\\bfoo\\('
nota_es = "revisa foo"
nota_en = "review foo"
comentario = "#"
[[ejemplo]]
antes = "def f():\\n    foo(1)\\n"
despues = "def f():\\n    # TEPANTLI-NOTA nota-1: revisa foo\\n    foo(1)\\n"
'''


def _rechazo(texto: str, idioma: str = "es") -> str:
    with pytest.raises(R.RecetaInvalida) as e:
        R.leer_receta(texto.encode())
    assert e.value.es and e.value.en
    return e.value.texto(idioma)


def test_receta_valida_se_carga():
    r = R.leer_receta(BASE.encode())
    assert r.id == "prueba-1" and R.aplicar_texto(r, "a = foo(2)\nfoo\n").nuevo == "a = bar(2)\nfoo\n"


def test_siempre_disponible_sin_tomllib(monkeypatch):
    # el lector es propio: no depende de la versión de Python (3.10 incluido)
    monkeypatch.setitem(sys.modules, "tomllib", None)
    assert R.disponible() and R.leer_receta(BASE.encode()).id == "prueba-1"
    assert "import tomllib" not in open(R.__file__, encoding="utf-8").read()


def test_integradas_validas():
    c = R.cargar_todas()
    assert {r.id for r in c.recetas} == {
        "py-hashlib-sha1-md5", "go-crypto-md5-sha256", "py-cryptography-rsa-ec-nota", "py-cryptography-pkcs1v15-nota",
        "java-keypairgenerator-rsa-ec-nota", "node-crypto-generatekeypair-nota"}
    assert not c.rechazadas and not c.notas


@pytest.mark.parametrize("quitar,frag", [("id", "id"), ("titulo_en", "titulo_en"), ("descripcion_es", "descripcion_es"),
                                          ("licencia", "licencia"), ("extensiones", "extensiones"), ("buscar", "buscar"),
                                          ("reemplazar", "reemplazar")])
def test_campo_faltante(quitar, frag):
    lineas = [l for l in BASE.splitlines() if not l.startswith(quitar + " ")]
    assert frag in _rechazo("\n".join(lineas))


def test_sin_ejemplo():
    assert "ejemplo" in _rechazo(BASE.split("[[ejemplo]]")[0])
    assert "[[ejemplo]]" in _rechazo(BASE.split("[[ejemplo]]")[0], "en")


def test_ejemplo_que_no_cuadra():
    assert "no da el resultado esperado" in _rechazo(BASE.replace('despues = "x = bar(1)\\n"', 'despues = "x = baz(1)\\n"'))


def test_ejemplo_sin_cambio_no_basta():
    assert "ningún ejemplo" in _rechazo(BASE.replace('antes = "x = foo(1)\\n"', 'antes = "x = 1\\n"').replace('despues = "x = bar(1)\\n"', 'despues = "x = 1\\n"'))


@pytest.mark.parametrize("lic", ["GPL-3.0", "AGPL-3.0-only", "Proprietary", "mit"])
def test_licencia_no_permitida(lic):
    assert "no permitida" in _rechazo(BASE.replace('licencia = "MIT"', f'licencia = "{lic}"'))


@pytest.mark.parametrize("lic", ["Apache-2.0", "BSD-3-Clause", "CC0-1.0"])
def test_licencias_permitidas(lic):
    R.leer_receta(BASE.replace('licencia = "MIT"', f'licencia = "{lic}"').encode())


def test_regex_enorme_y_catastrofica():
    assert "tope" in _rechazo(BASE.replace("'\\bfoo\\('", "'" + "a" * 400 + "'"))
    for malo in ["(a+)+$", "(a|aa)*b", "(x*)*y", "(.*a){3,}", r"(a)\1"]:
        assert "rechazado" in _rechazo(BASE.replace("'\\bfoo\\('", f"'{malo}'")), malo
    assert "rechazado" in _rechazo(BASE.replace("'\\bfoo\\('", "'a*a*a*a*a*a*'"))
    assert "regex válida" in _rechazo(BASE.replace("'\\bfoo\\('", "'(foo'"))


def test_catastrofica_no_cuelga():
    t = time.monotonic()
    _rechazo(BASE.replace("'\\bfoo\\('", "'(a+)+$'"))
    assert time.monotonic() - t < 1


def test_reemplazo_sin_logica():
    for malo in ['"\\\\n"', '"\\\\x41"', '"\\\\g<name>"', '"bar(\\\\2"']:
        _rechazo(BASE.replace('reemplazar = "bar("', f"reemplazar = {malo}"))


def test_campos_desconocidos_y_toml_malo():
    assert "no existen" in _rechazo('comando = "rm -rf /"\n' + BASE)
    assert "TOML" in _rechazo("esto no es = = toml [")
    assert "TOML" in _rechazo(BASE.replace('licencia = "MIT"', "licencia = 5"), "en")  # fuera del subconjunto
    assert "TOML" in _rechazo(BASE + '[otra]\nx = "1"\n')


def test_receta_grande():
    assert "KB" in _rechazo(BASE + "# " + "x" * 70000)


def test_lineas_largas_se_saltan():
    r = R.leer_receta(BASE.encode())
    res = R.aplicar_texto(r, "foo(1)\n" + "foo(" + "z" * 5000 + "\n")
    assert res.omitidas == 1 and res.lineas == [1]


# ---------------------------------------------------------------- notas guiadas (forma)
def test_nota_valida_idempotente_y_ingles():
    r = R.leer_receta(NOTA.encode())
    t = "def f():\n\tfoo(1)\n# foo(2)\nx = 1\n"
    res = R.aplicar_texto(r, t)
    assert res.nuevo == "def f():\n\t# TEPANTLI-NOTA nota-1: revisa foo\n\tfoo(1)\n# foo(2)\nx = 1\n" and res.lineas == [2]
    assert R.aplicar_texto(r, res.nuevo).nuevo == res.nuevo
    assert "review foo" in R.aplicar_texto(r, t, "en").nuevo


def test_nota_rechazos():
    assert "no las dos" in _rechazo(NOTA.replace('comentario = "#"', 'comentario = "#"\nreemplazar = "x"'))
    assert "`comentario` solo" in _rechazo(NOTA.replace('comentario = "#"', 'comentario = "--"'))
    assert "necesita `nota_en`" in _rechazo(NOTA.replace('nota_en = "review foo"\n', ""))
    assert "una sola línea" in _rechazo(NOTA.replace('nota_es = "revisa foo"', 'nota_es = "a\\nb"'))


def test_nota_no_idempotente_se_rechaza():
    # aplicar dos veces da lo mismo que una (con varias líneas que coinciden)
    r = R.leer_receta(NOTA.encode())
    dos = "foo(1)\nfoo(2)\n"
    assert R.aplicar_texto(r, R.aplicar_texto(r, dos).nuevo).nuevo == R.aplicar_texto(r, dos).nuevo


# ---------------------------------------------------------------- recetas integradas, una por una
def _int(id_: str) -> R.Receta:
    return next(x for x in R.cargar_todas().recetas if x.id == id_)


def test_excepto_si_deja_guia():
    go = _int("go-crypto-md5-sha256")
    res = R.aplicar_texto(go, 'import (\n\t"crypto/md5"\n)\nvar a [16]byte = md5.Sum(nil)\n')
    assert res.guia and res.nuevo.count("md5") == 2
    res = R.aplicar_texto(go, 'import "crypto/md5"\nfunc f() { _ = md5.New() }\n')
    assert not res.guia and 'import "crypto/sha256"' in res.nuevo and "sha256.New()" in res.nuevo
    assert R.aplicar_texto(go, 'import m "crypto/md5"\nm.Sum(nil)\n').guia
    assert R.aplicar_texto(go, 'import "crypto/md5"\nconst n = md5.Size\n').guia


def test_python_hashlib():
    py = _int("py-hashlib-sha1-md5")
    t = "a = hashlib.md5(x)\nb = hashlib.sha1(y).digest()\nc = hashlib.md5(z, usedforsecurity=False)\nd = hashlib.sha256(w)\n"
    assert R.aplicar_texto(py, t).nuevo == "a = hashlib.sha256(x)\nb = hashlib.sha256(y).digest()\nc = hashlib.md5(z, usedforsecurity=False)\nd = hashlib.sha256(w)\n"


def _solo_notas(receta: R.Receta, texto: str, esperadas: list[int]) -> str:
    """Comprueba que el resultado solo AGREGA comentarios antes de las líneas esperadas y que el código sigue igual."""
    res = R.aplicar_texto(receta, texto)
    assert res.lineas == esperadas and not res.guia
    nuevo = res.nuevo.split("\n")
    sin_notas = [l for l in nuevo if R.MARCA_NOTA not in l]
    assert "\n".join(sin_notas) == texto  # el código original queda byte a byte igual
    assert len(nuevo) - len(sin_notas) == len(esperadas)
    assert R.aplicar_texto(receta, res.nuevo).nuevo == res.nuevo  # idempotente
    return res.nuevo


def test_py_cryptography_rsa_ec_nota():
    r = _int("py-cryptography-rsa-ec-nota")
    t = ("from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
         "k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
         "def f():\n    return ec.generate_private_key(ec.SECP256R1())\n"
         "# rsa.generate_private_key(\n"
         "k3 = x25519.X25519PrivateKey.generate()\n"
         "k4 = fake_rsa.generate_private_key_x(1)\n")
    nuevo = _solo_notas(r, t, [2, 4])
    assert "    # TEPANTLI-NOTA py-cryptography-rsa-ec-nota:" in nuevo
    ast.parse(nuevo)
    assert "generate_private_key" not in "".join(l for l in nuevo.split("\n") if R.MARCA_NOTA in l)  # la nota no genera nada
    assert R.aplicar_texto(r, "x = 1\n").nuevo == "x = 1\n"


def test_py_cryptography_pkcs1v15_nota():
    r = _int("py-cryptography-pkcs1v15-nota")
    t = ("ct = pub.encrypt(m, padding.PKCS1v15())\n"
         "sig = k.sign(d, padding.PSS(mgf=padding.MGF1(h), salt_length=32), h)\n"
         "# padding.PKCS1v15() viejo\n")
    nuevo = _solo_notas(r, t, [1])
    ast.parse(nuevo)
    assert nuevo.splitlines()[0].startswith("# TEPANTLI-NOTA py-cryptography-pkcs1v15-nota:")


def test_java_keypairgenerator_nota():
    r = _int("java-keypairgenerator-rsa-ec-nota")
    t = ('class A {\n'
         '  void f() throws Exception {\n'
         '    var g = KeyPairGenerator.getInstance("RSA");\n'
         '    var h = KeyPairGenerator.getInstance( "EC" );\n'
         '    var d = KeyPairGenerator.getInstance("Ed25519");\n'
         '    // KeyPairGenerator.getInstance("RSA") comentado\n'
         '    * KeyPairGenerator.getInstance("RSA") en un bloque de comentario\n'
         '  }\n}\n')
    nuevo = _solo_notas(r, t, [3, 4])
    assert "    // TEPANTLI-NOTA java-keypairgenerator-rsa-ec-nota:" in nuevo
    assert "ML-DSA" in nuevo and "Ed25519" in nuevo


def test_node_generatekeypair_nota():
    r = _int("node-crypto-generatekeypair-nota")
    t = ("const c = require('crypto');\n"
         "const a = c.generateKeyPairSync('rsa', { modulusLength: 2048 });\n"
         "c.generateKeyPair(\"ec\", { namedCurve: 'P-256' }, cb);\n"
         "const b = c.generateKeyPairSync('ed25519');\n"
         "// c.generateKeyPairSync('rsa')\n"
         "const d = generateKeyPairSync( 'rsa-pss', {});\n")
    nuevo = _solo_notas(r, t, [2, 3, 6])
    assert "// TEPANTLI-NOTA node-crypto-generatekeypair-nota:" in nuevo and "ml-kem-768" in nuevo


def test_notas_en_ingles_sin_espanol_en_la_nota():
    for r in R.cargar_todas().recetas:
        if r.es_nota():
            assert r.nota_en and r.nota_en != r.nota_es and r.aviso_en and r.titulo_en and r.descripcion_en
            assert "llave" not in r.nota_en.lower() and " no es " not in r.nota_en


# ---------------------------------------------------------------- carpeta del usuario
def _repo(tmp_path):
    (tmp_path / ".pqc" / "recetas").mkdir(parents=True)
    return tmp_path


def test_receta_del_usuario_se_carga(tmp_path):
    d = _repo(tmp_path)
    (d / ".pqc/recetas/mia.toml").write_text(BASE)
    (d / ".pqc/recetas/mala.toml").write_text(BASE.replace('licencia = "MIT"', 'licencia = "GPL-3.0"').replace("prueba-1", "mala"))
    c = R.cargar_todas(d)
    assert "prueba-1" in {r.id for r in c.recetas}
    assert [n for n, _ in c.rechazadas] == [".pqc/recetas/mala.toml"]


@pytest.mark.skipif(sys.platform == "win32", reason="enlaces simbólicos")
def test_symlink_y_fuera_de_la_raiz_se_ignoran_con_aviso(tmp_path):
    fuera = tmp_path / "fuera"
    fuera.mkdir()
    (fuera / "ajena.toml").write_text(BASE)
    (tmp_path / "repo").mkdir()
    d = _repo(tmp_path / "repo")
    os.symlink(fuera / "ajena.toml", d / ".pqc/recetas/enlace.toml")
    c = R.cargar_todas(d)
    assert "prueba-1" not in {r.id for r in c.recetas} and any("enlace simbólico" in a[0] for a in c.notas) and any("symbolic link" in a[1] for a in c.notas)
    d2 = tmp_path / "repo2"
    (d2 / ".pqc").mkdir(parents=True)
    os.symlink(fuera, d2 / ".pqc/recetas")
    (fuera / "otra.toml").write_text(BASE)
    c2 = R.cargar_todas(d2)
    assert "prueba-1" not in {r.id for r in c2.recetas} and c2.notas
    d3 = tmp_path / "repo3"
    d3.mkdir()
    (fuera / "recetas").mkdir()
    (fuera / "recetas/x.toml").write_text(BASE)
    os.symlink(fuera, d3 / ".pqc")
    c3 = R.cargar_todas(d3)
    assert "prueba-1" not in {r.id for r in c3.recetas} and c3.notas


def test_id_repetido_no_pisa_a_la_integrada(tmp_path):
    d = _repo(tmp_path)
    (d / ".pqc/recetas/x.toml").write_text(open(os.path.join(os.path.dirname(R.__file__), "recetas_datos", "py-hashlib-sha1-md5.toml"), encoding="utf-8").read())
    c = R.cargar_todas(d)
    assert [r.origen for r in c.recetas if r.id == "py-hashlib-sha1-md5"] == ["integrada"] and c.rechazadas


# ---------------------------------------------------------------- CLI: copia, aplicar, deshacer
def _correr(args, capsys, cwd):
    os.chdir(cwd)
    rc = cli.main(args)
    return rc, capsys.readouterr().out


def test_cli_lista_ver_copia_aplicar_deshacer(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    original = b"import hashlib\r\nh = hashlib.sha1(b'x').hexdigest()\r\nok = 1\r\n"
    (tmp_path / "app.py").write_bytes(original)
    rc, out = _correr(["arreglar", "recetas"], capsys, tmp_path)
    assert rc == 0 and "py-hashlib-sha1-md5" in out and "node-crypto-generatekeypair-nota" in out
    rc, out = _correr(["arreglar", "recetas", "py-hashlib-sha1-md5"], capsys, tmp_path)
    assert rc == 0 and "Ejemplo 1" in out and "Licencia: MIT" in out
    rc, out = _correr(["arreglar", "recetas", "py-hashlib-sha1-md5", "app.py"], capsys, tmp_path)
    assert rc == 0 and "-h = hashlib.sha1" in out and "No cambié nada" in out and (tmp_path / "app.py").read_bytes() == original
    rc, out = _correr(["arreglar", "recetas", "py-hashlib-sha1-md5", "app.py", "--copia", "prueba"], capsys, tmp_path)
    assert rc == 0 and (tmp_path / "app.py").read_bytes() == original
    copia = (tmp_path / "prueba/app.py").read_bytes()
    assert b"hashlib.sha256(b'x')" in copia and b"\r\n" in copia
    ast.parse(copia.decode())
    rc, out = _correr(["arreglar", "recetas", "py-hashlib-sha1-md5", "app.py", "--aplicar"], capsys, tmp_path)
    assert rc == 0 and (tmp_path / "app.py").read_bytes() == copia and "Aplicado" in out
    rc, out = _correr(["arreglar", "recetas", "py-hashlib-sha1-md5", "app.py", "--deshacer"], capsys, tmp_path)
    assert rc == 0 and (tmp_path / "app.py").read_bytes() == original
    registro = (tmp_path / ".pqc/arreglos.json").read_text()
    assert "receta:py-hashlib-sha1-md5" in registro and "hashlib.sha1(" not in registro


@pytest.mark.parametrize("receta,archivo,codigo", [
    ("py-cryptography-rsa-ec-nota", "k.py", b"from cryptography.hazmat.primitives.asymmetric import rsa\r\nk = rsa.generate_private_key(65537, 2048)\r\n"),
    ("py-cryptography-pkcs1v15-nota", "p.py", b"c = pub.encrypt(m, padding.PKCS1v15())\n"),
    ("java-keypairgenerator-rsa-ec-nota", "K.java", b'class K { void f() throws Exception {\n  KeyPairGenerator.getInstance("EC");\n} }\n'),
    ("node-crypto-generatekeypair-nota", "k.js", b"const p = crypto.generateKeyPairSync('rsa', {});\n"),
])
def test_cli_nota_diff_copia_aplicar_deshacer(tmp_path, capsys, monkeypatch, receta, archivo, codigo):
    monkeypatch.chdir(tmp_path)
    (tmp_path / archivo).write_bytes(codigo)
    rc, out = _correr(["arreglar", "recetas", receta, archivo], capsys, tmp_path)
    assert rc == 0 and "+" in out and "TEPANTLI-NOTA" in out and "el código no cambia" in out and (tmp_path / archivo).read_bytes() == codigo
    rc, out = _correr(["arreglar", "recetas", receta, archivo, "--copia", "prueba"], capsys, tmp_path)
    assert rc == 0 and (tmp_path / archivo).read_bytes() == codigo
    copia = (tmp_path / "prueba" / archivo).read_bytes()
    assert codigo.splitlines()[-1] in copia.splitlines() or codigo.splitlines()[-1].rstrip() in copia.decode()
    rc, out = _correr(["arreglar", "recetas", receta, archivo, "--aplicar"], capsys, tmp_path)
    assert rc == 0 and (tmp_path / archivo).read_bytes() == copia
    rc, out = _correr(["arreglar", "recetas", receta, archivo, "--aplicar"], capsys, tmp_path)
    assert rc == 0 and "Nada que cambiar" in out and (tmp_path / archivo).read_bytes() == copia  # idempotente
    rc, out = _correr(["arreglar", "recetas", receta, archivo, "--deshacer"], capsys, tmp_path)
    assert rc == 0 and (tmp_path / archivo).read_bytes() == codigo
    assert "TEPANTLI-NOTA" not in (tmp_path / ".pqc/arreglos.json").read_text()


def test_cli_solo_guia_no_escribe(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    go = b'package x\nimport "crypto/md5"\nvar a [16]byte = md5.Sum(nil)\n'
    (tmp_path / "x.go").write_bytes(go)
    rc, out = _correr(["arreglar", "recetas", "go-crypto-md5-sha256", "x.go", "--aplicar"], capsys, tmp_path)
    assert rc == 0 and "Solo guía" in out and (tmp_path / "x.go").read_bytes() == go and not (tmp_path / ".pqc/arreglos.json").exists()


def test_cli_rutas_peligrosas(tmp_path, capsys, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    (tmp_path / "fuera.py").write_text("hashlib.md5(x)\n")
    (repo / "bien.py").write_text("hashlib.md5(x)\n")
    (repo / "a.txt").write_text("hashlib.md5(x)\n")
    peligros = [["../fuera.py"], ["a.txt"]]
    if sys.platform != "win32":
        os.symlink(repo / "bien.py", repo / "enlace.py")
        peligros.append(["enlace.py"])
    for p in peligros:
        assert cli.main(["arreglar", "recetas", "py-hashlib-sha1-md5", *p, "--aplicar"]) != 0
    assert (tmp_path / "fuera.py").read_text() == "hashlib.md5(x)\n" and (repo / "bien.py").read_text() == "hashlib.md5(x)\n"
    assert not (repo / ".pqc/arreglos.json").exists()
    capsys.readouterr()


def test_cli_en_ingles(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text("h = hashlib.md5(x)\n")
    rc = cli.main(["--idioma", "en", "arreglar", "recetas", "py-hashlib-sha1-md5", "app.py"])
    out = capsys.readouterr().out
    assert rc == 0 and "Proposed changes" in out and "I changed nothing" in out and "Cambios" not in out


def test_cli_nota_en_ingles(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "K.java").write_text('class K { void f() throws Exception {\n  KeyPairGenerator.getInstance("RSA");\n} }\n')
    rc = cli.main(["--idioma", "en", "arreglar", "recetas", "java-keypairgenerator-rsa-ec-nota", "K.java"])
    out = capsys.readouterr().out
    assert rc == 0 and "guide note" in out and "not post-quantum" in out and "no es postcuántica" not in out


def test_no_hay_llaves_ni_red_en_el_modulo():
    base = os.path.dirname(R.__file__)
    for n in ("recetas.py", "recetas_cli.py", "toml_min.py"):
        src = open(os.path.join(base, n), encoding="utf-8").read()
        for malo in ("socket", "urllib", "subprocess", "eval(", "exec(", "generate_private_key(", "os.system"):
            assert malo not in src.replace("`generate_private_key(`", ""), (n, malo)
