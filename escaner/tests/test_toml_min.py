"""O-050: lector TOML mínimo propio (subconjunto de las recetas): correcto, estricto y seguro ante entradas raras."""
from __future__ import annotations

import time

import pytest

from tepantli.migracion import toml_min as T


def test_subconjunto_basico():
    d = T.cargar('# hola\nid = "a-1"  # comentario\nlit = \'C:\\x\\n\'\nlista = [\n  "uno", # c\n  \'dos\',\n]\n[[ejemplo]]\nantes = "x\\ny\\t\\u00e9\\"\\\\"\n[[ejemplo]]\nantes = ""\n')
    assert d["id"] == "a-1" and d["lit"] == "C:\\x\\n" and d["lista"] == ["uno", "dos"]
    assert d["ejemplo"] == [{"antes": 'x\ny\t\u00e9"\\'}, {"antes": ""}]


def test_igual_que_tomllib_si_existe():
    tomllib = pytest.importorskip("tomllib")
    t = 'a = "x\\u00f1\\n"\nb = [ "1", \'2\' ]\n[[e]]\nk = "v"\n[[e]]\nk = \'w\\\'\n'
    assert T.cargar(t) == tomllib.loads(t)


def test_integradas_iguales_a_tomllib():
    tomllib = pytest.importorskip("tomllib")
    import pathlib
    for p in (pathlib.Path(T.__file__).parent / "recetas_datos").glob("*.toml"):
        assert T.cargar(p.read_bytes()) == tomllib.loads(p.read_text(encoding="utf-8")), p.name


@pytest.mark.parametrize("malo", [
    "a = 1\n", "a = true\n", "a = 1979-05-27\n", "a = 1.5\n", "a = {b = 1}\n", "[tabla]\nx = \"1\"\n", "a.b = \"x\"\n",
    'a = """multi"""\n', "a = '''multi'''\n", 'a = "sin cerrar\n', "a = 'sin cerrar\n", 'a = "x" y\n', 'a = "x"\na = "y"\n',
    'a = "\\q"\n', 'a = "\\u12"\n', 'a = "\\ud800"\n', 'a = "\\u0000"\n', 'a = "\x01"\n', 'a = [1]\n', 'a = ["x" "y"]\n',
    'a = ["x"\n', '= "x"\n', 'a "x"\n', "[[x]\n", "[[x.y]]\n", 'x = "1"\n[[x]]\n', 'a = "x"\r\n\rb = "y"\n',
    "a = [\"x\", [\"y\"]]\n", "# c\x01\n", 'x = "\\U00110000"\n',
])
def test_rechaza_lo_que_no_es_del_subconjunto(malo):
    with pytest.raises(T.ErrorToml) as e:
        T.cargar(malo)
    assert e.value.es and e.value.en and e.value.linea >= 1
    assert e.value.texto("en").startswith("line ") and e.value.texto("es").startswith("línea ")


def test_error_trae_numero_de_linea():
    with pytest.raises(T.ErrorToml) as e:
        T.cargar('a = "1"\n\nb = 2\n')
    assert e.value.linea == 3


def test_bytes_no_utf8_y_topes():
    for contenido in (b"\xff\xfe", b'a = "' + b"x" * (T.MAX_BYTES + 1) + b'"'):
        with pytest.raises(T.ErrorToml):
            T.cargar(contenido)
    with pytest.raises(T.ErrorToml):
        T.cargar('a = "' + "x" * (T.MAX_TEXTO + 1) + '"\n')
    with pytest.raises(T.ErrorToml):
        T.cargar("a = [" + ",".join('"x"' for _ in range(T.MAX_ITEMS + 1)) + "]\n")
    with pytest.raises(T.ErrorToml):
        T.cargar("".join(f'k{i} = "x"\n' for i in range(T.MAX_CLAVES + 1)))
    with pytest.raises(T.ErrorToml):
        T.cargar("[[t]]\n" * (T.MAX_TABLAS + 1))
    with pytest.raises(T.ErrorToml):
        T.cargar("# " + "x" * (T.MAX_LINEA + 1) + "\n")


def test_entradas_hostiles_son_rapidas():
    t = time.monotonic()
    for malo in ("[" * 20000, 'a = ' + "[" * 5000, '"' * 30000, "a = " + '"\\' * 3000, "\n" * 30000 + "z"):
        with pytest.raises(T.ErrorToml):
            T.cargar(malo)
    assert time.monotonic() - t < 2


def test_bom_y_crlf():
    assert T.cargar('\ufeffa = "x"\r\nb = "y"\r\n') == {"a": "x", "b": "y"}
