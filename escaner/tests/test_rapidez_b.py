"""R19.41: limpiar_comentarios, iac.revisar y manifiestos más rápidos, con el mismo resultado."""
import ast
import json
import pathlib
import random
import re
import warnings

import pytest

from tepantli.codigo import dependencias as D
from tepantli.codigo import escaner as E
from tepantli.codigo import iac

AQUI = pathlib.Path(__file__).parent


def _limpiar_referencia(texto: str, estilo: str) -> list[str]:
    """La versión de antes de R19.41, carácter por carácter (sirve de referencia)."""
    salida: list[str] = []
    en_bloque = en_ruby = False
    for linea in texto.splitlines():
        if estilo == "hash":
            if linea.startswith("=begin"):
                en_ruby = True
            if en_ruby:
                if linea.startswith("=end"):
                    en_ruby = False
                salida.append("")
                continue
        if not en_bloque and not re.search(r"[#/]", linea):
            salida.append(linea)
            continue
        res: list[str] = []
        comilla = ""
        i, n = 0, len(linea)
        while i < n:
            c = linea[i]
            if en_bloque:
                if linea.startswith("*/", i):
                    en_bloque = False
                    i += 2
                    continue
                i += 1
                continue
            if comilla:
                res.append(c)
                if c == "\\" and i + 1 < n:
                    res.append(linea[i + 1])
                    i += 2
                    continue
                if c == comilla:
                    comilla = ""
                i += 1
                continue
            if c in "\"'" and (c == '"' or not res or not res[-1].isalnum()):
                comilla = c
            elif (c == "#" and estilo != "c" and (i == 0 or linea[i - 1].isspace())
                  and not (estilo == "php" and linea.startswith("#[", i))):
                break
            elif estilo in ("tf", "php", "c") and linea.startswith("//", i) and (i == 0 or linea[i - 1] != ":"):
                break
            elif estilo in ("tf", "php", "c") and linea.startswith("/*", i):
                en_bloque = True
                i += 2
                continue
            res.append(c)
            i += 1
        salida.append("".join(res))
    return salida


def test_limpiar_comentarios_igual_que_la_version_anterior():
    azar = random.Random(41)
    piezas = ["a", "b", "1", " ", "#", "/", "*", '"', "'", "\\", ":", "=", "\n", "x", "/*", "*/", "//", "#[",
              "=begin\n", "=end\n", "\r\n", "\x0c"]
    for _ in range(6000):
        texto = "".join(azar.choice(piezas) for _ in range(azar.randint(0, 40)))
        for estilo in ("hash", "tf", "c", "php", "json"):
            assert iac.limpiar_comentarios(texto, estilo) == _limpiar_referencia(texto, estilo), (texto, estilo)


def _textos_de_las_pruebas(maximo=2500):
    """Textos de varias líneas que las demás pruebas usan como ejemplos: cubren casi todas las reglas."""
    salida = []
    for ruta in sorted(AQUI.glob("test_*.py")):
        if ruta.name.startswith("test_rapidez"):
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                arbol = ast.parse(ruta.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for nodo in ast.walk(arbol):
            if isinstance(nodo, ast.Constant) and isinstance(nodo.value, str) and len(nodo.value) > 25 \
                    and "\n" in nodo.value:
                salida.append(nodo.value)
    salida = sorted(set(salida))
    azar = random.Random(7)
    azar.shuffle(salida)
    return salida[:maximo]


def test_mismos_hallazgos_con_y_sin_atajos_en_todas_las_reglas(monkeypatch):
    textos = _textos_de_las_pruebas()
    assert len(textos) > 300
    nombres = ["a.py", "b.tf", "c.conf", "d.yaml", "e.js", "f.java", "g.go", "h.sh", "i.cs", "j.rs", "k.json",
               "l.xml", "Dockerfile", "m.c", "n.php", "o.rb"]

    def todo():
        filas = []
        for k, t in enumerate(textos):
            for rel in (nombres[k % len(nombres)], nombres[(k * 7 + 3) % len(nombres)]):
                filas.append(json.dumps([h.a_dict() for h in E.escanear_texto(t, rel)], sort_keys=True))
        return filas

    con = todo()
    monkeypatch.setattr(E, "PREFILTRO", False)
    assert todo() == con
    assert sum(1 for f in con if f != "[]") > 100          # el corpus sí dispara reglas


def test_manifiestos_grandes_dan_la_linea_correcta():
    n = 300
    pom = "<project>\n<dependencies>\n" + "".join(
        f"<dependency><groupId>g{i}</groupId><artifactId>org.bouncycastle{i}</artifactId><version>1.{i}</version></dependency>\n"
        for i in range(n)) + "</dependencies></project>\n"
    for i in (0, 5, n - 1):
        pos = pom.index(f"org.bouncycastle{i}<")
        assert D._numero_de_linea(pom, pos) == pom.count("\n", 0, pos) + 1
    assert D._lineas(pom) == tuple(pom.splitlines())
    assert D._linea_de(pom, "<artifactId>org.bouncycastle7<") == 10
    assert D._linea_de(pom, "no existe") == 1
    assert D._numero_de_linea("a\nb\r\nc", 4) == "a\nb\r\nc".count("\n", 0, 4) + 1
