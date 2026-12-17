"""R20.1: el índice de comillas de los manifiestos da la MISMA línea que la búsqueda de antes, y es rápido."""
from __future__ import annotations

import json
import os
import random
import time

import pytest

from tepantli.codigo import dependencias as D


def _buscar_antes(texto: str, aguja: str, desde: int = 0) -> int:
    """La versión de antes de R20.1: `str.find` desde el inicio de la sección en cada nombre."""
    return texto.find(aguja, desde)


NOMBRES = ["a", "ab", "abc", "node-rsa", "elliptic", "@x/a", "@x/ab", "left-pad", "pycryptodome", "rsa", "ecdsa",
           "phpseclib/phpseclib", "v/a", "v/ab", "name", "version", "dependencies", "require", "default", "develop",
           "x\"y", "é", "", " ", "a b", "dependencies2", "packages", "node_modules/a", "node_modules/ab"]


def _al_azar(azar: random.Random, n: int) -> list[str]:
    return [azar.choice(NOMBRES) if azar.random() < .6 else f"{azar.choice(NOMBRES)}{azar.randint(0, 9)}"
            for _ in range(n)]


def _dump(azar, obj) -> str:
    return json.dumps(obj, indent=azar.choice([None, 0, 1, 2, 4]), ensure_ascii=azar.random() < .5,
                      separators=azar.choice([None, (",", ":"), (", ", ": ")]))


def _manifiestos(azar: random.Random):
    n = azar.randint(0, 40)
    nombres = _al_azar(azar, n)
    deps = {x: f"^{azar.randint(0, 3)}.{azar.randint(0, 9)}.0" for x in nombres}
    otro = {x: f"~{azar.randint(0, 3)}.1.0" for x in _al_azar(azar, azar.randint(0, 10))}
    yield "package.json", _dump(azar, {"name": "p", "dependencies": deps, "devDependencies": otro,
                                       "peerDependencies": {"a": "1", "ab": "2"}})
    pk = {"": {"name": "p"}}
    pk.update({f"node_modules/{x}": {"version": f"1.{azar.randint(0, 9)}.0"} for x in nombres})
    yield "package-lock.json", _dump(azar, {"lockfileVersion": 3, "packages": pk})
    v1 = {x: {"version": f"1.{azar.randint(0, 9)}.0", "dependencies": {y: {"version": "2.0.0"} for y in _al_azar(azar, 3)}}
          for x in nombres}
    yield "package-lock.json", _dump(azar, {"lockfileVersion": 1, "dependencies": v1})
    yield "composer.json", _dump(azar, {"require": {f"v/{x}": "^1.0" for x in nombres} | {"phpseclib/phpseclib": "^3"},
                                        "require-dev": {"a": "1"}})
    yield "composer.lock", _dump(azar, {"packages": [{"name": f"v/{x}", "version": f"1.{azar.randint(0, 9)}.0"}
                                                      for x in nombres] +
                                        [{"name": "phpseclib/phpseclib", "version": "3.0.59"}] * azar.randint(0, 2)})
    yield "Pipfile.lock", _dump(azar, {"default": {x: {"version": f"=={azar.randint(0, 3)}.1.0"} for x in nombres},
                                       "develop": {x: {"version": "==1.0.0"} for x in _al_azar(azar, 5)}})


def _resultado(nombre: str, texto: str):
    return [(h.regla, h.nivel, h.linea, h.fragmento, h.algoritmo, tuple(sorted(h.evidencia.items())))
            for h in D.escanear_manifiesto(nombre, texto, nombre)]


def test_mismas_lineas_que_antes_en_miles_de_manifiestos(monkeypatch):
    azar = random.Random(20)
    casos = [c for _ in range(700) for c in _manifiestos(azar)]
    assert len(casos) >= 4000
    nuevos = [_resultado(n, t) for n, t in casos]
    assert sum(1 for r in nuevos if r) > 1000                       # sí hay hallazgos que comparar
    monkeypatch.setattr(D, "_buscar", _buscar_antes)
    D._indice_comillas.cache_clear()
    antes = [_resultado(n, t) for n, t in casos]
    assert nuevos == antes


def test_el_indice_da_lo_mismo_que_find_con_agujas_al_azar():
    azar = random.Random(46)
    piezas = ['"', '"a"', '"ab"', 'a', 'b', ' ', ':', ', ', '\n', '"name": ', '"x"', '\\"', '"a": "b"', 'é']
    for _ in range(3000):
        texto = "".join(azar.choice(piezas) for _ in range(azar.randint(0, 30)))
        ind = D._IndiceComillas(texto)
        for aguja in ['"a"', '"ab"', '"b"', '"name": "x"', '"a": "b"', '""', '"', '"a', 'a"', '"a" "a"', '"name"',
                      '"x"', '"\\"a"', '"a"\n"ab"', '"é"']:
            for desde in (-3, 0, 1, azar.randint(0, 40), len(texto), len(texto) + 5):
                assert ind.buscar(aguja, desde) == texto.find(aguja, desde), (texto, aguja, desde)


def test_nombres_repetidos_y_subcadenas_dan_la_linea_de_siempre():
    t = '{\n "dependencies": {\n  "ab": "1",\n  "a": "1",\n  "a": "2"\n },\n "dev": {"a": "3"}\n}\n'
    assert D._linea_de(t, '"a"', t.find('"dependencies"')) == 4
    assert D._linea_de(t, '"a"', t.find('"dev"')) == 7
    assert D._linea_de(t, '"ab"') == 3
    assert D._linea_de(t, '"no está"') == 1


@pytest.mark.slow
def test_tiempo_manifiestos_de_8000_dependencias():
    """Tope ajustable: PQC_RAPIDEZ_DEPS (por defecto 8000) y PQC_TOPE_MANIFIESTOS_S (por defecto 0.8 s de CPU en total; antes tardaba 2 s)."""
    n = int(os.environ.get("PQC_RAPIDEZ_DEPS", "8000"))
    tope = float(os.environ.get("PQC_TOPE_MANIFIESTOS_S", "0.8"))
    nombres = [f"paquete-{i}" for i in range(n)]
    docs = {
        "package.json": json.dumps({"dependencies": {x: "^1.0.0" for x in nombres}}, indent=2),
        "composer.json": json.dumps({"require": {f"v/{x}": "^1.0" for x in nombres}}, indent=2),
        "composer.lock": json.dumps({"packages": [{"name": f"v/{x}", "version": "1.0.0"} for x in nombres]}, indent=2),
        "Pipfile.lock": json.dumps({"default": {x: {"version": "==1.0.0"} for x in nombres}}, indent=1),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {f"node_modules/{x}": {"version": "1.0.0"}
                                                                           for x in nombres}}, indent=2),
    }
    t = time.process_time()
    for nombre, texto in docs.items():
        D.escanear_manifiesto(nombre, texto, nombre)
    cpu = time.process_time() - t
    assert cpu < tope, f"{n} dependencias en 5 manifiestos tardaron {cpu:.2f} s de CPU (tope {tope} s)"
