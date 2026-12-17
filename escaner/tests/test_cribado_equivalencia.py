"""R19.33 (Revisor): el cribado nunca descarta una regla que sí coincidiría.

Para CADA regla que usa el escáner (base, de lenguajes, de cifrado débil; incluidas las de lookahead, alternancias,
IGNORECASE y clases de caracteres) se generan textos que el patrón acepta, tomados del propio analizador de `re`, y
se comprueba la condición: si `patron.search(texto)` coincide, `Cribador(texto).puede(patron)` es verdadero.
"""
from __future__ import annotations

import random
import re

import pytest

from tepantli.codigo import cribado
from tepantli.codigo import lenguajes as L
from tepantli.codigo import reglas as R
from tepantli.codigo import simetrico

try:
    from re import _constants as C, _parser as P
except ImportError:  # pragma: no cover
    import sre_constants as C, sre_parse as P  # type: ignore

_LETRAS = "abcxyz_-.0123456789 "


def _gen(items, rnd: random.Random, flags: int) -> str:
    sal = []
    for op, av in items:
        if op is C.LITERAL:
            c = chr(av)
            sal.append(c.upper() if (flags & re.IGNORECASE and rnd.random() < .5) else c)
        elif op is C.NOT_LITERAL:
            sal.append("~")
        elif op is C.ANY:
            sal.append(rnd.choice(_LETRAS))
        elif op is C.IN:
            pos = [x for x in av if x[0] is not C.NEGATE]
            if any(x[0] is C.NEGATE for x in av):
                sal.append("~")
                continue
            op2, av2 = rnd.choice(pos)
            if op2 is C.LITERAL:
                sal.append(chr(av2))
            elif op2 is C.RANGE:
                sal.append(chr(rnd.randint(av2[0], min(av2[1], av2[0] + 5))))
            elif op2 is C.CATEGORY:
                sal.append({"CATEGORY_DIGIT": "7", "CATEGORY_SPACE": " ", "CATEGORY_WORD": "w"}.get(str(av2), "w"))
        elif op is C.CATEGORY:
            sal.append({"CATEGORY_DIGIT": "7", "CATEGORY_SPACE": " ", "CATEGORY_WORD": "w",
                        "CATEGORY_NOT_WORD": "-", "CATEGORY_NOT_DIGIT": "x", "CATEGORY_NOT_SPACE": "x"}.get(str(av), "x"))
        elif op is C.SUBPATTERN:
            _g, add, quita, sub = av
            sal.append(_gen(sub, rnd, (flags | add) & ~quita))
        elif op is C.BRANCH:
            sal.append(_gen(rnd.choice(av[1]), rnd, flags))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT):
            mn, mx, sub = av
            for _ in range(rnd.randint(mn, min(mn + 2, mx if mx != C.MAXREPEAT else mn + 2))):
                sal.append(_gen(sub, rnd, flags))
        # AT, ASSERT, ASSERT_NOT, GROUPREF...: no producen texto
    return "".join(sal)


def _patrones():
    vistos, out = set(), []
    reglas = list(R.TODAS) + list(L.TODAS_LENG) + list(simetrico.REGLAS)
    for leng in (None, "python", "java", "go", "javascript", "typescript", "c", "cpp", "csharp", "rust", "php", "ruby", "swift",
                 "kotlin", "dart", "perl", "lua", "delphi", "vb6", "vbnet", "scala", "shell", "terraform", "yaml"):
        v, c = L.reglas_para(leng)
        reglas += list(v) + list(c)
    for r in reglas:
        p = getattr(r, "patron", None)
        if p is not None and id(p) not in vistos:
            vistos.add(id(p))
            out.append((r.id, p))
    return out


PATRONES = _patrones()


def test_hay_muchas_reglas():
    assert len(PATRONES) > 80


@pytest.mark.parametrize("rid,patron", PATRONES, ids=[f"{i}-{n}" for n, (i, _) in enumerate(PATRONES)])
def test_cribado_no_descarta_lo_que_coincide(rid, patron):
    rnd = random.Random(1234)
    arbol = P.parse(patron.pattern, patron.flags)
    probadas = 0
    for _ in range(60):
        muestra = _gen(arbol, rnd, patron.flags)
        for t in (muestra, "x = " + muestra + " ;", muestra.upper(), muestra.lower()):
            if patron.search(t):
                probadas += 1
                assert cribado.Cribador(t).puede(patron), (rid, patron.pattern[:120], t[:80])
