"""Cribado rápido de reglas (R19.33): descarta una regla sin correr su regex si el texto no trae ninguna de las
palabras que la regla necesita para coincidir.

De cada patrón se saca, con el analizador de `re`, una condición necesaria: "el texto contiene al menos una de
estas cadenas literales". Si ninguna aparece, el patrón no puede coincidir y se salta. Es una condición solo
necesaria (nunca descarta algo que sí coincidiría); si el patrón no tiene un literal obligatorio, no se criba.
Con `(?i)` las cadenas se comparan en minúsculas plegadas (`casefold`), que acepta de más, nunca de menos.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import functools
import re
from typing import Optional

try:                                    # Python 3.11+
    from re import _constants as _C
    from re import _parser as _P
except ImportError:                     # Python 3.8-3.10
    import sre_constants as _C          # type: ignore[no-redef]
    import sre_parse as _P              # type: ignore[no-redef]

Req = tuple[tuple[str, bool], ...]      # ((texto, ignora_mayusculas), ...): basta que aparezca una


def _puntaje(r: Req) -> tuple[int, int]:
    return (min(len(t) for t, _ in r), -len(r))


def _secuencia(items, ci: bool) -> Optional[Req]:
    mejor: Optional[Req] = None
    corrida = ""

    def considera(r: Optional[Req]) -> None:
        nonlocal mejor
        if r and (mejor is None or _puntaje(r) > _puntaje(mejor)):
            mejor = r

    def cierra() -> None:
        nonlocal corrida
        if corrida:
            considera(((corrida.casefold() if ci else corrida, ci),))
        corrida = ""

    for op, av in items:
        if op is _C.LITERAL:
            corrida += chr(av)
            continue
        cierra()
        if op is _C.SUBPATTERN:
            _g, add, quita, sub = av
            ci2 = ci
            if add & re.IGNORECASE:
                ci2 = True
            if quita & re.IGNORECASE:
                ci2 = False
            considera(_secuencia(sub, ci2))
        elif op is _C.BRANCH:
            reqs = [_secuencia(a, ci) for a in av[1]]
            if all(reqs):
                considera(tuple(x for r in reqs for x in r))   # type: ignore[union-attr]
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT):
            mn, _mx, sub = av
            if mn >= 1:
                considera(_secuencia(sub, ci))
        elif getattr(_C, "ATOMIC_GROUP", None) is not None and op is _C.ATOMIC_GROUP:
            considera(_secuencia(av, ci))
        elif getattr(_C, "POSSESSIVE_REPEAT", None) is not None and op is _C.POSSESSIVE_REPEAT:
            mn, _mx, sub = av
            if mn >= 1:
                considera(_secuencia(sub, ci))
        # IN, ANY, AT, ASSERT, GROUPREF, CATEGORY...: no aportan un literal obligatorio
    cierra()
    return mejor


@functools.lru_cache(maxsize=None)
def claves(patron: re.Pattern) -> Optional[Req]:
    """Condición necesaria del patrón, o None si no se pudo sacar (entonces no se criba)."""
    try:
        if patron.flags & (re.LOCALE):
            return None
        req = _secuencia(_P.parse(patron.pattern, patron.flags), bool(patron.flags & re.IGNORECASE))
    except Exception:                    # un patrón raro nunca debe romper el escaneo
        return None
    return req


class Cribador:
    """Criba contra un texto (el `blob` de las líneas vivas). El plegado de mayúsculas se calcula una sola vez."""

    def __init__(self, texto: str) -> None:
        self.texto = texto
        self._plegado: Optional[str] = None
        self._vistos: dict = {}
        self._pos: dict = {}

    def puede(self, patron: re.Pattern) -> bool:
        req = claves(patron)
        if req is None:
            return True
        vistos = self._vistos          # muchos reglas comparten los mismos textos: se busca una vez por archivo
        for k in req:
            r = vistos.get(k)
            if r is None:
                t, ci = k
                if ci:
                    if self._plegado is None:
                        self._plegado = self.texto.casefold()
                    r = t in self._plegado
                else:
                    r = t in self.texto
                vistos[k] = r
            if r:
                return True
        return False

    def posiciones(self, patron: re.Pattern, limite: int) -> Optional[list[int]]:
        """Posiciones del texto donde aparece algún literal obligatorio del patrón (O-080). `None` si el patrón no
        tiene literales, si hay más de `limite` apariciones, o si el plegado de mayúsculas cambia el largo del texto
        (entonces las posiciones no sirven): quien llama busca con el patrón en todo el texto."""
        req = claves(patron)
        if not req:
            return None
        salida: list[int] = []
        for k in req:
            pos = self._pos.get(k)
            if pos is None:
                t, ci = k
                if ci:
                    if self._plegado is None:
                        self._plegado = self.texto.casefold()
                    if len(self._plegado) != len(self.texto):
                        return None
                    base = self._plegado
                else:
                    base = self.texto
                pos = []
                i = base.find(t)
                while i != -1 and len(pos) <= limite:
                    pos.append(i)
                    i = base.find(t, i + 1)
                self._pos[k] = pos
            if len(pos) > limite:
                return None
            salida.extend(pos)
            if len(salida) > limite:
                return None
        return salida
