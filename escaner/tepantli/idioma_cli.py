"""Idioma de los mensajes del CLI: español (por defecto) o inglés.

Se elige con `--idioma en|es` (en cualquier posición) o con la variable de entorno `PQC_IDIOMA`.
Aquí solo viven las herramientas de traducción; los textos están en `textos_cli.py`.
No cambia banderas, ids de regla ni salidas JSON.
"""
from __future__ import annotations

import argparse
import os
import re

from . import textos_cli as TX

IDIOMAS = ("es", "en")


def _valido(v: str | None) -> str | None:
    v = (v or "").strip().lower()
    return v if v in IDIOMAS else None


def resolver(argv: list[str] | None, env: dict | None = None) -> str:
    """`--idioma X` o `--idioma=X` en cualquier parte; si no, PQC_IDIOMA; si no, español."""
    argv = list(argv or [])
    for i, a in enumerate(argv):
        if a == "--idioma" and i + 1 < len(argv) and _valido(argv[i + 1]):
            return _valido(argv[i + 1])  # type: ignore[return-value]
        if a.startswith("--idioma=") and _valido(a.split("=", 1)[1]):
            return _valido(a.split("=", 1)[1])  # type: ignore[return-value]
    return _valido((env if env is not None else os.environ).get("PQC_IDIOMA")) or "es"


def _define_idioma(p: argparse.ArgumentParser) -> bool:
    return any("--idioma" in a.option_strings for a in p._actions)


def _subparser_de(parser: argparse.ArgumentParser, argv: list[str]):
    sp = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
    if sp is None:
        return None
    for a in argv:
        if a in sp.choices:
            return sp.choices[a]
    return None


def preparar_argv(parser: argparse.ArgumentParser, argv: list[str]) -> list[str]:
    """`--idioma` vale en cualquier posición: se aparta de donde esté y se deja solo si el subcomando la define."""
    sub = _subparser_de(parser, argv)
    sal, valor, i = [], None, 0
    while i < len(argv):
        if argv[i] == "--idioma" and i + 1 < len(argv) and _valido(argv[i + 1]):
            valor, i = argv[i + 1], i + 2
            continue
        if argv[i].startswith("--idioma=") and _valido(argv[i].split("=", 1)[1]):
            valor, i = argv[i].split("=", 1)[1], i + 1
            continue
        sal.append(argv[i])
        i += 1
    if valor is None:
        return argv
    if sub is None:
        return sal
    anidado = _subparser_de(sub, sal) if any(isinstance(a, argparse._SubParsersAction) for a in sub._actions) else None
    if _define_idioma(sub) or (anidado is not None and _define_idioma(anidado)):
        sal += ["--idioma", valor]
    return sal


# ------------------------------------------------------------------ argparse
_ORIG = {"_": None, "ngettext": None}


def instalar_argparse(idioma: str) -> None:
    """En español, lo que argparse escribe por su cuenta sale en español; en inglés se deja como viene."""
    if _ORIG["_"] is None:
        _ORIG["_"], _ORIG["ngettext"] = argparse._, argparse.ngettext  # type: ignore[attr-defined]
    if idioma == "es":
        orig, orig_n = _ORIG["_"], _ORIG["ngettext"]
        argparse._ = lambda s: TX.ARGPARSE_ES.get(s) or orig(s)  # type: ignore[attr-defined]

        def _n(s, p, n):
            ya = TX.ARGPARSE_ES_PLURAL.get((s, p))
            return (ya[0] if n == 1 else ya[1]) if ya else orig_n(s, p, n)
        argparse.ngettext = _n  # type: ignore[attr-defined]
    else:
        argparse._, argparse.ngettext = _ORIG["_"], _ORIG["ngettext"]  # type: ignore[attr-defined]


def _metavar_en(m):
    if isinstance(m, tuple):
        return tuple(_metavar_en(x) for x in m)
    return TX.METAVARS_EN.get(m, m) if isinstance(m, str) else m


def _nombres_neutros(p: argparse.ArgumentParser, vistos: set) -> None:
    """Los subcomandos se nombran con sus opciones ({a,b}), no con el nombre interno (`accion`), en los dos idiomas."""
    if id(p) in vistos:
        return
    vistos.add(id(p))
    for a in p._actions:
        if isinstance(a, argparse._SubParsersAction):
            if a.metavar is None:
                a.metavar = "{" + ",".join(a.choices) + "}"
            for sp in a.choices.values():
                _nombres_neutros(sp, vistos)


def traducir_parser(parser: argparse.ArgumentParser, idioma: str) -> argparse.ArgumentParser:
    """En inglés, reemplaza ayuda, descripciones y nombres de valores por su traducción (el español es el original)."""
    _nombres_neutros(parser, set())
    if idioma != "en":
        return parser
    t = TX.AYUDA_EN
    seen: set[int] = set()

    def walk(p: argparse.ArgumentParser) -> None:
        if id(p) in seen:
            return
        seen.add(id(p))
        p.description = t.get(p.description, p.description) if p.description else p.description
        p.epilog = t.get(p.epilog, p.epilog) if p.epilog else p.epilog
        for a in p._actions:
            if a.help and a.help != argparse.SUPPRESS:
                a.help = t.get(a.help, a.help)
            if isinstance(a, argparse._SubParsersAction):
                for ch in a._choices_actions:
                    if ch.help:
                        ch.help = t.get(ch.help, ch.help)
                for sp in a.choices.values():
                    walk(sp)
            elif a.nargs != 0 and not a.choices:
                nombre = a.metavar if a.metavar is not None else (a.dest.upper() if a.option_strings else a.dest)
                nuevo = _metavar_en(nombre)
                if nuevo != nombre:
                    a.metavar = nuevo

    walk(parser)
    return parser


# ------------------------------------------------------------------ mensajes
def rotulos(idioma: str) -> dict:
    return TX.ROTULOS["en" if idioma == "en" else "es"]


def traducir_error(msg: str, idioma: str) -> str:
    """Texto del error en el idioma pedido. Lo desconocido se deja igual."""
    tablas = (TX.ERRORES_EN, TX.ERRORES_EN_SISTEMA) if idioma == "en" else (TX.ERRORES_ES_SISTEMA,)
    for tabla in tablas:
        for patron, plantilla in tabla:
            m = re.fullmatch(patron, msg.strip(), re.S)
            if m:
                return m.expand(plantilla)
    return msg


# ------------------------------------------------------------------ salida traducida línea por línea
class _Traductor:
    """Envuelve un flujo de texto: en inglés traduce las líneas conocidas (las que el CLI escribe para la persona)."""

    def __init__(self, destino):
        self._d, self._buf = destino, ""
        self._tabla = [(re.compile(p, re.S), r) for p, r in TX.SALIDA_EN]
        self._diff = [(re.compile(p), r) for p, r in TX.DIFF_EN]

    def _linea(self, l: str) -> str:
        for rx, r in self._diff:
            if rx.match(l):
                return rx.sub(r, l)
        for rx, r in self._tabla:
            m = rx.fullmatch(l)
            if m:
                l = m.expand(r)
                break
        if l.startswith(("  - ", "Notice: ")):          # descripciones de cambios y avisos de `arreglar`
            for es, en in TX.FRASES_EN:
                l = l.replace(es, en)
        return l

    def write(self, s: str) -> int:
        self._buf += s
        while "\n" in self._buf:
            l, self._buf = self._buf.split("\n", 1)
            self._d.write(self._linea(l) + "\n")
        return len(s)

    def flush(self) -> None:
        if self._buf:
            self._d.write(self._linea(self._buf))
            self._buf = ""
        if hasattr(self._d, "flush"):
            self._d.flush()

    def __getattr__(self, n):
        return getattr(self._d, n)


class salida_en(object):
    """`with salida_en(idioma): ...` — en inglés, la salida estándar pasa por el traductor de líneas."""

    def __init__(self, idioma: str):
        self.idioma, self._orig, self._nuevo = idioma, None, None

    def __enter__(self):
        import sys
        if self.idioma == "en":
            self._orig = (sys.stdout, sys.stderr)
            self._nuevo = (_Traductor(sys.stdout), _Traductor(sys.stderr))
            sys.stdout, sys.stderr = self._nuevo
        return self

    def __exit__(self, *a):
        import sys
        if self._nuevo is not None:
            for n in self._nuevo:
                n.flush()
            sys.stdout, sys.stderr = self._orig
        return False
