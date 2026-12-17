"""Subcomandos `pregunta` y `asistente`.

  pqc-scan pregunta "¿estoy seguro?" --resultados a.json [b.json ...] [--excepciones excepciones.json] [--json]
  pqc-scan asistente --resultados a.json [b.json ...]   (lee preguntas de stdin)
"""
from __future__ import annotations

import json
import pathlib
import sys

from .motor import Asistente


def _leer_excepciones(ruta):
    if not ruta:
        return None
    from ..excepciones import leer, vigentes
    return vigentes(leer(ruta))


def _seguimiento(ruta):
    from ..seguimiento import cargar
    return cargar(ruta) if ruta and pathlib.Path(ruta).exists() else None


def _asis(args):
    return Asistente.desde_archivos(args.resultados, _leer_excepciones(args.excepciones),
                                    _seguimiento(args.seguimiento))


def _imprimir(r, como_json: bool) -> None:
    if como_json:
        print(json.dumps(r.a_dict(), ensure_ascii=False, indent=2))
    else:
        print(r.como_texto())


def _pregunta(args) -> int:
    asis = _asis(args)
    _imprimir(asis.responder(" ".join(args.texto)), args.json_salida)
    return 0


def _asistente(args) -> int:
    asis = _asis(args)
    interactivo = sys.stdin.isatty()
    if interactivo:
        print("Hola. Pregúntame sobre tu escaneo (por ejemplo: ¿estoy seguro?). Escribe 'salir' para terminar.")
    while True:
        if interactivo:
            print("\n> ", end="", flush=True)
        linea = sys.stdin.readline()
        if not linea:
            break
        linea = linea.strip()
        if not linea:
            continue
        if linea.lower() in ("salir", "adios", "adiós", "bye", "exit", "quit"):
            break
        _imprimir(asis.responder(linea), args.json_salida)
        if not interactivo:
            print("\n" + "=" * 60)
    return 0


def registrar(sub) -> None:
    p = sub.add_parser("pregunta", help="Hazle una pregunta al asistente sobre tu escaneo")
    p.add_argument("texto", nargs="+", help="la pregunta, en español")
    p.add_argument("--resultados", nargs="+", required=True, metavar="RESULTADO.json")
    p.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor "
                                         "(el mismo que usa `pqc-scan resumen`)")
    p.add_argument("--seguimiento", default=".pqc/seguimiento.json",
                   help="seguimiento de proveedores que anotó el dueño (si existe)")
    p.add_argument("--json", dest="json_salida", action="store_true", help="contesta en JSON")
    p.set_defaults(ejecutar=_pregunta)

    a = sub.add_parser("asistente", help="Conversación con el asistente (lee preguntas de la entrada)")
    a.add_argument("--resultados", nargs="+", required=True, metavar="RESULTADO.json")
    a.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor "
                                         "(el mismo que usa `pqc-scan resumen`)")
    a.add_argument("--seguimiento", default=".pqc/seguimiento.json",
                   help="seguimiento de proveedores que anotó el dueño (si existe)")
    a.add_argument("--json", dest="json_salida", action="store_true", help="contesta en JSON")
    a.set_defaults(ejecutar=_asistente)
