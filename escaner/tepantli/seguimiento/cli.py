"""Subcomando `seguimiento` (tarea 2.5).

  pqc-scan seguimiento listar     [--resultados P.json ...] [--archivo .pqc/seguimiento.json]
  pqc-scan seguimiento pendientes [--resultados P.json ...]
  pqc-scan seguimiento marcar ID --enviado [--fecha AAAA-MM-DD]
  pqc-scan seguimiento marcar ID --respuesta "texto" --estado listo|en_camino|sin_plan
  pqc-scan seguimiento marcar ID --sin-respuesta

Sin --resultados lee los escaneos de `.pqc/historial`. Todo queda en la computadora del cliente.
La app nunca manda correos: el dueño los manda y aquí solo los anota.
"""
from __future__ import annotations

import json
from ..seguro import cargar_json_tope
import pathlib

from ..historial import cargar as cargar_historial
from . import (ETIQUETA_RESPUESTA, cargar, filas, guardar, hoy_iso, linea, marcar_enviado,
               marcar_respuesta, marcar_sin_respuesta, pendientes, proveedores_de_escaneos, sincronizar)


def _escaneos(args) -> list[dict]:
    if args.resultados:
        return [cargar_json_tope(r) for r in args.resultados]
    return cargar_historial(args.historial)


def _preparar(args) -> tuple[dict, list[dict]]:
    datos = cargar(args.archivo)
    provs = proveedores_de_escaneos(_escaneos(args))
    sincronizar(datos, provs)
    return datos, provs


def _mostrar(titulo: str, fs: list[dict], hoy: str) -> int:
    print(titulo)
    if not fs:
        print("  (nada)")
    for f in fs:
        print("  - " + linea(f, hoy))
    return 0


def _listar(args) -> int:
    datos, provs = _preparar(args)
    guardar(datos, args.archivo)
    hoy = args.hoy or hoy_iso()
    fs = filas(provs, datos, hoy)
    if not fs:
        print("Todavía no hay proveedores. Corre `pqc-scan proveedores CARPETA --json p.json` y vuelve a intentar con --resultados p.json.")
        return 0
    return _mostrar("Tus proveedores:", fs, hoy)


def _pendientes(args) -> int:
    datos, provs = _preparar(args)
    guardar(datos, args.archivo)
    hoy = args.hoy or hoy_iso()
    pend = pendientes(filas(provs, datos, hoy))
    if not pend:
        print("No falta ningún proveedor por contestar.")
        return 0
    return _mostrar(f"Faltan por contestar ({len(pend)}):", pend, hoy)


def _marcar(args) -> int:
    acciones = [bool(args.enviado), args.respuesta is not None, bool(args.sin_respuesta)]
    if sum(acciones) != 1:
        raise ValueError("Elige una sola acción: --enviado, --respuesta \"texto\" --estado ... o --sin-respuesta.")
    if args.fecha and not args.enviado:
        raise ValueError("--fecha solo se usa con --enviado.")
    if args.estado and args.respuesta is None:
        raise ValueError("--estado solo se usa con --respuesta.")
    datos, _ = _preparar(args)
    hoy = args.hoy or hoy_iso()
    if args.enviado:
        r = marcar_enviado(datos, args.id, args.fecha, hoy, args.dias)
        msg = f"Anotado: mandaste el correo a {r['nombre']} el {r['fecha_enviado']}. Recordatorio sugerido: {r['proximo_recordatorio']}."
    elif args.respuesta is not None:
        if not args.estado:
            raise ValueError("Con --respuesta hace falta --estado listo|en_camino|sin_plan.")
        r = marcar_respuesta(datos, args.id, args.respuesta, args.estado, hoy)
        msg = f"Anotado: {r['nombre']} contestó ({ETIQUETA_RESPUESTA[args.estado].lower()})."
    else:
        r = marcar_sin_respuesta(datos, args.id, hoy, args.dias)
        msg = f"Anotado: {r['nombre']} sin respuesta. Recordatorio sugerido: {r['proximo_recordatorio']}."
    guardar(datos, args.archivo)
    print(msg)
    return 0


def registrar(sub) -> None:
    s = sub.add_parser("seguimiento", help="Anota quién contestó y quién no entre tus proveedores (todo local)")
    ss = s.add_subparsers(dest="accion", required=True)

    def comunes(p):
        p.add_argument("--resultados", nargs="+", metavar="PROVEEDORES.json",
                       help="resultado de `pqc-scan proveedores` (si no, se lee .pqc/historial)")
        p.add_argument("--historial", default=".pqc/historial")
        p.add_argument("--archivo", default=".pqc/seguimiento.json", help="dónde se guarda el seguimiento")
        p.add_argument("--hoy", help=argparse_suppress(), default=None)

    p = ss.add_parser("listar", help="Todos los proveedores con su estado")
    comunes(p)
    p.set_defaults(ejecutar=_listar)
    p = ss.add_parser("pendientes", help="Los que faltan por contestar")
    comunes(p)
    p.set_defaults(ejecutar=_pendientes)
    p = ss.add_parser("marcar", help="Anota que mandaste el correo o que el proveedor contestó")
    p.add_argument("id", help="id del proveedor (míralo con `seguimiento listar`)")
    p.add_argument("--enviado", action="store_true", help="ya mandé el correo (yo, desde mi correo)")
    p.add_argument("--fecha", help="día en que lo mandé, AAAA-MM-DD (por defecto, hoy)")
    p.add_argument("--respuesta", help="resumen de lo que contestó, pegado a mano")
    p.add_argument("--estado", help="listo | en_camino | sin_plan (con --respuesta)")
    p.add_argument("--sin-respuesta", action="store_true", help="no han contestado")
    p.add_argument("--dias", type=int, default=15, help="días para el próximo recordatorio (sugerido: 15)")
    comunes(p)
    p.set_defaults(ejecutar=_marcar)


def argparse_suppress() -> str:
    import argparse
    return argparse.SUPPRESS
