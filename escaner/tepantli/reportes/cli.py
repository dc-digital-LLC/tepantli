"""Subcomando `pqc-scan resumen RESULTADO.json [más.json] [--excepciones X] [--html S] [--md S] [--pdf S]`."""
from __future__ import annotations

import json
from ..seguro import cargar_json_tope
import sys

from ..cbom_version import agregar_opcion
from .pagina import a_html, a_markdown
from . import proveedores as prov
from .resumen import resumen_dueno
from . import eua
from . import letra as _letra


def registrar(sub) -> None:
    p = sub.add_parser("resumen", help="Resumen de una página para el dueño (sin tecnicismos)")
    p.add_argument("resultados", nargs="+", help="uno o más JSON de pqc-scan")
    p.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    p.add_argument("--html", help="archivo HTML de salida")
    p.add_argument("--md", help="archivo Markdown de salida")
    p.add_argument("--pdf", help="archivo PDF de salida (carta; se arma en tu computadora, sin navegador)")
    p.add_argument("--proveedores", help="JSON de `pqc-scan proveedores`: agrega la sección «Tus proveedores»")
    p.add_argument("--plan", help="plan.json con fechas objetivo (para la línea «Cuándo» de cada problema)")
    p.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma del resumen (es o en)")
    p.add_argument("--historial", default=".pqc/historial",
                   help="carpeta del historial; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»")
    p.add_argument("--tareas", default=".pqc/tareas.json",
                   help="archivo de `pqc-scan tareas`; si existe, agrega «Avance de tus pendientes» (si no existe, no pasa nada)")
    p.add_argument("--titulo", help="título (por defecto, según el idioma)")
    _letra.agregar_opcion(p)
    p.set_defaults(ejecutar=ejecutar)

    c = sub.add_parser("correos", help="Borradores de correo ES/EN por proveedor (nunca se envían)")
    c.add_argument("detectados", help="JSON de `pqc-scan proveedores`")
    c.add_argument("--carpeta", required=True, help="carpeta de salida (un .txt por proveedor e idioma)")
    c.add_argument("--base", help="datos/proveedores-mx.json, para completar fuentes y contactos públicos")
    c.set_defaults(ejecutar=ejecutar_correos)

    a = sub.add_parser("avance", help="Una página para el dueño: qué mejoró desde la última vez (nunca se manda sola)")
    a.add_argument("--historial", default=".pqc/historial", help="carpeta del historial de escaneos")
    a.add_argument("--desde", help="fecha AAAA-MM-DD: compara contra el último escaneo hecho hasta ese día")
    a.add_argument("--seguimiento", default=".pqc/seguimiento.json", help="seguimiento de proveedores (si existe)")
    a.add_argument("--plan", help="plan.json con fechas objetivo")
    a.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    a.add_argument("--idioma", choices=("es", "en"), default="es")
    a.add_argument("--salida", help="archivo .md o .html (si no, se imprime en Markdown)")
    a.set_defaults(ejecutar=ejecutar_avance)

    g = sub.add_parser("reglas", help="Lista todas las reglas del escáner (genera escaner/REGLAS.md)")
    g.add_argument("--formato", choices=("md", "json"), default="md")
    g.add_argument("--salida", help="archivo de salida (si no, se imprime)")
    g.set_defaults(ejecutar=ejecutar_reglas)

    t = sub.add_parser("reporte-tecnico", help="Reporte técnico en español: matriz de riesgo (Mosca) y hoja de ruta")
    t.add_argument("resultados", nargs="+", help="uno o más JSON de pqc-scan")
    t.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    t.add_argument("--proveedores", help="JSON de `pqc-scan proveedores`")
    t.add_argument("--plan", help="plan.json con fechas, roles y valores de riesgo editables")
    t.add_argument("--historial", default=".pqc/historial",
                   help="carpeta del historial; si existe, el avance se mide contra el primer escaneo; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»")
    t.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma del reporte (es o en); mismos números")
    t.add_argument("--md", help="archivo Markdown de salida (si no, se imprime)")
    t.add_argument("--solo-secciones", action="store_true",
                   help="escribe solo «Matriz de riesgo», «Hoja de ruta» y «Avance»")
    t.set_defaults(ejecutar=ejecutar_tecnico)

    e = sub.add_parser("reporte-eua", help="Reporte en inglés: inventario criptográfico y plan de migración "
                                           "postcuántica (HTML imprimible, JSON de auditoría y CBOM)")
    e.add_argument("resultados", nargs="+", help="uno o más JSON de pqc-scan")
    e.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    e.add_argument("--proveedores", help="JSON de `pqc-scan proveedores`")
    e.add_argument("--plan", help="plan.json con fechas, roles y valores de riesgo editables")
    e.add_argument("--historial", default=".pqc/historial",
                   help="carpeta del historial; si existe, el avance se mide contra el primer escaneo; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»")
    e.add_argument("--normas", help="JSON de normas (por defecto datos/normas-eua.json si existe)")
    e.add_argument("--salida", required=True, help="carpeta de salida")
    e.add_argument("--pdf", action="store_true",
                   help="también escribe report.pdf en la carpeta de salida (carta; sin navegador)")
    agregar_opcion(e)
    e.set_defaults(ejecutar=ejecutar_eua)


def _leer(ruta: str):
    return cargar_json_tope(ruta)


def _exc(ruta, escaneos):
    """Excepciones vigentes (las vencidas ya no ocultan nada) y los escaneos con el aviso de las que vencen."""
    from ..excepciones import preparar
    return preparar(ruta, escaneos)


def ejecutar(args) -> int:
    resultados = [_leer(r) for r in args.resultados]
    exc, resultados = _exc(args.excepciones, resultados)
    from ..historial import cargar
    objetivos = {r.get("objetivo") for r in resultados if r.get("objetivo")}
    hist = [e for e in cargar(args.historial) if not objetivos or e.get("objetivo") in objetivos]
    from . import tareas_avance
    todo = cargar(args.historial)       # `pqc-scan tareas` usa todo el historial: así los números coinciden
    av = tareas_avance.calcular(getattr(args, "tareas", None),
                                _exc(args.excepciones, todo)[1] if args.excepciones else todo, args.idioma)
    r = resumen_dueno(resultados, exc, _leer(args.plan) if args.plan else None, args.idioma, historial=hist,
                      tareas=av)
    provs = None
    if args.proveedores:
        provs = prov.proveedores_de([_leer(args.proveedores)]) or None
    md = a_markdown(r, args.titulo, provs)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(a_html(r, args.titulo, provs))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(md)
    if getattr(args, "pdf", None):
        from . import pdf
        with open(args.pdf, "wb") as f:
            f.write(pdf.dueno(r, args.titulo, provs))
    if not args.html and not args.md and not getattr(args, "pdf", None):
        sys.stdout.write(md)
    else:
        print(f"Resumen listo (semáforo {r['semaforo']})." if args.idioma == "es" else f"Summary ready (status {r['semaforo']}).")
    codigo, aviso = _letra.evaluar_fallar_con(r.get("letra"), getattr(args, "fallar_con", None), args.idioma)
    if aviso:
        print(aviso, file=sys.stderr)
    return codigo


def ejecutar_correos(args) -> int:
    base = _leer(args.base) if args.base else None
    provs = prov.proveedores_de([_leer(args.detectados)], base)
    rutas = prov.escribir_correos(provs, args.carpeta)
    print(f"{len(rutas)} borradores escritos en {args.carpeta}. Ninguno se envía: los revisa y los manda el dueño.")
    return 0


def ejecutar_avance(args) -> int:
    import datetime as dt
    import os

    from ..historial import cargar
    from .. import seguimiento as seg
    from . import avance

    if args.desde:
        try:
            dt.date.fromisoformat(args.desde)
        except ValueError:
            raise ValueError(f"Fecha no válida: «{args.desde}». Usa el formato AAAA-MM-DD, por ejemplo 2026-12-11.") from None
    exc, hist = _exc(args.excepciones, cargar(args.historial))
    d = avance.datos(hist, args.desde,
                     seg.cargar(args.seguimiento) if os.path.exists(args.seguimiento) else None,
                     _leer(args.plan) if args.plan else None, exc, args.idioma)
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as f:
            f.write(avance.a_html(d) if args.salida.lower().endswith((".html", ".htm")) else avance.a_markdown(d))
        print("Avance listo." if args.idioma == "es" else "Progress report ready.")
    else:
        sys.stdout.write(avance.a_markdown(d))
    return 0


def ejecutar_reglas(args) -> int:
    from . import reglas

    texto = reglas.a_markdown() if args.formato == "md" else reglas.a_json()
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as f:
            f.write(texto)
        print(f"{len(reglas.catalogo())} reglas escritas en {args.salida}.")
    else:
        sys.stdout.write(texto)
    return 0


def ejecutar_tecnico(args) -> int:
    from ..historial import cargar
    from . import tecnico

    resultados = [_leer(r) for r in args.resultados]
    provs = prov.proveedores_de([_leer(args.proveedores)]) if args.proveedores else None
    exc, resultados = _exc(args.excepciones, resultados)
    from . import cambios
    hist = cargar(args.historial)
    d = tecnico.datos(resultados, exc,
                      _leer(args.plan) if args.plan else None, provs, hist, args.idioma,
                      cambios=cambios.calcular(resultados, hist))
    md = tecnico.secciones_markdown(d) if args.solo_secciones else tecnico.a_markdown(d)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"Reporte técnico listo (prioridad {d['prioridad_general']})." if args.idioma == "es"
              else f"Technical report ready (priority {d['prioridad_general']}).")
    else:
        sys.stdout.write(md)
    return 0


def ejecutar_eua(args) -> int:
    from ..historial import cargar

    resultados = [_leer(r) for r in args.resultados]
    provs = prov.proveedores_de([_leer(args.proveedores)]) if args.proveedores else None
    ruta_normas = eua.buscar_normas(args.normas)
    if args.normas and ruta_normas is None:
        raise FileNotFoundError(f"no existe {args.normas}")
    entradas = list(args.resultados) + [x for x in (args.excepciones, args.proveedores, args.plan) if x]
    exc, resultados = _exc(args.excepciones, resultados)
    from . import cambios
    hist = cargar(args.historial)
    rutas = eua.generar(
        resultados, args.salida,
        excepciones=exc,
        plan=_leer(args.plan) if args.plan else None,
        proveedores=provs,
        historial=hist,
        cambios=cambios.calcular(resultados, hist),
        normas=cargar_json_tope(ruta_normas) if ruta_normas else None,
        entradas=entradas,
        version_cbom=getattr(args, "version_cbom", None),
        pdf=bool(getattr(args, "pdf", False)),
    )
    print("Reporte listo (inventario y plan de migración, en inglés):")
    for r in rutas.values():
        print(f"  {r}")
    if not getattr(args, "pdf", False):
        print("Para PDF: agrega --pdf (escribe report.pdf en la misma carpeta, sin navegador).")
    return 0
