"""Subcomando `pqc-scan codigo`.

  pqc-scan codigo [RUTA] [--diff BASE] [--json SALIDA] [--falla-en rojo|amarillo]
                  [--cbom SALIDA] [--salida-nube SALIDA] [--excluir GLOB ...] [--markdown SALIDA]
                  [--politica ARCHIVO] [--norma nist-ir-8547|cnsa-2.0|pci-dss-12.3.3] [--avisar-meses N] [--fallar-ya]
                  [--etiqueta LLAVE=VALOR ...] [--sistemas ARCHIVO] [--insignia SALIDA.svg]
                  [--codequality SALIDA] [--formato sarif --salida ARCHIVO] [--anotaciones-github] [--prefijo RUTA/] [--contrasena-p12-env VARIABLE]

Solo lee archivos: no cambia nada ni manda nada fuera de la computadora.
"""
from __future__ import annotations

import argparse
import json
import sys
import os
import time

from ..cbom_version import agregar_opcion
from ..modelo import Hallazgo, Resultado
from .diff import cambios_relativos
from .escaner import escanear_ruta
from . import salidas


def registrar(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "codigo",
        help="Busca criptografía vieja en código, configuraciones y dependencias.",
        description="Busca RSA, curvas elípticas, DH, DSA, SHA-1, MD5 y TLS viejo; marca en verde lo postcuántico.",
    )
    p.add_argument("ruta", nargs="?", default=".", help="carpeta o archivo a revisar (por defecto: .)")
    p.add_argument("--diff", metavar="BASE",
                   help="revisa solo las líneas agregadas contra esta referencia git (p. ej. origin/main)")
    p.add_argument("--json", metavar="SALIDA", help="guarda el resultado en JSON (sin el texto de tu código, salvo --incluir-fragmento)")
    p.add_argument("--incluir-fragmento", action="store_true",
                   help="incluye en el JSON el texto de la línea con el hallazgo (hasta 200 caracteres). Por defecto NO: "
                        "ahí puede haber secretos. Nunca se manda a ningún lado")
    p.add_argument("--falla-en", choices=("rojo", "amarillo"), default="rojo",
                   help="nivel desde el que se sale con código 1 (por defecto: rojo)")
    p.add_argument("--incluir-pruebas-en-semaforo", action="store_true",
                   help="cuenta lo de pruebas y ejemplos igual que lo de producción en el semáforo "
                        "(por defecto cuenta como máximo amarillo)")
    p.add_argument("--salida-nube", metavar="SALIDA",
                   help="guarda solo el resumen (regla, nivel, algoritmo, archivo, línea, categoría), "
                        "sin fragmentos ni texto del código, para la app de paga")
    p.add_argument("--cbom", metavar="SALIDA", help="guarda un CBOM en formato CycloneDX (JSON; 1.7 por defecto, ver --version-cbom)")
    agregar_opcion(p)
    p.add_argument("--formato", choices=("sarif",),
                   help="guarda además el resultado en este formato en --salida: sarif = SARIF 2.1.0 para GitHub Code Scanning "
                        "(solo regla, archivo, línea, nivel, mensaje y ayuda; sin el texto de tu código)")
    p.add_argument("--salida", metavar="ARCHIVO", help="archivo para --formato (p. ej. pqc.sarif)")
    p.add_argument("--trabajos", "--procesos", dest="procesos", type=int, default=None, metavar="N",
                   help="usa N procesos para revisar más rápido (el resultado es el mismo y en el mismo orden); "
                        "por defecto se elige según los núcleos (máximo 8) y solo si hay muchos archivos")
    p.add_argument("--max-kb", type=int, default=None, metavar="KB",
                   help="tamaño máximo por archivo en KB; los más grandes se saltan sin leerse y salen como aviso PQC-INFO-TAMANO (por defecto 2048)")
    p.add_argument("--excluir", metavar="GLOB", action="append", default=[],
                   help="rutas a ignorar (se puede repetir); también se lee el archivo .pqcignore")
    p.add_argument("--markdown", metavar="SALIDA", help="guarda un resumen en Markdown (para el PR)")
    p.add_argument("--codequality", metavar="SALIDA", help="guarda un reporte Code Quality de GitLab")
    p.add_argument("--anotaciones-github", action="store_true",
                   help="imprime anotaciones ::error/::warning para GitHub Actions")
    p.add_argument("--prefijo", default="",
                   help="prefijo para las rutas en anotaciones/Markdown/Code Quality (si RUTA no es la raíz del repo)")
    p.add_argument("--contrasena-p12-env", metavar="NOMBRE_VARIABLE",
                   help="nombre de una variable de entorno con la contraseña de los .p12/.pfx a revisar "
                        "(nunca se pasa por argumento ni se guarda); sin ella, los protegidos salen en amarillo")
    p.add_argument("--excepciones", metavar="ARCHIVO",
                   help="excepciones.json: avisa en amarillo si una excepción vence en 30 días o ya venció")
    p.add_argument("--politica", metavar="ARCHIVO",
                   help="política editable (tepantli-politica.yml); si no la das, se usa la de la raíz de RUTA cuando existe")
    p.add_argument("--norma", choices=tuple(_plantillas()),
                   help="plantilla de la política como GUÍA de calendario (no dice que cumples): nist-ir-8547, cnsa-2.0 o pci-dss-12.3.3")
    p.add_argument("--avisar-meses", type=int, default=None, metavar="N",
                   help="con una política o --norma: aviso amarillo si falta N meses o menos para el plazo de una familia clásica (por defecto 12)")
    p.add_argument("--fallar-ya", action="store_true", default=None,
                   help="con una política o --norma: un plazo vencido o un mínimo de la política sin cumplir cuenta como rojo y hace fallar")
    from ..reportes.letra import agregar_opcion as _opcion_fallar_con
    _opcion_fallar_con(p)
    p.add_argument("--etiqueta", metavar="LLAVE=VALOR", action="append", default=[],
                   help="etiqueta del escaneo, p. ej. env=produccion u owner=finanzas (se puede repetir; usa roles o áreas, nunca nombres de personas)")
    p.add_argument("--sistemas", metavar="ARCHIVO",
                   help="tepantli-sistemas.yml: criticidad 1-5, exposición, rol y área por ruta; si no lo das, se usa el de la raíz de RUTA cuando existe")
    p.add_argument("--insignia", metavar="SALIDA.svg",
                   help="guarda una insignia SVG local (p. ej. «Tepantli: B · 0 rojos») para tu README; sin servicio externo")
    p.set_defaults(ejecutar=ejecutar)


def _plantillas():
    from ..politica import PLANTILLAS
    return PLANTILLAS


def revisar_formato(args: argparse.Namespace) -> None:
    if getattr(args, "formato", None) and not getattr(args, "salida", None):
        raise ValueError("--formato necesita --salida ARCHIVO")
    if getattr(args, "salida", None) and not getattr(args, "formato", None):
        raise ValueError("--salida se usa junto con --formato")


def ejecutar(args: argparse.Namespace) -> Resultado:
    revisar_formato(args)
    _t0 = time.monotonic()
    solo = cambios_relativos(args.ruta, args.diff) if args.diff else None
    contrasena = None
    nombre_var = getattr(args, "contrasena_p12_env", None)
    if nombre_var:
        valor = os.environ.get(nombre_var)
        if valor is None:
            raise ValueError(f"la variable de entorno {nombre_var} no existe (--contrasena-p12-env)")
        contrasena = valor.encode()
    hallazgos = escanear_ruta(args.ruta, excluir=args.excluir, solo=solo, contrasena_p12=contrasena,
                                procesos=max(1, args.procesos) if args.procesos else None,
                                max_bytes=args.max_kb * 1024 if args.max_kb else None)
    contrasena = None
    if getattr(args, "excepciones", None):   # aviso amarillo si una excepción vence pronto o ya venció
        from ..excepciones import avisos, leer
        hallazgos = hallazgos + [Hallazgo(**{k: v for k, v in a.items()}) for a in avisos(leer(args.excepciones))]
    hallazgos, etiquetas, resumen_pol = aplicar_politica(args, hallazgos)
    res = Resultado(tipo="codigo", objetivo=args.ruta, hallazgos=hallazgos,
                    incluir_pruebas=getattr(args, "incluir_pruebas_en_semaforo", False),
                    etiquetas=etiquetas, politica=resumen_pol,
                    duracion_s=time.monotonic() - _t0)
    escribir_salidas(args, res)
    return res


def aplicar_politica(args: argparse.Namespace, hallazgos: list[Hallazgo]):
    """Política, etiquetas y sistemas (todo local). Devuelve (hallazgos, etiquetas, resumen de la política)."""
    from .. import politica
    raiz = args.ruta if os.path.isdir(args.ruta) else os.path.dirname(args.ruta) or "."
    etiquetas = politica.parsear_etiquetas(getattr(args, "etiqueta", None))
    sistemas = politica.cargar_sistemas(getattr(args, "sistemas", None), raiz)
    if sistemas:
        politica.aplicar_sistemas(hallazgos, sistemas)
    pol = politica.cargar_politica(getattr(args, "politica", None), raiz, getattr(args, "norma", None))
    resumen = {}
    if pol is None and (getattr(args, "avisar_meses", None) is not None or getattr(args, "fallar_ya", None)):
        raise ValueError("--avisar-meses y --fallar-ya necesitan una política (--politica o tepantli-politica.yml) o --norma")
    if pol is not None:
        hallazgos, resumen = politica.aplicar(hallazgos, pol, avisar_meses=getattr(args, "avisar_meses", None),
                                              fallar_ya=getattr(args, "fallar_ya", None))
    return hallazgos, etiquetas, resumen


def escribir_salidas(args: argparse.Namespace, res: Resultado) -> None:
    """Escribe las salidas opcionales (nube, SARIF, CBOM, Markdown, Code Quality, anotaciones). La usa también `imagen`."""
    prefijo = getattr(args, "prefijo", "") or ""
    while prefijo.startswith("./"):  # Code Quality de GitLab: la ruta no lleva "./"
        prefijo = prefijo[2:]
    if prefijo == ".":
        prefijo = ""
    if prefijo and not prefijo.endswith("/"):
        prefijo += "/"
    if args.salida_nube:
        with open(args.salida_nube, "w", encoding="utf-8") as f:
            json.dump(salidas.resumen_nube(res), f, ensure_ascii=False, indent=2)
    sarif_fuera = 0
    if getattr(args, "formato", None) == "sarif":
        sarif_fuera = salidas.escribir_sarif(res, args.salida, prefijo=prefijo)
        if sarif_fuera:
            print(f"Aviso: el SARIF solo lleva los hallazgos más graves (rojo primero); {sarif_fuera} quedaron fuera "
                  f"por los límites de GitHub. El JSON los trae todos.", file=sys.stderr)
    if getattr(args, "insignia", None):
        from . import insignia
        insignia.escribir(res, args.insignia, getattr(args, "_idioma", "es"))
    if args.cbom:
        salidas.escribir_cbom(res, args.cbom, getattr(args, "version_cbom", None))
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(salidas.markdown(res, prefijo=prefijo, diff=getattr(args, "diff", None), sarif_omitidos=sarif_fuera))
    if args.codequality:
        with open(args.codequality, "w", encoding="utf-8") as f:
            json.dump(salidas.codequality_gitlab(res, prefijo=prefijo), f, ensure_ascii=False, indent=2)
    if args.anotaciones_github:
        for linea in salidas.anotaciones_github(res, prefijo=prefijo):
            print(linea)
