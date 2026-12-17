"""Subcomando `pqc-scan imagen ARCHIVO.tar` (R26.1).

  pqc-scan imagen ARCHIVO.tar [--json SALIDA] [--falla-en rojo|amarillo] [--max-kb KB] [--max-mb-total MB]
                  [--max-archivos N]
                  [--max-mb-capa MB] [--max-mb-descomprimido MB] [--max-segundos S] [--cbom SALIDA] [--markdown SALIDA] [--formato sarif --salida ARCHIVO] ...

Revisa una imagen de contenedor ya construida (salida de `docker save` o diseño OCI en tar) sin Docker, sin red y
sin ejecutar nada. Las reglas son las mismas de `pqc-scan codigo`; las salidas, también.
"""
from __future__ import annotations

import argparse

from ..cbom_version import agregar_opcion
from ..modelo import Resultado
from .cli import escribir_salidas, revisar_formato
from .imagen import TOPE_ARCHIVOS, TOPE_CAPA, TOPE_DESCOMP, TOPE_SEGUNDOS, TOPE_TOTAL, escanear_imagen


def registrar(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "imagen",
        help="Revisa una imagen de contenedor guardada en tar (docker save u OCI), sin Docker ni red.",
        description="Lee las capas de la imagen en orden (respeta los archivos borrados con .wh.) y revisa sus "
                    "configuraciones, llaves y dependencias con las mismas reglas de `codigo`. No ejecuta nada, "
                    "no se conecta a nada y no sigue enlaces.",
    )
    p.add_argument("archivo", metavar="ARCHIVO", help="imagen en tar: salida de `docker save` o diseño OCI (index.json y blobs/)")
    p.add_argument("--json", metavar="SALIDA", help="guarda el resultado en JSON (sin el texto de tu código, salvo --incluir-fragmento)")
    p.add_argument("--incluir-fragmento", action="store_true",
                   help="incluye en el JSON el texto de la línea con el hallazgo (hasta 200 caracteres). Por defecto NO: "
                        "ahí puede haber secretos. Nunca se manda a ningún lado")
    p.add_argument("--falla-en", choices=("rojo", "amarillo"), default="rojo",
                   help="nivel desde el que se sale con código 1 (por defecto: rojo)")
    p.add_argument("--salida-nube", metavar="SALIDA",
                   help="guarda solo el resumen (regla, nivel, algoritmo, archivo, línea, categoría), "
                        "sin fragmentos ni texto del código, para la app de paga")
    p.add_argument("--cbom", metavar="SALIDA", help="guarda un CBOM en formato CycloneDX (JSON; 1.7 por defecto, ver --version-cbom)")
    agregar_opcion(p)
    p.add_argument("--formato", choices=("sarif",),
                   help="guarda además el resultado en este formato en --salida: sarif = SARIF 2.1.0 para GitHub Code Scanning "
                        "(solo regla, archivo, línea, nivel, mensaje y ayuda; sin el texto de tu código)")
    p.add_argument("--salida", metavar="ARCHIVO", help="archivo para --formato (p. ej. pqc.sarif)")
    p.add_argument("--max-kb", type=int, default=None, metavar="KB",
                   help="tamaño máximo por archivo en KB; los más grandes se saltan sin leerse y salen como aviso PQC-INFO-TAMANO (por defecto 2048)")
    p.add_argument("--max-mb-total", type=int, default=None, metavar="MB",
                   help=f"tope de MB que se leen de la imagen en total; lo que pase del tope sale como aviso PQC-INFO-IMAGEN (por defecto {TOPE_TOTAL // (1024 * 1024)})")
    p.add_argument("--max-archivos", type=int, default=None, metavar="N",
                   help=f"tope de entradas de todas las capas juntas; al llegar se para y sale un aviso PQC-INFO-IMAGEN (por defecto {TOPE_ARCHIVOS})")
    p.add_argument("--max-mb-capa", type=int, default=None, metavar="MB",
                   help=f"tope de MB que una capa puede inflarse al descomprimirse (protege de bombas de descompresión); al pasarlo se deja de leer esa capa y sale un aviso PQC-INFO-IMAGEN (por defecto {TOPE_CAPA // (1024 * 1024)})")
    p.add_argument("--max-mb-descomprimido", type=int, default=None, metavar="MB",
                   help=f"tope de MB descomprimidos de todas las capas juntas; al pasarlo se para y sale un aviso PQC-INFO-IMAGEN (por defecto {TOPE_DESCOMP // (1024 * 1024)})")
    p.add_argument("--max-segundos", type=int, default=None, metavar="S",
                   help=f"tope de tiempo del escaneo de la imagen en segundos; al pasarlo se para y sale un aviso PQC-INFO-IMAGEN (por defecto {TOPE_SEGUNDOS})")
    p.add_argument("--excluir", metavar="GLOB", action="append", default=[],
                   help="rutas dentro de la imagen a ignorar, sin / inicial (se puede repetir; p. ej. usr/share/doc)")
    p.add_argument("--markdown", metavar="SALIDA", help="guarda un resumen en Markdown (para el PR)")
    p.add_argument("--codequality", metavar="SALIDA", help="guarda un reporte Code Quality de GitLab")
    p.add_argument("--anotaciones-github", action="store_true",
                   help="imprime anotaciones ::error/::warning para GitHub Actions")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> Resultado:
    revisar_formato(args)
    for nombre in ("max_kb", "max_mb_total", "max_archivos", "max_mb_capa", "max_mb_descomprimido", "max_segundos"):
        valor = getattr(args, nombre)
        if valor is not None and valor < 1:
            raise ValueError(f"--{nombre.replace('_', '-')} debe ser mayor que cero")
    hallazgos = escanear_imagen(
        args.archivo,
        max_bytes=args.max_kb * 1024 if args.max_kb else None,
        max_total=args.max_mb_total * 1024 * 1024 if args.max_mb_total else None,
        max_archivos=args.max_archivos, excluir=args.excluir,
        max_capa=args.max_mb_capa * 1024 * 1024 if args.max_mb_capa else None,
        max_descomp=args.max_mb_descomprimido * 1024 * 1024 if args.max_mb_descomprimido else None,
        max_segundos=args.max_segundos)
    res = Resultado(tipo="codigo", objetivo=args.archivo, hallazgos=hallazgos)
    escribir_salidas(args, res)
    return res
