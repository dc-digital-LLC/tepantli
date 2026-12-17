"""Versiones de CycloneDX que sabe escribir el escáner (CBOM).

1.7 es la versión por defecto (publicada como estable el 2025-10-21; ver project docs, R19.21);
1.6 sigue disponible con `--version-cbom 1.6` para quien tenga herramientas que aún no leen 1.7.
"""
VERSIONES_CBOM = ("1.6", "1.7")
VERSION_CBOM_DEFECTO = "1.7"


def validar_version(version: str | None) -> str:
    v = version or VERSION_CBOM_DEFECTO
    if v not in VERSIONES_CBOM:
        raise ValueError(f"Versión de CBOM no soportada: {v}. Usa una de: {', '.join(VERSIONES_CBOM)}.")
    return v


def agregar_opcion(parser) -> None:
    parser.add_argument("--version-cbom", choices=VERSIONES_CBOM, default=VERSION_CBOM_DEFECTO, metavar="VERSION",
                        help=f"versión de CycloneDX del CBOM: {', '.join(VERSIONES_CBOM)} (por defecto {VERSION_CBOM_DEFECTO})")
