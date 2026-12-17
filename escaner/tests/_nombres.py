"""Ayudante de pruebas (R33, O-039): nombres de archivo hostiles que sí se pueden crear en cada sistema.

NTFS no admite en un nombre los caracteres `< > : " / \\ | ? *` ni los de control (0 a 31). Las pruebas de seguridad
necesitan nombres con saltos de línea, escapes de terminal, etc. En Windows se usa una variante que NTFS sí acepta y que el
producto trata igual de hostil: los controles pasan a U+2028 (separador de línea, categoría Zl) y U+0085 (control C1, Cc), y
los caracteres prohibidos a su versión de ancho completo. Los textos con `<script>` completos siguen entrando por el contenido
de los archivos, el JSON y la configuración, donde no hay esa restricción.
`PQC_PRUEBA_NOMBRES_NTFS=1` fuerza la variante en Linux para probarla sin Windows.
"""
import os
import sys

NTFS = sys.platform == "win32" or bool(os.environ.get("PQC_PRUEBA_NOMBRES_NTFS"))
_PROHIBIDOS = '<>:"\\|?*'


def legal(nombre: str) -> str:
    """El mismo nombre en Linux/macOS; en NTFS, su variante hostil legal."""
    if not NTFS:
        return nombre
    out = []
    for c in nombre:
        if c == "\n":
            out.append(" ")
        elif ord(c) < 32 or ord(c) == 127:
            out.append("\u0085")
        elif c in _PROHIBIDOS:
            out.append(chr(ord(c) + 0xFEE0))
        else:
            out.append(c)
    return "".join(out).rstrip(". ") or "x"
