"""Insignia SVG local («Tepantli: B · 0 rojos»). O-059 #12, R35.

La genera la CLI en tu computadora (`--insignia insignia.svg`): un archivo SVG estático, sin script, sin fuentes ni
imágenes de fuera, sin servicio de nuestra parte y sin enlace a ningún reporte. Si la pones en tu README, la subes tú.
Solo lleva la letra, el conteo de rojos y el color: ningún nombre de archivo ni de algoritmo.

La letra es la MISMA A–E del reporte del dueño (`reportes/letra.py`, O-057): una sola letra en todo Tepantli.
No es una calificación de cumplimiento ni una certificación. Un escaneo solo de código no pasa de B (falta la red:
«sin evidencia»); sin ningún escaneo la insignia dice «—». Lo de pruebas y ejemplos cuenta como máximo amarillo.
"""
from __future__ import annotations

from xml.sax.saxutils import escape

from ..modelo import Resultado, nivel_efectivo
from ..seguro import escribir_atomico

COLOR = {"A": "#2e7d32", "B": "#9e9d24", "C": "#e65100", "D": "#c62828", "E": "#8e0000", "—": "#607d8b"}


def letra_y_rojos(res: Resultado) -> tuple[str, int, int]:
    rojos = amarillos = 0
    for h in res.hallazgos:
        n = nivel_efectivo(h.nivel, h.contexto, res.incluir_pruebas)
        rojos += n == "rojo"
        amarillos += n == "amarillo"
    from ..reportes.resumen import resumen_dueno
    d = resumen_dueno([res.a_dict()]).get("letra") or {}
    return d.get("letra") or "—", rojos, amarillos


def svg(res: Resultado, idioma: str = "es") -> str:
    letra, rojos, _ = letra_y_rojos(res)
    if idioma == "en":
        cuenta = f"{rojos} red"
        desc = f"Tepantli: grade {letra}, {rojos} red finding(s). Same A–E grade as the owner report; not a compliance certification."
    else:
        cuenta = f"{rojos} " + ("rojo" if rojos == 1 else "rojos")
        desc = f"Tepantli: letra {letra}, {rojos} hallazgo(s) en rojo. Misma letra A–E del reporte del dueño; no es una certificación."
    izq, der = "Tepantli", f"{letra} · {cuenta}"
    w1, w2 = 14 + 7 * len(izq), 14 + 7 * len(der)
    w = w1 + w2
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" aria-label="{escape(desc, {chr(34): "&quot;"})}">'
            f'<title>{escape(desc)}</title>'
            f'<rect width="{w1}" height="20" fill="#37474f"/><rect x="{w1}" width="{w2}" height="20" fill="{COLOR[letra]}"/>'
            f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" text-anchor="middle">'
            f'<text x="{w1 / 2:g}" y="14">{escape(izq)}</text><text x="{w1 + w2 / 2:g}" y="14">{escape(der)}</text></g></svg>\n')


def escribir(res: Resultado, salida: str, idioma: str = "es") -> None:
    import os
    from pathlib import Path
    from ..seguro import _revisar_componentes
    ruta = Path(os.path.abspath(salida))
    cwd = Path(os.path.abspath(os.getcwd()))
    # S38-11: ningún tramo de la ruta (ni el archivo) puede ser un enlace y no se sale de la carpeta actual (el repo)
    # con `..`; una ruta absoluta fuera de la carpeta actual solo se revisa en su último tramo.
    base = cwd if (ruta == cwd or cwd in ruta.parents) else ruta.parent
    _revisar_componentes(base, ruta)
    escribir_atomico(ruta, svg(res, idioma), modo=0o644)
