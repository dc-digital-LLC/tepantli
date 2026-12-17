"""Guía del dueño (R44, O-094) como sección «¿Qué significa esto?» dentro del panel y del reporte del dueño.

Sale de `datos/guia-dueno-<idioma>.html` (copia de `pagina/guia-dueno.html` y `pagina/en/owner-guide.html`, que una
prueba vigila). Se lee del paquete, sin red y sin enlaces: todo queda dentro del mismo archivo HTML. Biblioteca estándar.
"""
from __future__ import annotations

import html
import re

from .. import recursos

TITULO = {"es": "¿Qué significa esto?", "en": "What does this mean?"}
INTRO = {"es": "La letra, el semáforo y quién arregla cada hallazgo, en palabras sencillas. Se abre aquí mismo, sin internet.",
         "en": "The grade, the traffic light and who fixes each finding, in plain words. It opens right here, with no internet."}


def seccion(idioma: str = "es", ancla: str = "que-significa") -> str:
    """HTML de la sección (h2 + <details>); cadena vacía si el paquete no trae la guía."""
    idi = "en" if idioma == "en" else "es"
    try:
        crudo = recursos.paquete(f"guia-dueno-{idi}.html").read_text(encoding="utf-8")
        cuerpo = crudo.split("<!--guia:inicio-->", 1)[1].split("<!--guia:fin-->", 1)[0]
    except (OSError, IndexError):
        return ""
    cuerpo = re.sub(r"<a [^>]*>(.*?)</a>", r"\1", cuerpo, flags=re.S)   # los enlaces relativos de la página no existen aquí
    cuerpo = cuerpo.replace("<h2", "<h3").replace("</h2>", "</h3>").replace('id="', 'id="guia-')
    cuerpo = cuerpo.replace('<div class="g2"></div>', "")
    return (f"<h2 id='{ancla}'>{html.escape(TITULO[idi])}</h2><details class='guia-dueno'>"
            f"<summary>{html.escape(INTRO[idi])}</summary>{cuerpo}</details>")
