"""Impresión de los reportes del dueño en carta y A4: solo CSS (`@media print` y `@page`), sin JavaScript.

`preparar(doc, nombre, fecha, idioma)` quita el tamaño fijo de papel de cada reporte (para que el
navegador use carta o A4 según la impresora) y agrega, una sola vez, las reglas de impresión comunes:
sin menús ni botones, semáforo con texto, tablas y tarjetas sin partir, encabezado con el nombre del
reporte y la fecha del escaneo, número de página, ligas con su dirección escrita y letra de 11 pt o más.
"""
from __future__ import annotations

import html
import re

from ..texto_seguro import asegurar_html

MARCA = "/* imprimir-v1 */"
TAM_MIN_PT = 11

_TXT = {
    "es": {"pagina": "Página ", "de": " de ", "escaneo": "Escaneo: "},
    "en": {"pagina": "Page ", "de": " of ", "escaneo": "Scan: "},
}
_OCULTAR = ("nav,button,input,select,textarea,script,noscript,.acciones,.saltar,.tabs,.filtros,.asistente,"
            ".asis-fila,.buscador,.mosca-campos,a.volver,.solo-pantalla")
_SIN_PARTIR = "table,tr,.p,.card,.semaforo,.sem,details,figure,svg,dl,.aviso,.kpi,.hoja>div"
_TEXTOS = "p,td,th,li,dd,dt,summary,footer,small,label,.chico,.chip,.sub,.frase,.vacio,.nota"


def _cs(t: str) -> str:
    """Texto seguro para una cadena CSS entre comillas."""
    return re.sub(r"[\"\\\n\r{}<>]", " ", t).strip()


def css(nombre: str, fecha: str | None, idioma: str = "es", rotulo: str | None = None) -> str:
    x = _TXT["en" if idioma == "en" else "es"]
    arriba_der = ('@top-right{content:"' + _cs((rotulo or x["escaneo"]) + fecha) + '";font-size:9pt}') if fecha else ""
    return (
        f"{MARCA}\n"
        f"@page{{margin:1.6cm 1.5cm;@top-left{{content:\"{_cs(nombre)}\";font-size:9pt}}"
        f"{arriba_der}"
        f"@bottom-right{{content:\"{x['pagina']}\" counter(page) \"{x['de']}\" counter(pages);font-size:9pt}}}}\n"
        f".solo-imprimir{{display:none}}\n"
        f"@media print{{\n"
        f" html,body{{background:#fff!important;color:#000!important}}\n"
        f" body{{font-size:{TAM_MIN_PT}pt;line-height:1.4;max-width:none;margin:0;padding:0;"
        f"-webkit-print-color-adjust:exact;print-color-adjust:exact}}\n"
        f" main,.hoja{{max-width:none;width:auto;margin:0;padding:0}}\n"
        f" {_OCULTAR}{{display:none!important}}\n"
        f" .solo-imprimir{{display:block;font-weight:700;border-bottom:1px solid #000;margin:0 0 6pt;padding-bottom:3pt}}\n"
        f" {_SIN_PARTIR}{{break-inside:avoid;page-break-inside:avoid}}\n"
        f" h1,h2,h3{{break-after:avoid;page-break-after:avoid}}\n"
        f" thead{{display:table-header-group}} tfoot{{display:table-footer-group}}\n"
        f" {_TEXTOS}{{font-size:{TAM_MIN_PT}pt}}\n"
        f" .dot,.luz,.bola{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}\n"
        f" a{{color:#000;text-decoration:underline}}\n"
        f" a[href^=\"http\"]::after{{content:\" (\" attr(href) \")\";word-break:break-all}}\n"
        f"}}\n"
    )


def cabecera(nombre: str, fecha: str | None, idioma: str = "es", rotulo: str | None = None) -> str:
    x = _TXT["en" if idioma == "en" else "es"]
    f = f" · {rotulo or x['escaneo']}{fecha}" if fecha else ""
    return f'<p class="solo-imprimir">{html.escape(nombre)}{html.escape(f)}</p>'


def preparar(doc: str, nombre: str, fecha: str | None, idioma: str = "es", rotulo: str | None = None) -> str:
    """Agrega las reglas de impresión y el encabezado al documento HTML (una sola vez)."""
    if MARCA in doc:
        return asegurar_html(doc)
    doc = re.sub(r"@page\{[^}]*\}", "", doc)
    doc = doc.replace("</head>", f"<style>{css(nombre, fecha, idioma, rotulo)}</style></head>", 1)
    cab = cabecera(nombre, fecha, idioma, rotulo)
    # antes del contenido principal (así el enlace «saltar al contenido» sigue siendo lo primero del cuerpo)
    nuevo, n = re.subn(r"(<main\b|<div class='hoja')", lambda m: cab + m.group(1), doc, count=1)
    if n:
        return asegurar_html(nuevo)
    return asegurar_html(re.sub(r"(<body[^>]*>)", lambda m: m.group(1) + cab, doc, count=1))
