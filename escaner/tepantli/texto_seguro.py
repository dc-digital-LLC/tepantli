"""Texto que viene del repositorio es un DATO no confiable (R19.47): este módulo lo vuelve inofensivo para cada destino.

Un repo hostil puede traer nombres de archivo, dependencias o textos de configuración con `<script>`, `"><img onerror=...>`,
`javascript:`, `](javascript:...)`, fórmulas de Excel (`=cmd|...`) o secuencias de escape de terminal. Aquí están las defensas
que comparten todos los reportes:

- `controles(texto)`: caracteres de control, de formato invisible (bidi, ancho cero) y separadores de línea Unicode se escriben
  como `\\xNN` o `\\uNNNN`, para que se vean y no se ejecuten.
- `md_inline(texto)` y `blindar_md(dato)`: texto de una sola línea sin HTML crudo ni ligas ni autoligas de Markdown.
- `celda_csv(valor)`: una celda que empieza con `= + - @` o tabulador (o va precedida de espacios) se neutraliza con una
  comilla simple al inicio, como pide OWASP para CSV/Excel.
- `terminal(texto)` y `SalidaSegura`: nada de lo que se imprime en el CLI lleva escapes ANSI ni caracteres de control.
- `asegurar_html(doc)`: agrega una meta Content-Security-Policy estricta (sin red; los scripts propios solo por huella).

Solo biblioteca estándar; sin red.
"""
from __future__ import annotations

import base64
import hashlib
import re
import sys
import unicodedata
from typing import Any

_PELIGROSOS = ("Cc", "Cf", "Zl", "Zp", "Cs", "Co")


def es_peligroso(c: str) -> bool:
    """Control (C0/C1, DEL), formato invisible (bidi, ancho cero), separador de línea o párrafo, sustituto o uso privado."""
    return unicodedata.category(c) in _PELIGROSOS


def _escape(c: str) -> str:
    o = ord(c)
    # ASCII como \xNN; lo demás como \uNNNN (así una salida JSON sigue siendo JSON válido)
    return f"\\x{o:02x}" if o < 0x80 else (f"\\u{o:04x}" if o < 0x10000 else f"\\U{o:08x}")


def controles(texto: Any, permitidos: str = "") -> str:
    """El texto con los caracteres peligrosos escritos como `\\xNN` / `\\uNNNN` (los de `permitidos` se dejan)."""
    return "".join(c if (c in permitidos or not es_peligroso(c)) else _escape(c) for c in str(texto))


# ---------------------------------------------------------------- Markdown
def md_inline(texto: Any) -> str:
    """Una sola línea que Markdown no puede convertir en HTML crudo, liga, autoliga ni imagen."""
    t = re.sub(r"[\r\n\t\v\f\x1c-\x1e\x85   ]+", " ", str(texto))
    t = controles(t)
    return t.replace("<", "&lt;").replace(">", "&gt;").replace("[", "\\[").replace("]", "\\]")


def md_codigo(texto: Any, largo: int | None = None) -> str:
    """Contenido para ir DENTRO de un `código en línea`: sin comillas invertidas, sin tubos y en una sola línea."""
    t = controles(re.sub(r"[\r\n\t\v\f\x1c-\x1e\x85   ]+", " ", str(texto)))
    t = t.replace("`", "'").replace("|", "/")
    return t if largo is None or len(t) <= largo else t[: largo - 1] + "…"


def blindar_md(dato: Any) -> Any:
    """Copia de `dato` (dicts, listas, tuplas) con `md_inline` en cada texto: se usa antes de armar el Markdown."""
    if isinstance(dato, str):
        return md_inline(dato)
    if isinstance(dato, dict):
        return {k: blindar_md(v) for k, v in dato.items()}
    if isinstance(dato, list):
        return [blindar_md(v) for v in dato]
    if isinstance(dato, tuple):
        return tuple(blindar_md(v) for v in dato)
    return dato


# ---------------------------------------------------------------- CSV / Excel
_INICIO_FORMULA = ("=", "+", "-", "@", "\t", "\r", "\n")


def celda_csv(valor: Any) -> str:
    """Celda de CSV segura para Excel/LibreOffice/Sheets: un texto que empiece con `= + - @`, tabulador o salto (aun tras
    espacios) lleva una comilla simple delante; los caracteres de control se escriben como `\\xNN`. Los números se dejan."""
    if isinstance(valor, bool) or isinstance(valor, (int, float)):
        return str(valor)
    t = controles("" if valor is None else valor, permitidos="\n")
    resto = t.lstrip(" ")
    if resto.startswith(_INICIO_FORMULA) or (t.startswith("\\x09") or t.startswith("\\x0d")):
        t = "'" + t
    return t


# ---------------------------------------------------------------- Terminal
def terminal(texto: Any) -> str:
    """Texto para imprimir en un terminal: los escapes ANSI y demás controles salen escritos (\\x1b[31m), no ejecutados.
    El salto de línea y el tabulador se respetan."""
    return controles(texto, permitidos="\n\t")


class SalidaSegura:
    """Envuelve stdout/stderr: todo lo que se imprime pasa por `terminal`. Lo demás se delega al flujo original."""

    def __init__(self, flujo):
        self._flujo = flujo

    def write(self, s):
        return self._flujo.write(terminal(s) if isinstance(s, str) else s)

    def writelines(self, lineas):
        for l in lineas:
            self.write(l)

    def __getattr__(self, nombre):
        return getattr(self._flujo, nombre)


class salida_segura:
    """`with salida_segura():` envuelve sys.stdout y sys.stderr y los devuelve al salir."""

    def __enter__(self):
        self._viejos = (sys.stdout, sys.stderr)
        sys.stdout, sys.stderr = SalidaSegura(sys.stdout), SalidaSegura(sys.stderr)
        return self

    def __exit__(self, *a):
        sys.stdout, sys.stderr = self._viejos
        return False


# ---------------------------------------------------------------- HTML
CSP_BASE = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'")
_RX_CSP = re.compile(r"<meta http-equiv=\"Content-Security-Policy\"[^>]*>", re.I)
_RX_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.S | re.I)
_RX_TIPO = re.compile(r"\btype\s*=\s*['\"]?([\w/+.-]+)", re.I)


def _huella_script(cuerpo: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(cuerpo.encode("utf-8")).digest()).decode("ascii") + "'"


_RX_TABLA = re.compile(r"<table\b([^>]*)>(.*?)</table>", re.S | re.I)
_RX_TH = re.compile(r"<th\b(?![^>]*\bscope=)([^>]*)>", re.I)
_RX_ENC = re.compile(r"<h[1-3]\b[^>]*>(.*?)</h[1-3]>", re.S | re.I)
CSS_CAPTION = (".cap-sr{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;"
               "clip:rect(0,0,0,0);white-space:nowrap;border:0}")


def accesibilizar_tablas(doc: str) -> str:
    """Cada tabla con <caption> (el texto del encabezado h2/h3 anterior, o su aria-label, o el título de la página; oculto a la vista)
    y cada <th> con scope (col en el encabezado o en la primera fila; row en las demás). Idempotente."""
    titulo = re.search(r"<title>(.*?)</title>", doc, re.S | re.I)
    salida, pos, puso = [], 0, False
    for m in _RX_TABLA.finditer(doc):
        attrs, cuerpo = m.group(1), m.group(2)
        antes = _RX_ENC.findall(doc[:m.start()])
        if "<caption" not in cuerpo.lower():
            etq = re.search(r"aria-label=\"([^\"]*)\"", attrs)
            txt = etq.group(1) if etq else (re.sub(r"<[^>]+>", "", antes[-1]) if antes else (titulo.group(1) if titulo else "Tabla"))
            txt = " ".join(txt.split()) or "Tabla"
            cuerpo = f'<caption class="cap-sr">{txt}</caption>' + cuerpo
            puso = True
        filas = re.split(r"(?=<tr\b)", cuerpo, flags=re.I)
        nuevas = []
        for i, f in enumerate(filas):
            en_enc = i == 1 or "<thead" in f.lower()
            nuevas.append(_RX_TH.sub(lambda t: f'<th scope="{"col" if en_enc else "row"}"{t.group(1)}>', f))
        salida.append(doc[pos:m.start()] + f"<table{attrs}>" + "".join(nuevas) + "</table>")
        pos = m.end()
    doc = "".join(salida) + doc[pos:]
    if puso and CSS_CAPTION not in doc:
        doc = doc.replace("</head>", f"<style>{CSS_CAPTION}</style></head>", 1)
    return doc


def asegurar_html(doc: str) -> str:
    """Agrega (o rehace) la meta Content-Security-Policy: sin red, sin eventos en línea y con los scripts propios por huella
    SHA-256. Los bloques de datos (`type=application/json`) no se ejecutan y no necesitan huella. Idempotente."""
    doc = accesibilizar_tablas(_RX_CSP.sub("", doc))
    huellas = []
    for m in _RX_SCRIPT.finditer(doc):
        tipo = _RX_TIPO.search(m.group(1))
        if tipo and tipo.group(1).lower() in ("application/json", "application/ld+json", "text/plain"):
            continue
        huellas.append(_huella_script(m.group(2)))
    politica = CSP_BASE + "; script-src " + (" ".join(dict.fromkeys(huellas)) if huellas else "'none'")
    meta = f'<meta http-equiv="Content-Security-Policy" content="{politica}">'
    nuevo, n = re.subn(r"(<meta charset=[\"']?utf-8[\"']?\s*/?>)", lambda m: m.group(1) + meta, doc, count=1, flags=re.I)
    if n:
        return nuevo
    nuevo, n = re.subn(r"(<head[^>]*>)", lambda m: m.group(1) + meta, doc, count=1, flags=re.I)
    return nuevo if n else doc
