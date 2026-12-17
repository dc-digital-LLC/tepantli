"""PDF de los reportes (dueño y EUA) escrito desde cero, solo con la biblioteca estándar (R26.6).

- PDF 1.4, página carta (612 × 792 pt), fuentes base Helvetica y Helvetica-Bold con codificación
  WinAnsiEncoding: salen á é í ó ú ñ ü ¿ ¡ € — sin incrustar fuentes.
- Lo que no existe en WinAnsi se cambia por algo visible y seguro (`≥` → `>=`, `●` → `•`, y lo demás
  como `[U+XXXX]`); los caracteres de control se escriben como `\\xNN` (`texto_seguro.controles`).
- Todo texto (también rutas y nombres que vienen del repositorio, que son datos no confiables) se escapa
  para cadenas literales de PDF: `\\`, `(` y `)` llevan barra invertida y todo byte fuera de ASCII
  imprimible va en octal (`\\ddd`). Así una ruta con `) Tj` no puede cerrar la cadena ni meter operadores.
- Flujos comprimidos con `zlib` (FlateDecode), tabla xref con los desplazamientos reales y `%%EOF`.
- Corte de línea por el ancho real de cada letra (métricas de Helvetica y Helvetica-Bold),
  saltos de página, encabezados, tablas sencillas (el encabezado se repite en cada página) y pie con
  «Página N de M».

Se genera desde los MISMOS datos que ya arman los reportes: `resumen.resumen_dueno()` (reporte del dueño)
y `eua.construir()` (reporte EUA). No lee HTML. No incluye código del cliente: solo rutas, líneas y
nombres de algoritmos, igual que los reportes HTML. Nunca dice que algo "cumple" ni que está
"certificado": es un inventario y plan de migración, con espacio de firma para un experto.

Fuente de las tablas de anchos: pdf.js (Mozilla Foundation, Apache-2.0), src/core/metrics.js, commit
970b88607729f8f5d90f9c40856c3a5e38f85b04 (detalle y aviso del autor junto a las tablas, más abajo, y en
THIRD_PARTY_NOTICES.md).
"""
from __future__ import annotations

import re
import zlib

from ..texto_seguro import controles

# --- Métricas (ancho en milésimas de em) ------------------------------------------------------------
# Anchos de Helvetica y Helvetica-Bold tomados de pdf.js (https://github.com/mozilla/pdf.js), archivo
# src/core/metrics.js, commit 970b88607729f8f5d90f9c40856c3a5e38f85b04, consultado el 2026-12-15;
# ordenados por la tabla WinAnsiEncoding del mismo repositorio (src/core/encodings.js).
#   Copyright 2012 Mozilla Foundation
#   Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in
#   compliance with the License. You may obtain a copy of the License at
#   http://www.apache.org/licenses/LICENSE-2.0
#   Unless required by applicable law or agreed to in writing, software distributed under the License is
#   distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
#   implied. See the License for the specific language governing permissions and limitations under the License.
# Cambio nuestro: solo los números, puestos en el orden de los códigos WinAnsi 32-126, 0x80-0x9F y 0xA0-0xFF.
# Códigos 32..126 de WinAnsi (0x27 = quotesingle, 0x60 = grave).
_ASCII_REG = (
    "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 "
    "278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 "
    "611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 "
    "556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584")
_ASCII_NEG = (
    "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 "
    "333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 "
    "611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 "
    "611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584")
# Códigos 0x80..0x9F (pdf.js pone «bullet» en 0x81, 0x8D, 0x8F, 0x90 y 0x9D; nunca se escriben: cp1252 los rechaza).
_ALTO_REG = {0x80: 556, 0x81: 350, 0x82: 222, 0x83: 556, 0x84: 333, 0x85: 1000, 0x86: 556, 0x87: 556, 0x88: 333,
             0x89: 1000, 0x8A: 667, 0x8B: 333, 0x8C: 1000, 0x8D: 350, 0x8E: 611, 0x8F: 350, 0x90: 350,
             0x91: 222, 0x92: 222, 0x93: 333, 0x94: 333, 0x95: 350, 0x96: 556, 0x97: 1000, 0x98: 333,
             0x99: 1000, 0x9A: 500, 0x9B: 333, 0x9C: 944, 0x9D: 350, 0x9E: 500, 0x9F: 667}
_ALTO_NEG = {0x80: 556, 0x81: 350, 0x82: 278, 0x83: 556, 0x84: 500, 0x85: 1000, 0x86: 556, 0x87: 556, 0x88: 333,
             0x89: 1000, 0x8A: 667, 0x8B: 333, 0x8C: 1000, 0x8D: 350, 0x8E: 611, 0x8F: 350, 0x90: 350,
             0x91: 278, 0x92: 278, 0x93: 500, 0x94: 500, 0x95: 350, 0x96: 556, 0x97: 1000, 0x98: 333,
             0x99: 1000, 0x9A: 556, 0x9B: 333, 0x9C: 944, 0x9D: 350, 0x9E: 500, 0x9F: 667}
# Códigos 0xA0..0xFF (iguales a Latin-1).
_LATIN_REG = (
    "278 333 556 556 556 556 260 556 333 737 370 556 584 333 737 333 400 584 333 333 333 556 537 278 333 333 "
    "365 556 834 834 834 611 667 667 667 667 667 667 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 "
    "778 778 778 584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 500 556 556 556 556 278 278 "
    "278 278 556 556 556 556 556 556 556 584 611 556 556 556 556 500 556 500")
_LATIN_NEG = (
    "278 333 556 556 556 556 280 556 333 737 370 556 584 333 737 333 400 584 333 333 333 611 556 278 333 333 "
    "365 556 834 834 834 611 722 722 722 722 722 722 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 "
    "778 778 778 584 778 722 722 722 722 667 667 611 556 556 556 556 556 556 889 556 556 556 556 556 278 278 "
    "278 278 611 611 611 611 611 611 611 584 611 611 611 611 611 556 611 556")
# Ancho conservador para cualquier código sin ancho en la tabla (hoy ninguno): corta antes, nunca se sale.
ANCHO_POR_DEFECTO = 1000


def _tabla_anchos(ascii_: str, alto: dict, latin: str) -> list[int]:
    t = [ANCHO_POR_DEFECTO] * 256
    for i, w in enumerate(ascii_.split()):
        t[32 + i] = int(w)
    for k, w in alto.items():
        t[k] = w
    for i, w in enumerate(latin.split()):
        t[0xA0 + i] = int(w)
    return t


ANCHOS = {"F1": _tabla_anchos(_ASCII_REG, _ALTO_REG, _LATIN_REG),
          "F2": _tabla_anchos(_ASCII_NEG, _ALTO_NEG, _LATIN_NEG)}
_FUENTES = {"F1": "Helvetica", "F2": "Helvetica-Bold"}

# --- Texto: a WinAnsi y a cadena literal de PDF ------------------------------------------------------
_SUSTITUTOS = {
    "●": "•", "○": "o", "◆": "*", "◇": "*", "■": "•", "□": "o", "▲": "^", "▼": "v", "★": "*",
    "✓": "[x]", "✔": "[x]", "✗": "[ ]", "✘": "[ ]",
    "≥": ">=", "≤": "<=", "≠": "!=", "≈": "~", "→": "->", "←": "<-", "↔": "<->", "⇒": "=>",
    "−": "-", "‐": "-", "‑": "-", "‒": "-", "―": "—", "­": "-", "′": "'", "″": "\"",
    " ": " ", " ": " ", " ": " ", " ": " ", " ": " ", " ": " ",
}
_ESPACIOS = re.compile(r"[\r\n\t\v\f\x1c-\x1e\x85  ]+")


def winansi(texto) -> str:
    """El texto con solo caracteres que existen en WinAnsi (lo demás, sustituido de forma visible)."""
    t = controles(_ESPACIOS.sub(" ", "" if texto is None else str(texto)))
    out = []
    for c in t:
        if c in _SUSTITUTOS:
            out.append(_SUSTITUTOS[c])
            continue
        try:
            c.encode("cp1252")
            out.append(c)
        except UnicodeEncodeError:
            out.append(f"[U+{ord(c):04X}]")
    return "".join(out)


def _bytes(texto: str) -> bytes:
    return texto.encode("cp1252", errors="replace")


def literal(texto: str) -> str:
    """Cadena literal de PDF `( … )`, solo ASCII imprimible: `\\ ( )` escapados y lo demás en octal."""
    out = []
    for b in _bytes(winansi(texto)):
        if b in (0x28, 0x29, 0x5C):
            out.append("\\" + chr(b))
        elif 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(f"\\{b:03o}")
    return "(" + "".join(out) + ")"


def ancho(texto: str, fuente: str = "F1", tam: float = 10) -> float:
    """Ancho en puntos del texto (ya en WinAnsi) con esa fuente y tamaño."""
    t = ANCHOS[fuente]
    return sum(t[b] for b in _bytes(texto)) * tam / 1000.0


def cortar(texto, max_ancho: float, fuente: str = "F1", tam: float = 10) -> list[str]:
    """Corta el texto en renglones que caben en `max_ancho` puntos (palabras largas, como rutas, se parten)."""
    palabras = winansi(texto).split(" ")
    lineas: list[str] = []
    actual = ""
    for p in palabras:
        prueba = p if not actual else actual + " " + p
        if ancho(prueba, fuente, tam) <= max_ancho:
            actual = prueba
            continue
        if actual:
            lineas.append(actual)
            actual = ""
        while ancho(p, fuente, tam) > max_ancho and len(p) > 1:
            n = 1
            while n < len(p) and ancho(p[: n + 1], fuente, tam) <= max_ancho:
                n += 1
            lineas.append(p[:n])
            p = p[n:]
        actual = p
    if actual or not lineas:
        lineas.append(actual)
    return lineas


def _num(v: float) -> str:
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return s if s not in ("-0", "") else "0"


# --- Documento ----------------------------------------------------------------------------------------
ANCHO_PAG, ALTO_PAG = 612, 792     # carta
MARGEN = 54                        # 0.75 in
_ARRIBA = ALTO_PAG - MARGEN
_ABAJO = MARGEN + 18               # deja lugar al pie
_UTIL = ANCHO_PAG - 2 * MARGEN

COLORES = {"rojo": (0.69, 0.0, 0.13), "amarillo": (0.85, 0.6, 0.0), "verde": (0.11, 0.48, 0.23),
           "High": (0.69, 0.0, 0.13), "Medium": (0.85, 0.6, 0.0), "Low": (0.11, 0.48, 0.23)}

MAX_LINEAS_CELDA = 120             # tope de renglones por celda

_PIE = {"es": ("Página {n} de {m}", "Inventario y plan de migración · pqc-scan (generado en tu computadora)"),
        "en": ("Page {n} of {m}", "Inventory and migration plan · pqc-scan (generated on your computer)")}


class Documento:
    """Páginas carta con texto Helvetica; `bytes()` devuelve el PDF completo."""

    def __init__(self, titulo: str, idioma: str = "es", encabezado: str = ""):
        self.titulo = titulo
        self.idioma = "en" if idioma == "en" else "es"
        self.encabezado = encabezado or titulo
        self.paginas: list[list[str]] = []
        self.y = 0.0
        self.nueva_pagina()

    # -- básicos
    def nueva_pagina(self) -> None:
        self.paginas.append([])
        self.y = _ARRIBA
        if len(self.paginas) > 1:   # encabezado corrido desde la página 2
            self._texto(MARGEN, ALTO_PAG - MARGEN / 2 - 4, self.encabezado, "F1", 8, gris=0.35, max_ancho=_UTIL)
            self.y = _ARRIBA

    def _op(self, s: str) -> None:
        self.paginas[-1].append(s)

    def _texto(self, x: float, y: float, texto: str, fuente: str = "F1", tam: float = 10,
               gris: float = 0.0, color: tuple | None = None, max_ancho: float | None = None) -> None:
        t = winansi(texto)
        if max_ancho is not None and ancho(t, fuente, tam) > max_ancho:
            while t and ancho(t + "…", fuente, tam) > max_ancho:
                t = t[:-1]
            t += "…"
        relleno = f"{_num(color[0])} {_num(color[1])} {_num(color[2])} rg" if color else f"{_num(gris)} g"
        self._op(f"BT {relleno} /{fuente} {_num(tam)} Tf {_num(x)} {_num(y)} Td {literal(t)} Tj ET")

    def _linea(self, x1, y1, x2, y2, grosor: float = 0.5, gris: float = 0.55) -> None:
        self._op(f"{_num(gris)} G {_num(grosor)} w {_num(x1)} {_num(y1)} m {_num(x2)} {_num(y2)} l S")

    def _rect(self, x, y, w, h, relleno: tuple | None = None, borde: bool = True) -> None:
        if relleno:
            self._op(f"{_num(relleno[0])} {_num(relleno[1])} {_num(relleno[2])} rg "
                     f"{_num(x)} {_num(y)} {_num(w)} {_num(h)} re f")
        if borde:
            self._op(f"0.3 G 0.8 w {_num(x)} {_num(y)} {_num(w)} {_num(h)} re S")

    def necesito(self, alto: float) -> None:
        if self.y - alto < _ABAJO:
            self.nueva_pagina()

    def espacio(self, pt: float = 6) -> None:
        self.y -= pt

    # -- bloques
    def titulo_principal(self, texto: str) -> None:
        for ln in cortar(texto, _UTIL, "F2", 18):
            self.necesito(24)
            self.y -= 20
            self._texto(MARGEN, self.y, ln, "F2", 18)
        self.y -= 6

    def seccion(self, texto: str, nueva_pagina: bool = False) -> None:
        if nueva_pagina and self.y < _ARRIBA:
            self.nueva_pagina()
        lineas = cortar(texto, _UTIL, "F2", 13)
        self.necesito(18 * len(lineas) + 40)   # no deja el título solo al final de la hoja
        self.y -= 8
        for ln in lineas:
            self.y -= 15
            self._texto(MARGEN, self.y, ln, "F2", 13)
        self.y -= 4
        self._linea(MARGEN, self.y, MARGEN + _UTIL, self.y, 1, 0.2)
        self.y -= 6

    def subtitulo(self, texto: str) -> None:
        lineas = cortar(texto, _UTIL, "F2", 11)
        self.necesito(14 * len(lineas) + 28)
        self.y -= 4
        for ln in lineas:
            self.y -= 13
            self._texto(MARGEN, self.y, ln, "F2", 11)
        self.y -= 3

    def parrafo(self, texto, tam: float = 10, negrita: bool = False, sangria: float = 0, gris: float = 0.0,
                vineta: str | None = None, color: tuple | None = None) -> None:
        fuente = "F2" if negrita else "F1"
        x = MARGEN + sangria + (12 if vineta else 0)
        alto = tam * 1.3
        for i, ln in enumerate(cortar(texto, MARGEN + _UTIL - x, fuente, tam)):
            self.necesito(alto)
            self.y -= alto
            if i == 0 and vineta:
                self._texto(x - 10, self.y, vineta, "F1", tam, gris)
            self._texto(x, self.y, ln, fuente, tam, gris, color)
        self.y -= 3

    def campo(self, rotulo: str, valor, tam: float = 10, sangria: float = 0) -> None:
        """«Rótulo: valor» con el rótulo en negrita; el valor se corta a lo ancho que quede."""
        r = winansi(rotulo) + ": "
        x0 = MARGEN + sangria
        w_r = ancho(r, "F2", tam)
        if w_r > _UTIL * 0.45:
            self.parrafo(rotulo + ":", tam, True, sangria)
            self.parrafo(valor, tam, False, sangria + 12)
            return
        alto = tam * 1.3
        for i, ln in enumerate(cortar(valor, MARGEN + _UTIL - x0 - w_r, "F1", tam)):
            self.necesito(alto)
            self.y -= alto
            if i == 0:
                self._texto(x0, self.y, r, "F2", tam)
            self._texto(x0 + w_r, self.y, ln, "F1", tam)
        self.y -= 2

    def semaforo(self, nivel: str, texto: str) -> None:
        self.necesito(26)
        self.y -= 20
        self._rect(MARGEN, self.y - 2, 14, 14, COLORES.get(nivel, (0.5, 0.5, 0.5)), borde=False)
        self._texto(MARGEN + 22, self.y, texto, "F2", 14, color=COLORES.get(nivel))
        self.y -= 6

    def caja(self, texto: str, tam: float = 10) -> None:
        """Texto en negrita dentro de un recuadro (avisos)."""
        lineas = cortar(texto, _UTIL - 16, "F2", tam)
        alto = len(lineas) * tam * 1.3 + 10
        self.necesito(alto + 6)
        self.y -= 4
        arriba = self.y
        self._rect(MARGEN, arriba - alto, _UTIL, alto)
        self.y -= 5
        for ln in lineas:
            self.y -= tam * 1.3
            self._texto(MARGEN + 8, self.y + 2, ln, "F2", tam)
        self.y = arriba - alto - 6

    def firma(self, nota: str, rotulos: list[str]) -> None:
        """Espacio en blanco para la firma del experto (sin nombre)."""
        self.necesito(30 + 30 * len(rotulos))
        self.parrafo(nota, 10)
        for r in rotulos:
            self.y -= 26
            rr = winansi(r) + ":"
            self._texto(MARGEN, self.y, rr, "F2", 10)
            x = MARGEN + max(ancho(rr, "F2", 10) + 8, 90)
            self._linea(x, self.y - 2, MARGEN + _UTIL * 0.8, self.y - 2, 0.8, 0.1)
        self.y -= 10

    def tabla(self, encabezados: list[str], filas: list[list], proporciones: list[float] | None = None,
              tam: float = 8, color_col: int | None = None) -> None:
        """Tabla con bordes; corta cada celda a su ancho y repite el encabezado al cambiar de página."""
        if not filas:
            return
        n = len(encabezados)
        if proporciones is None:
            proporciones = self._proporciones(encabezados, filas, tam)
        total = sum(proporciones)
        anchos = [_UTIL * p / total for p in proporciones]
        pad, alto_ln = 3, tam * 1.25
        tope = MAX_LINEAS_CELDA

        def preparar(fila, fuente):
            celdas = [cortar("" if c is None else c, max(anchos[i] - 2 * pad, 8), fuente, tam)
                      for i, c in enumerate(list(fila)[:n] + [""] * (n - len(fila)))]
            for i, c in enumerate(celdas):
                if len(c) > tope:   # una celda enorme (dato hostil) no llena decenas de hojas
                    celdas[i] = c[: tope - 1] + [c[tope - 1].rstrip() + " …"]
            return celdas, max(len(c) for c in celdas) * alto_ln + 2 * pad

        enc = preparar(encabezados, "F2")

        def dibujar(celdas, alto, fuente, fondo, crudas=None):
            x = MARGEN
            if fondo:
                self._rect(MARGEN, self.y - alto, _UTIL, alto, (0.92, 0.92, 0.92), borde=False)
            for i, lineas in enumerate(celdas):
                self._rect(x, self.y - alto, anchos[i], alto)
                color = None
                if crudas is not None and color_col == i:
                    color = COLORES.get(str(crudas[i]))
                for k, ln in enumerate(lineas):
                    self._texto(x + pad, self.y - pad - (k + 1) * alto_ln + 2, ln,
                                "F2" if color else fuente, tam, color=color)
                x += anchos[i]
            self.y -= alto

        self.necesito(enc[1] + 2 * alto_ln + 2 * pad)
        dibujar(*enc, "F2", True)
        for fila in filas:
            celdas, alto = preparar(fila, "F1")
            if self.y - alto >= _ABAJO:
                dibujar(celdas, alto, "F1", False, list(fila))
                continue
            # La fila no cabe: se parte por renglones (con el encabezado repetido en la hoja nueva).
            total = max(len(c) for c in celdas)
            hecho = 0
            while hecho < total:
                caben = int((self.y - _ABAJO - 2 * pad) / alto_ln)
                if caben < min(3, total - hecho):
                    self.nueva_pagina()
                    dibujar(*enc, "F2", True)
                    continue
                k = min(caben, total - hecho)
                trozo = [c[hecho:hecho + k] for c in celdas]
                dibujar(trozo, k * alto_ln + 2 * pad, "F1", False, list(fila))
                hecho += k
        self.y -= 8

    @staticmethod
    def _proporciones(encabezados, filas, tam) -> list[float]:
        props = []
        for i, h in enumerate(encabezados):
            largos = [ancho(winansi(h), "F2", tam)]
            for f in filas[:200]:
                if i < len(f):
                    largos.append(ancho(winansi("" if f[i] is None else f[i]), "F1", tam))
            props.append(min(max(max(largos), 30), 260))
        return props

    # -- salida
    def bytes(self, info_titulo: str | None = None) -> bytes:
        total = len(self.paginas)
        pag_fmt, pie = _PIE[self.idioma]
        paginas = []
        for i, ops in enumerate(self.paginas, 1):   # el pie va al final, ya con el total de páginas
            ops = list(ops)
            self._pie(ops, MARGEN / 2 + 2, pie, pag_fmt.format(n=i, m=total))
            paginas.append(ops)
        return _armar(paginas, info_titulo or self.titulo, self.idioma)

    @staticmethod
    def _pie(ops: list[str], y: float, izq: str, der: str) -> None:
        d = winansi(der)
        xd = MARGEN + _UTIL - ancho(d, "F1", 8)
        ops.append(f"0.6 G 0.5 w {_num(MARGEN)} {_num(y + 10)} m {_num(MARGEN + _UTIL)} {_num(y + 10)} l S")
        ops.append(f"BT 0.35 g /F1 8 Tf {_num(MARGEN)} {_num(y)} Td {literal(izq)} Tj ET")
        ops.append(f"BT 0.35 g /F1 8 Tf {_num(xd)} {_num(y)} Td {literal(d)} Tj ET")


def _texto_info(t: str) -> str:
    """Cadena de texto del diccionario Info en UTF-16BE con BOM, en hexadecimal (no necesita escapes)."""
    limpio = controles(_ESPACIOS.sub(" ", t))
    return "<FEFF" + limpio.encode("utf-16-be").hex().upper() + ">"


def _armar(paginas: list[list[str]], titulo: str, idioma: str) -> bytes:
    """Objetos: 1 catálogo, 2 páginas, 3-4 fuentes, 5 Info, luego (página, contenido) por hoja."""
    objetos: dict[int, bytes] = {}
    n_pag = len(paginas)
    kids = [6 + 2 * i for i in range(n_pag)]
    objetos[1] = f"<< /Type /Catalog /Pages 2 0 R /Lang ({'en-US' if idioma == 'en' else 'es-MX'}) >>".encode()
    objetos[2] = ("<< /Type /Pages /Count %d /Kids [%s] /MediaBox [0 0 %d %d] >>"
                  % (n_pag, " ".join(f"{k} 0 R" for k in kids), ANCHO_PAG, ALTO_PAG)).encode()
    for num, (clave, nombre) in zip((3, 4), _FUENTES.items()):
        objetos[num] = (f"<< /Type /Font /Subtype /Type1 /BaseFont /{nombre} "
                        f"/Encoding /WinAnsiEncoding >>").encode()
    objetos[5] = (f"<< /Title {_texto_info(titulo)} /Producer (pqc-scan) /Creator (pqc-scan) >>").encode()
    for i, ops in enumerate(paginas):
        pag, cont = 6 + 2 * i, 7 + 2 * i
        objetos[pag] = (f"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R /F2 4 0 R >> "
                        f"/ProcSet [/PDF /Text] >> /Contents {cont} 0 R >>").encode()
        datos = zlib.compress(("\n".join(ops) + "\n").encode("ascii"), 9)
        objetos[cont] = (f"<< /Length {len(datos)} /Filter /FlateDecode >>\nstream\n".encode()
                         + datos + b"\nendstream")
    salida = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for num in sorted(objetos):
        offsets[num] = len(salida)
        salida += f"{num} 0 obj\n".encode() + objetos[num] + b"\nendobj\n"
    inicio_xref = len(salida)
    total = max(objetos) + 1
    salida += f"xref\n0 {total}\n".encode() + b"0000000000 65535 f \n"
    for num in range(1, total):
        salida += f"{offsets[num]:010d} 00000 n \n".encode()
    salida += (f"trailer\n<< /Size {total} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{inicio_xref}\n%%EOF\n").encode()
    return bytes(salida)


# --- Reporte del dueño (mismos datos que pagina.a_html / a_markdown) -----------------------------------
_DUENO = {
    "es": {"sub": "Inventario y plan de migración a criptografía postcuántica",
           "firma_titulo": "Revisión de un experto en seguridad",
           "firma_nota": "Déjelo en blanco hasta que un experto en seguridad revise este inventario y plan.",
           "firma": ["Revisó", "Fecha", "Firma"],
           "fuentes": "Qué se revisó"},
    "en": {"sub": "Post-quantum cryptography inventory and migration plan",
           "firma_titulo": "Review by a security expert",
           "firma_nota": "Leave blank until a security expert reviews this inventory and plan.",
           "firma": ["Reviewed by", "Date", "Signature"],
           "fuentes": "What was scanned"},
}


def dueno(r: dict, titulo: str | None = None, provs: list | None = None, marca: str | None = None) -> bytes:
    """PDF del resumen para el dueño desde el dict de `resumen.resumen_dueno()`."""
    from . import pagina as _p
    from . import proveedores as _prov
    from .resumen import AVISO
    from . import resumen as _resumen

    idioma = "en" if r.get("idioma") == "en" else "es"
    Lb, E, T = _p._L(r), _p._etiq(r), _DUENO[idioma]
    titulo = titulo or Lb["titulo"]
    fecha = (r.get("fecha") or "")[:10]
    doc = Documento(titulo, idioma, f"{titulo} · {T['sub']}" + (f" · {fecha}" if fecha else ""))
    if marca:
        doc.parrafo(marca, 13, negrita=True, color=(0.12, 0.23, 0.37))
    doc.titulo_principal(titulo)
    doc.parrafo(T["sub"], 11, gris=0.25)
    s = r["semaforo"]
    doc.semaforo(s, f"{Lb['semaforo']}: {E[s]}")
    doc.parrafo(r["frase"], 11)
    if _p._letra_lineas(r):
        doc.seccion(_p._letra_titulo(r))
        for x in _p._letra_lineas(r):
            doc.parrafo(x, vineta="•")

    def bloque(p: dict, n: int | None, proveedor: bool) -> None:
        cab = (f"{n}. " if n else "") + p["titulo"] + ("" if proveedor else f" ({E[p['nivel']]})")
        doc.subtitulo(cab)
        doc.campo(Lb["que_pasa"], p["que_pasa"])
        if proveedor:
            doc.campo(Lb["de_quien"], p["motivo"])
        else:
            doc.campo(Lb["importa"], p["por_que_importa"])
        doc.campo(Lb["hacer"], p["que_hacer"])
        if not proveedor:
            doc.campo(Lb["quien"], p["quien"])
        doc.campo(Lb["dificil"], p["dificultad"])
        gf = None if proveedor else _p._resumen.gravedad_fila(p, r)
        if gf:
            doc.campo(*gf)
        if p.get("cuando"):
            doc.campo(Lb["cuando"], p["cuando"])
        if _p._donde_txt(p, r):
            doc.campo(Lb["donde"], _p._donde_txt(p, r))
        doc.espacio(4)

    if r["problemas"]:
        doc.seccion(Lb["top3"] if len(r["problemas"]) >= 3 else Lb["principales"])
        for i, p in enumerate(r["problemas"], 1):
            bloque(p, i, False)
    if r["proveedor"]:
        doc.seccion(Lb["proveedor"])
        doc.parrafo(Lb["proveedor_txt"])
        for p in r["proveedor"]:
            bloque(p, None, True)
    if r["otros"]:
        doc.seccion(Lb["otros"])
        for p in r["otros"]:
            doc.parrafo(f"{p['titulo']} ({E[p['nivel']]}): {p['que_hacer']} {Lb['who']}: {p['quien']}.", vineta="•")
    for tit, lineas in ((_p._resumen.quien_arregla_titulo(r), _p._resumen.quien_arregla_lineas(r)),
                        (_p._est_titulo(r), _p._est_lineas(r)), (_p._cert_titulo(r), _p._cert_lineas(r)), (_p._cambios_titulo(r), _p._cambios_lineas(r)), (_p._desde_titulo(r), _p._desde_lineas(r)),
                        (_p._tareas_titulo(r), _p._tareas_lineas(r))):
        if lineas:
            doc.seccion(tit)
            for x in lineas:
                doc.parrafo(x, vineta="•")
    if r.get("mexico"):
        doc.seccion(_p._MEXICO_TITULO)
        doc.parrafo(r["mexico"])
    if provs:
        if idioma == "en":
            from . import resumen_en as _en
            R = _en.ROTULOS
            doc.seccion(R["prov_titulo"])
            doc.parrafo(R["prov_nota"])
            filas = []
            for p in provs:
                tipo, est, why, fuente = _p._prov_en(p)
                filas.append([p["nombre"], tipo, est, why, fuente])
            doc.tabla(list(R["prov_cols"]), filas, [1.2, 1, 1.3, 2.2, 2])
        else:
            doc.seccion("Tus proveedores")
            doc.parrafo("Estado según fuentes públicas. «No sabemos» significa que no encontramos una fuente que lo diga.")
            doc.tabla(["Proveedor", "Tipo", "Semáforo", "Por qué importa", "Fuente pública"],
                      [[p["nombre"], _prov._TIPOS.get(p["tipo"], p["tipo"]),
                        f"{p['semaforo'].upper()} — {p['etiqueta']}", _prov.por_que_importa(p), _prov.fuente_txt(p)]
                       for p in provs], [1.2, 1, 1.3, 2.2, 2])
    t = r["totales"]
    doc.espacio(6)
    pie = _resumen.revisado(t, r.get("idioma", "es"))
    if fecha:
        pie += " " + Lb["fecha"].format(f=fecha)
    doc.parrafo(pie, 9, gris=0.25)
    if r.get("fuentes"):
        doc.parrafo(f"{T['fuentes']}: " + "; ".join(r["fuentes"]), 9, gris=0.25)
    doc.caja(r.get("aviso") or AVISO)
    doc.seccion(T["firma_titulo"])
    doc.firma(T["firma_nota"], T["firma"])
    return doc.bytes(titulo)


# --- Reporte EUA (mismos datos que eua_html.a_html: el dict público de eua.construir) ---------------------
def eua(d: dict) -> bytes:
    """PDF en inglés del inventario y plan de migración desde los datos de `eua.construir()` (ya sin claves `_`)."""
    from . import eua_html as _h
    from .cambios import lineas_eua

    es, p = d["executive_summary"], d["executive_summary"]["progress"]
    doc = Documento(d["title"], "en", f"{d['title']} · {d['organization']} · {d['report_date']}")
    doc.titulo_principal(d["title"])
    doc.parrafo(f"Organization: {d['organization']} · Report date: {d['report_date']} · Scan date: "
                f"{d['scan_date'][:10]} · Generated by: pqc-scan {d['generator']['version']} (open source, runs locally)",
                9, gris=0.25)
    if d.get("scope_note"):
        doc.campo("Scope", d["scope_note"], 9)
    doc.caja(d["disclaimer"])

    f = es["findings"]
    doc.seccion("1. Executive summary")
    doc.parrafo(f"Overall migration priority: {es['overall_priority']}. This inventory found {f['total']} cryptographic "
                f"findings across {es['assets']} distinct assets; {es['high_risk_items']} risk items are rated High "
                f"and {es['vendor_dependent_findings']} findings depend on an external vendor.")
    doc.tabla(["Red findings", "Yellow findings", "Green findings", "Resolved vs. baseline"],
              [[f["red"], f["yellow"], f["green"], f"{p['percent_resolved']}%"]], [1, 1, 1, 1], tam=9)
    if es["top_risks"]:
        doc.subtitulo("Top risks")
        doc.tabla(["Rule", "Asset", "Risk", "Score", "Stage", "Findings"],
                  [[t["rule"], t["asset"], t["risk"], t["score"], t["stage"], t["findings"]] for t in es["top_risks"]],
                  [1.3, 2.6, 0.8, 0.7, 0.7, 0.8], color_col=2)
    if es["next_milestone"]:
        m = es["next_milestone"]
        doc.campo("Next milestone", f"{m['stage']} – {m['name']}, target {m['target_date']}.")
    doc.parrafo(f"Progress baseline: {p['baseline']}" + (f" ({p['baseline_date'][:10]})" if p.get("baseline_date") else "")
                + f"; open findings at baseline: {p['baseline_open']}; open now: {p['open_now']}; resolved: "
                  f"{p['resolved']}. {p.get('note', '')}", 9, gris=0.2)
    ch = d.get("changes_since_last_scan")
    if ch:
        doc.subtitulo("What changed since the last scan")
        for x in lineas_eua(ch):
            doc.parrafo(x)
        if ch["by_family"]:
            doc.tabla(["Algorithm family", "Came back", "Fixed", "New"],
                      [[x["family"], x["came_back"], x["fixed"], x["new"]] for x in ch["by_family"]], [3, 1, 1, 1])
        doc.parrafo(ch["context"], 9, gris=0.25)

    doc.seccion("2. Cryptographic inventory", nueva_pagina=True)
    cb = d.get("cbom_summary") or {}
    if cb:
        doc.parrafo(f"Machine-readable inventory attached: {cb['file']} ({cb['format']}, {cb['components']} components, "
                    f"SHA-256 {cb['sha256']}). Audit data with every value in this report: report-data.json.")
    cbt = d.get("cbom_by_type") or {}
    if cbt.get("rows"):
        doc.subtitulo("Inventory summary by asset type")
        doc.tabla(["Asset type", "Count", "Post-quantum", "Not post-quantum"],
                  [[x["type"], x["count"], x["post_quantum"], x["not_post_quantum"]] for x in cbt["rows"]]
                  + [["Total", cbt["total"], cbt["post_quantum_total"], cbt["total"] - cbt["post_quantum_total"]]],
                  [3, 1, 1, 1])
        doc.parrafo(cbt["note"], 9, gris=0.25)
    inv = d["inventory"][:_h.MAX_FILAS]

    def lugares(lista: list[str], maximo: int = 6) -> str:
        t = "; ".join(lista[:maximo])
        return t + (f" (+{len(lista) - maximo} more, see appendix)" if len(lista) > maximo else "")

    doc.tabla(["Asset", "Type", "Rule", "Status", "Count", "Locations"],
              [[a["asset"], _h._CAT.get(a["category"], a["category"]), a["rule"], _h._NIVEL.get(a["level"], a["level"]),
                a["count"], lugares(a["locations"])] for a in inv], [1.8, 0.9, 1.1, 1.3, 0.6, 2.6])
    if len(d["inventory"]) > len(inv):
        doc.parrafo(_tope(len(d["inventory"]), len(inv), "inventory assets"), 9, gris=0.25)
    sv = d.get("servers_seen_without_connecting")
    if sv:
        doc.subtitulo(sv["title"])
        for x in sv["notes"]:
            doc.parrafo(x, vineta="•")
    doc.parrafo("Only file paths, line numbers and algorithm names are recorded. No source code, keys or secrets are "
                "copied into this report.", 9, gris=0.25)

    rm = d["risk_method"]
    doc.seccion("3. Risk assessment", nueva_pagina=True)
    doc.parrafo(f"{rm['formula']}.")
    doc.parrafo(f"{rm['mosca']} Planning assumption: Z = {rm['quantum_threat_year']} − {d['report_date'][:4]} = "
                f"{rm['z_years']} years. Migration years (Y) by difficulty: "
                + ", ".join(f"{k} {v}" for k, v in rm["migration_years"].items())
                + f". Thresholds: High ≥ {rm['thresholds']['high']}, Medium ≥ {rm['thresholds']['medium']}. {rm['note']}")
    doc.tabla(["Rule / asset", "Sensitivity", "Years protected (X)", "Criticality", "Difficulty (Y)", "Mosca X+Y vs Z",
               "Score", "Risk", "Stage", "Findings"],
              [[f"{g['rule']}: {g['asset']}", g["sensitivity"], g["secrecy_years"], g["criticality"],
                f"{g['difficulty']} ({g['migration_years']})",
                f"{g['secrecy_years'] + g['migration_years']} vs {rm['z_years']} (factor {g['mosca_factor']})",
                g["score"], g["risk"], g["stage"], g["findings"]] for g in d["risk_matrix"][:_h.MAX_FILAS]],
              [2.6, 0.9, 0.9, 0.9, 1, 1.4, 0.7, 0.8, 0.6, 0.8], tam=7, color_col=7)
    if len(d["risk_matrix"]) > _h.MAX_FILAS:
        doc.parrafo(_tope(len(d["risk_matrix"]), _h.MAX_FILAS, "risk items"), 9, gris=0.25)

    mp = d["migration_plan"]
    doc.seccion("4. Migration plan", nueva_pagina=True)
    doc.parrafo("Target dates and owner roles are editable in plan.json (see plan-effective.json for every value "
                "used). Roles only; no personal names.")
    doc.tabla(["Stage", "Scope", "Target date", "Owner (role)", "Depends on", "Open findings", "Status"],
              [[e["id"], f"{e['name']}. {e.get('description', '')}".strip(), e["target_date"], e["owner_role"],
                ", ".join(e.get("depends_on", [])) or "-", e["open_findings"], e["status"]] for e in mp["stages"]],
              [0.6, 3, 1, 1.2, 0.8, 0.8, 1.4])
    doc.subtitulo("Planned changes by item")
    doc.tabla(["Stage", "Rule / asset", "Target algorithm or action", "Locations"],
              [[g["stage"], f"{g['rule']}: {g['asset']}", g["target"], lugares(g["locations"], 4)]
               for g in sorted(d["risk_matrix"][:_h.MAX_FILAS], key=lambda g: g["stage"])], [0.6, 2.2, 2.6, 2.6])
    deps = [(e["id"], v) for e in mp["stages"] for v in e["vendor_dependencies"]]
    if deps:
        doc.subtitulo("Vendor dependencies")
        doc.tabla(["Stage", "Dependency"], [[a, b] for a, b in deps], [1, 7])
    if mp["vendors"]:
        doc.subtitulo("Vendors detected")
        doc.tabla(["Vendor", "Type", "PQ status (public information)", "Linked to legacy crypto", "Public sources"],
                  [[v["name"], v["type"], v["status"], "yes" if v["linked_to_legacy_crypto"] else "no",
                    "; ".join(str(s) for s in v["sources"]) or "-"] for v in mp["vendors"]], [1.3, 1, 1.8, 1, 2.6])
    doc.parrafo(f"Progress: {p['percent_resolved']}% of findings open at the baseline are resolved "
                f"({p['resolved']} of {p['baseline_open']}).", negrita=True)

    rq = d["requirements"]
    doc.seccion("5. Mapping to public U.S. requirements", nueva_pagina=True)
    doc.parrafo(f"Source of this list: {rq['source']}. Items marked “to be verified” must be checked against the "
                "official publication before this report is relied upon. This section maps report evidence to each "
                "reference; it does not state that any requirement is met.")
    doc.tabla(["Reference", "What it covers", "Published dates", "Evidence in this report", "Verification",
               "Official source"],
              [[f"{x['id']}: {x['title']}", x["requirement"], x["dates"] or "-", x["evidence_in_report"],
                x["verification"], x["source"] or "-"] for x in rq["items"]], [1.5, 2.2, 0.8, 1.7, 0.8, 2.4], tam=7)
    tl = d.get("timeline") or {}
    if tl.get("events"):
        doc.subtitulo("Timeline of public dates")
        doc.parrafo("“published” means a date in an official source; “to be verified” means to be verified, or a "
                    "calculated or approximate date. Plan stages are your editable target dates. This is a planning "
                    "aid, not a statement that any requirement is met.", 9, gris=0.25)
        filas = [[e["label"], e["date"] + (" (year only)" if e["year_only"] else ""), e["text"],
                  "published" if e["confirmed"] else "to be verified or calculated"] for e in tl["events"]]
        filas += [[f"Your plan: {x['id']}", x["date"], x["name"], "plan stage (editable target date)"]
                  for x in tl["stages"]]
        doc.tabla(["Reference", "Date", "What happens", "Status"], filas, [1.6, 1, 4, 1.6])

    doc.seccion("6. Expert review and signature")
    doc.firma("Reviewed by a qualified security expert. Leave blank until the review is complete.",
              ["Reviewed by", "Title", "Date", "Signature"])

    todos = d["findings"]
    if len(todos) > _h.MAX_FILAS:
        doc.seccion("Appendix A. Findings", nueva_pagina=True)
        doc.subtitulo("Findings by family")
        doc.tabla(["Family", "Red", "Yellow", "Green", "Total"], _h._por_familia(todos), [3, 1, 1, 1, 1])
        orden = sorted(range(len(todos)), key=lambda i: (_h._ORDEN_NIVEL.get(todos[i].get("nivel"), 3),
                                                         _h._ORDEN_RIESGO.get(todos[i]["risk"]["risk"], 3),
                                                         -todos[i]["risk"]["score"], i))[:_h.MAX_FILAS]
        doc.subtitulo(f"The {_h.MAX_FILAS} most severe findings")
        doc.parrafo(_tope(len(todos), _h.MAX_FILAS, "findings") + " The # column is the row number of the finding "
                    "in report-data.json.", 9, gris=0.25)
        mostrar = [(i + 1, todos[i]) for i in orden]
    else:
        doc.seccion("Appendix A. All findings", nueva_pagina=True)
        mostrar = list(enumerate(todos, 1))
    doc.tabla(["#", "Location", "Rule", "Algorithm", "Category", "Status", "Risk", "Stage", "Vendor dependency"],
              [[i, (h.get("archivo") or h.get("objetivo") or "") + (f":{h['linea']}" if h.get("linea") else ""),
                h.get("regla", ""), h.get("algoritmo", ""), _h._CAT.get(h.get("categoria"), h.get("categoria")),
                h.get("nivel", ""), h["risk"]["risk"], h["risk"]["stage"], h["risk"].get("vendor_dependency", "")]
               for i, h in mostrar], [0.5, 3, 1.4, 1.1, 0.9, 0.8, 0.8, 0.6, 1.4], tam=7, color_col=6)
    if d.get("inputs"):
        doc.subtitulo("Input files")
        doc.tabla(["File", "SHA-256"], [[x["file"], x["sha256"]] for x in d["inputs"]], [1, 2.4])
    if d.get("sources"):
        doc.parrafo("Scanned sources: " + "; ".join(d["sources"]), 9, gris=0.25)
    doc.caja(d["disclaimer"])
    doc.parrafo("Generated locally by pqc-scan. Nothing in this report was sent to any server.", 9, gris=0.25)
    return doc.bytes(f"{d['title']} - {d['organization']}")


def _tope(total: int, mostradas: int, que: str) -> str:
    return (f"Showing the {mostradas} most severe of {total} {que}. The complete detail is in report-data.json and "
            "in the CBOM cbom.cdx.json.")
