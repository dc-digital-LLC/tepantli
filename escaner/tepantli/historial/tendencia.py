"""Gráfica de tendencia (SVG en línea, sin librerías ni recursos externos).

Muestra, en cada escaneo, cuántos hallazgos de producción hay en rojo, amarillo y verde y, si hay seguimiento,
cuántos proveedores ya contestaron. Cada serie se distingue por forma y por trazo, no solo por color, y la
gráfica trae título, descripción y una tabla equivalente oculta para lector de pantalla.
"""
from __future__ import annotations

import html

from . import normalizar
from .textos import para

MAX_PUNTOS = 24
NIVELES = ("rojo", "amarillo", "verde")


def _estado_en(escaneos: list[dict], t: str) -> dict[str, int]:
    """Hallazgos de producción por nivel con el último escaneo de cada (tipo, objetivo) hasta `t`."""
    ultimo: dict[tuple, dict] = {}
    for e in escaneos:
        if e["fecha"] <= t and e.get("tipo") != "proveedores":
            ultimo[(e["tipo"], e["objetivo"])] = e
    cuenta = dict.fromkeys(NIVELES, 0)
    for e in ultimo.values():
        for h in e["hallazgos"]:
            if h.get("contexto", "produccion") == "produccion" and h.get("nivel") in cuenta:
                cuenta[h["nivel"]] += 1
    return cuenta


def _contestaron(seguimiento: dict | None, t: str) -> int | None:
    if seguimiento is None:
        return None
    reg = (seguimiento or {}).get("proveedores", {})
    n = 0
    for r in reg.values():
        if r.get("estado_correo") == "contesto" and str(r.get("fecha_respuesta") or "0000")[:10] <= t[:10]:
            n += 1
    return n


def puntos(grupos: list[tuple[list[dict], dict | None]]) -> list[dict]:
    """Un punto por fecha de escaneo; `grupos` = [(escaneos, seguimiento)] (uno por proyecto; se suman)."""
    norm = [([normalizar(e) for e in esc], seg) for esc, seg in grupos]
    fechas = sorted({e["fecha"] for esc, _ in norm for e in esc if e.get("tipo") != "proveedores"})[-MAX_PUNTOS:]
    salida = []
    for t in fechas:
        total = dict.fromkeys(NIVELES, 0)
        for esc, _ in norm:
            for k, v in _estado_en(esc, t).items():
                total[k] += v
        cont = [c for c in (_contestaron(seg, t) for _, seg in norm) if c is not None]
        salida.append({"fecha": t[:10], **total, "contestaron": sum(cont) if cont else None})
    return salida


def _marca(forma: str, x: float, y: float, clase: str) -> str:
    if forma == "triangulo":
        return f"<polygon class='{clase}' points='{x:.1f},{y-6:.1f} {x+6:.1f},{y+5:.1f} {x-6:.1f},{y+5:.1f}'/>"
    if forma == "rombo":
        return f"<polygon class='{clase}' points='{x:.1f},{y-6:.1f} {x+6:.1f},{y:.1f} {x:.1f},{y+6:.1f} {x-6:.1f},{y:.1f}'/>"
    if forma == "cuadro":
        return f"<rect class='{clase}' x='{x-5:.1f}' y='{y-5:.1f}' width='10' height='10'/>"
    return f"<circle class='{clase}' cx='{x:.1f}' cy='{y:.1f}' r='5'/>"


SERIES = [("rojo", "triangulo", "t-rojo"), ("amarillo", "rombo", "t-amarillo"), ("verde", "circulo", "t-verde"),
          ("contestaron", "cuadro", "t-prov")]


def grafica(pts: list[dict], idioma: str = "es", ident: str = "tend") -> str:
    L = para(idioma)
    e = html.escape
    if not pts:
        return f"<p class='vacio'>{e(L['tend_vacio'])}</p>"
    con_prov = any(p["contestaron"] is not None for p in pts)
    series = [s for s in SERIES if s[0] != "contestaron" or con_prov]
    w, h, mx, my_ar, my_ab = 640, 300, 44, 20, 70
    maximo = max(1, max((p[s[0]] or 0) for p in pts for s in series))
    n = len(pts)
    xs = [mx + (i * (w - 2 * mx) / (n - 1) if n > 1 else (w - 2 * mx) / 2) for i in range(n)]
    y = lambda v: h - my_ab - (v / maximo) * (h - my_ab - my_ar)   # noqa: E731
    nombres = L["tend_series"]
    desc = L["tend_desc"].format(n=n, desde=pts[0]["fecha"], hasta=pts[-1]["fecha"], ro=pts[-1]["rojo"],
                                 am=pts[-1]["amarillo"], ve=pts[-1]["verde"])
    tid, did = f"{ident}-t", f"{ident}-d"
    o = [f"<svg viewBox='0 0 {w} {h}' role='img' aria-labelledby='{tid} {did}' class='tendencia'>",
         f"<title id='{tid}'>{e(L['tend_titulo'])}</title><desc id='{did}'>{e(desc)}</desc>",
         f"<line class='eje' x1='{mx}' y1='{h-my_ab}' x2='{w-mx}' y2='{h-my_ab}'/>",
         f"<line class='eje' x1='{mx}' y1='{my_ar}' x2='{mx}' y2='{h-my_ab}'/>",
         f"<text x='{mx-6}' y='{h-my_ab+4}' text-anchor='end'>0</text><text x='{mx-6}' y='{my_ar+4}' text-anchor='end'>{maximo}</text>"]
    paso = max(1, (n + 5) // 6)
    for i, (x, p) in enumerate(zip(xs, pts)):
        if i % paso == 0 or i == n - 1:
            o.append(f"<text x='{x:.1f}' y='{h-my_ab+16}' text-anchor='middle'>{e(p['fecha'])}</text>")
    for clave, forma, clase in series:
        vals = [(x, y(p[clave] or 0)) for x, p in zip(xs, pts)]
        if n > 1:
            o.append(f"<polyline class='tl {clase}' points='{' '.join(f'{a:.1f},{b:.1f}' for a, b in vals)}'/>")
        for (a, b), p in zip(vals, pts):
            o.append(f"<g>{_marca(forma, a, b, 'tm ' + clase)}<title>{e(p['fecha'])}: {e(nombres[clave])} {p[clave] or 0}</title></g>")
    ly = h - 30
    for i, (clave, forma, clase) in enumerate(series):
        lx = mx + i * 150
        o.append(f"<line class='tl {clase}' x1='{lx}' y1='{ly}' x2='{lx+22}' y2='{ly}'/>{_marca(forma, lx+11, ly, 'tm ' + clase)}"
                 f"<text x='{lx+28}' y='{ly+4}'>{e(nombres[clave])}</text>")
    o.append("</svg>")
    cols = [L["tend_col_fecha"]] + [nombres[s[0]] for s in series]
    filas = "".join("<tr><th scope='row'>" + e(p["fecha"]) + "</th>"
                    + "".join(f"<td>{p[s[0]] if p[s[0]] is not None else '—'}</td>" for s in series) + "</tr>" for p in pts)
    tabla = (f"<table class='sr-only'><caption>{e(L['tend_titulo'])}</caption><thead><tr>"
             + "".join(f"<th scope='col'>{e(c)}</th>" for c in cols) + f"</tr></thead><tbody>{filas}</tbody></table>")
    return f"<figure class='tend'>{''.join(o)}{tabla}</figure>"


CSS = """
.sr-only{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.tend{margin:0} .tendencia .tl{fill:none;stroke-width:2.2}
.tl.t-rojo{stroke:var(--rojo)} .tl.t-amarillo{stroke:var(--amarillo);stroke-dasharray:7 4} .tl.t-verde{stroke:var(--verde);stroke-dasharray:2 4}
.tl.t-prov{stroke:var(--azul);stroke-dasharray:12 3 2 3}
.tm.t-rojo{fill:var(--rojo)} .tm.t-amarillo{fill:var(--amarillo)} .tm.t-verde{fill:var(--verde)} .tm.t-prov{fill:var(--azul)}
"""
