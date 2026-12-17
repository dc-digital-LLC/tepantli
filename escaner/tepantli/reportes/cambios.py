"""«Qué cambió desde el último escaneo» para el reporte técnico (ES/EN) y el de EUA (R25.8).

No calcula nada nuevo: usa `historial.regreso.cambios()` (la misma función del resumen del dueño y del avance),
así que los números (nuevos, arreglados, regresaron) coinciden. Aquí solo se filtra el historial igual que el
resumen y se le ponen palabras al reporte. Nunca código: solo regla, familia, archivo, línea y nivel.
Sin historial o con menos de 2 escaneos del mismo objetivo no hay sección y el reporte sale igual que antes.
"""
from __future__ import annotations

from . import textos as _tx

MAX_TECNICO = 20          # renglones con regla, archivo y línea en el reporte técnico

_T = {
    "es": {"mostrando": "Mostrando {x} de {n} cambios (primero los rojos); el resto está en el historial.",
           "nota": "Solo cuenta rojo y amarillo; el seguimiento de proveedores no entra."},
    "en": {"mostrando": "Showing {x} of {n} changes (red first); the rest is in the history.",
           "nota": "Only red and yellow are counted; vendor follow-up is not included."},
}


def calcular(resultados: list[dict], historial: list[dict] | None) -> dict | None:
    """Igual que `pqc-scan resumen`: solo los escaneos de los objetivos de estos resultados."""
    from ..historial import regreso
    objetivos = {r.get("objetivo") for r in resultados if r.get("objetivo")}
    hist = [e for e in (historial or []) if not objetivos or e.get("objetivo") in objetivos]
    return regreso.cambios(hist)


def _cuerpo(c: dict, idioma: str) -> list[str]:
    L = _tx.CAMBIOS[idioma]
    n = c["conteo"]
    cuerpo = [L[clave].format(rojo=n[tipo]["rojo"], amarillo=n[tipo]["amarillo"])
              for clave, tipo in (("regresaron", "regreso"), ("arreglados", "arreglado"), ("nuevos", "nuevo"))
              if n[tipo]["rojo"] or n[tipo]["amarillo"]]
    return cuerpo or [L["sin_cambios"]]


def lineas_tecnico(c: dict | None, idioma: str = "es", maximo: int = MAX_TECNICO) -> list[str]:
    """Renglones del reporte técnico: conteos, lista (regla, archivo, línea) con tope y aviso «X de N»."""
    if not c:
        return []
    idioma = "en" if idioma == "en" else "es"
    L = _tx.CAMBIOS[idioma]
    out = [L["entre"].format(antes=c["antes"][:10], ahora=c["ahora"][:10])] + _cuerpo(c, idioma)
    det = c["detalle"]
    for d in det[:maximo]:
        donde = d["archivo"] + (f":{d['linea']}" if d.get("linea") not in (None, "") else f" ({L['sin_linea']})")
        out.append(L["detalle"].format(etiqueta=L["etiqueta"][d["tipo"]], nivel=L["nivel"][d["nivel"]],
                                       familia=_tx.nombre_familia(d["familia"], idioma), regla=d["regla"],
                                       donde=donde))
    if len(det) > maximo:
        out.append(_T[idioma]["mostrando"].format(x=maximo, n=len(det)))
    out.append(_T[idioma]["nota"])
    return out


def datos_eua(c: dict | None) -> dict | None:
    """Para report-data.json y el HTML en inglés: solo conteos por familia y contexto (sin archivos ni líneas)."""
    if not c:
        return None
    fam: dict[str, dict] = {}
    for d in c["detalle"]:
        f = fam.setdefault(d["familia"], {"came_back": 0, "fixed": 0, "new": 0})
        f[{"regreso": "came_back", "arreglado": "fixed", "nuevo": "new"}[d["tipo"]]] += 1
    n = c["conteo"]
    return {
        "previous_scan": c["antes"][:10], "latest_scan": c["ahora"][:10],
        "came_back": dict(red=n["regreso"]["rojo"], yellow=n["regreso"]["amarillo"]),
        "fixed": dict(red=n["arreglado"]["rojo"], yellow=n["arreglado"]["amarillo"]),
        "new": dict(red=n["nuevo"]["rojo"], yellow=n["nuevo"]["amarillo"]),
        "by_family": [{"family": _tx.nombre_familia(k, "en"), **v}
                      for k, v in sorted(fam.items(), key=lambda x: (-sum(x[1].values()), x[0]))],
        "context": _T["en"]["nota"],
    }


def lineas_eua(d: dict) -> list[str]:
    """Frases (inglés) del bloque del HTML; mismas que el resumen en inglés para los totales."""
    L = _tx.CAMBIOS["en"]
    c = {"antes": d["previous_scan"], "ahora": d["latest_scan"],
         "conteo": {t: {"rojo": d[k]["red"], "amarillo": d[k]["yellow"]}
                    for t, k in (("regreso", "came_back"), ("arreglado", "fixed"), ("nuevo", "new"))}}
    return [L["entre"].format(antes=c["antes"], ahora=c["ahora"])] + _cuerpo(c, "en")
