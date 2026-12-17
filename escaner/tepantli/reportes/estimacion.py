"""Tiempo estimado para quedar protegidos y metas por color (O-057, punto #19).

Sale del ritmo real de arreglos del historial local: cuántos pendientes se cerraron entre el primer y el último
escaneo del mismo objetivo. Lo aceptado como excepción no cuenta. SIEMPRE se presenta como estimación: no es una
fecha prometida ni una garantía. Metas por defecto (editables por quien llama): rojo 30 días, amarillo 90 días;
son una guía de Tepantli, no una norma. Función pura, sin red. Solo biblioteca estándar.
"""
from __future__ import annotations

import datetime as _dt
import math

from .plan import coincide as _coincide

METAS_DIAS = {"rojo": 30, "amarillo": 90}
MIN_DIAS = 7          # con menos días entre escaneos el ritmo no dice nada
MIN_ESCANEOS = 2

TEXTOS = {
    "es": {
        "titulo": "Tiempo estimado para quedar protegidos",
        "listo": "Estimación: en el último escaneo no quedan pendientes abiertos (sin contar lo aceptado).",
        "sin_datos": "Estimación: todavía no se puede calcular. Se necesitan al menos {n} escaneos del mismo objetivo con {d} días o más entre ellos.",
        "sin_avance": "Estimación: no se puede calcular porque, entre el primer y el último escaneo, no se cerraron pendientes.",
        "ritmo": "Estimación: a tu ritmo real ({r} pendientes cerrados por semana, de {a} a {b}) faltarían unas {s} semanas para cerrar los {n} pendientes abiertos.",
        "aviso": "Es una estimación con tu propio historial, no una fecha prometida; puede cambiar si cambia el ritmo o aparecen hallazgos nuevos.",
        "meta": "Meta de {c}: {d} días. {a} a tiempo, {v} vencido(s). [{barra}]",
        "color": {"rojo": "rojo", "amarillo": "amarillo"},
    },
    "en": {
        "titulo": "Estimated time to get protected",
        "listo": "Estimate: the latest scan has no open items left (not counting accepted ones).",
        "sin_datos": "Estimate: it cannot be calculated yet. It needs at least {n} scans of the same target, {d} or more days apart.",
        "sin_avance": "Estimate: it cannot be calculated because no items were closed between the first and the last scan.",
        "ritmo": "Estimate: at your real pace ({r} items closed per week, from {a} to {b}) it would take about {s} more weeks to close the {n} open items.",
        "aviso": "This is an estimate from your own history, not a promised date; it can change if the pace changes or new findings appear.",
        "meta": "{c} goal: {d} days. {a} on time, {v} overdue. [{barra}]",
        "color": {"rojo": "red", "amarillo": "yellow"},
    },
}


def _fecha(s: str) -> _dt.date | None:
    try:
        return _dt.date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


def _clave(h: dict) -> tuple:
    return (h.get("regla"), h.get("archivo"), h.get("linea"), h.get("objetivo"), h.get("algoritmo"))


def _abiertos(e: dict, excepciones: dict) -> list[dict]:
    return [h for h in e.get("hallazgos", []) if h.get("nivel") in ("rojo", "amarillo")
            and not any(_coincide(k, h) for k in excepciones)]


def calcular(escaneos: list[dict], excepciones: dict | None = None, metas: dict | None = None) -> dict | None:
    """`escaneos`: del MISMO objetivo (dicts con `fecha` y `hallazgos`). None si no hay ninguno."""
    excepciones = excepciones or {}
    metas = {**METAS_DIAS, **(metas or {})}
    es = sorted((e for e in escaneos if _fecha(e.get("fecha", ""))), key=lambda e: e["fecha"])
    if not es:
        return None
    ultimo = es[-1]
    abiertos = _abiertos(ultimo, excepciones)
    hoy = _fecha(ultimo["fecha"])
    primera: dict[tuple, _dt.date] = {}
    for e in es:
        f = _fecha(e["fecha"])
        for h in _abiertos(e, excepciones):
            primera.setdefault(_clave(h), f)
    metas_res = {}
    for color in ("rojo", "amarillo"):
        hs = [h for h in abiertos if h["nivel"] == color]
        if not hs:
            continue
        a_tiempo = sum(1 for h in hs if (hoy - primera[_clave(h)]).days <= metas[color])
        metas_res[color] = {"dias": metas[color], "a_tiempo": a_tiempo, "vencidos": len(hs) - a_tiempo}
    est = {"estado": "sin_datos", "abiertos": len(abiertos), "metas": metas_res}
    d0, d1 = _fecha(es[0]["fecha"]), hoy
    if not abiertos:
        est["estado"] = "listo"
    elif len(es) >= MIN_ESCANEOS and (d1 - d0).days >= MIN_DIAS:
        a0, a1 = len(_abiertos(es[0], excepciones)), len(abiertos)
        semanas = (d1 - d0).days / 7
        if a0 > a1:
            ritmo = (a0 - a1) / semanas
            est.update(estado="ritmo", ritmo_semanal=round(ritmo, 2), semanas=max(1, math.ceil(a1 / ritmo)),
                       desde=d0.isoformat(), hasta=d1.isoformat())
        else:
            est["estado"] = "sin_avance"
    return est


def titulo(idioma: str = "es") -> str:
    return TEXTOS["en" if idioma == "en" else "es"]["titulo"]


def lineas(e: dict | None, idioma: str = "es") -> list[str]:
    if not e:
        return []
    T = TEXTOS["en" if idioma == "en" else "es"]
    st = e["estado"]
    if st == "ritmo":
        out = [T["ritmo"].format(r=e["ritmo_semanal"], a=e["desde"], b=e["hasta"], s=e["semanas"], n=e["abiertos"])]
    elif st == "sin_datos":
        out = [T["sin_datos"].format(n=MIN_ESCANEOS, d=MIN_DIAS)]
    else:
        out = [T[st]]
    for color, m in e["metas"].items():
        total = m["a_tiempo"] + m["vencidos"]
        llenos = round(10 * m["a_tiempo"] / total)
        out.append(T["meta"].format(c=T["color"][color], d=m["dias"], a=m["a_tiempo"], v=m["vencidos"],
                                    barra="#" * llenos + "-" * (10 - llenos)))
    out.append(T["aviso"])
    return out
