"""«Avance de tus pendientes» para el resumen del dueño (R22.8).

Lee el archivo de `pqc-scan tareas` (R21.5, `.pqc/tareas.json`) y cuenta los pendientes por estado, los vencidos
y quién los lleva. NO duplica la lógica de R21.5: el archivo se sincroniza con el historial usando
`app.tareas.sincronizar` (sobre una copia en memoria; aquí nunca se escribe nada) y las filas y los conteos salen
de `app.tareas.filas` / `conteo`, así que los números son los mismos que muestra `pqc-scan tareas listar`.

Reglas:
- Sin archivo de tareas (o sin tareas) no hay sección y nada falla. Un archivo dañado tampoco rompe el resumen.
- Una tarea marcada «hecho» que el escaneo todavía ve NO cuenta como hecha: se muestra aparte como
  «marcada hecha, pero el escaneo aún la ve» y sigue contando como no terminada (y como vencida si pasó su fecha).
- «Vencida» = tiene fecha meta ya pasada y no está hecha de verdad.
- Solo salen el resumen del hallazgo (ficha sencilla, archivo), el responsable y la fecha; nunca código.
"""
from __future__ import annotations

import copy
import datetime as _dt
import os

MAX_VENCIDAS = 10

TEXTOS = {
    "es": {
        "titulo": "Avance de tus pendientes",
        "total": "Tienes {n} pendientes en tu lista.",
        "estados": "Por estado: {p} por empezar, {c} en curso, {h} hechos y confirmados por el escaneo, "
                   "{s} marcados hechos pero que el escaneo aún ve, {v} que ya no aparecen (falta que los verifiques).",
        "sigue": "Marcada hecha, pero el escaneo aún la ve",
        "vencidas0": "Ninguno está vencido.",
        "vencidas": "Vencidos (fecha pasada y no hechos): {n}.",
        "venc": "T{n}: {que} ({donde}). Responsable: {quien}. Era para el {f}.",
        "mas": "y {n} más vencidos (míralos con `pqc-scan tareas listar`).",
        "resp": "Quién lleva qué: {lista}.",
        "resp_item": "{q}: {a} sin terminar ({v} vencidos)",
        "sin_resp": "sin responsable",
        "sin_donde": "sin archivo",
        "nota": "Esta lista es tuya y vive en tu computadora; el escaneo nunca marca una tarea como hecha por ti.",
    },
    "en": {
        "titulo": "Progress on your to-dos",
        "total": "You have {n} to-dos on your list.",
        "estados": "By status: {p} not started, {c} in progress, {h} done and confirmed by the scan, "
                   "{s} marked done but still seen by the scan, {v} no longer showing up (you still need to verify them).",
        "sigue": "Marked done, but the scan still sees it",
        "vencidas0": "None are overdue.",
        "vencidas": "Overdue (past due date and not done): {n}.",
        "venc": "T{n}: {que} ({donde}). Owner: {quien}. Was due {f}.",
        "mas": "and {n} more overdue (see them with `pqc-scan tareas listar`).",
        "resp": "Who has what: {lista}.",
        "resp_item": "{q}: {a} unfinished ({v} overdue)",
        "sin_resp": "no owner",
        "sin_donde": "no file",
        "nota": "This list is yours and stays on your computer; the scan never marks a to-do as done for you.",
    },
}


def _hoy(hoy) -> str:
    if isinstance(hoy, _dt.date):
        return hoy.isoformat()
    return str(hoy)[:10] if hoy else _dt.date.today().isoformat()


def calcular(ruta: str | os.PathLike | None, escaneos: list[dict] | None = None, idioma: str = "es",
             hoy=None) -> dict | None:
    """Datos de la sección o None si no hay archivo de tareas (o está vacío o dañado).

    `escaneos`: el historial completo (el mismo que usa `pqc-scan tareas`, ya con excepciones aplicadas).
    """
    if not ruta or not os.path.isfile(ruta):
        return None
    from ..app import tareas as TA
    try:
        datos = TA.cargar(ruta, idioma)
    except TA.ErrorTareas:
        return None
    datos = copy.deepcopy(datos)
    TA.sincronizar(datos, escaneos or [], hoy)         # igual que `tareas listar`, pero solo en memoria
    fs = TA.filas(datos, idioma)
    if not fs:
        return None
    hoy_s = _hoy(hoy)
    c = TA.conteo(fs)
    sigue = sum(1 for f in fs if f["sigue"])
    sin_terminar = [f for f in fs if f["estado"] != "hecho" or f["sigue"]]
    vencidas = [f for f in sin_terminar if f["fecha_meta"] and f["fecha_meta"] < hoy_s]
    quienes: dict[str, list[int]] = {}
    for f in sin_terminar:
        q = quienes.setdefault(f["responsable"], [0, 0])
        q[0] += 1
        q[1] += 1 if f in vencidas else 0
    return {
        "total": len(fs),
        "estados": {"pendiente": c["pendiente"], "en_curso": c["en_curso"], "hecho": c["hecho"] - sigue,
                    "hecho_pero_se_ve": sigue, "ya_no_aparece": c[TA.AUTOMATICO]},
        "vencidas": [{"numero": f["numero"], "que_pasa": f["que_pasa"], "archivo": f["archivo"],
                      "responsable": f["responsable"], "fecha_meta": f["fecha_meta"], "sigue": f["sigue"]}
                     for f in vencidas],
        "responsables": [{"responsable": q, "sin_terminar": a, "vencidas": v}
                         for q, (a, v) in sorted(quienes.items(), key=lambda kv: (kv[0] == "", kv[0].lower()))],
        "hoy": hoy_s,
        "idioma": idioma,
    }


def titulo(idioma: str = "es") -> str:
    return TEXTOS["en" if idioma == "en" else "es"]["titulo"]


def lineas(av: dict | None, idioma: str = "es") -> list[str]:
    """Renglones de la sección (lista vacía si no hay datos)."""
    if not av:
        return []
    from .resumen import sin_promesas
    L = TEXTOS["en" if idioma == "en" else "es"]
    e = av["estados"]
    out = [L["total"].format(n=av["total"]),
           L["estados"].format(p=e["pendiente"], c=e["en_curso"], h=e["hecho"], s=e["hecho_pero_se_ve"],
                               v=e["ya_no_aparece"])]
    venc = av["vencidas"]
    if not venc:
        out.append(L["vencidas0"])
    else:
        out.append(L["vencidas"].format(n=len(venc)))
        for v in venc[:MAX_VENCIDAS]:
            linea = L["venc"].format(n=v["numero"], que=sin_promesas(v["que_pasa"]).rstrip("."),
                                     donde=v["archivo"] or L["sin_donde"],
                                     quien=sin_promesas(v["responsable"]) or L["sin_resp"], f=v["fecha_meta"])
            out.append(linea + (f" {L['sigue']}." if v["sigue"] else ""))
        if len(venc) > MAX_VENCIDAS:
            out.append(L["mas"].format(n=len(venc) - MAX_VENCIDAS))
    if av["responsables"]:
        lista = "; ".join(L["resp_item"].format(q=sin_promesas(r["responsable"]) or L["sin_resp"],
                                                a=r["sin_terminar"], v=r["vencidas"])
                          for r in av["responsables"])
        out.append(L["resp"].format(lista=lista))
    out.append(L["nota"])
    return out
