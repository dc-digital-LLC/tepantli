"""`pqc-scan avance`: una página para el dueño con «qué mejoró desde la última vez» (R4.23).

Compara los escaneos del historial: semáforo antes y ahora, problemas en rojo cerrados y nuevos,
proveedores que contestaron en el periodo, en qué etapa de la hoja de ruta va (plan.py) y qué sigue.
Todo es local y solo stdlib. Nunca manda nada: el dueño lo imprime o lo comparte él.
Sin palabras técnicas y sin código del cliente: solo qué cosa, en qué archivo y en qué línea.
"""
from __future__ import annotations

import datetime as _dt
import html

from .. import comparar as _cmp
from ..texto_seguro import blindar_md
from . import plan as _plan
from . import resumen as _res
from . import textos as _tx
from . import resumen_en as _en
from . import imprimir as _imprimir
from .pagina import _CSS
from .resumen import sin_promesas

NIVELES = ("verde", "amarillo", "rojo")
MAX_LISTA = 5

_T = {
    "es": {
        "titulo": "Avance: qué mejoró desde la última vez",
        "semaforo": "Semáforo", "volver": "← Volver al panel", "de_a": "de {a} a {b}", "cerrados": "Problemas en rojo que ya se cerraron",
        "nuevos": "Problemas en rojo nuevos", "cambiaron": "Lo que cambió de nivel",
        "cambio": "{t} en {d}: de {a} a {b} ({m})", "mej": "mejoró", "nomej": "no mejoró", "ninguno": "Ninguno.", "provs": "Proveedores que contestaron",
        "sin_provs": "Ningún proveedor ha contestado en este periodo.", "ruta": "En qué va su plan",
        "sigue": "Qué sigue", "nada": "No hay pendientes en rojo ni en amarillo. Solo hay que seguir escaneando.",
        "sin_comparar": "Todavía no hay con qué comparar.",
        "sin_comparar_txt": ("Solo hay un escaneo guardado (o ninguno). Cuando vuelva a escanear y guarde el "
                             "resultado en el historial, este reporte le dirá qué mejoró."),
        "mejoro": "Mejoró: se cerraron {c} problema(s) en rojo y aparecieron {n} nuevo(s).",
        "igual": "Sigue igual: no se cerró ni apareció ningún problema en rojo.",
        "empeoro": "Empeoró: aparecieron {n} problema(s) en rojo nuevo(s) y se cerraron {c}.",
        "mixto": "Hubo cambios: se cerraron {c} problema(s) en rojo y aparecieron {n} nuevo(s).",
        "etapa": "Va en la etapa {id}: {nombre}. Meta: antes de {meta}.",
        "etapa_fin": "Ya no hay pendientes en las etapas de cambio; sigue la vigilancia continua ({id}: {nombre}).",
        "pend": "Pendientes (rojo o amarillo): {antes} al inicio, {ahora} ahora; se resolvió el {pct} %.",
        "pend_solo": "Pendientes (rojo o amarillo) ahora: {ahora}.",
        "resp": "contestó el {f}: {estado}", "resp_sf": "contestó: {estado}",
        "estados": {"listo": "dice estar listo", "en_camino": "dice que va en camino", "sin_plan": "dice que no tiene plan"},
        "lugares": "{n} lugares", "mas": "y {n} más", "donde": "Dónde",
        "nota": ("Este reporte se hizo en su computadora y no se manda a ningún lado: usted decide si lo "
                 "imprime o lo comparte."),
        "cuando": _tx.ROTULO_CUANDO["es"], "fecha": "{d} de {m} de {y}", "mes_nombres": _res.MESES,
    },
    "en": {
        "titulo": "Progress: what improved since last time",
        "semaforo": "Status", "volver": "← Back to the panel", "de_a": "from {a} to {b}", "cerrados": "Red problems that are now closed",
        "nuevos": "New red problems", "cambiaron": "What changed level",
        "cambio": "{t} at {d}: from {a} to {b} ({m})", "mej": "improved", "nomej": "did not improve", "ninguno": "None.", "provs": "Providers that answered",
        "sin_provs": "No provider has answered in this period.", "ruta": "Where your plan stands",
        "sigue": "What comes next", "nada": "There are no red or yellow items left. Just keep scanning.",
        "sin_comparar": "There is nothing to compare with yet.",
        "sin_comparar_txt": ("Only one scan is saved (or none). When you scan again and save the result in the "
                             "history, this report will tell you what improved."),
        "mejoro": "It improved: {c} red problem(s) closed and {n} new one(s) appeared.",
        "igual": "No change: no red problem was closed and none appeared.",
        "empeoro": "It got worse: {n} new red problem(s) appeared and {c} closed.",
        "mixto": "There were changes: {c} red problem(s) closed and {n} new one(s) appeared.",
        "etapa": "You are in stage {id}: {nombre}. Target: before {meta}.",
        "etapa_fin": "No items are left in the change stages; continuous monitoring goes on ({id}: {nombre}).",
        "pend": "Open items (red or yellow): {antes} at the start, {ahora} now; {pct}% resolved.",
        "pend_solo": "Open items (red or yellow) now: {ahora}.",
        "resp": "answered on {f}: {estado}", "resp_sf": "answered: {estado}",
        "estados": {"listo": "says it is ready", "en_camino": "says it is on its way", "sin_plan": "says it has no plan"},
        "lugares": "{n} places", "mas": "and {n} more", "donde": "Where",
        "nota": ("This report was made on your computer and is not sent anywhere: you decide whether to "
                 "print or share it."),
        "cuando": _tx.ROTULO_CUANDO["en"], "fecha": "{m} {d}, {y}", "mes_nombres": _en.MESES,
    },
}
_ETIQ = {"es": {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"}, "en": _en.ETIQ}


def _f(fecha: str, idioma: str) -> str:
    d = _dt.date.fromisoformat(str(fecha)[:10])
    t = _T[idioma]
    return t["fecha"].format(d=d.day, m=t["mes_nombres"][d.month - 1], y=d.year)


def _peor(escaneos: list[dict]) -> str:
    peor = "verde"
    for e in escaneos:
        for h in e.get("hallazgos", []):
            if NIVELES.index(h.get("nivel", "verde")) > NIVELES.index(peor):
                peor = h["nivel"]
    return peor


def _hallazgos(escaneos: list[dict]) -> list[dict]:
    return [h for e in escaneos for h in e.get("hallazgos", []) if h.get("categoria") != "proveedor"]


def _comparar(antes: list[dict], ahora: list[dict]) -> dict:
    """La comparación común (tepantli/comparar.py): arreglados, cambiaron, siguen y nuevos."""
    return _cmp.comparar(_hallazgos(antes), _hallazgos(ahora))


def _pares(escaneos: list[dict], desde: str | None) -> tuple[list[dict], list[dict]]:
    """(antes, ahora): por cada (tipo, objetivo) con 2 o más escaneos, el de «antes» y el último."""
    grupos: dict[tuple, list[dict]] = {}
    for e in escaneos:
        grupos.setdefault((e["tipo"], e["objetivo"]), []).append(e)
    antes, ahora = [], []
    for g in grupos.values():
        g.sort(key=lambda e: e["fecha"])
        if len(g) < 2:
            continue
        previos = [e for e in g if desde and e["fecha"][:10] <= desde] if desde else []
        base = previos[-1] if previos else g[0]
        if base is g[-1]:
            continue
        antes.append(base)
        ahora.append(g[-1])
    return antes, ahora


def _agrupar(hs: list[dict], idioma: str) -> list[dict]:
    """Agrupa por tipo de problema, con el título sencillo del resumen para el dueño."""
    por: dict[str, list[dict]] = {}
    for h in hs:
        por.setdefault(_plan.familia(h.get("regla", "")), []).append(h)
    out = []
    for fam, lista in por.items():
        cat = (_en.CATALOGO.get(fam, _en.GENERICO) if idioma == "en" else _res._CATALOGO.get(fam, _res._GENERICO))
        n = len(lista)
        datos = {"n": n, "lugares": _res._lugares(n, idioma), "explicacion": "", "arreglo": ""}
        titulo = cat["titulo"].format(**datos)
        if cat is _en.GENERICO or cat is _res._GENERICO:
            titulo = _tx.nombre_familia(fam, idioma)
        if idioma == "es":
            titulo = _res._suave(titulo)
        donde = sorted({_plan.donde(h) for h in lista if _plan.donde(h)})
        out.append({"titulo": titulo, "cantidad": n, "cuenta_en_titulo": "{lugares}" in cat["titulo"], "donde": donde[:3], "donde_mas": max(0, len(donde) - 3)})
    return sorted(out, key=lambda x: (-x["cantidad"], x["titulo"]))


def _aviso_en() -> str:
    return _tx.AVISO["eua"]["en"]   # el mismo aviso fijo del reporte de EUA y de la app


def datos(escaneos: list[dict], desde: str | None = None, seguimiento: dict | None = None,
          plan: dict | None = None, excepciones: dict | None = None, idioma: str = "es") -> dict:
    if idioma not in _T:
        raise ValueError("idioma debe ser 'es' o 'en'")
    escaneos = sorted(escaneos, key=lambda e: e["fecha"])
    antes, ahora = _pares(escaneos, desde)
    d: dict = {"idioma": idioma, "aviso": _aviso_en() if idioma == "en" else _res.AVISO,
               "hay_comparacion": bool(ahora), "escaneos": len(escaneos)}
    ultimos = _historial_ultimos(escaneos)
    d["fecha_ahora"] = max((e["fecha"] for e in ultimos), default="")[:10]
    from ..historial import regreso
    d["cambios"] = regreso.cambios(escaneos)
    d["pendientes_ahora"] = sum(1 for e in ultimos for h in e["hallazgos"]
                                if h.get("nivel") in ("rojo", "amarillo") and h.get("categoria") != "proveedor")
    d["semaforo_ahora"] = _peor(ultimos) if ultimos else None
    if ahora:
        c = _comparar(antes, ahora)
        d["fecha_antes"] = min(e["fecha"] for e in antes)[:10]
        d["semaforo_antes"], d["semaforo_ahora"] = _peor(antes), _peor(ahora)
        d["cerrados"] = _agrupar([h for h in c["arreglados"] if h.get("nivel") == "rojo"], idioma)
        d["nuevos"] = _agrupar([h for h in c["nuevos"] if h.get("nivel") == "rojo"], idioma)
        d["cambiaron"] = [{"donde": f"{x['archivo']}:{x['linea']}" if x.get("linea") else x.get("archivo") or "",
                           "antes": x["antes"]["nivel"], "ahora": x["ahora"]["nivel"], "mejoro": x["mejoro"],
                           "titulo": _agrupar([{"regla": x["ahora"]["regla"]}], idioma)[0]["titulo"]}
                          for x in c["cambiaron"]
                          if "rojo" in (x["antes"]["nivel"], x["ahora"]["nivel"]) or x["antes"]["nivel"] != x["ahora"]["nivel"]]
        d["n_cerrados"] = sum(g["cantidad"] for g in d["cerrados"])
        d["n_nuevos"] = sum(g["cantidad"] for g in d["nuevos"])
        base = d["fecha_antes"]
    else:
        d["cerrados"], d["nuevos"], d["cambiaron"], d["n_cerrados"], d["n_nuevos"] = [], [], [], 0, 0
        base = None
    # Proveedores que contestaron en el periodo (lo que el dueño anotó en el seguimiento).
    provs = []
    for pid, r in sorted(((seguimiento or {}).get("proveedores") or {}).items()):
        if r.get("estado_correo") != "contesto":
            continue
        f = str(r.get("fecha_respuesta") or "")[:10]
        if base and f and f < base:
            continue
        if desde and f and f < desde:
            continue
        provs.append({"nombre": sin_promesas(r.get("nombre") or pid) if idioma == "es" else str(r.get("nombre") or pid),
                      "fecha": f, "estado": r.get("respuesta_estado")})
    d["proveedores"] = provs
    # Hoja de ruta y lo que sigue, con el último estado de cada objetivo.
    if ultimos:
        an = _plan.analizar(ultimos, excepciones, plan, [e for e in escaneos])
        sig = an["siguiente"]
        s4 = next((e for e in an["etapas"] if e["id"] == "S4"), None)
        d["etapa"] = ({"id": sig["id"], "nombre": _stage_nombre(sig, idioma), "meta": str(sig["target_date"])[:10]}
                      if sig else ({"id": s4["id"], "nombre": _stage_nombre(s4, idioma), "meta": None} if s4 else None))
        p = an["progreso"]
        d["progreso"] = {"hay": p["con_historial"], "antes": p["baseline_open"], "ahora": p["open_now"],
                         "porcentaje": p["percent_resolved"]}
        r = _res.resumen_dueno(ultimos, excepciones, plan, idioma)
        d["sigue"] = [{"titulo": x["titulo"], "cuando": x.get("cuando", "")} for x in r["problemas"]]
    else:
        d["etapa"], d["progreso"], d["sigue"] = None, None, []
    return d


def _historial_ultimos(escaneos: list[dict]) -> list[dict]:
    ult: dict[tuple, dict] = {}
    for e in escaneos:
        ult[(e["tipo"], e["objetivo"])] = e
    return list(ult.values())


def _stage_nombre(e: dict, idioma: str) -> str:
    if idioma == "en":
        from .eua import neutral
        return neutral(e.get("name", e["id"]))
    return sin_promesas(_plan.texto_etapa_es(e)["nombre"])


def _frase(d: dict) -> str:
    t = _T[d["idioma"]]
    c, n = d["n_cerrados"], d["n_nuevos"]
    if c == 0 and n == 0:
        return t["igual"]
    if c > n:
        return t["mejoro"].format(c=c, n=n)
    if n > c:
        return t["empeoro"].format(c=c, n=n)
    return t["mixto"].format(c=c, n=n)


def _lista(grupos: list[dict], t: dict, idioma: str) -> list[str]:
    out = []
    for g in grupos[:MAX_LISTA]:
        donde = "; ".join(g["donde"]) + (" " + t["mas"].format(n=g["donde_mas"]) if g["donde_mas"] else "")
        cuenta = "" if g["cuenta_en_titulo"] else f" ({_res._lugares(g['cantidad'], idioma)})"
        out.append(f"{g['titulo']}{cuenta}" + (f". {t['donde']}: {donde}" if donde else ""))
    if len(grupos) > MAX_LISTA:
        out.append(t["mas"].format(n=len(grupos) - MAX_LISTA))
    return out


def _secciones(d: dict) -> list[tuple[str, list[str], str]]:
    """[(titulo, lineas, tipo)] con tipo 'p' (párrafos) o 'ul' (lista)."""
    from ..historial import regreso
    t, E = _T[d["idioma"]], _ETIQ[d["idioma"]]
    sec = []
    if d["hay_comparacion"]:
        sec.append((t["cerrados"], _lista(d["cerrados"], t, d["idioma"]) or [t["ninguno"]], "ul"))
        sec.append((t["nuevos"], _lista(d["nuevos"], t, d["idioma"]) or [t["ninguno"]], "ul"))
        if d["cambiaron"]:
            sec.append((t["cambiaron"], [t["cambio"].format(t=x["titulo"], d=x["donde"], a=E[x["antes"]], b=E[x["ahora"]],
                                                            m=t["mej"] if x["mejoro"] else t["nomej"])
                                         for x in d["cambiaron"][:MAX_LISTA]], "ul"))
    else:
        sec.append((t["sin_comparar"], [t["sin_comparar_txt"]], "p"))
        if not d["escaneos"]:
            return sec
    lc = regreso.lineas_cambios(d.get("cambios"), d["idioma"])
    if lc:
        sec.append((regreso.titulo_cambios(d["idioma"]), lc, "ul"))
    ps = []
    for p in d["proveedores"]:
        est = t["estados"].get(p["estado"], "")
        txt = (t["resp"].format(f=_f(p["fecha"], d["idioma"]), estado=est) if p["fecha"] else t["resp_sf"].format(estado=est))
        ps.append(f"{p['nombre']}: {txt}")
    sec.append((t["provs"], ps or [t["sin_provs"]], "ul" if ps else "p"))
    ruta = []
    if d["etapa"]:
        e = d["etapa"]
        ruta.append(t["etapa"].format(id=e["id"], nombre=e["nombre"], meta=_res.mes_anio(e["meta"], d["idioma"]))
                    if e["meta"] else t["etapa_fin"].format(id=e["id"], nombre=e["nombre"]))
    pr = d["progreso"]
    if pr:
        ruta.append(t["pend"].format(antes=pr["antes"], ahora=pr["ahora"], pct=f"{pr['porcentaje']:g}") if pr["hay"]
                    else t["pend_solo"].format(ahora=pr["ahora"]))
    if ruta:
        sec.append((t["ruta"], ruta, "ul"))
    sig = [f"{x['titulo']}" + (f" — {t['cuando']}: {x['cuando']}" if x["cuando"] else "") for x in d["sigue"]]
    sec.append((t["sigue"], sig or [t["nada"]], "ul" if sig else "p"))
    return sec


def _cabecera(d: dict) -> tuple[str, str]:
    t, E = _T[d["idioma"]], _ETIQ[d["idioma"]]
    if d["hay_comparacion"]:
        f = t["de_a"].format(a=_f(d["fecha_antes"], d["idioma"]), b=_f(d["fecha_ahora"], d["idioma"]))
        return f"{t['semaforo']}: {E[d['semaforo_antes']]} → {E[d['semaforo_ahora']]} ({f})", _frase(d)
    if d["semaforo_ahora"]:
        return f"{t['semaforo']}: {E[d['semaforo_ahora']]} ({_f(d['fecha_ahora'], d['idioma'])})", t["sin_comparar"]
    return "", ""


def a_markdown(d: dict) -> str:
    d = blindar_md(d)  # R19.47: nada del repo se vuelve HTML crudo ni liga activa
    t = _T[d["idioma"]]
    cab, frase = _cabecera(d)
    L = [f"# {t['titulo']}", ""] + ([f"**{cab}**", ""] if cab else [])
    if frase:
        L += [frase, ""]
    for titulo, lineas, tipo in _secciones(d):
        L += [f"## {titulo}", ""]
        L += [f"- {x}" for x in lineas] if tipo == "ul" else lineas
        L.append("")
    L += ["---", "", t["nota"], "", f"_{d['aviso']}_", ""]
    return "\n".join(L)


def a_html(d: dict, volver: str | None = None) -> str:
    t = _T[d["idioma"]]
    e = lambda x: html.escape(str(x), quote=True)  # noqa: E731
    cab, frase = _cabecera(d)
    clase = d.get("semaforo_ahora") or "verde"
    partes = []
    if volver:
        partes.append(f'<p><a href="{e(volver)}">{e(t["volver"])}</a></p>')
    partes.append(f"<h1>{e(t['titulo'])}</h1>")
    if cab:
        partes.append(f'<div class="sem {clase}"><span class="dot" aria-hidden="true">●</span><span>{e(cab)}</span></div>')
    if frase:
        partes.append(f'<p class="frase">{e(frase)}</p>')
    for titulo, lineas, tipo in _secciones(d):
        cuerpo = ("<ul>" + "".join(f"<li>{e(x)}</li>" for x in lineas) + "</ul>") if tipo == "ul" else \
            "".join(f"<p>{e(x)}</p>" for x in lineas)
        partes.append(f"<h2>{e(titulo)}</h2>{cuerpo}")
    partes.append(f'<footer>{e(t["nota"])}<div class="aviso">{e(d["aviso"])}</div></footer>')
    doc = ("<!doctype html>\n<html lang=\"" + d["idioma"] + "\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<meta name=\"color-scheme\" content=\"light dark\">"
            f"<title>{e(t['titulo'])}</title><style>{_CSS}</style></head><body><main>"
            + "\n".join(partes) + "</main></body></html>\n")
    return _imprimir.preparar(doc, t["titulo"], d.get("fecha_ahora") or None, d["idioma"])
