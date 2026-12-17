"""Aviso "Regresó criptografía vieja" del panel (R15.5).

Compara, para cada objetivo (tipo + objetivo), el último escaneo del historial con el anterior
(usa `comparar.comparar`). Si el último trae hallazgos **rojos** que el anterior no tenía (nuevos, o
que ya se habían arreglado y volvieron), el panel muestra un aviso arriba. Sin regreso no se muestra nada.
Solo regla, archivo, línea y nivel: nunca código.
"""
from __future__ import annotations

import html

from ..comparar import clave_comparacion, comparar
from ..reportes import textos as _tx
from ..reportes.plan import familia as _familia

MAXIMO = 10

T = {
    "es": {
        "titulo": "Regresó criptografía vieja",
        "resumen": "El último escaneo ({ahora}) tiene {n} hallazgo(s) en rojo que el escaneo anterior ({antes}) no tenía.",
        "cols": ["Regla", "Archivo", "Línea"],
        "mas": "y {n} más",
        "tabla": "Hallazgos en rojo que regresaron",
        "sin_linea": "(sin línea)",
    },
    "en": {
        "titulo": "Old cryptography came back",
        "resumen": "The latest scan ({ahora}) has {n} red finding(s) that the previous scan ({antes}) did not have.",
        "cols": ["Rule", "File", "Line"],
        "mas": "and {n} more",
        "tabla": "Red findings that came back",
        "sin_linea": "(no line)",
    },
}

CSS = (".regreso{border:2px solid var(--rojo);border-radius:12px;padding:1rem 1.25rem;margin-bottom:1.5rem}"
       ".regreso h2{margin:0 0 .5rem;color:var(--rojo)}.regreso p{margin:.25rem 0}")


def _grupos(escaneos: list[dict]) -> list[list[dict]]:
    """Escaneos por objetivo (tipo + objetivo), de más viejo a más nuevo; solo los que tienen 2 o más."""
    grupos: dict[tuple, list[dict]] = {}
    for e in sorted(escaneos, key=lambda d: d.get("fecha", "")):
        grupos.setdefault((e.get("tipo"), e.get("objetivo")), []).append(e)
    return [g for g in grupos.values() if len(g) >= 2]


def _cambios_de(g: list[dict]) -> dict:
    """Última comparación de un objetivo, con `comparar()`; separa lo nuevo en «regresó» (ya se había visto
    en un escaneo más viejo) y «nuevo» (nunca antes). Solo rojo y amarillo; el seguimiento de proveedores no cuenta."""
    def util(hs):
        return [h for h in hs if h.get("nivel") in ("rojo", "amarillo") and h.get("categoria") != "proveedor"]
    ant, ult = g[-2], g[-1]
    c = comparar(ant.get("hallazgos") or [], ult.get("hallazgos") or [])
    vistos = {clave_comparacion(h) for e in g[:-2] for h in (e.get("hallazgos") or [])}
    nuevos = util(c["nuevos"])
    return {"regreso": [h for h in nuevos if clave_comparacion(h) in vistos],
            "nuevo": [h for h in nuevos if clave_comparacion(h) not in vistos],
            "arreglado": util(c["arreglados"])}


def cambios(escaneos: list[dict]) -> dict | None:
    """Qué cambió entre el último escaneo y el anterior (R16.4). None si ningún objetivo tiene 2 escaneos.

    Devuelve {"antes", "ahora", "conteo": {tipo: {"rojo": n, "amarillo": n}}, "detalle": [...], "por_tipo": {código/red/...:
    {"antes", "ahora", "conteo"}}} (R25.4: el panel no mezcla código con red); el detalle trae
    solo regla, familia, archivo, línea y nivel (nunca código), con los rojos primero.
    """
    grupos = _grupos(escaneos)
    if not grupos:
        return None
    conteo = {t: {"rojo": 0, "amarillo": 0} for t in ("regreso", "arreglado", "nuevo")}
    detalle = []
    por_tipo: dict[str, dict] = {}
    for g in grupos:
        origen = str(g[-1].get("tipo") or "desconocido")
        pt = por_tipo.setdefault(origen, {"antes": g[-2]["fecha"], "ahora": g[-1]["fecha"],
                                          "conteo": {t: {"rojo": 0, "amarillo": 0} for t in conteo}})
        if g[-1]["fecha"] > pt["ahora"]:
            pt["antes"], pt["ahora"] = g[-2]["fecha"], g[-1]["fecha"]
        for tipo, hs in _cambios_de(g).items():
            for h in hs:
                conteo[tipo][h["nivel"]] += 1
                pt["conteo"][tipo][h["nivel"]] += 1
                regla = str(h.get("regla") or "")
                detalle.append({"tipo": tipo, "nivel": h["nivel"], "regla": regla, "familia": _familia(regla),
                                "archivo": h.get("archivo") or "", "linea": h.get("linea"), "origen": origen})
    orden = {"regreso": 0, "nuevo": 1, "arreglado": 2}
    detalle.sort(key=lambda d: (d["nivel"] != "rojo", orden[d["tipo"]]))
    ult = max(grupos, key=lambda g: g[-1].get("fecha", ""))
    return {"antes": ult[-2]["fecha"], "ahora": ult[-1]["fecha"], "conteo": conteo, "detalle": detalle,
            "por_tipo": por_tipo}


def lineas_cambios(c: dict | None, idioma: str = "es") -> list[str]:
    """Renglones de la sección «Qué cambió desde el último escaneo» (vacío si no hay con qué comparar)."""
    if not c:
        return []
    L = _tx.CAMBIOS["en" if idioma == "en" else "es"]
    n = c["conteo"]
    cuerpo = []
    for clave, tipo in (("regresaron", "regreso"), ("arreglados", "arreglado"), ("nuevos", "nuevo")):
        if n[tipo]["rojo"] or n[tipo]["amarillo"]:
            cuerpo.append(L[clave].format(rojo=n[tipo]["rojo"], amarillo=n[tipo]["amarillo"]))
    if not cuerpo:
        cuerpo = [L["sin_cambios"]]
    det = []
    for d in c["detalle"][:_tx.MAX_CAMBIOS]:
        donde = d["archivo"] + (f":{d['linea']}" if d.get("linea") not in (None, "") else f" ({L['sin_linea']})")
        det.append(L["detalle"].format(etiqueta=L["etiqueta"][d["tipo"]], nivel=L["nivel"][d["nivel"]],
                                       familia=_tx.nombre_familia(d["familia"], idioma), regla=d["regla"],
                                       donde=donde))
    if len(c["detalle"]) > _tx.MAX_CAMBIOS:
        det.append(L["mas"].format(n=len(c["detalle"]) - _tx.MAX_CAMBIOS))
    return [L["entre"].format(antes=c["antes"][:10], ahora=c["ahora"][:10])] + cuerpo + det


def titulo_cambios(idioma: str = "es") -> str:
    return _tx.CAMBIOS["en" if idioma == "en" else "es"]["titulo"]


def detectar(escaneos: list[dict]) -> dict | None:
    """Devuelve {"antes", "ahora", "total", "hallazgos"} o None si no hay regreso."""
    mejor = None
    total, hallazgos = 0, []
    for g in _grupos(escaneos):
        ant, ult = g[-2], g[-1]
        rojos = [h for h in comparar(ant.get("hallazgos") or [], ult.get("hallazgos") or [])["nuevos"]
                 if h.get("nivel") == "rojo"]
        if not rojos:
            continue
        total += len(rojos)
        hallazgos += rojos
        if mejor is None or ult["fecha"] > mejor[1]["fecha"]:
            mejor = (ant, ult)
    if not total:
        return None
    return {"antes": mejor[0]["fecha"], "ahora": mejor[1]["fecha"], "total": total, "hallazgos": hallazgos}


def seccion_html(escaneos: list[dict], idioma: str = "es") -> str:
    r = detectar(escaneos)
    if r is None:
        return ""
    L = T["en" if idioma == "en" else "es"]
    filas = "".join(
        f"<tr><td>{html.escape(str(h.get('regla', '')))}</td><td>{html.escape(str(h.get('archivo', '')))}</td>"
        f"<td>{html.escape(str(h['linea'])) if h.get('linea') not in (None, '') else html.escape(L['sin_linea'])}</td></tr>"
        for h in r["hallazgos"][:MAXIMO])
    mas = ""
    if r["total"] > MAXIMO:
        mas = f"<p>{html.escape(L['mas'].format(n=r['total'] - MAXIMO))}</p>"
    cab = "".join(f"<th scope='col'>{html.escape(c)}</th>" for c in L["cols"])
    resumen = L["resumen"].format(ahora=r["ahora"][:10], antes=r["antes"][:10], n=r["total"])
    return (f"<section class='regreso' role='alert' aria-labelledby='regreso-t'>"
            f"<h2 id='regreso-t'>▲ {html.escape(L['titulo'])}</h2><p>{html.escape(resumen)}</p>"
            f"<table><caption class='vacio'>{html.escape(L['tabla'])}</caption><thead><tr>{cab}</tr></thead>"
            f"<tbody>{filas}</tbody></table>{mas}</section>")


# --- Sección del panel «Qué cambió desde el último escaneo» (R25.4) -----------------------------------------------
# Usa los mismos datos que el resumen del dueño y la herramienta MCP `comparar` (`cambios()` / `_cambios_de`).
MAX_FILAS = 10   # tope de filas del detalle: con 10 000+ hallazgos el index.html sigue bajo 1 MB

TC = {
    "es": {
        "sin_2": "Todavía no hay con qué comparar: hay {n} escaneo(s) guardado(s) y se necesitan al menos 2 del mismo objetivo. "
                 "Vuelve a escanear después de hacer cambios y aquí verás qué se arregló, qué es nuevo y qué regresó.",
        "intro": "Entre el escaneo del {antes} y el del {ahora}. Solo cuenta rojo y amarillo, y cada tipo se compara con su propio escaneo anterior.",
        "cols": ["Tipo", "Comparado", "Nuevos", "Resueltos", "Regresaron"],
        "celda": "{rojo} rojo / {amarillo} amarillo",
        "tabla": "Cambios por tipo de escaneo",
        "tipos": {"codigo": "Código", "red": "Red"}, "otro": "Otro",
        "comparado": "{antes} a {ahora}",
        "cols_d": ["Qué pasó", "Nivel", "Regla", "Dónde"],
        "tabla_d": "Detalle de los cambios",
        "muestra": "Se muestran {x} de {n}.",
        "ver_mas": "Para ver todos, usa el reporte técnico o la herramienta comparar de tu IA.",
        "sin_cambios": "No hubo cambios en rojo ni en amarillo.",
    },
    "en": {
        "sin_2": "Nothing to compare yet: there are {n} saved scan(s) and at least 2 of the same target are needed. "
                 "Scan again after making changes and you will see here what was fixed, what is new and what came back.",
        "intro": "Between the scan of {antes} and the scan of {ahora}. Only red and yellow count, and each type is compared with its own previous scan.",
        "cols": ["Type", "Compared", "New", "Fixed", "Came back"],
        "celda": "{rojo} red / {amarillo} yellow",
        "tabla": "Changes by scan type",
        "tipos": {"codigo": "Code", "red": "Network"}, "otro": "Other",
        "comparado": "{antes} to {ahora}",
        "cols_d": ["What happened", "Level", "Rule", "Where"],
        "tabla_d": "Detail of the changes",
        "muestra": "Showing {x} of {n}.",
        "ver_mas": "To see them all, use the technical report or the compare tool in your AI assistant.",
        "sin_cambios": "There were no changes in red or yellow.",
    },
}


def seccion_cambios_html(escaneos: list[dict], idioma: str = "es") -> str:
    """Sección del panel: nuevos, resueltos y regresaron, por tipo (código/red). Sin código del cliente."""
    idioma = "en" if idioma == "en" else "es"
    L, C = TC[idioma], _tx.CAMBIOS[idioma]
    e = html.escape
    c = cambios(escaneos)
    titulo = f"<h2 id='cambios-t'>{e(C['titulo'])}</h2>"
    if c is None:
        return (f"<section class='cambios' aria-labelledby='cambios-t'>{titulo}"
                f"<p class='vacio'>{e(L['sin_2'].format(n=len(escaneos)))}</p></section>")
    def nombre(t):
        return L["tipos"].get(t, L["otro"])
    filas = ""
    for t in sorted(c["por_tipo"], key=lambda t: (t not in L["tipos"], t)):
        pt = c["por_tipo"][t]
        cel = "".join(f"<td>{e(L['celda'].format(**pt['conteo'][k]))}</td>" for k in ("nuevo", "arreglado", "regreso"))
        comp = L["comparado"].format(antes=pt["antes"][:10], ahora=pt["ahora"][:10])
        filas += f"<tr><th scope='row'>{e(nombre(t))}</th><td>{e(comp)}</td>{cel}</tr>"
    cab = "".join(f"<th scope='col'>{e(x)}</th>" for x in L["cols"])
    partes = [f"<p>{e(L['intro'].format(antes=c['antes'][:10], ahora=c['ahora'][:10]))}</p>",
              f"<table><caption class='vacio'>{e(L['tabla'])}</caption><thead><tr>{cab}</tr></thead><tbody>{filas}</tbody></table>"]
    det = c["detalle"]
    if not det:
        partes.append(f"<p>{e(L['sin_cambios'])}</p>")
    else:
        fs = ""
        for d in det[:MAX_FILAS]:
            donde = d["archivo"] + (f":{d['linea']}" if d.get("linea") not in (None, "") else f" ({C['sin_linea']})")
            fs += (f"<tr><td>{e(C['etiqueta'][d['tipo']])} ({e(nombre(d['origen']))})</td><td>{e(C['nivel'][d['nivel']])}</td>"
                   f"<td>{e(d['regla'])}</td><td>{e(donde)}</td></tr>")
        cab_d = "".join(f"<th scope='col'>{e(x)}</th>" for x in L["cols_d"])
        partes.append(f"<table><caption class='vacio'>{e(L['tabla_d'])}</caption><thead><tr>{cab_d}</tr></thead><tbody>{fs}</tbody></table>")
        if len(det) > MAX_FILAS:
            partes.append(f"<p>{e(L['muestra'].format(x=MAX_FILAS, n=len(det)))} {e(L['ver_mas'])}</p>")
    return f"<section class='cambios' aria-labelledby='cambios-t'>{titulo}{''.join(partes)}</section>"
