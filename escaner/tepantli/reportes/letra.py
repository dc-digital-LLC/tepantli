"""Letra A–E del reporte del dueño (O-057, punto #1 de project docs).

Idea propia de Tepantli: los pesos de otras herramientas no están validados, así que la fórmula es nuestra, es
sencilla y se escribe completa en el reporte (ES/EN). Combina tres cosas más una penalización:

  exposición          rojos y amarillos (temas abiertos)
  capacidad de cambio qué parte de los lugares abiertos tiene un arreglo guiado de Tepantli
  dependencia         qué parte de los lugares abiertos depende de un tercero (proveedor)
  sin evidencia       áreas que no se escanearon (código, red): nunca mejoran la letra

Función pura (`calcular`): sin red, sin archivos, sin hora. Es una guía de prioridad, no una certificación ni una
promesa de cumplimiento. Solo biblioteca estándar.
"""
from __future__ import annotations

PESO_ROJO = 12
PESO_AMARILLO = 4
TOPE_EXPOSICION = 60
TOPE_CAPACIDAD = 20
TOPE_DEPENDENCIA = 20
PUNTOS_SIN_EVIDENCIA = 10
TOPE_SIN_EVIDENCIA = 20
LIMITES = (("A", 10), ("B", 25), ("C", 45), ("D", 65))      # puntos de riesgo hasta ese valor (incluido); más = E
LETRAS = ("A", "B", "C", "D", "E")
TECHO_ROJO = "C"          # con un rojo CRÍTICO (roto hoy) no pasa de C; un rojo «alto» (riesgo cuántico) no topa (O-076)
TECHO_SIN_EVIDENCIA = "B"  # con algo sin escanear no pasa de B
AREAS = ("codigo", "red")
_TIPO_A_AREA = {"codigo": "codigo", "sbom": "codigo", "red": "red"}

TEXTOS = {
    "es": {
        "titulo": "Calificación (letra A–E)",
        "linea": "Letra {letra}: {sig}. Qué hacer: {hacer} (Puntos de riesgo: {puntos}; menos puntos es mejor.)",
        "sin_letra": "Sin letra: no hay ningún escaneo de código ni de red, así que no hay evidencia para calificar.",
        "sig": {"A": "muy poca exposición", "B": "exposición baja", "C": "exposición media, con plan pendiente",
                "D": "exposición alta", "E": "exposición muy alta"},
        "hacer_letra": {"A": "solo vuelva a escanear de vez en cuando para que no aparezcan cosas nuevas.",
                        "B": "termine lo pendiente de la lista de abajo y vuelva a escanear.",
                        "C": "pida a su equipo técnico un plan con fechas para los temas en rojo.",
                        "D": "ponga a su equipo técnico a trabajar en los temas en rojo, empezando por el primero de abajo.",
                        "E": "empiece ya por los 3 problemas de abajo: pida a su equipo técnico una fecha para cada uno."},
        "desglose": ("Así se reparten los puntos: temas abiertos {e}; lugares sin arreglo guiado {c}; "
                     "lugares que dependen de un proveedor {d}; áreas sin escanear {s}."),
        "areas": {"codigo": "código y dependencias", "red": "red y servidores"},
        "sin_ev": "No se escaneó: {lista}. Lo que no se escanea no mejora la letra; escanéelo para tener una letra más completa.",
        "techo_rojo": "Tope aplicado: hay al menos un rojo crítico (algo ya roto hoy), así que la letra no pasa de {t}.",
        "techo_sin": "Tope aplicado: hay áreas sin escanear, así que la letra no pasa de {t}.",
        "formula": ("Cómo se calcula (se suman puntos de riesgo; menos puntos es mejor): "
                    "cada tema en rojo suma {pr} y cada tema en amarillo suma {pa} (máximo {te}); "
                    "hasta {tc} puntos más si muchos lugares abiertos NO tienen arreglo guiado; "
                    "hasta {td} más si dependen de un proveedor; "
                    "y {ps} por cada área sin escanear (máximo {ts}). "
                    "Letra según el total: A hasta {a}, B hasta {b}, C hasta {c}, D hasta {d}, E más de {d}. "
                    "Topes: con un tema en rojo crítico (ya roto hoy: RSA de menos de 2048 bits, SHA-1 o MD5, TLS 1.0/1.1, DES, RC4…) la letra no pasa de {tr}; un rojo alto (solo riesgo cuántico, como TLS sin ML-KEM) suma puntos pero no topa; con algo sin escanear no pasa de {tsn}. "
                    "Es una guía para decidir por dónde empezar, no una promesa; un experto en seguridad debe revisarla."),
    },
    "en": {
        "titulo": "Grade (letter A–E)",
        "linea": "Grade {letra}: {sig}. What to do: {hacer} (Risk points: {puntos}; fewer points is better.)",
        "sin_letra": "No grade: there is no code or network scan, so there is no evidence to grade.",
        "sig": {"A": "very little exposure", "B": "low exposure", "C": "medium exposure, plan pending",
                "D": "high exposure", "E": "very high exposure"},
        "hacer_letra": {"A": "just rescan from time to time so nothing new slips in.",
                        "B": "finish what is left on the list below and rescan.",
                        "C": "ask your technical team for a plan with dates for the red topics.",
                        "D": "have your technical team work on the red topics, starting with the first one below.",
                        "E": "start now with the 3 problems below: ask your technical team for a date for each one."},
        "desglose": ("This is how the points add up: open topics {e}; places with no guided fix {c}; "
                     "places that depend on a vendor {d}; areas not scanned {s}."),
        "areas": {"codigo": "code and dependencies", "red": "network and servers"},
        "sin_ev": "Not scanned: {lista}. What is not scanned never improves the grade; scan it to get a more complete grade.",
        "techo_rojo": "Cap applied: there is at least one critical red item (something already broken today), so the grade is not better than {t}.",
        "techo_sin": "Cap applied: some areas were not scanned, so the grade is not better than {t}.",
        "formula": ("How it is calculated (risk points are added up; fewer points is better): "
                    "each red topic adds {pr} and each yellow topic adds {pa} (maximum {te}); "
                    "up to {tc} more if many open places have NO guided fix; "
                    "up to {td} more if they depend on a vendor; "
                    "and {ps} for each area not scanned (maximum {ts}). "
                    "Grade by total: A up to {a}, B up to {b}, C up to {c}, D up to {d}, E above {d}. "
                    "Caps: with a critical red topic (already broken today: RSA under 2048 bits, SHA-1 or MD5, TLS 1.0/1.1, DES, RC4…) the grade is not better than {tr}; a high red (quantum risk only, such as TLS without ML-KEM) adds points but no cap; with anything unscanned it is not better than {tsn}. "
                    "It is a guide for deciding where to start, not a promise; a qualified security expert should review it."),
    },
}


def _peor(letra: str, techo: str) -> str:
    return LETRAS[max(LETRAS.index(letra), LETRAS.index(techo))]


def letra_de_puntos(puntos: int) -> str:
    for letra, hasta in LIMITES:
        if puntos <= hasta:
            return letra
    return "E"


def areas_con_evidencia(resultados: list[dict]) -> list[str]:
    """Áreas (`codigo`, `red`) que tienen al menos un escaneo entre los resultados."""
    vistas = {_TIPO_A_AREA[r.get("tipo")] for r in resultados if r.get("tipo") in _TIPO_A_AREA}
    return [a for a in AREAS if a in vistas]


def calcular(rojos: int, amarillos: int, abiertos: int, arreglables: int, de_terceros: int,
             con_evidencia: list[str] | tuple[str, ...], criticos: int | None = None) -> dict:
    """Letra y desglose. `rojos`/`amarillos`: temas abiertos; `abiertos`/`arreglables`/`de_terceros`: lugares.

    `criticos` (O-076): cuántos de los `rojos` son «críticos» (rotos hoy); solo esos topan la letra en C. Sin el dato
    (None) se supone que todos lo son, como antes.

    Sin ninguna área con evidencia no hay letra (`letra` es None). Más rojos, más amarillos, menos arreglos o más
    terceros nunca mejoran la letra; un área sin escanear tampoco.
    """
    rojos, amarillos = max(0, int(rojos)), max(0, int(amarillos))
    criticos = rojos if criticos is None else min(max(0, int(criticos)), rojos)
    abiertos = max(0, int(abiertos))
    arreglables = min(max(0, int(arreglables)), abiertos)
    de_terceros = min(max(0, int(de_terceros)), abiertos)
    sin_ev = [a for a in AREAS if a not in set(con_evidencia)]
    if len(sin_ev) == len(AREAS):
        return {"letra": None, "puntos": None, "sin_evidencia": sin_ev, "desglose": None, "topes": []}
    e = min(TOPE_EXPOSICION, PESO_ROJO * rojos + PESO_AMARILLO * amarillos)
    c = round(TOPE_CAPACIDAD * (1 - arreglables / abiertos)) if abiertos else 0
    d = round(TOPE_DEPENDENCIA * de_terceros / abiertos) if abiertos else 0
    s = min(TOPE_SIN_EVIDENCIA, PUNTOS_SIN_EVIDENCIA * len(sin_ev))
    puntos = e + c + d + s
    letra = letra_de_puntos(puntos)
    topes = []
    if criticos:
        nueva = _peor(letra, TECHO_ROJO)
        if nueva != letra:
            topes.append("rojo")
        letra = nueva
    if sin_ev:
        nueva = _peor(letra, TECHO_SIN_EVIDENCIA)
        if nueva != letra:
            topes.append("sin_evidencia")
        letra = nueva
    return {"letra": letra, "puntos": puntos, "sin_evidencia": sin_ev, "topes": topes,
            "rojos_criticos": criticos, "rojos_altos": rojos - criticos,
            "desglose": {"exposicion": e, "capacidad": c, "dependencia": d, "sin_evidencia": s}}


def formula(idioma: str = "es") -> str:
    T = TEXTOS["en" if idioma == "en" else "es"]
    (a, ha), (b, hb), (c, hc), (d, hd) = LIMITES
    return T["formula"].format(pr=PESO_ROJO, pa=PESO_AMARILLO, te=TOPE_EXPOSICION, tc=TOPE_CAPACIDAD,
                               td=TOPE_DEPENDENCIA, ps=PUNTOS_SIN_EVIDENCIA, ts=TOPE_SIN_EVIDENCIA,
                               a=ha, b=hb, c=hc, d=hd, tr=TECHO_ROJO, tsn=TECHO_SIN_EVIDENCIA)


def titulo(idioma: str = "es") -> str:
    return TEXTOS["en" if idioma == "en" else "es"]["titulo"]


def lineas(d: dict | None, idioma: str = "es") -> list[str]:
    """Líneas de texto para el reporte (la fórmula va siempre al final)."""
    if not d:
        return []
    T = TEXTOS["en" if idioma == "en" else "es"]
    out = []
    if d["letra"] is None:
        out.append(T["sin_letra"])
    else:
        out.append(T["linea"].format(letra=d["letra"], sig=T["sig"][d["letra"]], hacer=T["hacer_letra"][d["letra"]],
                                     puntos=d["puntos"]))
        g = d["desglose"]
        out.append(T["desglose"].format(e=g["exposicion"], c=g["capacidad"], d=g["dependencia"], s=g["sin_evidencia"]))
    if d["sin_evidencia"]:
        out.append(T["sin_ev"].format(lista=", ".join(T["areas"][a] for a in d["sin_evidencia"])))
    if "rojo" in d["topes"]:
        out.append(T["techo_rojo"].format(t=TECHO_ROJO))
    if "sin_evidencia" in d["topes"]:
        out.append(T["techo_sin"].format(t=TECHO_SIN_EVIDENCIA))
    out.append(formula(idioma))
    return out


def es_critico(g: dict) -> bool:
    """¿El tema (grupo de hallazgos) tiene algún rojo «crítico» (roto hoy)? (O-076, `semaforo_uso.gravedad`)"""
    from .. import semaforo_uso as _uso
    return any(_uso.gravedad(h) == _uso.CRITICO for h in g["hallazgos"] if h.get("nivel") == "rojo")


def desde_grupos(propios: list[dict], ajenos: list[dict], resultados: list[dict], arreglable) -> dict:
    """Arma la letra desde los grupos de `resumen_dueno` (`propios` y `ajenos`; cada uno con `nivel` y `hallazgos`).

    `arreglable(hallazgo) -> bool` dice si el hallazgo tiene arreglo guiado.
    """
    rojos = sum(1 for g in propios if g["nivel"] == "rojo")
    criticos = sum(1 for g in propios if g["nivel"] == "rojo" and es_critico(g))
    amarillos = sum(1 for g in propios if g["nivel"] == "amarillo") + len(ajenos)
    lugares_propios = [h for g in propios for h in g["hallazgos"]]
    terceros = sum(len(g["hallazgos"]) for g in ajenos)
    return calcular(rojos, amarillos, len(lugares_propios) + terceros,
                    sum(1 for h in lugares_propios if arreglable(h)), terceros, areas_con_evidencia(resultados),
                    criticos=criticos)


# --- `--fallar-con LETRA` (R35.6): para el CI -------------------------------------------------------------
AVISO_SIN_LETRA = {
    "es": "Aviso: --fallar-con no pudo evaluarse porque no hay letra (no hay evidencia: ningún escaneo de código ni de red). No falla.",
    "en": "Notice: --fallar-con could not be evaluated because there is no grade (no evidence: no code or network scan). It does not fail.",
}
AVISO_FALLA = {
    "es": "--fallar-con {u}: la letra es {l}, que es {u} o peor. Sale con código 1.",
    "en": "--fallar-con {u}: the grade is {l}, which is {u} or worse. Exiting with code 1.",
}


def evaluar_fallar_con(d: dict | None, umbral: str | None, idioma: str = "es") -> tuple[int, str | None]:
    """(código de salida, aviso) para `--fallar-con`. `d` es `resumen_dueno(...)["letra"]`; sin umbral no hace nada.

    Falla (1) si la letra es `umbral` o peor; sin letra (sin evidencia) no falla, pero avisa en ES/EN.
    """
    if not umbral:
        return 0, None
    idi = "en" if idioma == "en" else "es"
    umbral = umbral.upper()
    if umbral not in LETRAS:
        raise ValueError(f"--fallar-con: letra no válida {umbral!r}; usa una de {', '.join(LETRAS)}")
    actual = (d or {}).get("letra")
    if actual is None:
        return 0, AVISO_SIN_LETRA[idi]
    if LETRAS.index(actual) >= LETRAS.index(umbral):
        return 1, AVISO_FALLA[idi].format(u=umbral, l=actual)
    return 0, None


def agregar_opcion(parser) -> None:
    """Agrega `--fallar-con LETRA` a un subcomando (el mismo texto y la misma validación en todos)."""
    parser.add_argument("--fallar-con", metavar="LETRA", type=lambda v: v.strip().upper(), choices=LETRAS, default=None,
                        help="para CI: sale con código 1 si la letra A–E del reporte del dueño es esta o peor (p. ej. D); "
                             "sin letra (sin evidencia) no falla pero lo avisa")
