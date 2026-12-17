"""Reporte técnico en español: matriz de riesgo (Mosca) y hoja de ruta.

Usa el cálculo común de `plan.py` (los mismos números que el reporte en inglés para EUA) y solo
le pone palabras en español. Nunca incluye código del cliente: solo regla, algoritmo, ruta y línea.
Nunca dice que algo está «certificado» ni que «cumple»: es un inventario y plan.
Solo biblioteca estándar, sin red.
"""
from __future__ import annotations

import re

from ..texto_seguro import blindar_md
from . import plan as _plan
from . import resumen_en as _en
from .resumen import AVISO, mes_anio, nota_en, sin_promesas
from . import textos as _tx
from . import familias as _familias
from . import cambios as _cambios

TITULO = "Reporte técnico postcuántico: matriz de riesgo y hoja de ruta"
TITULO_EN = "Technical post-quantum report: risk matrix and roadmap"

# Palabras que no se usan como promesa (se revisan fuera del aviso fijo).
PROHIBIDAS = re.compile(_tx.PROHIBIDAS_ES, re.I)

# Nombre y «cambiar por» de cada familia de regla (solo texto; los números están en plan.FAM_NUM).
_FAM_ES: dict[str, tuple[str, str]] = {
    "RSA": (_tx.NOMBRE_FAMILIA["RSA"][0], "ML-KEM (FIPS 203) para proteger; ML-DSA (FIPS 204) o SLH-DSA (FIPS 205) para firmar"),
    "ECC": (_tx.NOMBRE_FAMILIA["ECC"][0], "ML-KEM (FIPS 203) o combinado X25519MLKEM768; ML-DSA (FIPS 204) para firmar"),
    "DH": (_tx.NOMBRE_FAMILIA["DH"][0], "ML-KEM (FIPS 203) o combinado X25519MLKEM768"),
    "DSA": (_tx.NOMBRE_FAMILIA["DSA"][0], "ML-DSA (FIPS 204)"),
    "JWT": (_tx.NOMBRE_FAMILIA["JWT"][0], "ML-DSA (FIPS 204) cuando la librería lo permita; mientras tanto, acortar la duración"),
    "SSH": (_tx.NOMBRE_FAMILIA["SSH"][0], "Intercambio combinado (p. ej. mlkem768x25519-sha256); renovar llaves viejas"),
    "TLS": (_tx.NOMBRE_FAMILIA["TLS"][0], "TLS 1.3 con X25519MLKEM768 combinado; quitar versiones menores a 1.2"),
    "NUBE": (_tx.NOMBRE_FAMILIA["NUBE"][0], "Política de la nube con ML-KEM combinado (las que llevan «PQ»)"),
    "CERT": (_tx.NOMBRE_FAMILIA["CERT"][0], "Renovar; planear credenciales con ML-DSA cuando la autoridad y los clientes lo permitan"),
    "OSSL": (_tx.NOMBRE_FAMILIA["OSSL"][0], "Agregar llaves de prueba ML-DSA cuando la herramienta lo permita"),
    "PEM": (_tx.NOMBRE_FAMILIA["PEM"][0], "Identificar el algoritmo y confirmar que no hay llaves privadas reales"),
    "MD5": (_tx.NOMBRE_FAMILIA["MD5"][0], "SHA-256 o SHA-3 donde sea para seguridad; documentar los usos que no lo son"),
    "SHA1": (_tx.NOMBRE_FAMILIA["SHA1"][0], "SHA-256 o SHA-3"),
    "DEP": (_tx.NOMBRE_FAMILIA["DEP"][0], "Actualizar a una versión con soporte postcuántico"),
    "PQ": (_tx.NOMBRE_FAMILIA["PQ"][0], "Revisar la configuración"),
    "ALERTA": (_tx.NOMBRE_FAMILIA["ALERTA"][0], "Revisar el detalle de la alerta"),
    "SIM": (_tx.NOMBRE_FAMILIA["SIM"][0], "AES-256-GCM o ChaCha20-Poly1305; volver a cifrar los datos guardados"),
}
_GEN_ES = ("Criptografía vieja", "Cambiar por los algoritmos postcuánticos de NIST (FIPS 203/204/205)")
_NIVEL = {"High": "Alto", "Medium": "Medio", "Low": "Bajo"}
_DIF = {"easy": "fácil", "medium": "mediana", "hard": "difícil"}
_NIVEL_EN = {k: k for k in _NIVEL}                      # High / Medium / Low
_DIF_EN = {"easy": "easy", "medium": "medium", "hard": "hard"}
_MAX_DONDE = 4


def _t(texto) -> str:
    return sin_promesas(texto)


def _nota_proveedor(clave: str, motivo) -> str:
    if isinstance(motivo, dict):
        motivo = motivo.get("es") or motivo.get("en") or ""
    return _t(motivo)


def datos(resultados: list[dict], excepciones: dict | None = None, plan: dict | None = None,
          proveedores: list[dict] | None = None, historial: list[dict] | None = None, idioma: str = "es",
          usar_mexico: bool = True, cambios: dict | None = None) -> dict:
    """Todos los datos del reporte (matriz, etapas, avance) con textos en español o en inglés.

    Los números salen siempre de `plan.analizar` (los mismos en los dos idiomas). En inglés los textos
    se reutilizan de `eua.py` (nombres, «cambiar por», método, estados, aviso) y de `resumen_en.py`.
    """
    if idioma not in ("es", "en"):
        raise ValueError("idioma debe ser 'es' o 'en'")
    en = idioma == "en"
    excepciones = excepciones or {}
    an = _plan.analizar(resultados, excepciones, plan, historial)
    if en:
        from . import eua
        pl = an["plan"]
        nota = lambda c: eua.neutral(nota_en(c, excepciones[c], pl))  # noqa: E731
        niv, dif, tx = _NIVEL_EN, _DIF_EN, eua.neutral
    else:
        nota = lambda c: _nota_proveedor(c, excepciones[c])  # noqa: E731
        niv, dif, tx = _NIVEL, _DIF, _t
    provs = proveedores or []
    filas = []
    for g in an["filas"]:
        h = g["_h"]
        if en:
            fam = eua._FAM.get(g["family"], eua._FAM_GEN)
            nombre, destino = eua._nombre_en(h), fam["destino"]
            que = nombre
        else:
            nombre, destino = _FAM_ES.get(g["family"], (h.get("algoritmo") or _tx.nombre_familia(g["family"], "es"), _GEN_ES[1]))
            tam = (h.get("evidencia") or {}).get("tamano")
            que = f"{nombre} ({tam} bits)" if tam and g["family"] in ("RSA", "DH", "DSA") else nombre
        filas.append({
            "regla": g["rule"], "que": que,
            "cambiar_por": destino, "nivel": niv[g["risk"]], "puntos": g["score"],
            "sensibilidad": g["sensitivity"], "criticidad": g["criticality"],
            "anios_secreto": g["secrecy_years"], "anios_migrar": g["migration_years"],
            "margen_mosca": g["mosca_margin_years"], "factor_mosca": g["mosca_factor"],
            "dificultad": dif[g["difficulty"]], "etapa": g["stage"], "publico": g["public_facing"],
            "hallazgos": g["findings"], "donde": g["locations"][:_MAX_DONDE],
            "donde_mas": max(0, len(g["locations"]) - _MAX_DONDE),
            "proveedor": None if g["vendor_key"] is None else nota(g["vendor_key"]),
        })
    etapas = []
    for e in an["etapas"]:
        if en:
            nombre_e, desc_e, resp_e = e.get("name", e["id"]), e.get("description", ""), e.get("owner_role", "")
        else:
            x = _plan.texto_etapa_es(e)
            nombre_e, desc_e, resp_e = x["nombre"], x["descripcion"], x["responsable"]
        deps = sorted({nota(c) for c in e["vendor_keys"]})
        if e["id"] == "S3":
            deps += [f"{p['nombre']} ({tx(p['label'] if en else p.get('etiqueta', ''))})" for p in provs]
        if en:
            estado = e.get("status") or (eua.STATUS_EN["S0"] if e["id"] == "S0" else eua.STATUS_EN["S4"] if e["id"] == "S4"
                                         else eua.STATUS_EN["abierta"] if e["open_findings"] else eua.STATUS_EN["sin_pendientes"])
        elif e.get("status_es"):
            estado = e["status_es"]
        elif e["id"] == "S0":
            estado = "En marcha: el inventario sale de este reporte"
        elif e["id"] == "S4":
            estado = "Continuo"
        else:
            estado = "Abierta" if e["open_findings"] else "Sin pendientes"
        etapas.append({"id": e["id"], "nombre": tx(nombre_e), "descripcion": tx(desc_e),
                       "responsable": tx(resp_e), "fecha_objetivo": str(e["target_date"])[:10],
                       "depende_de": list(e.get("depends_on", [])), "pendientes": e["open_findings"],
                       "reglas": e["items"], "proveedores": deps, "estado": estado})
    p = an["progreso"]
    sig = an["siguiente"]
    nombre_sig = None
    if sig:
        nombre_sig = tx(sig.get("name", sig["id"])) if en else _t(_plan.texto_etapa_es(sig)["nombre"])
    from . import mexico
    return {
        "mexico": (mexico.seccion(mexico.cargar() if usar_mexico else None) if not en else None),
        "idioma": idioma, "titulo": TITULO_EN if en else TITULO,
        "aviso": eua.DISCLAIMER if en else AVISO,
        "organizacion": (eua.neutral if en else _t)(an["plan"].get("organization") or ""),
        "fecha_reporte": an["plan"]["report_date"][:10], "fecha_escaneo": an["fecha_scan"][:10],
        "prioridad_general": niv[an["estado"]],
        "conteo": an["cuenta"], "matriz": filas, "etapas": etapas,
        "familias": _familias.por_familia(an["hallazgos"], idioma),
        "siguiente_meta": ({"etapa": sig["id"], "nombre": nombre_sig,
                            "fecha": str(sig["target_date"])[:10]} if sig else None),
        "avance": {"hay_historial": p["con_historial"], "fecha_base": p["baseline_date"][:10],
                   "pendientes_al_inicio": p["baseline_open"], "pendientes_hoy": p["open_now"],
                   "resueltos": p["resolved"], "porcentaje": p["percent_resolved"]},
        "cambios": cambios,   # R25.8: salida de historial.regreso.cambios(); None = sin comparación
        "metodo": {"anio_amenaza": an["plan"]["quantum_threat_year"], "z": an["anios_z"],
                   "anios_migrar": an["plan"]["migration_years"], "umbrales": an["plan"]["risk_thresholds"]},
    }


def _celda(t) -> str:
    return str(t).replace("|", "/").replace("\n", " ")


# Rótulos del Markdown en inglés (el método sale de eua.py; aquí solo los títulos y frases de unión).
def _a_markdown_en(d: dict) -> str:
    from . import eua
    m = d["metodo"]
    L = [f"# {d['titulo']}", ""]
    quien = f"{d['organizacion']} — " if d["organizacion"] else ""
    c = d["conteo"]
    L += [f"**{quien}Report date: {d['fecha_reporte']}** (scan of {d['fecha_escaneo']})", "", f"_{d['aviso']}_", "",
          "This report contains no customer code: it only states the rule, the algorithm, the file and the line.", "",
          f"Overall priority: **{d['prioridad_general']}**. Signals reviewed: {c['rojo'] + c['amarillo'] + c['verde']} "
          f"({c['rojo']} red, {c['amarillo']} yellow, {c['verde']} green).", "",
          "## Risk matrix", "", f"**Formula.** {eua.FORMULA_EN}.", "",
          f"**Mosca calculation.** {eua.MOSCA_EN} Planning assumption: year {m['anio_amenaza']} "
          f"(Z = {m['z']} years from the report date). Years to migrate by difficulty: easy "
          f"{m['anios_migrar'].get('easy')}, medium {m['anios_migrar'].get('medium')}, hard "
          f"{m['anios_migrar'].get('hard')}. Level: High from {m['umbrales']['high']} points, Medium from "
          f"{m['umbrales']['medium']}. {eua.NOTA_METODO_EN}", ""]
    if d["matriz"]:
        L += ["| Level | What | Points | Sens. | Crit. | X | Y | Margin (Z-X-Y) | Difficulty | Stage | Findings | Where |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for f in d["matriz"]:
            donde = "; ".join(f["donde"]) + (f" and {f['donde_mas']} more" if f["donde_mas"] else "")
            que = f"{f['que']} (`{f['regla']}`)" + (" — depends on a vendor" if f["proveedor"] else "")
            L.append(f"| {f['nivel']} | {_celda(que)} | {f['puntos']} | {f['sensibilidad']} | {f['criticidad']} | "
                     f"{f['anios_secreto']} | {f['anios_migrar']} | {f['margen_mosca']} | {f['dificultad']} | "
                     f"{f['etapa']} | {f['hallazgos']} | {_celda(donde)} |")
        L += ["", "**Replace with:**", ""]
        vistos = set()
        for f in d["matriz"]:
            if f["regla"] not in vistos:
                vistos.add(f["regla"])
                L.append(f"- `{f['regla']}`: {f['cambiar_por']}.")
        L.append("")
    else:
        L += ["There are no red or yellow items.", ""]
    L += _familias.a_markdown(d["familias"], "en")
    L += ["## Roadmap", "", "| Stage | What | Owner (by role) | Target date | Depends on | Open | Status |",
          "|---|---|---|---|---|---|---|"]
    for e in d["etapas"]:
        L.append(f"| {e['id']} | {_celda(e['nombre'])} | {_celda(e['responsable'])} | {mes_anio(e['fecha_objetivo'], 'en')} "
                 f"({e['fecha_objetivo']}) | {', '.join(e['depende_de']) or '—'} | {e['pendientes']} | {_celda(e['estado'])} |")
    L.append("")
    for e in d["etapas"]:
        L += [f"### {e['id']}. {e['nombre']}", "", e["descripcion"], ""]
        if e["reglas"]:
            L.append(f"- Rules in this stage: {', '.join('`' + r + '`' for r in e['reglas'])}.")
        if e["proveedores"]:
            L.append("- Depends on vendors:")
            L += [f"  - {_celda(x)}" for x in e["proveedores"]]
        if e["id"] == "S3" and not e["proveedores"]:
            L.append("- No vendor-dependent items were detected.")
        L.append("")
    s = d["siguiente_meta"]
    if s:
        L += [f"**Next milestone:** {s['etapa']} — {s['nombre']}, before {mes_anio(s['fecha'], 'en')}.", ""]
    a = d["avance"]
    L += ["## Progress", ""]
    if a["hay_historial"]:
        L += [f"Against the first scan in the history ({a['fecha_base']}) there were {a['pendientes_al_inicio']} "
              f"open items (red or yellow); today there are {a['pendientes_hoy']}. {a['resueltos']} were resolved "
              f"({a['porcentaje']}%).", ""]
    else:
        L += [f"There is no scan history yet: this is the starting point ({a['pendientes_hoy']} open items). "
              "Each new scan saved in the history measures the progress.", ""]
    lc = _cambios.lineas_tecnico(d.get("cambios"), "en")
    if lc:
        L += [f"## {_tx.CAMBIOS['en']['titulo']}", ""] + [f"- {x}" for x in lc] + [""]
    L += ["---", "", f"_{d['aviso']}_", ""]
    return "\n".join(L)


def a_markdown(d: dict) -> str:
    d = blindar_md(d)  # R19.47: nada del repo se vuelve HTML crudo ni liga activa
    if d.get("idioma") == "en":
        return _a_markdown_en(d)
    L = [f"# {d['titulo']}", ""]
    quien = f"{d['organizacion']} — " if d["organizacion"] else ""
    L += [f"**{quien}Fecha del reporte: {d['fecha_reporte']}** (escaneo del {d['fecha_escaneo']})", "",
          f"_{d['aviso']}_", "",
          "Este reporte no incluye código del cliente: solo dice qué regla, qué algoritmo, en qué archivo "
          "y en qué línea.", ""]
    c = d["conteo"]
    L += [f"Prioridad general: **{d['prioridad_general']}**. Señales revisadas: {c['rojo'] + c['amarillo'] + c['verde']} "
          f"({c['rojo']} en rojo, {c['amarillo']} en amarillo, {c['verde']} en verde).", ""]

    m = d["metodo"]
    L += ["## Matriz de riesgo", "",
          _tx.FORMULA_ES, "",
          _tx.MOSCA_ES.format(anio=m['anio_amenaza'], z=m['z'], facil=m['anios_migrar'].get('easy'),
                              mediana=m['anios_migrar'].get('medium'), dificil=m['anios_migrar'].get('hard'),
                              alto=m['umbrales']['high'], medio=m['umbrales']['medium']), ""]
    if d["matriz"]:
        L += ["| Nivel | Qué | Puntos | Sens. | Crit. | X | Y | Margen (Z−X−Y) | Dificultad | Etapa | Hallazgos | Dónde |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for f in d["matriz"]:
            donde = "; ".join(f["donde"]) + (f" y {f['donde_mas']} más" if f["donde_mas"] else "")
            que = f"{f['que']} (`{f['regla']}`)" + (" — depende de un proveedor" if f["proveedor"] else "")
            L.append(f"| {f['nivel']} | {_celda(que)} | {f['puntos']} | {f['sensibilidad']} | {f['criticidad']} | "
                     f"{f['anios_secreto']} | {f['anios_migrar']} | {f['margen_mosca']} | {f['dificultad']} | "
                     f"{f['etapa']} | {f['hallazgos']} | {_celda(donde)} |")
        L += ["", "**Cambiar por:**", ""]
        vistos = set()
        for f in d["matriz"]:
            if f["regla"] not in vistos:
                vistos.add(f["regla"])
                L.append(f"- `{f['regla']}`: {f['cambiar_por']}.")
        L.append("")
    else:
        L += ["No hay pendientes en rojo ni en amarillo.", ""]

    L += _familias.a_markdown(d["familias"], "es")
    L += ["## Hoja de ruta", "",
          "| Etapa | Qué | Responsable (por rol) | Fecha objetivo | Depende de | Pendientes | Estado |",
          "|---|---|---|---|---|---|---|"]
    for e in d["etapas"]:
        L.append(f"| {e['id']} | {_celda(e['nombre'])} | {_celda(e['responsable'])} | {mes_anio(e['fecha_objetivo'])} "
                 f"({e['fecha_objetivo']}) | {', '.join(e['depende_de']) or '—'} | {e['pendientes']} | {_celda(e['estado'])} |")
    L.append("")
    for e in d["etapas"]:
        L += [f"### {e['id']}. {e['nombre']}", "", e["descripcion"], ""]
        if e["reglas"]:
            L.append(f"- Reglas en esta etapa: {', '.join('`' + r + '`' for r in e['reglas'])}.")
        if e["proveedores"]:
            L.append("- Depende de proveedores:")
            L += [f"  - {_celda(x)}" for x in e["proveedores"]]
        if e["id"] == "S3" and not e["proveedores"]:
            L.append("- No se detectaron temas que dependan de un proveedor.")
        L.append("")
    s = d["siguiente_meta"]
    if s:
        L += [f"**Siguiente meta:** {s['etapa']} — {s['nombre']}, antes de {mes_anio(s['fecha'])}.", ""]

    a = d["avance"]
    L += ["## Avance", ""]
    if a["hay_historial"]:
        L += [f"Contra el primer escaneo del historial ({a['fecha_base']}) había {a['pendientes_al_inicio']} "
              f"pendientes (rojo o amarillo); hoy hay {a['pendientes_hoy']}. Se resolvieron {a['resueltos']} "
              f"({a['porcentaje']} %).", ""]
    else:
        L += [f"Todavía no hay historial de escaneos: este es el punto de partida ({a['pendientes_hoy']} pendientes). "
              "Con cada escaneo nuevo guardado en el historial se mide el avance.", ""]
    lc = _cambios.lineas_tecnico(d.get("cambios"), "es")
    if lc:
        L += [f"## {_tx.CAMBIOS['es']['titulo']}", ""] + [f"- {x}" for x in lc] + [""]
    from . import mexico
    L += mexico.a_markdown(d.get("mexico") or mexico.seccion(None))
    L += ["---", "", f"_{d['aviso']}_", ""]
    return "\n".join(L)


def secciones_markdown(d: dict) -> str:
    """Solo «Matriz de riesgo», «Hoja de ruta» y «Avance» (para pegarlas en un reporte escrito a mano)."""
    t = a_markdown(d)
    i, j = t.index("## Risk matrix" if d.get("idioma") == "en" else "## Matriz de riesgo"), t.rindex("---\n")
    return t[i:j].rstrip() + "\n"
