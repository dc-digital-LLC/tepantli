"""Sección «Por tipo de hallazgo» del reporte técnico ES/EN (R18.5).

Por cada familia (KMS, VPN, servicios, malla, móvil, SIM, IAC, scripts, JWT...) y solo en producción: conteo
rojo/amarillo/verde, los 5 archivos con más pendientes (ruta y línea, nunca código) y el arreglo sugerido (con el
comando de `pqc-scan arreglar` si existe). La familia sale de `plan.familia_hallazgo`, la misma del inventario del
panel, así que los números coinciden. Solo biblioteca estándar.
"""
from __future__ import annotations

from . import plan as _plan
from . import textos as _tx

MAX_ARCHIVOS = 5
MAX_LINEAS = 3
_ORDEN = {"rojo": 0, "amarillo": 1, "verde": 2}


def _en_produccion(h: dict) -> bool:
    return (h.get("contexto") or "produccion") == "produccion"


def _donde(h: dict) -> str:
    return h.get("archivo") or h.get("objetivo") or ""


def por_familia(hallazgos: list[dict], idioma: str = "es") -> list[dict]:
    en = idioma == "en"
    grupos: dict[str, list[dict]] = {}
    for h in hallazgos:
        if _en_produccion(h):
            grupos.setdefault(_plan.familia_hallazgo(h), []).append(h)
    out = []
    for cod, hs in grupos.items():
        cuenta = {n: sum(1 for h in hs if h.get("nivel") == n) for n in ("rojo", "amarillo", "verde")}
        pendientes = [h for h in hs if h.get("nivel") in ("rojo", "amarillo")]
        por_arch: dict[str, list[dict]] = {}
        for h in pendientes:
            if _donde(h):
                por_arch.setdefault(_donde(h), []).append(h)
        archivos = []
        for ruta, lst in sorted(por_arch.items(), key=lambda kv: (-len(kv[1]), -sum(1 for h in kv[1] if h["nivel"] == "rojo"), kv[0]))[:MAX_ARCHIVOS]:
            lineas = sorted({int(h["linea"]) for h in lst if h.get("linea")})
            archivos.append({"ruta": ruta, "hallazgos": len(lst), "lineas": lineas[:MAX_LINEAS],
                             "lineas_mas": max(0, len(lineas) - MAX_LINEAS)})
        peor = min(pendientes or hs, key=lambda h: _ORDEN.get(h.get("nivel"), 3))
        texto = peor.get("arreglo_en") if en else peor.get("arreglo_es")
        cmd = _tx.COMANDO_FAMILIA.get(cod)
        if cmd:
            a = archivos[0]["ruta"] if archivos else "ARCHIVO"
            cmd = cmd.format(a=a)
        out.append({"familia": cod, "nombre": _tx.nombre_familia(cod, idioma), **cuenta, "archivos": archivos,
                    "arreglo": (_tx.neutralizar(texto, "en") if en else _tx.neutralizar(_tx.suave(texto), "es")) if texto else "",
                    "comando": cmd})
    return sorted(out, key=lambda f: (-f["rojo"], -f["amarillo"], f["nombre"].lower(), f["familia"]))


def a_markdown(familias: list[dict], idioma: str = "es") -> list[str]:
    T = _tx.FAMILIAS[idioma]
    L = [f"## {T['titulo']}", "", T["intro"], ""]
    if not familias:
        return L + [T["vacio"], ""]
    for f in familias:
        L += [f"### {f['nombre']}", "", T["conteo"].format(rojo=f["rojo"], amarillo=f["amarillo"], verde=f["verde"]), ""]
        if f["archivos"]:
            L.append(T["archivos"])
            for a in f["archivos"]:
                ln = ", ".join(T["linea"].format(n=n) for n in a["lineas"])
                if a["lineas_mas"]:
                    ln += f" +{a['lineas_mas']}"
                L.append(f"- `{a['ruta']}`" + (f" ({ln})" if ln else "") + f": {T['hallazgos'].format(n=a['hallazgos'])}")
            L.append("")
        L.append(f"{T['arreglo']} {f['arreglo'] or T['sin_arreglo']}")
        if f["comando"]:
            L += ["", f"{T['comando']} `{f['comando']}`"]
        L.append("")
    return L
