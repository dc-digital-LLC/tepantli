"""Sección «México»: lo que dicen las autoridades sobre criptografía postcuántica (R5.9).

Lee `datos/normas-mx.json` (solo fuentes oficiales o de la propia organización; nada inventado).
Si no hay nada con fuente, o el archivo no existe, dice que no hay obligación pública y que el SAT y los
bancos dependen de sus proveedores. Nunca dice que alguien «cumple»: es un inventario.
Solo biblioteca estándar, sin red.
"""
from __future__ import annotations

from ..seguro import cargar_json_tope

import json
import pathlib
import re

from .. import recursos as _recursos
from .resumen import sin_promesas

from . import textos as _tx

TITULO = _tx.MEXICO["titulo"]
TITULO_DUENO = _tx.MEXICO["titulo_dueno"]
SIN_OBLIGACION = _tx.MEXICO["sin_obligacion"]


def buscar(ruta: str | None = None):
    if ruta:
        return pathlib.Path(ruta) if pathlib.Path(ruta).is_file() else None
    return _recursos.buscar("normas-mx.json")   # solo el del paquete (S52-04: no se lee ./datos/)


def cargar(ruta: str | None = None) -> dict | None:
    p = buscar(ruta)
    if p is None:
        return None
    try:
        d = cargar_json_tope(p)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def _sitio(url: str) -> str:
    m = re.match(r"^[a-z]+://([^/:?#]+)", str(url), re.I)
    return (m.group(1) if m else "").removeprefix("www.")


def _items(d: dict | None) -> list[dict]:
    out = []
    for it in (d or {}).get("requisitos") or []:
        if not isinstance(it, dict):
            continue
        fuentes = [f for f in it.get("fuentes") or [] if isinstance(f, dict) and f.get("url")]
        if not fuentes:                       # sin fuente no se afirma nada
            continue
        out.append({"id": it.get("id", ""), "nombre": sin_promesas(it.get("nombre", "")),
                    "autoridad": sin_promesas(it.get("autoridad", "")), "tipo": sin_promesas(it.get("tipo", "")),
                    "que_pide": sin_promesas(it.get("que_pide", "")), "fecha": str(it.get("fecha") or ""),
                    "verificado": str(it.get("estado", "")).lower() in ("verificado", "verified", "confirmado"),
                    "dueno": sin_promesas(it.get("dueno", "")),
                    "por_confirmar": [sin_promesas(x) for x in it.get("por_confirmar") or []],
                    # Solo el sitio y el título: los reportes no llevan enlaces (la URL completa está en normas-mx.json).
                    "fuente": f"{sin_promesas(fuentes[0].get('titulo') or '')} ({_sitio(fuentes[0]['url'])})"})
    return out


def seccion(d: dict | None) -> dict:
    """Datos de la sección: `hay_fuentes`, `obligacion` (False salvo que el archivo diga otra cosa), frase e items."""
    items = _items(d)
    res = (d or {}).get("resumen_busqueda") or {}
    obligacion = bool(res.get("obligacion_publica_postcuantica", False)) if items else False
    return {"hay_fuentes": bool(items), "obligacion": obligacion, "consulta": str((d or {}).get("actualizado", "")),
            "frase": sin_promesas(res.get("texto") or "") if items and not obligacion and res.get("texto") else SIN_OBLIGACION,
            "items": items}


def linea_dueno(s: dict) -> str | None:
    """Una línea sencilla para el resumen del dueño (`s` = resultado de `seccion`); None si no hay datos."""
    if not s["hay_fuentes"]:
        return None
    fecha = s["consulta"] or "la fecha de la consulta"
    hay_llamado = any("industria" in i["tipo"] or "guía" in i["tipo"] for i in s["items"])
    if s["obligacion"]:
        return (f"Al {fecha} hay autoridades en México que ya piden pasar a protección contra computadoras cuánticas; "
                "pregunte a su equipo qué le toca. Detalle en el reporte técnico.")
    base = f"Al {fecha} no encontramos una obligación pública en México de pasar a protección contra computadoras cuánticas."
    if hay_llamado:
        base += " Sí hay un llamado de la Asociación de Internet MX (Consejo Quantum Safe México) para prepararse."
    dato = " ".join(i["dueno"] for i in s["items"] if i.get("dueno"))
    return base + (f" {dato}" if dato else "") + " Lo del SAT y los bancos depende de lo que ofrezcan sus proveedores."


def a_markdown(s: dict) -> list[str]:
    """Líneas de la sección «México» (`s` = resultado de `seccion`)."""
    L = [f"## {TITULO}", ""]
    if not s["hay_fuentes"]:
        return L + [SIN_OBLIGACION, ""]
    L += [f"{s['frase']}", "", f"Consulta hecha el {s['consulta']}. Solo se usan fuentes oficiales o de la propia organización.", "",
          "| Quién | Qué hay | Estado | Fuente |", "|---|---|---|---|"]
    for i in s["items"]:
        estado = "verificado" if i["verificado"] else "por confirmar"
        L.append(f"| {i['autoridad']} | {i['nombre']}: {i['que_pide']} | {estado} | {i['fuente']} |".replace("\n", " "))
    pend = [(i["autoridad"], p) for i in s["items"] for p in i["por_confirmar"]]
    if pend:
        L += ["", "**Por confirmar:**", ""] + [f"- {a}: {p}" for a, p in pend]
    return L + [""]
