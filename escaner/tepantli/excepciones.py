"""Excepciones aprobadas (`excepciones.json`): formato viejo y formato nuevo, con fecha, rol y vencimiento.

Formato viejo (sigue funcionando):   {"regla_o_archivo": "motivo"}
Formato nuevo (por excepción):       {"regla_o_archivo": {"motivo": "...", "fecha": "2026-12-01",
                                       "aprobo_rol": "Dirección de TI", "vence": "2027-06-30"}}
Se pueden mezclar los dos en el mismo archivo. `aprobo_rol` es un ROL, nunca el nombre de una persona.
`fecha` (alta) y `vence` son opcionales y van en AAAA-MM-DD.

- Una excepción VENCIDA deja de ocultar el hallazgo: vuelve a contar en el semáforo.
- Si vence en 30 días o menos, o ya venció, sale un aviso amarillo (reglas PQC-EXC-001 y PQC-EXC-002).
- Si `vence` no se entiende, se trata como vencida (lo seguro: no ocultar nada por un error de escritura).

Todo local y solo biblioteca estándar. No hay lógica de excepciones fuera de este archivo: los reportes reciben
el diccionario sencillo `{clave: motivo}` de las excepciones vigentes.
"""
from __future__ import annotations

import datetime as _dt
from .seguro import cargar_json_tope
import json
import pathlib

DIAS_AVISO = 30
REGLA_POR_VENCER = "PQC-EXC-001"
REGLA_VENCIDA = "PQC-EXC-002"


def _fecha(v) -> _dt.date | None:
    try:
        return _dt.date.fromisoformat(str(v)[:10])
    except (TypeError, ValueError):
        return None


def _hoy(hoy) -> _dt.date:
    return hoy if isinstance(hoy, _dt.date) else (_fecha(hoy) or _dt.date.today())


def fichas(datos: dict | None, hoy=None) -> list[dict]:
    """Una ficha por excepción: clave, motivo, fecha, aprobo_rol, vence, estado y días para vencer.

    estado: sin_vencimiento | vigente | por_vencer | vencida | vence_invalida
    """
    hoy = _hoy(hoy)
    salida = []
    for clave, v in (datos or {}).items():
        d = v if isinstance(v, dict) else {"motivo": v}
        motivo = d.get("motivo")
        motivo = motivo if isinstance(motivo, str) else ""
        vence_txt = d.get("vence")
        vence = _fecha(vence_txt) if vence_txt not in (None, "") else None
        dias = None
        if vence_txt in (None, ""):
            estado = "sin_vencimiento"
        elif vence is None:
            estado = "vence_invalida"
        else:
            dias = (vence - hoy).days
            estado = "vencida" if dias < 0 else "por_vencer" if dias <= DIAS_AVISO else "vigente"
        salida.append({"clave": str(clave), "motivo": motivo, "fecha": (_fecha(d.get("fecha")) or "") and
                       _fecha(d.get("fecha")).isoformat(), "aprobo_rol": str(d.get("aprobo_rol") or ""),
                       "vence": vence.isoformat() if vence else "", "estado": estado, "dias": dias})
    return salida


def vigentes(datos: dict | None, hoy=None) -> dict[str, str]:
    """El diccionario sencillo {clave: motivo} de las excepciones que SIGUEN ocultando hallazgos."""
    return {f["clave"]: f["motivo"] for f in fichas(datos, hoy) if f["estado"] not in ("vencida", "vence_invalida")}


def avisos(datos: dict | None, hoy=None) -> list[dict]:
    """Hallazgos amarillos para las excepciones por vencer o vencidas (con texto en español e inglés)."""
    salida = []
    for f in fichas(datos, hoy):
        if f["estado"] in ("vencida", "vence_invalida"):
            es = (f"La excepción de «{f['clave']}» ya venció" + (f" el {f['vence']}" if f["vence"] else "") +
                  ": deja de ocultar el tema y vuelve a contar en el semáforo.")
            en = (f"The exception for “{f['clave']}” expired" + (f" on {f['vence']}" if f["vence"] else "") +
                  ": it no longer hides the finding and counts again in the traffic light.")
            regla = REGLA_VENCIDA
        elif f["estado"] == "por_vencer":
            es = f"La excepción de «{f['clave']}» vence el {f['vence']} (en {f['dias']} día(s))."
            en = f"The exception for “{f['clave']}” expires on {f['vence']} (in {f['dias']} day(s))."
            regla = REGLA_POR_VENCER
        else:
            continue
        salida.append({
            "regla": regla, "nivel": "amarillo", "categoria": "alerta", "algoritmo": "Excepción",
            "objetivo": f["clave"], "explicacion_es": es, "explicacion_en": en,
            "arreglo_es": "Renueva la excepción con su nueva fecha y el rol que la aprueba, o resuelve el tema.",
            "arreglo_en": "Renew the exception with a new date and the approving role, or resolve the issue.",
        })
    return salida


def leer(ruta) -> dict | None:
    if not ruta:
        return None
    d = cargar_json_tope(ruta)
    if not isinstance(d, dict):
        raise ValueError("excepciones.json debe ser un objeto {regla_o_archivo: motivo o ficha}")
    return d


def escaneo_de_avisos(datos: dict | None, hoy=None, objetivo: str = "excepciones.json") -> dict | None:
    """Un escaneo `pqc-scan` (tipo «excepciones») con los avisos, para que panel, avance y resumen los cuenten."""
    hs = avisos(datos, hoy)
    if not hs:
        return None
    resumen = {n: sum(1 for h in hs if h["nivel"] == n) for n in ("rojo", "amarillo", "verde")}
    resumen["semaforo"] = "amarillo"
    return {"herramienta": "pqc-scan", "version": "", "tipo": "excepciones", "objetivo": objetivo,
            "fecha": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "hallazgos": hs, "resumen": resumen}


def preparar(ruta, escaneos: list[dict] | None = None, hoy=None) -> tuple[dict | None, list[dict] | None]:
    """Lee el archivo y devuelve (excepciones vigentes, escaneos + el escaneo de avisos si hay avisos).

    Sin archivo devuelve (None, escaneos) sin tocar nada.
    """
    if not ruta:
        return None, escaneos
    datos = leer(ruta)
    extra = escaneo_de_avisos(datos, hoy, str(pathlib.Path(ruta).name))
    return vigentes(datos, hoy), ((escaneos or []) + [extra] if extra and escaneos is not None else escaneos)
