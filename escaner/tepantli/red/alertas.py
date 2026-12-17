"""Alertas (tarea 1.6): vencimientos y algoritmos vulnerables nuevos."""
from __future__ import annotations

import json
from ..seguro import cargar_json_tope
from typing import Iterable

from ..modelo import Hallazgo

DIAS_ROJO = 30
DIAS_AMARILLO = 60


def alertas_vencimiento(hallazgos: Iterable[Hallazgo]) -> list[Hallazgo]:
    """Una alerta por certificado (se toma del hallazgo que trae `dias_restantes`)."""
    vistos = set()
    out: list[Hallazgo] = []
    for h in hallazgos:
        if h.categoria != "certificado" or "dias_restantes" not in h.evidencia:
            continue
        clave = (h.objetivo, h.evidencia.get("sujeto"), h.evidencia.get("vence"))
        if clave in vistos:
            continue
        vistos.add(clave)
        d = h.evidencia["dias_restantes"]
        sujeto = h.evidencia.get("sujeto", "")
        if d < 0:
            nivel, regla = "rojo", "PQC-ALERTA-VENCIDO"
            es, en = (f"El certificado de {h.objetivo} ({sujeto}) ya venció hace {-d} día(s).",
                      f"The certificate for {h.objetivo} ({sujeto}) expired {-d} day(s) ago.")
        elif d < DIAS_ROJO:
            nivel, regla = "rojo", "PQC-ALERTA-VENCE"
            es, en = (f"El certificado de {h.objetivo} ({sujeto}) vence en {d} día(s).",
                      f"The certificate for {h.objetivo} ({sujeto}) expires in {d} day(s).")
        elif d < DIAS_AMARILLO:
            nivel, regla = "amarillo", "PQC-ALERTA-VENCE"
            es, en = (f"El certificado de {h.objetivo} ({sujeto}) vence en {d} días.",
                      f"The certificate for {h.objetivo} ({sujeto}) expires in {d} days.")
        else:
            continue
        out.append(Hallazgo(
            regla=regla, nivel=nivel, categoria="alerta", algoritmo="vencimiento",
            explicacion_es=es, arreglo_es="Renueva el certificado antes de la fecha (idealmente con renovación automática).",
            explicacion_en=en, arreglo_en="Renew the certificate before the deadline (ideally with auto-renewal).",
            objetivo=h.objetivo, evidencia={"vence": h.evidencia.get("vence"), "dias_restantes": d}))
    return out


def cargar_anterior(ruta: str) -> dict:
    return cargar_json_tope(ruta)


def _claves_rojas(hallazgos: Iterable[dict]) -> set[tuple]:
    return {(h.get("objetivo"), h.get("categoria"), h.get("algoritmo"))
            for h in hallazgos if h.get("nivel") == "rojo" and h.get("categoria") != "alerta"}


def alertas_nuevos(actuales: Iterable[Hallazgo], anterior: dict) -> list[Hallazgo]:
    """Rojos de hoy (objetivo, categoría, algoritmo) que no estaban en el resultado anterior."""
    antes = _claves_rojas(anterior.get("hallazgos", []))
    hoy = {}
    for h in actuales:
        if h.nivel == "rojo" and h.categoria != "alerta":
            hoy.setdefault((h.objetivo, h.categoria, h.algoritmo), h)
    out = []
    for clave, h in hoy.items():
        if clave in antes:
            continue
        out.append(Hallazgo(
            regla="PQC-ALERTA-NUEVO", nivel="rojo", categoria="alerta", algoritmo=h.algoritmo,
            explicacion_es=(f"Algoritmo vulnerable nuevo en {h.objetivo}: {h.algoritmo} "
                            f"({h.categoria}). No estaba en la revisión anterior ({anterior.get('fecha', '?')})."),
            arreglo_es="Revisa qué cambió (renovación, despliegue nuevo) y corrige el hallazgo original.",
            explicacion_en=(f"New vulnerable algorithm on {h.objetivo}: {h.algoritmo} ({h.categoria}). "
                            "It was not in the previous scan."),
            arreglo_en="Check what changed (renewal, new deployment) and fix the original finding.",
            objetivo=h.objetivo, evidencia={"regla_original": h.regla, "fecha_anterior": anterior.get("fecha")}))
    return out
