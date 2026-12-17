"""Carga y revisa la base de proveedores (`datos/proveedores-mx.json`).

El formato está en `datos/LEEME-proveedores.md`. Solo lee un archivo local: no
consulta nada en internet.

Regla de la base: `estado_pq` solo puede ser `listo` o `en_camino` si trae una
fuente pública. Si no trae fuente, aquí se baja a `desconocido` y se avisa.
"""
from __future__ import annotations

import dataclasses
import json
import os
from ..seguro import cargar_json_tope
from pathlib import Path

from .. import recursos as _recursos

ESTADOS = ("listo", "en_camino", "sin_plan", "desconocido")
TIPOS = ("pac", "banco", "erp", "hosting", "correo", "nube", "gobierno", "pagos", "otro")
RUTA_POR_DEFECTO = Path("datos") / "proveedores-mx.json"


@dataclasses.dataclass
class Proveedor:
    id: str
    nombre: str
    tipo: str = "otro"
    dominios: list[str] = dataclasses.field(default_factory=list)
    paquetes: list[str] = dataclasses.field(default_factory=list)
    palabras: list[str] = dataclasses.field(default_factory=list)
    estado_pq: str = "desconocido"
    resumen_pq: str = ""
    fuentes: list[dict] = dataclasses.field(default_factory=list)
    contacto_publico: str = ""


@dataclasses.dataclass
class Base:
    proveedores: list[Proveedor]
    ruta: str = ""
    actualizado: str = ""
    avisos: list[str] = dataclasses.field(default_factory=list)


def _lista(valor, campo: str, pid: str) -> list[str]:
    if valor is None:
        return []
    if not isinstance(valor, list) or not all(isinstance(x, str) for x in valor):
        raise ValueError(f"proveedor '{pid}': '{campo}' debe ser una lista de textos")
    return [x.strip() for x in valor if x.strip()]


def desde_dict(datos: dict, ruta: str = "") -> Base:
    if not isinstance(datos, dict) or not isinstance(datos.get("proveedores"), list):
        raise ValueError("la base de proveedores debe tener una lista 'proveedores'")
    avisos: list[str] = []
    vistos: set[str] = set()
    provs: list[Proveedor] = []
    for i, p in enumerate(datos["proveedores"]):
        if not isinstance(p, dict):
            raise ValueError(f"proveedor #{i}: debe ser un objeto")
        pid = str(p.get("id", "")).strip()
        nombre = str(p.get("nombre", "")).strip()
        if not pid or not nombre:
            raise ValueError(f"proveedor #{i}: faltan 'id' o 'nombre'")
        if pid in vistos:
            raise ValueError(f"proveedor '{pid}' repetido")
        vistos.add(pid)
        tipo = str(p.get("tipo", "otro")).strip() or "otro"
        if tipo not in TIPOS:
            avisos.append(f"proveedor '{pid}': tipo '{tipo}' no reconocido; se usa 'otro'")
            tipo = "otro"
        estado = str(p.get("estado_pq", "desconocido")).strip() or "desconocido"
        if estado not in ESTADOS:
            avisos.append(f"proveedor '{pid}': estado_pq '{estado}' no reconocido; se usa 'desconocido'")
            estado = "desconocido"
        fuentes = [f for f in (p.get("fuentes") or []) if isinstance(f, dict) and f.get("url")]
        if estado in ("listo", "en_camino") and not fuentes:
            avisos.append(f"proveedor '{pid}': dice '{estado}' sin fuente pública; se trata como 'desconocido'")
            estado = "desconocido"
        provs.append(Proveedor(
            id=pid, nombre=nombre, tipo=tipo,
            dominios=[d.lower().lstrip(".") for d in _lista(p.get("dominios"), "dominios", pid)],
            paquetes=_lista(p.get("paquetes"), "paquetes", pid),
            palabras=_lista(p.get("palabras"), "palabras", pid),
            estado_pq=estado,
            resumen_pq=str(p.get("resumen_pq", "") or ""),
            fuentes=fuentes,
            contacto_publico=str(p.get("contacto_publico", "") or ""),
        ))
    return Base(proveedores=provs, ruta=ruta, actualizado=str(datos.get("actualizado", "")), avisos=avisos)


def buscar_base(ruta: str | os.PathLike | None = None):
    """Ruta de la base: la que se da, o la copia
    que viaja dentro del paquete (`tepantli/datos/`)."""
    if ruta:
        p = Path(ruta)
        if not p.is_file():
            raise FileNotFoundError(f"no existe la base de proveedores: {ruta}")
        return p
    c = _recursos.buscar("proveedores-mx.json")   # solo el del paquete (S52-04: no se lee ./datos/)
    if c is not None:
        return c
    raise FileNotFoundError(
        "no encontré datos/proveedores-mx.json; indica la base con --base RUTA")


def cargar(ruta: str | os.PathLike | None = None) -> Base:
    p = buscar_base(ruta)
    datos = cargar_json_tope(p)
    return desde_dict(datos, ruta=str(p))
