"""Datos que viajan DENTRO del paquete (`tepantli/datos/`), leídos con importlib.resources.
Data shipped INSIDE the package (`tepantli/datos/`), read with importlib.resources.

Funciona instalado con pip, desde `pqc-scan.pyz` y desde el repositorio. S52-04: los datos del producto salen SOLO del
paquete (o de una ruta que la persona pase a propósito con `--base` / `--normas`); NUNCA de `./datos/` de la carpeta
escaneada, que puede venir de un repo hostil y cambiar las normas y los proveedores del reporte.
Works installed with pip, from `pqc-scan.pyz` and from the repo. S52-04: product data comes ONLY from the package (or a
path the user passes on purpose with `--base` / `--normas`); NEVER from `./datos/` of the scanned folder, which may come
from a hostile repo and change the standards and providers in the report. Local only, no network.
"""
from __future__ import annotations

import json
from importlib import resources
from pathlib import Path


def paquete(*partes: str):
    """Objeto tipo ruta (Traversable) de `tepantli/datos/<partes>`; usa `.is_file()` y `.read_text()`."""
    r = resources.files("tepantli") / "datos"
    for p in partes:
        r = r / p
    return r


def buscar(nombre: str):
    """La copia del paquete de `datos/<nombre>`, o None. No mira la carpeta actual (S52-04); para otra base, la opción."""
    emp = paquete(nombre)
    return emp if emp.is_file() else None


def leer_json(ruta):
    """JSON de una ruta (Path, str o Traversable)."""
    if isinstance(ruta, str):
        ruta = Path(ruta)
    return json.loads(ruta.read_text(encoding="utf-8"))
