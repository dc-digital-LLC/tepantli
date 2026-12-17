"""R20.8: "versión del catálogo de reglas": huella estable del catálogo instalado + versión del escáner.

La huella es el sha256 del catálogo ordenado por id (id, nivel, grupo y los textos con su fuente en inglés: `por_que_en` y
`arreglo_en`). No depende de la fecha ni de la computadora. Se escribe como contenido de report-data.json y del CBOM
(propiedad `pqc-scan:catalogo`); el formato del MANIFIESTO no cambia, así que los .zip siguen siendo reproducibles.
"""
from __future__ import annotations

import functools
import hashlib
import json

from ..modelo import VERSION

PROPIEDAD = "pqc-scan:catalogo"


@functools.lru_cache(maxsize=1)
def huella() -> str:
    from . import reglas
    filas = sorted(([r["id"], r["nivel"], r["grupo"], r["por_que_en"], r["arreglo_en"]] for r in reglas.catalogo()), key=lambda f: f[0])
    return hashlib.sha256(json.dumps(filas, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def cantidad() -> int:
    from . import reglas
    return len(reglas.catalogo())


def descripcion() -> dict:
    """Para report-data.json y la prueba: {scanner_version, catalog_sha256, rules}."""
    return {"scanner_version": VERSION, "catalog_sha256": huella(), "rules": cantidad()}


def propiedad() -> dict:
    """Propiedad CycloneDX: valor `<versión del escáner>:<huella>`."""
    return {"name": PROPIEDAD, "value": f"{VERSION}:{huella()}"}


def de_propiedad(props) -> str | None:
    """Huella guardada en las propiedades de un CBOM, o None."""
    if not isinstance(props, list):   # R41 (F41-07): `"properties": 5` en un CBOM ajeno daba TypeError
        return None
    for p in props:
        if isinstance(p, dict) and p.get("name") == PROPIEDAD and isinstance(p.get("value"), str):
            return p["value"].rsplit(":", 1)[-1]
    return None
