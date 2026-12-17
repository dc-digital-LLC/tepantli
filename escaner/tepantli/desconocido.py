"""Estado «desconocido» (R35 / O-065, punto #16): un activo sin clasificar NUNCA cuenta como verde.
The "unknown" state: an unclassified asset NEVER counts as green.

- Un hallazgo es desconocido si su `evidencia["estado"] == "desconocido"` (p. ej. el algoritmo viene de una variable
  y no se puede leer, o el nombre no está en la lista de CycloneDX).
- Los nombres se comparan por IGUALDAD (tras quitar mayúsculas, espacios, guiones y guiones bajos) contra la lista
  `algorithmFamiliesEnum` de cryptography-defs de CycloneDX (Apache-2.0; copia en datos/cyclonedx/, aviso en
  THIRD_PARTY_NOTICES.md). Nunca por subcadena: «RSA-2048-algo» NO es «RSA».
- Local, sin red. Solo biblioteca estándar.
"""
from __future__ import annotations

import functools
import json
import re

from . import recursos as _recursos

ESTADO = "desconocido"
_SEP = re.compile(r"[\s_\-]+")


def normalizar(nombre) -> str:
    return _SEP.sub("", str(nombre or "")).lower()


@functools.lru_cache(maxsize=1)
def familias_conocidas() -> frozenset:
    """Nombres normalizados de `algorithmFamiliesEnum` (cryptography-defs, CycloneDX 1.7.2)."""
    texto = _recursos.paquete("cyclonedx", "cryptography-defs.schema.json").read_text(encoding="utf-8")
    enum = json.loads(texto)["definitions"]["algorithmFamiliesEnum"]["enum"]
    return frozenset(normalizar(x) for x in enum)


def nombre_conocido(nombre) -> bool:
    """True solo si el nombre es IGUAL (normalizado) a una familia de cryptography-defs."""
    n = normalizar(nombre)
    return bool(n) and n in familias_conocidas()


def es_desconocido(h) -> bool:
    """`h` es un dict o un `Hallazgo`."""
    ev = h.get("evidencia") if isinstance(h, dict) else getattr(h, "evidencia", None)
    return isinstance(ev, dict) and ev.get("estado") == ESTADO


def nivel_minimo(nivel: str, h) -> str:
    """Un desconocido nunca es verde: sube a amarillo («revísalo a mano»)."""
    return "amarillo" if nivel == "verde" and es_desconocido(h) else nivel
