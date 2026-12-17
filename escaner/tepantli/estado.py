"""Carpeta de estado `.pqc/`: se crea con su propio `.gitignore` (`*`) para que nada de lo que guarda
pqc-scan (historial, pruebas, copias de respaldo) acabe en git por accidente. Nunca sobrescribe uno existente.
"""
from __future__ import annotations

from pathlib import Path

from .seguro import crear_exclusivo, preparar_carpeta


def crear_carpeta(carpeta: str | Path) -> Path:
    """`mkdir -p` y, si la ruta está dentro de una carpeta `.pqc`, escribe `.pqc/.gitignore` con `*`."""
    carpeta = Path(carpeta)
    preparar_carpeta(carpeta)   # R27.9 (S-01): rechaza si `.pqc` o un componente es un enlace
    for p in (carpeta, *carpeta.parents):
        if p.name == ".pqc":
            try:
                crear_exclusivo(p / ".gitignore", b"*\n", 0o644)   # nunca sobrescribe ni sigue un enlace
            except OSError:
                pass
            break
    return carpeta
