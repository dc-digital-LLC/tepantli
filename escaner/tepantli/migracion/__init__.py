"""Arreglos automáticos (Fase 4, MIGRACIÓN). Primero lo fácil: configuración TLS.

Regla de oro: **nunca se toca nada sin `--aplicar`**. Por defecto solo se muestra
la propuesta como diff. Al aplicar se guarda un respaldo y un registro local en
`.pqc/arreglos.json`, y `--deshacer` vuelve al archivo original byte por byte.

Todo pasa en la computadora del usuario. Solo `--verificar DOMINIO` usa red (vía `tepantli.red`, solo hacia ese objetivo).
"""
from __future__ import annotations

from .tls import TIPOS, Propuesta, adivinar_tipo, proponer

__all__ = ["TIPOS", "Propuesta", "adivinar_tipo", "proponer"]
