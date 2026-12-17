"""Asistente para el dueño (tareas 3.2 y 3.3, agente 6).

Contesta preguntas en español sencillo usando SOLO los escaneos de pqc-scan que
tiene en su computadora. No usa modelos de IA ni internet: los datos del cliente
no salen de aquí. Si algo no está en el escaneo, lo dice en vez de inventar.
"""
from .entender import clasificar, normalizar
from .motor import PREGUNTAS_FRECUENTES, Asistente, Fuente, Respuesta

__all__ = ["Asistente", "Respuesta", "Fuente", "clasificar", "normalizar", "PREGUNTAS_FRECUENTES"]
