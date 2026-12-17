"""Detección de proveedores (tarea 2.2): qué proveedores usa la empresa y su postura postcuántica."""
from .base import Base, Proveedor, cargar, desde_dict
from .detector import detectar, nivel_de

__all__ = ["Base", "Proveedor", "cargar", "desde_dict", "detectar", "nivel_de"]
