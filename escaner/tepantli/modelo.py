"""Formato común de hallazgos para todos los escáneres de Tepantli.

Todos los módulos (código, dependencias, certificados, TLS, SSH) devuelven
objetos `Hallazgo` y el CLI los junta en un `Resultado`. El JSON que sale de
aquí es lo que leen el panel, los reportes y el bloqueo en CI.

Semáforo:
  rojo     -> protege secretos con criptografía clásica (cifrado o intercambio de
              llaves: TLS/SSH sin ML-KEM, ECDH, DH, RSA para cifrar), no se sabe para
              qué se usa la llave, o ya está roto hoy (DSA, SHA-1, MD5, llaves cortas,
              TLS < 1.2). Criterio único: `semaforo_uso.py` (O-074).
              Campo `gravedad` (O-076, solo en rojos): «critico» = roto hoy
              (topa la letra A–E en C); «alto» = rojo por riesgo cuántico.
  amarillo -> no roto, pero hay que planear el cambio (p. ej. certificado o firma
              RSA/ECDSA/EdDSA, certificado por vencer).
  verde    -> ya postcuántico o híbrido (ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768).
"""
from __future__ import annotations

import dataclasses
import datetime as _dt
import json
import re
from typing import Iterable

from . import desconocido as _desc
from . import semaforo_uso as _uso

VERSION = "0.1.0"
NIVELES = ("verde", "amarillo", "rojo")
CONTEXTOS = ("produccion", "prueba", "ejemplo")

_DIRS_PRUEBA = {"tests", "test", "__tests__", "spec", "specs", "testdata", "fixtures", "__fixtures__", "testcerts", "test-certs", "test_certs", "testcert"}
_DIRS_EJEMPLO = {"examples", "example", "samples", "sample", "docs", "doc"}
_ARCHIVO_PRUEBA = re.compile(
    r"(?:_test\.(?:go|py|rs|rb|js|ts|lua)|^test_[^/]*\.py|(?:Test|Tests|IT)\.(?:java|kt|groovy|scala|php|cs|vb|pas)"
    r"|^Test[A-Z_]\w*\.pas|\.(?:spec|test)\.(?:[cm]?[jt]sx?)|_spec\.(?:rb|lua)|\.t|^conftest\.py)$")


def contexto_de_ruta(ruta: str | None) -> str:
    """`prueba`, `ejemplo` o `produccion` según la ruta relativa del archivo."""
    if not ruta:
        return "produccion"
    partes = ruta.replace("\\", "/").split("/")
    dirs = {d.lower() for d in partes[:-1]}
    nombre = partes[-1]
    if dirs & _DIRS_PRUEBA or _ARCHIVO_PRUEBA.search(nombre):
        return "prueba"
    if dirs & _DIRS_EJEMPLO or nombre.lower().endswith((".md", ".rst", ".markdown")):
        return "ejemplo"
    return "produccion"


def nivel_efectivo(nivel: str, contexto: str | None, incluir_pruebas: bool = False) -> str:
    """Nivel que cuenta para el semáforo y las prioridades: lo de pruebas/ejemplos nunca pasa de amarillo.

    El nivel de la regla NO cambia (sigue en `Hallazgo.nivel`); solo cuenta menos.
    """
    if incluir_pruebas or contexto in (None, "", "produccion"):
        return nivel
    return "amarillo" if nivel == "rojo" else nivel


def aplicar_contexto(h: dict, incluir_pruebas: bool = False) -> dict:
    """Copia de un hallazgo (dict) con el nivel efectivo; guarda el original en `nivel_original`."""
    nuevo = nivel_efectivo(_desc.nivel_minimo(h.get("nivel", "verde"), h), h.get("contexto"), incluir_pruebas)
    if nuevo == h.get("nivel"):
        return h
    return {**h, "nivel": nuevo, "nivel_original": h.get("nivel")}


# R35 (O-060 #9): estado GRIS «no se pudo confirmar / could not confirm». No es un cuarto color del semáforo:
# el hallazgo sigue siendo amarillo, pero lleva `estado: no_confirmado` en el JSON, el CLI sale con código 3 si no hay
# nada peor y `comparar()` nunca lo cuenta como «arreglado» (que un servidor deje de contestar no es que se arregló).
REGLAS_GRIS = frozenset({"PQC-RED-CONN-001", "PQC-TLS-KEX-003", "PQC-TLS-VER-004", "PQC-PERFIL-GRIS-001"})
CODIGO_SALIDA_GRIS = 3


@dataclasses.dataclass
class Hallazgo:
    regla: str                 # id estable de la regla, p. ej. "PQC-RSA-001"
    nivel: str                 # "rojo" | "amarillo" | "verde"
    categoria: str             # "codigo" | "dependencia" | "certificado" | "tls" | "ssh" | "dns" | "correo" | "web" | "alerta"
    algoritmo: str             # p. ej. "RSA-2048", "ECDSA P-256", "SHA-1"
    explicacion_es: str
    arreglo_es: str
    explicacion_en: str = ""
    arreglo_en: str = ""
    archivo: str | None = None  # ruta relativa, para código/dependencias
    linea: int | None = None
    fragmento: str | None = None
    objetivo: str | None = None  # host:puerto, para red
    evidencia: dict = dataclasses.field(default_factory=dict)
    contexto: str = "produccion"  # "produccion" | "prueba" | "ejemplo" (no cambia el nivel de la regla)

    def __post_init__(self) -> None:
        if self.nivel not in NIVELES:
            raise ValueError(f"nivel inválido: {self.nivel}")
        self.nivel = _desc.nivel_minimo(self.nivel, self)   # desconocido nunca es verde (O-065 #16)
        if self.contexto not in CONTEXTOS:
            raise ValueError(f"contexto inválido: {self.contexto}")

    @classmethod
    def desde_dict(cls, d: dict) -> "Hallazgo":
        """R45: lo contrario de `a_dict`. Ignora los campos que `a_dict` calcula (`gravedad`, `estado`) y cualquier otro
        que no sea del hallazgo; antes `Hallazgo(**d)` fallaba con un rojo (traía `gravedad`) y `--reanudar` lo perdía."""
        campos = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in campos})

    @property
    def es_gris(self) -> bool:
        """True si el hallazgo dice «no se pudo confirmar» (ver REGLAS_GRIS)."""
        return self.regla in REGLAS_GRIS or self.evidencia.get("estado") == "no_confirmado"

    def a_dict(self, incluir_fragmento: bool = False) -> dict:
        """Por defecto NO lleva `fragmento` (el texto de la línea de código): regla de privacidad."""
        d = {k: v for k, v in dataclasses.asdict(self).items() if v not in (None, {}, "")}
        if not incluir_fragmento:
            d.pop("fragmento", None)
        if d.get("contexto") == "produccion":
            d.pop("contexto")  # es lo normal: solo se escribe cuando es prueba o ejemplo
        if self.es_gris:
            d["estado"] = "no_confirmado"
        grav = _uso.gravedad(self)   # O-076: solo en rojos; campo nuevo («critico» = roto hoy, «alto» = riesgo cuántico)
        if grav:
            d["gravedad"] = grav
        return d


def semaforo(hallazgos: Iterable[Hallazgo], incluir_pruebas: bool = False) -> str:
    """Semáforo general. Lo de pruebas/ejemplos cuenta como máximo amarillo (salvo `incluir_pruebas`)."""
    peor = "verde"
    for h in hallazgos:
        n = nivel_efectivo(h.nivel, h.contexto, incluir_pruebas)
        if NIVELES.index(n) > NIVELES.index(peor):
            peor = n
    return peor


@dataclasses.dataclass
class Resultado:
    tipo: str          # "codigo" | "red"
    objetivo: str      # carpeta escaneada o lista de hosts
    hallazgos: list[Hallazgo]
    fecha: str = dataclasses.field(
        default_factory=lambda: _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    )
    incluir_pruebas: bool = False  # --incluir-pruebas-en-semaforo: comportamiento anterior
    etiquetas: dict = dataclasses.field(default_factory=dict)   # --etiqueta env=produccion (roles/categorías, no personas)
    politica: dict = dataclasses.field(default_factory=dict)    # resumen de tepantli-politica.yml, si se usó
    duracion_s: float | None = None  # segundos que tardó el escaneo (R35, tarjeta «salud del escaneo»); solo si se midió
    servidores: list = dataclasses.field(default_factory=list)  # R35 #9: renglones por servidor (intercambio, certificado)

    def hay_gris(self) -> bool:
        return any(h.es_gris for h in self.hallazgos)

    def resumen(self) -> dict:
        cuenta = {n: 0 for n in NIVELES}
        fuera = {n: 0 for n in NIVELES}
        for h in self.hallazgos:
            cuenta[h.nivel] += 1
            if h.contexto != "produccion":
                fuera[h.nivel] += 1
        sem = semaforo(self.hallazgos, self.incluir_pruebas)
        r = {**cuenta, "semaforo": sem, "total": len(self.hallazgos)}
        if any(fuera.values()) or any(h.contexto != "produccion" for h in self.hallazgos):
            r["en_produccion"] = {n: cuenta[n] - fuera[n] for n in NIVELES}
            r["en_pruebas_ejemplos"] = fuera
            if sem != semaforo(self.hallazgos, True):
                r["nota_contexto"] = "solo en pruebas/ejemplos"
        return r

    def a_dict(self, incluir_fragmento: bool = False) -> dict:
        return {
            "herramienta": "pqc-scan",
            "version": VERSION,
            "fecha": self.fecha,
            "tipo": self.tipo,
            "objetivo": self.objetivo,
            "resumen": self.resumen(),
            **({"etiquetas": self.etiquetas} if self.etiquetas else {}),
            **({"politica": self.politica} if self.politica else {}),
            "hallazgos": [h.a_dict(incluir_fragmento) for h in self.hallazgos],
            **({"servidores": self.servidores} if self.servidores else {}),
            **({"incluir_fragmento": True} if incluir_fragmento else {}),
            **({"incluir_pruebas_en_semaforo": True} if self.incluir_pruebas else {}),
            **({"duracion_s": round(float(self.duracion_s), 2)} if self.duracion_s is not None else {}),
        }

    def a_json(self, incluir_fragmento: bool = False) -> str:
        return json.dumps(self.a_dict(incluir_fragmento), ensure_ascii=False, indent=2)
