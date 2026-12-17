"""Lectura de SBOM (CycloneDX JSON/XML y SPDX 2.x JSON/tag-value y SPDX 3.0 JSON-LD) con las reglas de dependencias.

`pqc-scan sbom ARCHIVO` revisa el SBOM de la empresa o el que entrega un proveedor; `pqc-scan codigo`
lee igual los archivos `*.cdx.json`, `*.cdx.xml`, `bom.json`, `bom.xml`, `*.spdx.json` y `*.spdx`.
Sin red: solo lee el archivo. A cada paquete se le aplican las mismas reglas de `dependencias.py`
(PQC-DEP-001 clásicas, 002 BouncyCastle, 003 OpenSSL por confirmar, 004 Kyber de borrador, 010 postcuánticas)
según el tipo del `purl` (pypi, npm, maven, golang, cargo, nuget, composer, gem, swift).

Los campos de SPDX 2.3 (`packages`, `versionInfo`, `externalRefs`, etiquetas `PackageName`, `PackageVersion`,
`ExternalRef`) se confirmaron contra la especificación oficial (R14.4); de SPDX 3.0 se lee `@graph` con
`software_Package` (`name`, `software_packageVersion`, `software_packageUrl`). Ver project docs y the pending-items list §17.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import xml.etree.ElementTree as ET
from typing import Optional

from ..modelo import Hallazgo, Resultado
from . import dependencias as D

MAX_BYTES = 100 * 1024 * 1024

# tipo de purl -> ecosistema de dependencias.py
ECOSISTEMAS = {"pypi": "pypi", "npm": "npm", "maven": "maven", "golang": "golang", "cargo": "crates",
               "nuget": "nuget", "composer": "packagist", "gem": "rubygems", "swift": "swiftpm"}
# paquetes de sistema donde se revisa OpenSSL
_TIPOS_SISTEMA = {"deb", "apk", "rpm", "generic", "alpm", "docker", "oci"}
_PAQ_OPENSSL = {"openssl", "libssl3", "libssl-dev", "openssl-dev", "openssl-devel", "libssl1.1", "libssl3t64"}


@dataclasses.dataclass
class Paquete:
    nombre: str
    version: Optional[str]
    purl: Optional[str]
    ecosistema: Optional[str] = None


class SbomMalFormado(ValueError):
    """El archivo no es un SBOM legible."""


def es_sbom(nombre: str) -> bool:
    n = nombre.lower()
    return n.endswith((".cdx.json", ".cdx.xml", ".spdx.json", ".spdx")) or n in ("bom.json", "bom.xml")


# --------------------------------------------------------------------------- purl
def unquote(t: str) -> str:
    """Decodifica %XX (sin librerías de red: la prueba de privacidad no deja importar urllib)."""
    try:
        return re.sub(r"(?:%[0-9A-Fa-f]{2})+", lambda m: bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8", "replace"), t)
    except ValueError:
        return t


def parsear_purl(purl: str) -> Optional[tuple[str, str, Optional[str]]]:
    """`pkg:tipo/espacio/nombre@version?x#y` -> (tipo, nombre completo, versión). None si no es un purl."""
    if not purl or not purl.lower().startswith("pkg:"):
        return None
    resto = purl[4:].split("#", 1)[0].split("?", 1)[0].lstrip("/")
    tipo, _, ruta = resto.partition("/")
    if not tipo or not ruta:
        return None
    ruta, _, version = ruta.rpartition("@") if "@" in ruta else (ruta, "", "")
    partes = [unquote(p) for p in ruta.split("/") if p]
    if not partes:
        return None
    tipo = tipo.lower()
    if tipo == "maven" and len(partes) >= 2:
        nombre = f"{partes[0]}:{partes[1]}"
    elif tipo in ("deb", "apk", "rpm", "alpm", "docker", "oci") and len(partes) >= 2:
        nombre = partes[-1]            # pkg:deb/debian/openssl@3.0 -> openssl
    else:
        nombre = "/".join(partes)
    return tipo, nombre, (unquote(version) or None)


def _paquete(nombre: str, version: Optional[str], purl: Optional[str], grupo: Optional[str] = None) -> Paquete:
    p = parsear_purl(purl) if purl else None
    if p:
        tipo, nom, ver = p
        eco = ECOSISTEMAS.get(tipo) or (tipo if tipo in _TIPOS_SISTEMA else None)
        return Paquete(nom, version or ver, purl, eco)
    return Paquete(nombre, version, purl, None)


# --------------------------------------------------------------------------- lectores
def _cyclonedx_json(datos: dict) -> list[Paquete]:
    salida: list[Paquete] = []

    def recorre(lista) -> None:
        for c in lista or []:
            if not isinstance(c, dict):
                continue
            salida.append(_paquete(str(c.get("name") or ""), c.get("version"), c.get("purl"), c.get("group")))
            recorre(c.get("components"))
    recorre(datos.get("components"))
    return salida


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _cyclonedx_xml(texto: str) -> list[Paquete]:
    if re.search(r"<!(?:DOCTYPE|ENTITY)", texto, re.I):
        raise SbomMalFormado("el XML trae DOCTYPE/ENTITY; por seguridad no se lee")
    try:
        raiz = ET.fromstring(texto)
    except ET.ParseError as e:
        raise SbomMalFormado(f"XML mal formado: {e}") from e
    if _local(raiz.tag) != "bom":
        raise SbomMalFormado("el XML no es un CycloneDX (falta el elemento <bom>)")
    salida: list[Paquete] = []
    for el in raiz.iter():
        if _local(el.tag) != "component":
            continue
        hijos = {_local(h.tag): (h.text or "").strip() for h in el if _local(h.tag) in ("name", "version", "purl", "group")}
        salida.append(_paquete(hijos.get("name", ""), hijos.get("version") or None, hijos.get("purl") or None,
                               hijos.get("group")))
    return salida


def _spdx_json(datos: dict) -> list[Paquete]:
    salida: list[Paquete] = []
    for p in datos.get("packages") or []:
        if not isinstance(p, dict):
            continue
        purl = next((r.get("referenceLocator") for r in (p.get("externalRefs") or [])
                     if isinstance(r, dict) and str(r.get("referenceType", "")).lower() == "purl"), None)
        salida.append(_paquete(str(p.get("name") or ""), p.get("versionInfo"), purl))
    return salida


def _spdx3_jsonld(datos: dict) -> list[Paquete]:
    """SPDX 3.0.x JSON-LD: `@graph` con elementos `software_Package` (`name`, `software_packageVersion`,
    `software_packageUrl` o `externalIdentifier` de tipo `packageUrl`)."""
    grafo = datos.get("@graph")
    if not isinstance(grafo, list):
        raise SbomMalFormado("el SPDX 3 en JSON-LD no trae @graph")
    salida: list[Paquete] = []
    for e in grafo:
        if not isinstance(e, dict) or e.get("type") not in ("software_Package", "software_package"):
            continue
        purl = e.get("software_packageUrl")
        if not isinstance(purl, str):
            purl = next((i.get("identifier") for i in (e.get("externalIdentifier") or [])
                         if isinstance(i, dict) and i.get("externalIdentifierType") == "packageUrl"), None)
        salida.append(_paquete(str(e.get("name") or ""), e.get("software_packageVersion"), purl if isinstance(purl, str) else None))
    return salida


def _spdx_tv(texto: str) -> list[Paquete]:
    salida: list[Paquete] = []
    actual: Optional[dict] = None
    for linea in texto.splitlines():
        m = re.match(r"^\s*([A-Za-z]+)\s*:\s*(.*?)\s*$", linea)
        if not m:
            continue
        k, v = m.group(1), m.group(2)
        if k == "PackageName":
            if actual:
                salida.append(_paquete(actual["n"], actual.get("v"), actual.get("p")))
            actual = {"n": v}
        elif actual is not None and k == "PackageVersion":
            actual["v"] = v
        elif actual is not None and k == "ExternalRef":
            partes = v.split(None, 2)
            if len(partes) == 3 and partes[1].lower() == "purl":
                actual["p"] = partes[2].strip()
    if actual:
        salida.append(_paquete(actual["n"], actual.get("v"), actual.get("p")))
    return salida


def leer(texto: str) -> tuple[str, list[Paquete]]:
    """Detecta el formato y devuelve (formato, paquetes). Lanza SbomMalFormado si no se entiende."""
    t = texto.lstrip("﻿ \t\r\n")
    if not t:
        raise SbomMalFormado("el archivo está vacío")
    if t.startswith("{"):
        try:
            datos = json.loads(t)
        except json.JSONDecodeError as e:
            raise SbomMalFormado(f"JSON mal formado: {e}") from e
        except RecursionError:
            raise SbomMalFormado("JSON anidado sin fin") from None
        except ValueError:   # R41 (F41-02): número de miles de dígitos (límite de `int()`), no es JSONDecodeError
            raise SbomMalFormado("JSON con un número demasiado largo") from None
        if not isinstance(datos, dict):
            raise SbomMalFormado("el JSON no es un objeto")
        if str(datos.get("bomFormat", "")).lower() == "cyclonedx":
            return "CycloneDX JSON", _cyclonedx_json(datos)
        if "spdxVersion" in datos:
            return "SPDX JSON", _spdx_json(datos)
        if "@graph" in datos:
            return "SPDX 3 JSON-LD", _spdx3_jsonld(datos)
        raise SbomMalFormado("el JSON no es CycloneDX (falta bomFormat), ni SPDX 2 (falta spdxVersion), ni SPDX 3 (falta @graph)")
    if t.startswith("<"):
        return "CycloneDX XML", _cyclonedx_xml(t)
    if re.match(r"^SPDXVersion\s*:", t, re.I) or re.search(r"^\s*PackageName\s*:", t, re.M):
        return "SPDX tag-value", _spdx_tv(t)
    raise SbomMalFormado("no parece un SBOM (ni JSON, ni XML, ni SPDX tag-value)")


# --------------------------------------------------------------------------- reglas
def _revisar(paquetes: list[Paquete], texto: str, rel: str) -> list[Hallazgo]:
    salida: list[Hallazgo] = []
    vistos: set[tuple] = set()
    for p in paquetes:
        if not p.nombre or (p.nombre, p.version) in vistos:
            continue
        vistos.add((p.nombre, p.version))
        aguja = p.purl or p.nombre
        linea = D._linea_de(texto, aguja)
        fragmento = f"{p.nombre} {p.version or ''}".strip()
        h: Optional[Hallazgo] = None
        if p.ecosistema in ECOSISTEMAS.values():
            h = D._hallazgo(p.ecosistema, p.nombre, p.version, rel, linea, fragmento)
        elif p.ecosistema in _TIPOS_SISTEMA and p.nombre.lower() in _PAQ_OPENSSL:
            v = D._version(p.version)
            if v is not None and v < D.OPENSSL_MINIMA:
                h = D.hallazgo_openssl(p.version or "", rel, linea, fragmento, "sbom")
        if h:
            h.evidencia["sbom"] = True
            if p.purl:
                h.evidencia["purl"] = p.purl
            salida.append(h)
    return salida


def escanear(texto: str, rel: str) -> list[Hallazgo]:
    """Hallazgos de un SBOM (lanza SbomMalFormado si no se entiende)."""
    _, paquetes = leer(texto)
    return _revisar(paquetes, texto, rel)


# --------------------------------------------------------------------------- CLI
def registrar(sub) -> None:
    p = sub.add_parser("sbom", help="Revisa un SBOM (CycloneDX o SPDX) con las reglas de dependencias.",
                       description="Lee un SBOM de tu empresa o de un proveedor (CycloneDX JSON/XML, SPDX JSON/tag-value) "
                                   "y marca librerías de criptografía clásica (amarillo), Kyber de borrador (amarillo), "
                                   "OpenSSL anterior a 3.5 (amarillo, por confirmar) y postcuánticas (verde). Sin red.")
    p.add_argument("archivo", metavar="ARCHIVO", help="SBOM a revisar")
    p.add_argument("--json", action="store_true", help="imprime el resultado en JSON (mismo formato que `codigo`)")
    p.add_argument("--idioma", choices=("es", "en"), default="es")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> int:
    import os
    if not os.path.isfile(args.archivo):
        raise FileNotFoundError(f"no existe el archivo: {args.archivo}")
    if os.path.getsize(args.archivo) > MAX_BYTES:
        raise ValueError("el SBOM pesa más de 100 MB; no se lee")
    with open(args.archivo, "rb") as f:
        texto = f.read().decode("utf-8", errors="replace")
    formato, paquetes = leer(texto)
    hallazgos = _revisar(paquetes, texto, os.path.basename(args.archivo))
    res = Resultado(tipo="sbom", objetivo=args.archivo, hallazgos=hallazgos)
    en = args.idioma == "en"
    if args.json:
        datos = res.a_dict()
        datos["sbom"] = {"formato": formato, "paquetes": len(paquetes)}
        print(json.dumps(datos, ensure_ascii=False, indent=2))
        return 0
    r = res.resumen()
    etiqueta = {"rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN"} if en else \
        {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"}
    print(f"{formato}: {len(paquetes)} " + ("packages read." if en else "paquetes leídos."))
    print(("Traffic light: " if en else "Semáforo: ") + f"{etiqueta[r['semaforo']]}  "
          + (f"(yellow {r['amarillo']}, green {r['verde']})" if en else f"(amarillo {r['amarillo']}, verde {r['verde']})"))
    for h in hallazgos:
        print(f"[{etiqueta[h.nivel]}] {h.regla} {h.algoritmo}" + (f" — {h.evidencia['purl']}" if h.evidencia.get("purl") else ""))
        print(("    What it means: " if en else "    Qué pasa: ") + (h.explicacion_en if en else h.explicacion_es))
        print(("    How to fix it: " if en else "    Cómo arreglarlo: ") + (h.arreglo_en if en else h.arreglo_es))
    return 0
