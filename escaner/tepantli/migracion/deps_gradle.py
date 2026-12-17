"""R24.5: arreglo de BouncyCastle (PQC-DEP-002) en Gradle donde la versión de verdad está escrita.

El escáner (R22.5/R23.2) ya reporta la línea DONDE ESTÁ la versión: la entrada de `[versions]` del catálogo
`gradle/libs.versions.toml`, la línea de `gradle.properties` o la de `ext`/`val` que define la variable. Aquí se cambia esa
línea (solo el número, a 1.79, misma fuente que `deps.py`), pero únicamente cuando hay certeza:

- La variable solo la usan dependencias de BouncyCastle que el escáner marca (si también la usa otra librería, o se usa fuera
  de una dependencia, o no se pudo revisar todo el proyecto, queda como guía: no se adivina).
- La línea se puede ubicar y el número aparece una sola vez en ella.
Solo lectura de archivos locales (hacia abajo desde la carpeta del archivo, sin seguir enlaces); nada de red; solo biblioteca estándar.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from ..codigo import dependencias as D
from ..codigo import dependencias_gradle as G
from ..codigo.escaner import _props_gradle, leer_texto
from .deps import MINIMA_BC, _SIMPLE
from .tls import Propuesta

_OMITIR = {".git", ".gradle", "build", "node_modules", ".idea", "out"}
_TOPE_ARCHIVOS = 300


def es_catalogo(nombre: str) -> bool:
    return nombre.lower().endswith(".versions.toml")


def es_propiedades(nombre: str) -> bool:
    return nombre.lower() == "gradle.properties"


def activas(texto: str) -> list[tuple[int, str, str]]:
    """(número, línea, línea sin comentarios `//` ni `/* */`), igual que el escáner."""
    salida, en_bloque = [], False
    for i, linea in enumerate(texto.splitlines(), 1):
        if en_bloque:
            if "*/" not in linea:
                continue
            linea, en_bloque = linea.split("*/", 1)[1], False
        activa = D._sin_comentario_linea(linea, "//")
        if "/*" in activa:
            activa, en_bloque = activa.split("/*", 1)[0], "*/" not in activa.split("/*", 1)[1]
        salida.append((i, linea, activa))
    return salida


def _es_bc_viejo(modulo: str, version: str | None) -> bool:
    h = D._hallazgo("maven", modulo, version, "", 1, "") if version else None
    return bool(h and h.regla == "PQC-DEP-002")


def _por_ubicacion(texto: str, num: int, valor: str, patron: str, doble_barra: bool = False) -> tuple[int, int] | None:
    """Posición (inicio, fin) del número en el texto completo si aparece UNA sola vez en esa línea según `patron` ({v} = el número).

    `doble_barra`: los comentarios son `//` (Gradle); si no, `#` (TOML y properties)."""
    lineas = texto.splitlines(keepends=True)
    if not 0 < num <= len(lineas):
        return None
    linea = lineas[num - 1]
    activa = D._sin_comentario_linea(linea, "//") if doble_barra else linea.split("#", 1)[0]
    if not linea.startswith(activa):
        return None
    ms = list(re.finditer(patron.replace("{v}", re.escape(valor)), activa))
    if len(ms) != 1:
        return None
    base = sum(len(x) for x in lineas[:num - 1])
    return base + ms[0].start("v"), base + ms[0].end("v")


_PAT_GRADLE = r"(?<=[\"'])(?P<v>{v})(?=[\"'])"
_PAT_TOML = r"(?<=[\"':])(?P<v>{v})(?=[\"'])"
_PAT_PROPS = r"^\s*[\w.\-]+\s*[=:]\s*(?P<v>{v})\s*$"


# ---------------------------------------------------------------- catálogo TOML

def proponer_catalogo(texto: str, p: Propuesta, usadas: set[int]) -> str:
    """Edita la versión BouncyCastle (< 1.79, número simple) donde está escrita: la entrada de `[versions]` o la de la librería."""
    det = G.catalogo_detalle(texto)
    por_ref: dict[str, list] = {}
    for d in det:
        if d[1]:
            por_ref.setdefault(d[1], []).append(d)
    ediciones: dict[int, tuple[int, int, str]] = {}   # línea -> (ini, fin, valor viejo)
    for modulo, ref, ver, ln, _frag, _lib in det:
        if not _es_bc_viejo(modulo, ver) or ln in ediciones or ln in usadas:
            continue
        if not _SIMPLE.fullmatch(ver):
            continue   # lo explica la guía general (no es un número simple)
        if ref:
            otras = sorted({d[0] for d in por_ref[ref] if not _es_bc_viejo(d[0], d[2])})
            usos_ref = len(re.findall(r"\bref\s*=\s*[\"']" + re.escape(ref) + r"[\"']", texto))
            if otras:
                p.avisos.append(f"línea {ln}: la versión «{ref}» ({ver}) la usan también otras librerías ({', '.join(otras)}): solo guía, no se cambia. "
                                f"Dale a BouncyCastle su propia versión en [versions] y súbela tú a {MINIMA_BC} o más nueva.")
                usadas.add(ln)
                p.a_mano = True
                continue
            if usos_ref != len(por_ref[ref]):
                p.avisos.append(f"línea {ln}: la versión «{ref}» ({ver}) se usa también en otra parte del catálogo (por ejemplo en [plugins]): solo guía, "
                                f"no se cambia. Revísala y súbela tú a {MINIMA_BC} o más nueva.")
                usadas.add(ln)
                p.a_mano = True
                continue
        pos = _por_ubicacion(texto, ln, ver, _PAT_TOML)
        if pos is None:
            p.avisos.append(f"línea {ln}: la versión {ver} no se puede ubicar con certeza en la línea: solo guía, no se cambia. "
                            f"Súbela tú a {MINIMA_BC} o más nueva.")
            usadas.add(ln)
            p.a_mano = True
            continue
        ediciones[ln] = (pos[0], pos[1], ver)
    nuevo = texto
    for ln, (ini, fin, ver) in sorted(ediciones.items(), key=lambda kv: -kv[1][0]):
        nuevo = nuevo[:ini] + MINIMA_BC + nuevo[fin:]
    for ln, (ini, fin, ver) in sorted(ediciones.items()):
        p.cambios.append(f"BouncyCastle (línea {ln}): «{ver}» → «{MINIMA_BC}»")
        usadas.add(ln)
    return nuevo


# ---------------------------------------------------------------- variables en gradle.properties / ext / val

def _archivos_gradle(base: Path) -> tuple[list[tuple[str, str]], bool]:
    """(ruta relativa, texto) de los .gradle/.gradle.kts de la carpeta hacia abajo; el segundo valor es False si no se pudo revisar todo."""
    salida, completo = [], True
    for raiz, dirs, archivos in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _OMITIR and not os.path.islink(os.path.join(raiz, d)))
        for nom in sorted(archivos):
            if not nom.endswith((".gradle", ".gradle.kts")):
                continue
            ruta = Path(raiz, nom)
            if os.path.islink(ruta):
                continue
            if len(salida) >= _TOPE_ARCHIVOS:
                return salida, False
            t = leer_texto(ruta)
            if t is None:
                completo = False
                continue
            salida.append((ruta.relative_to(base).as_posix(), t))
    return salida, completo


def _consumos(base: Path, archivos: list[tuple[str, str]]):
    """Cada uso `$variable` en una dependencia: (nombre, módulo, versión, archivo donde está definida, línea de la definición, archivo que lo usa)."""
    for rel, t in archivos:
        props = dict(_props_gradle(base / rel, rel) or {})
        props.pop("__rel__", None)
        act = activas(t)
        locales = G.definiciones_gradle(act)
        for i, _linea, activa in act:
            for pat in (D._GRADLE, D._GRADLE_MAPA, D._SBT):
                for m in pat.finditer(activa):
                    tok = m.group(3)
                    if not (tok and tok.startswith("$")):
                        continue
                    ref = G._REF.match(tok)
                    nombre = (ref.group(1) or ref.group(2)) if ref else None
                    r = G.resolver(tok, locales, props)
                    if r is None:
                        yield nombre, f"{m.group(1)}:{m.group(2)}", None, None, None, rel
                        continue
                    ver, ln, _frag, donde = r
                    yield nombre, f"{m.group(1)}:{m.group(2)}", ver, (donde if isinstance(donde, str) else rel), ln, rel


def _otros_usos(nombre: str, archivos: list[tuple[str, str]], n_deps: int) -> bool:
    """True si el nombre de la variable aparece como referencia fuera de las dependencias que ya se contaron (ni su definición)."""
    rx = re.compile(r"[$.\"'(\[{]\s*" + re.escape(nombre) + r"(?!\w)")
    total = 0
    for _rel, t in archivos:
        act = activas(t)
        def_lineas = {ln for k, (_v, ln, _x) in G.definiciones_gradle(act).items() if k == nombre}
        total += sum(len(rx.findall(activa)) for i, _l, activa in act if i not in def_lineas)
    return total > n_deps


def proponer_variables(texto: str, ruta: Path, p: Propuesta, usadas: set[int]) -> str:
    """Cambia la línea que DEFINE la variable de versión (gradle.properties o `ext`/`val` de este archivo) si solo la usa BouncyCastle viejo."""
    nombre_arch = ruta.name
    props = es_propiedades(nombre_arch)
    defs = G.propiedades(texto) if props else G.definiciones_gradle(activas(texto))
    if not defs:
        return texto
    base = ruta.parent
    archivos, completo = _archivos_gradle(base)
    if not props and nombre_arch not in {r for r, _ in archivos}:
        archivos.append((nombre_arch, texto))
    elif not props:
        archivos = [(r, texto if r == nombre_arch else t) for r, t in archivos]
    usos: dict[str, list] = {}
    for nombre, modulo, ver, donde, ln, _usa in _consumos(base, archivos):
        usos.setdefault(nombre, []).append((modulo, ver, donde, ln))
    ediciones: dict[int, tuple[int, int, str, str]] = {}
    for nombre, (valor, ln, _linea) in defs.items():
        mios = [u for u in usos.get(nombre, []) if u[2] == nombre_arch and u[3] == ln]
        if not mios or ln in usadas or ln in ediciones:
            continue
        if not any(_es_bc_viejo(m, v) for m, v, _d, _l in mios):
            continue
        if not _SIMPLE.fullmatch(valor):
            continue   # lo explica la guía general (no es un número simple)
        otras = sorted({m for m, v, _d, _l in mios if not _es_bc_viejo(m, v)})
        if otras:
            p.avisos.append(f"línea {ln}: la variable {nombre} ({valor}) la usan también otras librerías ({', '.join(otras)}): solo guía, no se cambia. "
                            f"Dale a BouncyCastle su propia variable y súbela tú a {MINIMA_BC} o más nueva.")
        elif not completo or _otros_usos(nombre, archivos, len(usos[nombre])):
            p.avisos.append(f"línea {ln}: no puedo asegurar que la variable {nombre} ({valor}) solo la usen dependencias de BouncyCastle (se usa en otra parte "
                            f"o hay demasiados archivos para revisar): solo guía, no se cambia. Revísala y súbela tú a {MINIMA_BC} o más nueva.")
        else:
            pos = _por_ubicacion(texto, ln, valor, _PAT_PROPS if props else _PAT_GRADLE, not props)
            if pos is not None:
                ediciones[ln] = (pos[0], pos[1], valor, nombre)
                continue
            p.avisos.append(f"línea {ln}: el número {valor} de la variable {nombre} no se puede ubicar con certeza en la línea: solo guía, no se cambia. "
                            f"Súbela tú a {MINIMA_BC} o más nueva.")
        usadas.add(ln)
        p.a_mano = True
    nuevo = texto
    for ln, (ini, fin, _v, _n) in sorted(ediciones.items(), key=lambda kv: -kv[1][0]):
        nuevo = nuevo[:ini] + MINIMA_BC + nuevo[fin:]
    for ln, (_i, _f, valor, nombre) in sorted(ediciones.items()):
        p.cambios.append(f"BouncyCastle, variable {nombre} (línea {ln}): «{valor}» → «{MINIMA_BC}»")
        usadas.add(ln)
    return nuevo
