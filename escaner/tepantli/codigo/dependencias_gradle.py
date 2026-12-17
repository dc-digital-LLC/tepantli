"""R22.5: versiones de Gradle que no están escritas en la dependencia.

- Catálogo `gradle/libs.versions.toml` (`[versions]` y `[libraries]`, con `version.ref` y versión directa).
- Variables en build.gradle / build.gradle.kts (`ext.bcVersion = '1.70'`, `val bcVersion = "1.70"`) y propiedades de
  `gradle.properties`, usadas como `$bcVersion` o `${bcVersion}`.

Solo biblioteca estándar (no se usa `tomllib`: el proyecto admite Python 3.10). Si una variable no se puede
resolver, no se inventa versión. La línea que se reporta es donde está escrita la versión.
"""
from __future__ import annotations

import re
from typing import Optional

# nombre -> (valor, línea, texto de esa línea)
Definiciones = dict

_VERSION = r"\d[\w.\-+]*"
_PREFIJO = r"(?:(?:project\.|rootProject\.)?(?:ext|extra)\.)?"
_DEF_ASIGNA = re.compile(
    r"^\s*(?:(?:val|var|def|final|String)\s+)*" + _PREFIJO + r"([A-Za-z_]\w*)\s*(?::\s*String\s*)?=\s*[\"'](" + _VERSION + r")[\"']\s*;?\s*$")
_DEF_CORCHETES = re.compile(r"\b(?:ext|extra)\[\s*[\"'](\w+)[\"']\s*\]\s*=\s*[\"'](" + _VERSION + r")[\"']")
_DEF_SET = re.compile(r"\bset\(\s*[\"'](\w+)[\"']\s*,\s*[\"'](" + _VERSION + r")[\"']\s*\)")
_NOMBRE = r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)"  # `bcVersion` o `Versions.bc` (objeto de buildSrc)
_REF = re.compile(r"^\$(?:\{\s*" + _PREFIJO + _NOMBRE + r"\s*\}|" + _PREFIJO + _NOMBRE + r")$")
# R23.2: `val bcVersion by extra("1.70")` (Kotlin DSL)
_DEF_BY_EXTRA = re.compile(r"\b(?:val|var)\s+([A-Za-z_]\w*)\s+by\s+extra\(\s*[\"'](" + _VERSION + r")[\"']\s*\)")
_OBJETO = re.compile(r"^\s*(?:internal\s+|private\s+|public\s+)?object\s+(\w+)\b")
_CONST = re.compile(r"^\s*(?:(?:private|internal|public)\s+)?const\s+val\s+(\w+)\s*(?::\s*String\s*)?=\s*[\"'](" + _VERSION + r")[\"']")


def definiciones_gradle(lineas_activas: list[tuple[int, str, str]]) -> Definiciones:
    """`lineas_activas`: (número, línea original, línea sin comentarios). Gana la última definición."""
    salida: Definiciones = {}
    for i, original, activa in lineas_activas:
        for pat in (_DEF_ASIGNA, _DEF_CORCHETES, _DEF_SET, _DEF_BY_EXTRA):
            for m in pat.finditer(activa):
                salida[m.group(1)] = (m.group(2), i, original)
    return salida


def propiedades(texto: str) -> Definiciones:
    """`gradle.properties`: `clave=valor` o `clave: valor`; solo valores que parecen versión."""
    salida: Definiciones = {}
    for i, linea in enumerate(texto.splitlines(), 1):
        s = linea.strip()
        if not s or s[0] in "#!":
            continue
        m = re.match(r"([\w.\-]+)\s*[=:]\s*(" + _VERSION + r")\s*$", s)
        if m:
            salida[m.group(1)] = (m.group(2), i, linea)
    return salida


def definiciones_buildsrc(texto: str) -> Definiciones:
    """R23.2: `buildSrc` sencillo: `object Versions { const val bc = "1.70" }` -> `Versions.bc`; y las de `ext`.

    Solo constantes escritas con comillas y cara de versión; no se evalúa nada."""
    salida: Definiciones = {}
    objeto = None
    activas = []
    for i, linea in enumerate(texto.splitlines(), 1):
        activas.append((i, linea, linea.split("//", 1)[0]))
        m = _OBJETO.match(linea)
        if m:
            objeto = m.group(1)
        m = _CONST.match(linea)
        if m and objeto:
            salida[f"{objeto}.{m.group(1)}"] = (m.group(2), i, linea)
    salida.update({k: v for k, v in definiciones_gradle(activas).items() if k not in salida})
    return salida


def resolver(token: Optional[str], locales: Definiciones, props: Optional[Definiciones] = None):
    """Devuelve (versión, línea, texto, de_propiedades) o None si no se puede resolver.

    Una entrada de `props` puede traer un cuarto valor: el archivo donde está escrita (R23.2)."""
    m = _REF.match(token or "")
    if not m:
        return None
    nombre = m.group(1) or m.group(2)
    if nombre in locales:
        return (*locales[nombre], False)
    if props and nombre in props:
        v = props[nombre]
        return (v[0], v[1], v[2], v[3] if len(v) > 3 else True)
    return None


# ---------------------------------------------------------------- settings.gradle(.kts): include y projectDir (R25.5)

_LIT = r"[\"']([^\"'$\n]+)[\"']"  # cadena literal: sin `$` (interpolación) ni saltos
_INCLUDE = re.compile(r"(?<![\w.])include\s*\(?\s*(" + _LIT + r"(?:\s*,\s*" + _LIT + r")*)\s*\)?")
_PROJECT_DIR = re.compile(
    r"(?<![\w.])(?:project|findProject)\(\s*" + _LIT + r"\s*\)\s*(?:\?|!!)?\.projectDir\s*=\s*"
    r"(?:file\(\s*" + _LIT + r"\s*\)|(?:new\s+)?File\(\s*(?:settingsDir|rootDir|settings\.settingsDir|settings\.rootDir)\s*,\s*" + _LIT + r"\s*\))\s*;?\s*$",
    re.M)


def _sin_comentarios_settings(texto: str) -> str:
    texto = re.sub(r"/\*.*?\*/", "", texto, flags=re.S)
    return "\n".join(l.split("//", 1)[0] for l in texto.splitlines())


def settings_proyectos(texto: str) -> tuple[set, dict]:
    """R25.5: de `settings.gradle(.kts)` solo lo literal: (rutas de proyecto incluidas, {ruta de proyecto: ruta de carpeta}).

    `include ':a:b'` / `include("a", "b")` incluye `:a:b` y también su padre `:a`. La carpeta cambiada se lee de
    `project(':a:b').projectDir = file('x')` y de `new File(settingsDir, 'x')` / `File(rootDir, "x")` (la ruta es relativa
    a la carpeta del settings). Cualquier otra forma (variables, `$`, bucles) se ignora: no se evalúa nada.
    Fuente: https://docs.gradle.org/current/dsl/org.gradle.api.initialization.Settings.html"""
    limpio = _sin_comentarios_settings(texto)
    incluidas: set = set()
    for m in _INCLUDE.finditer(limpio):
        for lit in re.findall(_LIT, m.group(1)):
            partes = [x for x in lit.strip().split(":") if x]
            for i in range(1, len(partes) + 1):
                incluidas.add(":" + ":".join(partes[:i]))
    cambios: dict = {}
    for m in _PROJECT_DIR.finditer(limpio):
        ruta = ":" + ":".join(x for x in m.group(1).split(":") if x)
        cambios[ruta] = (m.group(2) or m.group(3)).strip().replace("\\", "/")
    return incluidas, cambios


# ---------------------------------------------------------------- catálogo TOML (mínimo)

def _sin_comentario(linea: str) -> str:
    comilla = ""
    for i, c in enumerate(linea):
        if comilla:
            if c == comilla:
                comilla = ""
        elif c in "\"'":
            comilla = c
        elif c == "#":
            return linea[:i]
    return linea


def _cad(cuerpo: str, clave: str) -> Optional[str]:
    m = re.search(r"(?<![\w.\-])" + re.escape(clave) + r"\s*=\s*[\"']([^\"']*)[\"']", cuerpo)
    return m.group(1) if m else None


def _version_de_tabla(cuerpo: str) -> tuple[Optional[str], Optional[str]]:
    """De `{ ... }` saca (ref, versión directa). Acepta `version.ref`, `version = "x"` y `version = { strictly/require/prefer }`."""
    ref = _cad(cuerpo, "version.ref")
    if ref is None:
        sub = re.search(r"version\s*=\s*\{([^{}]*)\}", cuerpo)
        if sub:
            ref = _cad(sub.group(1), "ref")
            if ref is None:
                for k in ("strictly", "require", "prefer"):
                    v = _cad(sub.group(1), k)
                    if v:
                        return None, v
    return ref, _cad(cuerpo, "version")


def catalogo_detalle(texto: str) -> list[tuple[str, Optional[str], Optional[str], int, str, int]]:
    """R24.5: como `catalogo`, pero con más datos para poder editar: (`grupo:artefacto`, ref o None, versión resuelta o None,
    línea de la versión, texto de esa línea, línea de la librería)."""
    versiones: Definiciones = {}
    libs = []  # (módulo, ref, directa, línea, texto)
    seccion = ""
    for i, linea in enumerate(texto.splitlines(), 1):
        s = _sin_comentario(linea).strip()
        if not s:
            continue
        if s.startswith("["):
            seccion = s.strip("[] ").lower()
            continue
        m = re.match(r"[\w.\-\"']+\s*=\s*(.*)$", s)
        if not m:
            continue
        valor = m.group(1).strip()
        if seccion == "versions":
            nombre = re.match(r"[\"']?([\w.\-]+)[\"']?", s).group(1)
            if valor[:1] in "\"'":
                v = valor.strip("\"'")
            else:
                _, v = None, None
                for k in ("strictly", "require", "prefer"):
                    v = _cad(valor, k)
                    if v:
                        break
            if v and re.match(_VERSION, v):
                versiones[nombre] = (v, i, linea)
        elif seccion == "libraries":
            if valor[:1] in "\"'":  # "grupo:artefacto:versión"
                partes = valor.strip("\"'").split(":")
                if len(partes) >= 2:
                    libs.append((f"{partes[0]}:{partes[1]}", None, partes[2] if len(partes) > 2 else None, i, linea))
            elif valor.startswith("{"):
                modulo = _cad(valor, "module")
                if not modulo:
                    g, n = _cad(valor, "group"), _cad(valor, "name")
                    modulo = f"{g}:{n}" if g and n else None
                if modulo:
                    ref, directa = _version_de_tabla(valor)
                    libs.append((modulo, ref, directa, i, linea))
    salida = []
    for modulo, ref, directa, i, linea in libs:
        if ref is not None:
            v = versiones.get(ref)
            salida.append((modulo, ref, v[0] if v else None, v[1] if v else i, v[2] if v else linea, i))
        else:
            salida.append((modulo, None, directa, i, linea, i))
    return salida


def catalogo(texto: str) -> list[tuple[str, Optional[str], int, str]]:
    """Lista de (`grupo:artefacto`, versión resuelta o None, línea de la versión, texto de esa línea)."""
    return [(m, v, ln, frag) for m, _ref, v, ln, frag, _l in catalogo_detalle(texto)]
