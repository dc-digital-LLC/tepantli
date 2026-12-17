"""Arreglos de dependencias de Python, Node y Java (R21.4): `requirements*.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `build.gradle(.kts)`.

Usa el MISMO lector que el escáner (`codigo/dependencias.py`), así que arregla exactamente lo que el escáner marca, ni más ni menos.

Qué se edita (edición mínima del texto: solo el número de versión; se conservan comentarios, orden, comillas y LF/CRLF):
- `pom.xml` y `build.gradle(.kts)`: BouncyCastle `*-jdk18on` con una versión simple anterior a 1.79 (regla PQC-DEP-002) pasa a `1.79`.
  Fuente: project docs (R19.49): `bcgit/bc-java`, etiqueta `r1rv79`, `docs/releasenotes.html`: la 1.79 es la primera con ML-KEM, ML-DSA
  y SLH-DSA en el proveedor BC y la API ligera.
SOLO GUÍA, nunca se escribe (no hay una versión mínima con fuente, se anota "por confirmar" en the pending-items list): las librerías
clásicas de PyPI y npm (PQC-DEP-001), las librerías Kyber obsoletas (PQC-DEP-004), BouncyCastle de la familia `jdk15on` (cambia el nombre
del artefacto) y una versión de BouncyCastle que no es un número simple (rango, propiedad, `+`).
R23.4: NuGet y Cargo. `*.csproj/.fsproj/.vbproj`, `Directory.Packages.props` y `packages.config`: BouncyCastle.Cryptography < 2.5.0 con versión
simple (PQC-DEP-021) pasa a `2.5.0` (fuente: project docs R19.19, `bcgit/bc-csharp` `crypto/ReleaseNotes.md`, 2.5.0). `Cargo.toml`: rustls con versión
simple de una serie anterior a 0.23 (PQC-DEP-022) pasa a `0.23.22` (fuente: project docs R19.19, `rustls/rustls` etiqueta `v/0.23.22`). Solo guía: rustls
sin `aws_lc_rs` (PQC-DEP-023), `Cargo.lock` (se regenera con cargo) y versiones que no son un número simple.
Nunca se ejecuta pip, npm, mvn, gradle, dotnet ni cargo. Nada se escribe aquí: eso lo hace `aplicar.py`.
"""
from __future__ import annotations

import re

from ..codigo import dependencias as D
from .tls import Propuesta

MINIMA_BC = "1.79"
AVISO_BC = ("Subir BouncyCastle a 1.79 puede cambiar APIs y paquetes que usa tu programa: pruébalo en la copia con tu CI antes de aplicar. "
            "pqc-scan no ejecuta pip, npm, mvn ni gradle.")
MINIMA_BC_NET = "2.5.0"
MINIMA_RUSTLS = "0.23.22"
TIPOS_DEPS = ("deps-python", "deps-node", "deps-java", "deps-nuget", "deps-cargo")
AVISO_NUGET = ("Subir BouncyCastle.Cryptography a 2.5.0 puede cambiar APIs (la 2.5.0 quita Kyber por completo): pruébalo en la copia con tu CI antes de aplicar. "
               "pqc-scan no ejecuta dotnet ni nuget.")
AVISO_CARGO = ("Subir rustls de una serie 0.x anterior a la 0.23 cambia su API: pruébalo en la copia con `cargo build` y tus pruebas antes de aplicar. "
               "pqc-scan no ejecuta cargo.")
_VER_CARGO = re.compile(r"[\^~=]?\s*(\d+\.\d+(?:\.\d+)?)")
_SIMPLE = re.compile(r"\d+(?:\.\d+){1,3}")


def tipo_por_nombre(nombre: str) -> str | None:
    n = nombre.lower()
    if n == "pyproject.toml" or (n.startswith("requirements") and n.endswith((".txt", ".in"))):
        return "deps-python"
    if n == "package.json":
        return "deps-node"
    if n.endswith((".csproj", ".fsproj", ".vbproj")) or n in ("directory.packages.props", "packages.config"):
        return "deps-nuget"
    if n in ("cargo.toml", "cargo.lock"):
        return "deps-cargo"
    if n in ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.properties") or n.endswith((".versions.toml", ".gradle", ".gradle.kts")):
        return "deps-java"   # R24.5: también el catálogo, gradle.properties y los .gradle con variables de versión
    return None


def _guia(p: Propuesta, hallazgos, ya: set[int]) -> None:
    for h in hallazgos:
        if h.regla == "PQC-DEP-010" or h.linea in ya:
            continue
        pkg = h.evidencia.get("paquete", "?")
        ver = h.evidencia.get("version")
        if h.regla == "PQC-DEP-004":
            p.avisos.append(f"línea {h.linea}: {pkg}: solo guía, no se cambia. Es una librería Kyber (el borrador anterior a ML-KEM, obsoleto): "
                            "cámbiala a mano por una con ML-KEM (FIPS 203).")
        elif h.regla == "PQC-DEP-002":
            p.avisos.append(f"línea {h.linea}: {pkg} {ver}: la versión no es un número simple (rango, propiedad o `+`): solo guía, no se cambia. "
                            f"Súbela tú a {MINIMA_BC} o más nueva.")
        elif "bouncycastle" in pkg and re.search(r"jdk15", pkg):
            p.avisos.append(f"línea {h.linea}: {pkg}: solo guía, no se cambia. La familia jdk15on no recibe ML-KEM ni ML-DSA: cámbiala a mano a "
                            f"org.bouncycastle:bcprov-jdk18on {MINIMA_BC} o más nueva (cambia el nombre del artefacto, no solo el número).")
        else:
            p.avisos.append(f"línea {h.linea}: {pkg}: solo guía, no se cambia. Trae criptografía clásica y no hay una versión mínima postcuántica "
                            "con fuente para subirla: revisa para qué la usas y planea el cambio a ML-KEM / ML-DSA (por ejemplo liboqs, o BouncyCastle "
                            "1.79+ en Java). Versión mínima: por confirmar.")
        p.a_mano = True


def _linea(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _pom(texto: str, p: Propuesta) -> str:
    ediciones: list[tuple[int, int, int]] = []
    ya: set[int] = set()
    for m in re.finditer(r"<dependency>(.*?)</dependency>", texto, re.S):
        b = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", b)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", b)
        v = re.search(r"<version>\s*([^<\s]+)\s*</version>", b)
        if not (g and a and v):
            continue
        h = D._hallazgo("maven", f"{g.group(1)}:{a.group(1)}", v.group(1), "", _linea(texto, m.start(1) + a.start()), "")
        if h and h.regla == "PQC-DEP-002" and _SIMPLE.fullmatch(v.group(1)):
            ini = m.start(1) + v.start(1)
            ediciones.append((ini, ini + len(v.group(1)), _linea(texto, ini)))
            ya.add(h.linea)
    nuevo = texto
    for ini, fin, lin in reversed(ediciones):
        p.cambios.append(f"BouncyCastle (línea {lin}): «{texto[ini:fin]}» → «{MINIMA_BC}»")
        nuevo = nuevo[:ini] + MINIMA_BC + nuevo[fin:]
    p.cambios.reverse()
    _guia(p, D._pom(texto, ""), ya)
    return nuevo


def _gradle(texto: str, p: Propuesta, ruta=None) -> str:
    partes, ya, pos = [], set(), 0
    for i, linea in enumerate(texto.splitlines(keepends=True), 1):
        nueva, ult = [], 0
        for m in D._GRADLE.finditer(linea):
            h = D._hallazgo("maven", f"{m.group(1)}:{m.group(2)}", m.group(3), "", i, "")
            if h and h.regla == "PQC-DEP-002" and m.group(3) and _SIMPLE.fullmatch(m.group(3)):
                nueva.append(linea[ult:m.start(3)] + MINIMA_BC)
                ult = m.end(3)
                ya.add(i)
                p.cambios.append(f"BouncyCastle (línea {i}): «{m.group(3)}» → «{MINIMA_BC}»")
        partes.append("".join(nueva) + linea[ult:])
    nuevo = "".join(partes)
    if ruta is not None:   # R24.5: la variable que usa la dependencia se cambia donde está definida, solo si hay certeza
        from . import deps_gradle as G
        nuevo = G.proponer_variables(nuevo, ruta, p, ya)
    _guia(p, D._gradle(texto, ""), ya)
    return nuevo


def _catalogo(texto: str, p: Propuesta) -> str:
    from . import deps_gradle as G
    ya: set[int] = set()
    nuevo = G.proponer_catalogo(texto, p, ya)
    _guia(p, D._catalogo_gradle(texto, ""), ya)
    return nuevo


def _proponer(tipo: str, texto: str, f) -> Propuesta:
    p = Propuesta(tipo, texto, texto)
    p.nuevo = f(texto, p)
    if p.hay_cambios:
        p.avisos.append(AVISO_BC)
    return p


def proponer_python(texto: str) -> Propuesta:
    def f(t, p):
        # requirements.txt y pyproject.toml se distinguen por el contenido, igual que el escáner por el nombre
        _guia(p, D._pyproject(t, "") if re.search(r"^\s*\[[\w.\-]+\]\s*$", t, re.M) else D._requirements(t, ""), set())
        return t
    return _proponer("deps-python", texto, f)


def proponer_node(texto: str) -> Propuesta:
    def f(t, p):
        _guia(p, D._package_json(t, ""), set())
        return t
    return _proponer("deps-node", texto, f)


def proponer_java(texto: str, ruta=None) -> Propuesta:
    """`ruta` (opcional, R24.5): sin ella solo se cambia lo que está escrito en el propio texto; con ella, la variable que usa una
    dependencia se cambia en gradle.properties o en el `ext` donde de verdad está definida (si hay certeza)."""
    from pathlib import Path
    nombre = Path(ruta).name.lower() if ruta is not None else ""
    if nombre.endswith(".versions.toml") or re.search(r"^\s*\[(?:versions|libraries)\]", texto, re.M):
        return _proponer("deps-java", texto, _catalogo)
    if nombre == "gradle.properties" and ruta is not None:
        return _proponer("deps-java", texto, lambda t, p: _gradle(t, p, Path(ruta)))
    return _proponer("deps-java", texto, lambda t, p: _pom(t, p) if t.lstrip().startswith("<") else _gradle(t, p, Path(ruta) if ruta is not None else None))


def _guia_nuget_cargo(p: Propuesta, hallazgos, ya: set[int]) -> None:
    for h in hallazgos:
        if h.linea in ya or not h.regla.startswith("PQC-DEP-02"):
            continue
        pkg, ver = h.evidencia.get("paquete", "?"), h.evidencia.get("version")
        if h.regla == "PQC-DEP-021":
            p.avisos.append(f"línea {h.linea}: {pkg} {ver}: la versión no es un número simple (rango, propiedad o comodín): solo guía, no se cambia. "
                            f"Súbela tú a {MINIMA_BC_NET} o más nueva.")
        elif h.regla == "PQC-DEP-022" and h.evidencia.get("archivo_bloqueo"):
            p.avisos.append(f"línea {h.linea}: {pkg} {ver} (Cargo.lock): solo guía, no se cambia: el bloqueo lo regenera cargo. Sube rustls a "
                            f"{MINIMA_RUSTLS} o más nueva en Cargo.toml y corre `cargo update -p rustls` tú.")
        elif h.regla == "PQC-DEP-022":
            p.avisos.append(f"línea {h.linea}: {pkg} {ver}: la versión no es un número simple: solo guía, no se cambia. Súbela tú a {MINIMA_RUSTLS} "
                            "o más nueva.")
        elif h.regla == "PQC-DEP-023":
            p.avisos.append(f"línea {h.linea}: {pkg} {ver}: solo guía, no se cambia. Se pidió sin la función `aws_lc_rs` (no hay ML-KEM con el proveedor "
                            "`ring`): agrega `features = [\"aws_lc_rs\"]` o el crate `rustls-post-quantum`, o ignora este aviso si ya lo pones en otro "
                            "crate del proyecto. Pruébalo con tu CI.")
        else:
            p.avisos.append(f"línea {h.linea}: {pkg}: solo guía, no se cambia. Revisa con el proveedor de la librería su plan postcuántico.")
        p.a_mano = True


def _nuget(texto: str, p: Propuesta) -> str:
    """Edita solo el número de versión de BouncyCastle.Cryptography < 2.5.0 (PQC-DEP-021)."""
    ediciones: list[tuple[int, int, int, str]] = []
    ya: set[int] = set()
    cand = []   # (nombre, ini_version, fin_version, posición para la línea)
    for m in re.finditer(r"<(?:PackageReference|PackageVersion|GlobalPackageReference)\b([^>]*?)(/?)>", texto, re.I):
        n = re.search(r"Include\s*=\s*\"([^\"]+)\"", m.group(1), re.I)
        if not n:
            continue
        v = re.search(r"Version\s*=\s*\"([^\"]+)\"", m.group(1), re.I)
        if v:
            cand.append((n.group(1), m.start(1) + v.start(1), m.start(1) + v.end(1), m.start()))
        elif not m.group(2):
            v = re.search(r"<Version>\s*([^<\s]+)\s*</Version>", texto[m.end():m.end() + 300], re.I)
            if v:
                cand.append((n.group(1), m.end() + v.start(1), m.end() + v.end(1), m.start()))
    for m in re.finditer(r"<package\b[^>]*>", texto, re.I):
        i = re.search(r"\bid\s*=\s*\"([^\"]+)\"", m.group(0), re.I)
        v = re.search(r"\bversion\s*=\s*\"([^\"]+)\"", m.group(0), re.I)
        if i and v:
            cand.append((i.group(1), m.start() + v.start(1), m.start() + v.end(1), m.start()))
    for nombre, ini, fin, pos in cand:
        ver, linea = texto[ini:fin], _linea(texto, pos)
        h = D._hallazgo("nuget", nombre, ver, "", linea, "")
        if h and h.regla == "PQC-DEP-021" and _SIMPLE.fullmatch(ver):
            ediciones.append((ini, fin, linea, nombre))
            ya.add(h.linea)
    nuevo = texto
    for ini, fin, linea, nombre in sorted(ediciones, reverse=True):
        nuevo = nuevo[:ini] + MINIMA_BC_NET + nuevo[fin:]
    for ini, fin, linea, nombre in sorted(ediciones):
        p.cambios.append(f"{nombre} (línea {linea}): «{texto[ini:fin]}» → «{MINIMA_BC_NET}»")
    _guia_nuget_cargo(p, D._csproj(texto, ""), ya)
    if p.cambios:
        p.avisos.append(AVISO_NUGET)
    return nuevo


def _cargo(texto: str, p: Propuesta) -> str:
    """Edita solo el número de versión de rustls de una serie anterior a 0.23 (PQC-DEP-022 en Cargo.toml)."""
    lineas = texto.splitlines(keepends=True)
    ya: set[int] = set()
    for h in D._cargo(texto, ""):
        if h.regla != "PQC-DEP-022" or not h.evidencia.get("version"):
            continue
        ver = h.evidencia["version"]
        # la versión está en la misma línea (tabla en línea o `rustls = "0.22"`) o, en `[dependencies.rustls]`, en las líneas siguientes
        for i in range(h.linea - 1, len(lineas)):
            if i > h.linea - 1 and lineas[i].lstrip().startswith("["):
                break
            m = re.search(r"(\bversion\s*=\s*|=\s*)([\"'])([^\"']+)\2", lineas[i].split("#", 1)[0])
            if m and m.group(3) == ver:
                num = _VER_CARGO.fullmatch(ver)
                if num:
                    ini = m.start(3) + (len(ver) - len(num.group(1)))
                    lineas[i] = lineas[i][:ini] + MINIMA_RUSTLS + lineas[i][ini + len(num.group(1)):]
                    p.cambios.append(f"rustls (línea {i + 1}): «{ver}» → «{ver[:len(ver) - len(num.group(1))]}{MINIMA_RUSTLS}»")
                    ya.add(h.linea)
                break
    _guia_nuget_cargo(p, D._cargo(texto, ""), ya)
    if p.cambios:
        p.avisos.append(AVISO_CARGO)
    return "".join(lineas)


def proponer_nuget(texto: str) -> Propuesta:
    return _proponer_nc("deps-nuget", texto, _nuget)


def proponer_cargo(texto: str) -> Propuesta:
    # Cargo.lock no es TOML de dependencias directas: solo guía (el escáner lo trata aparte)
    if re.search(r"^\[\[package\]\]", texto, re.M):
        p = Propuesta("deps-cargo", texto, texto)
        _guia_nuget_cargo(p, D._lockfile("cargo.lock", texto, ""), set())
        return p
    return _proponer_nc("deps-cargo", texto, _cargo)


def _proponer_nc(tipo: str, texto: str, f) -> Propuesta:
    p = Propuesta(tipo, texto, texto)
    p.nuevo = f(texto, p)
    return p
