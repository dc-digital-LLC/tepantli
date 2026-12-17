"""Arreglos de dependencias de C/C++ (R19.13): sube OpenSSL a 3.5 en vcpkg.json, Conan, CMake y Meson (regla PQC-DEP-003).

Qué se edita (edición mínima del texto: solo el número de versión; se conservan comentarios, orden, comillas y LF/CRLF):
- `vcpkg.json`: el `"version>=": "X"` de la dependencia `openssl` pasa a `"3.5.0"`.
- Conan (`conanfile.txt` en `[requires]`, `conanfile.py`): `openssl/1.1.1w` pasa a `openssl/3.5.0`; si es un rango (`[>=1.1 <4]`)
  solo cambia la cota inferior a 3.5. Qué `3.5.x` publica tu Conan Center: por confirmar (se avisa).
- CMake: `find_package(OpenSSL 1.1.1 ...)` pasa a `find_package(OpenSSL 3.5 ...)`; `pkg_check_modules(X openssl>=1.1)` pasa a `>=3.5`.
- Meson: `dependency('openssl', version: '>=1.1.1')` pasa a `'>=3.5'` (si es una lista, la primera cota inferior).
SOLO GUÍA, nunca se escribe: versiones EXACTAS fijadas (`overrides` de vcpkg, `==`/`=` en Meson o pkg-config), `FetchContent_Declare` y
`ExternalProject_Add` (URL, GIT_TAG o SHA) y cualquier cosa que no sea una cota mínima. Fuente: 3.5.0 es la primera serie de OpenSSL con
ML-KEM, ML-DSA y SLH-DSA (project docs, R19.1 y POR-CONFIRMAR §3b). Nada se escribe aquí: eso lo hace `aplicar.py`.
"""
from __future__ import annotations

import re

from .tls import Propuesta, _partir

MINIMA = (3, 5)
AVISO = ("Subir OpenSSL a 3.5 puede romper la compilación o el comportamiento de tu programa (APIs retiradas, proveedores, ABI): "
         "pruébalo en la copia con tu CI antes de aplicar, y confirma que tu sistema, tu imagen o tu gestor de paquetes ofrece 3.5. "
         "pqc-scan no instala ni compila nada.")


def _viejo(v: str) -> bool:
    m = re.match(r"\s*(\d+)(?:\.(\d+))?", v)
    return bool(m) and (int(m.group(1)), int(m.group(2) or 0)) < MINIMA


def _clase(texto: str) -> str:
    s = texto.lstrip()
    if s.startswith("{"):
        return "vcpkg"
    if "ConanFile" in texto:
        return "conan-py"
    if re.search(r"^\s*\[requires\]", texto, re.M):
        return "conan-txt"
    if re.search(r"\bdependency\s*\(", texto) and not re.search(r"\bfind_package\s*\(", texto, re.I):
        return "meson"
    return "cmake"


def _nota(p: Propuesta, linea: int, que: str) -> None:
    p.avisos.append(f"línea {linea}: {que}: solo guía, no se cambia (versión exacta, tag o SHA fijado). Cámbialo tú a OpenSSL 3.5.x "
                    "y actualiza su hash si lo tiene.")
    p.a_mano = True


# ---------------------------------------------------------------- vcpkg
def _vcpkg(texto: str, p: Propuesta) -> str:
    lineas = texto.splitlines(keepends=True)
    en_deps = en_ovr = False
    abierta = False                        # dentro de un objeto de `dependencies` cuyo name es openssl
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if re.search(r'"dependencies"\s*:', c):
            en_deps, en_ovr = True, False
        elif re.search(r'"overrides"\s*:', c):
            en_deps, en_ovr = False, True
        if re.search(r'"name"\s*:\s*"openssl"', c, re.I) or re.fullmatch(r'\s*"openssl"\s*,?\s*', c):
            abierta = True
            if en_ovr:
                m = re.search(r'"version(?:-string)?"\s*:\s*"([^"]+)"', c)
                # el override puede estar en otra línea del mismo objeto: se busca hacia delante
                for k in range(i, min(i + 6, len(lineas))):
                    m = re.search(r'"version(?:-string)?"\s*:\s*"([^"]+)"', lineas[k])
                    if m:
                        if _viejo(m.group(1)):
                            _nota(p, k + 1, f"`overrides` de vcpkg fija openssl {m.group(1)}")
                        break
                abierta = False
                continue
        if abierta and en_deps:
            def sub(mm):
                if not _viejo(mm.group(2)):
                    return mm.group(0)
                p.cambios.append(f"openssl version>= (línea {i + 1}): «{mm.group(2)}» → «3.5.0»")
                return f'{mm.group(1)}3.5.0{mm.group(3)}'
            nuevo = re.sub(r'("version>="\s*:\s*")([^"]+)(")', sub, c)
            if nuevo != c:
                lineas[i] = nuevo + s
            if "}" in c:
                abierta = False
    return "".join(lineas)


# ---------------------------------------------------------------- Conan
_CONAN = re.compile(r"(\bopenssl/)(\[[^\]]*\]|[\w.+\-]+)")


def _conan(texto: str, p: Propuesta, es_py: bool) -> str:
    lineas = texto.splitlines(keepends=True)
    seccion = None
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        t = c.split("#", 1)[0] if not es_py else re.sub(r"\s#.*$", "", c)
        if not es_py:
            st = t.strip()
            if st.startswith("["):
                seccion = st.strip("[]").lower()
                continue
            if seccion != "requires":
                continue
        elif re.search(r"tool_requires|build_requires", t):
            continue
        resto = c[len(t):]

        def sub(m):
            v = m.group(2)
            if v.startswith("["):
                mm = re.search(r"(>=|>|~|\^)?\s*(\d+)\.(\d+)", v)
                if not mm or re.match(r"\[\s*<", v) or not _viejo(f"{mm.group(2)}.{mm.group(3)}"):
                    return m.group(0)
                nuevo = v[:mm.start(2)] + "3.5" + v[mm.end(3):]
                p.cambios.append(f"openssl (línea {i + 1}): «{v}» → «{nuevo}»")
                return m.group(1) + nuevo
            if not re.match(r"\d+\.\d+", v) or not _viejo(v):
                return m.group(0)
            p.cambios.append(f"openssl (línea {i + 1}): «{v}» → «3.5.0»")
            return m.group(1) + "3.5.0"
        nuevo = _CONAN.sub(sub, t)
        if nuevo != t:
            lineas[i] = nuevo + resto + s
    if p.cambios:
        p.avisos.append("En Conan se escribe `openssl/3.5.0` (la primera 3.5); qué versiones 3.5.x tiene tu Conan Center: por confirmar. "
                        "Si usas `conan.lock`, vuelve a generarlo tú.")
    return "".join(lineas)


# ---------------------------------------------------------------- CMake
def _cmake(texto: str, p: Propuesta) -> str:
    lineas = texto.splitlines(keepends=True)
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        hash_ = c.find("#")
        cod, com = (c, "") if hash_ < 0 else (c[:hash_], c[hash_:])
        if re.search(r"\b(FetchContent_Declare|ExternalProject_Add)\s*\(", cod, re.I) and re.search(r"openssl", cod, re.I):
            # se mira el comando completo (puede ocupar varias líneas) solo para dar la guía
            if re.search(r"openssl", "".join(lineas[i:i + 12]).lower()) and _viejo_en(lineas, i):
                _nota(p, i + 1, "FetchContent/ExternalProject de OpenSSL")
            continue

        def sub_fp(m):
            if not _viejo(m.group(3)):
                return m.group(0)
            p.cambios.append(f"find_package(OpenSSL) (línea {i + 1}): «{m.group(3)}» → «3.5»")
            return f"{m.group(1)}{m.group(2)}3.5"
        nuevo = re.sub(r"(\bfind_package\s*\(\s*)(OpenSSL\s+)(\d+(?:\.\d+){0,3})", sub_fp, cod, flags=re.I)

        def sub_pk(m):
            if m.group(2) != ">=":
                if _viejo(m.group(3)):
                    _nota(p, i + 1, f"pkg-config pide openssl{m.group(2)}{m.group(3)} exacto")
                return m.group(0)
            if not _viejo(m.group(3)):
                return m.group(0)
            p.cambios.append(f"pkg_check_modules (línea {i + 1}): «openssl>={m.group(3)}» → «openssl>=3.5»")
            return f"{m.group(1)}>=3.5"
        nuevo = re.sub(r"\b(openssl)\s*(>=|=)\s*([\d.]+)", sub_pk, nuevo, flags=re.I) if re.search(r"\bpkg_(check|search)_module", cod, re.I) else nuevo
        if nuevo != cod:
            lineas[i] = nuevo + com + s
    return "".join(lineas)


def _viejo_en(lineas: list[str], i: int) -> bool:
    cuerpo = "".join(lineas[i:i + 12])
    m = re.search(r"openssl[-_]v?(\d+)[._](\d+)|(?<![\w.])v?(\d+)\.(\d+)(?:\.\d+)?", cuerpo, re.I)
    if not m:
        return True
    a, b = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
    return (int(a), int(b)) < MINIMA


# ---------------------------------------------------------------- Meson
def _meson(texto: str, p: Propuesta) -> str:
    nuevo = texto
    for m in reversed(list(re.finditer(r"\bdependency\s*\(\s*['\"]openssl['\"]([^)]*)\)", texto, re.I | re.S))):
        cuerpo = m.group(1)
        mv = re.search(r"(version\s*:\s*)(\[[^\]]*\]|['\"][^'\"]*['\"])", cuerpo)
        if not mv:
            continue
        valor = mv.group(2)
        linea = texto.count("\n", 0, m.start()) + 1
        mc = re.search(r"(>=|>)?\s*(\d+)\.(\d+)(?:\.\d+)?", valor)
        if not mc or not _viejo(f"{mc.group(2)}.{mc.group(3)}"):
            continue
        if mc.group(1) is None and re.search(r"==|=\s*\d", valor):
            _nota(p, linea, f"Meson fija openssl en {valor}")
            continue
        if "<" in valor and mc.group(1) is None:
            continue
        nuevo_valor = valor[:mc.start()] + ">=3.5" + valor[mc.end():]
        ini = m.start(1) + mv.start(2)
        nuevo = nuevo[:ini] + nuevo_valor + nuevo[ini + len(valor):]
        p.cambios.append(f"openssl version (línea {linea}): «{valor}» → «{nuevo_valor}»")
    p.cambios.reverse()
    return nuevo


def proponer_cpp(texto: str) -> Propuesta:
    p = Propuesta("cpp", texto, texto)
    c = _clase(texto)
    p.nuevo = {"vcpkg": lambda: _vcpkg(texto, p), "conan-py": lambda: _conan(texto, p, True), "conan-txt": lambda: _conan(texto, p, False),
               "meson": lambda: _meson(texto, p), "cmake": lambda: _cmake(texto, p)}[c]()
    if p.hay_cambios or p.a_mano:
        p.avisos.append(AVISO)
    return p
