"""Dependencias de C/C++ (R19.1): CMake, Conan, vcpkg y Meson.

Busca solo lo que está escrito en el archivo (no adivina qué versión instalaría el sistema):
- OpenSSL anterior a 3.5 (PQC-DEP-003, amarillo; 3.5.0 es la primera serie con ML-KEM, ML-DSA y SLH-DSA).
- liboqs (PQC-DEP-010, verde).
- LibreSSL anterior a 4.2, wolfSSL anterior a 5.8 y Mbed TLS (PQC-DEP-020, amarillo).
BoringSSL no tiene versiones numeradas en las fuentes revisadas: no se marca (POR-CONFIRMAR §31).
Fuentes y fechas: project docs (R19.1).

- CMake: `find_package(OpenSSL 1.1.1 ...)`, `FetchContent_Declare`/`ExternalProject_Add` (URL o GIT_TAG),
  `pkg_check_modules`. Archivos `CMakeLists.txt` y `*.cmake`.
- Conan: `openssl/3.2.1` o `openssl/[>=1.1 <4]` en `conanfile.txt` ([requires]) y `conanfile.py`.
- vcpkg: `vcpkg.json`, `version>=` de la dependencia y `overrides`.
- Meson: `dependency('openssl', version: '>=1.1.1')`.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import json
import re
from typing import Iterable, Optional

from ..modelo import Hallazgo
from .dependencias import OPENSSL_MINIMA, T_PQ, hallazgo_openssl

NOMBRES_CMAKE = {"cmakelists.txt"}
NOMBRES = {"cmakelists.txt", "conanfile.txt", "vcpkg.json", "meson.build"}

# nombre del paquete (como lo escribe el manifiesto) -> biblioteca
_LIB = {"openssl": "openssl", "liboqs": "liboqs", "libressl": "libressl", "wolfssl": "wolfssl",
        "mbedtls": "mbedtls", "mbed-tls": "mbedtls", "mbedcrypto": "mbedtls", "boringssl": "boringssl"}
# Versión desde la que cada biblioteca trae ML-KEM (fuentes en project docs, R19.1)
_MINIMA = {"libressl": (4, 2), "wolfssl": (5, 8)}
_NOMBRE_BONITO = {"libressl": "LibreSSL", "wolfssl": "wolfSSL", "mbedtls": "Mbed TLS"}

T_OPENSSL_MANIF = (
    "{donde} {verbo} OpenSSL {version}, anterior a la serie 3.5, que es la primera con ML-KEM, ML-DSA y SLH-DSA "
    "(OpenSSL 3.5.0). Con esa versión no se pueden usar.",
    "Pide OpenSSL 3.5 o más nueva (`find_package(OpenSSL 3.5)`, `openssl/3.5.x` en Conan, `\"version>=\": \"3.5.0\"` en vcpkg, "
    "`version: '>=3.5'` en Meson) y confirma que tu sistema o imagen la trae. Mientras tanto queda en amarillo.",
    "{donde} {verbo} OpenSSL {version}, older than the 3.5 series, the first with ML-KEM, ML-DSA and SLH-DSA "
    "(OpenSSL 3.5.0). They cannot be used with that version.",
    "Ask for OpenSSL 3.5 or newer (`find_package(OpenSSL 3.5)`, `openssl/3.5.x` in Conan, `\"version>=\": \"3.5.0\"` in vcpkg, "
    "`version: '>=3.5'` in Meson) and confirm your system or image ships it. It stays yellow until then.",
)
T_LIB_VIEJA = (
    "{donde} usa {lib}{version}. Esa versión no trae ML-KEM ni ML-DSA (según el historial de cambios de la propia biblioteca).",
    "{arreglo_es}",
    "{donde} uses {lib}{version}. That version does not provide ML-KEM or ML-DSA (according to the library's own change log).",
    "{arreglo_en}",
)
T_MBEDTLS = (
    "{donde} usa Mbed TLS. No encontramos soporte postcuántico anunciado en su historial de cambios (hasta la 4.3.0 no aparecen ML-KEM ni ML-DSA, solo la firma con hash LMS). Su biblioteca de criptografía, TF-PSA-Crypto 1.3.0, trae un controlador de ML-DSA muy limitado (solo ML-DSA-87, apagado por defecto y sin exponerse a las aplicaciones) y nada de ML-KEM. Esto es una ausencia en su historial, no una declaración del proyecto.",
    "{arreglo_es}",
    "{donde} uses Mbed TLS. We did not find announced post-quantum support in its change log (up to 4.3.0 neither ML-KEM nor ML-DSA appear, only LMS hash signatures). Its crypto library, TF-PSA-Crypto 1.3.0, has a very limited ML-DSA driver (ML-DSA-87 only, off by default and not exposed to applications) and no ML-KEM. This is an absence in its change log, not a statement by the project.",
    "{arreglo_en}",
)

_ARREGLOS = {
    "libressl": ("Sube a LibreSSL 4.2 o más nueva (su ChangeLog dice que 4.2.0 agregó una API pública de ML-KEM) o usa OpenSSL 3.5+.",
                 "Move to LibreSSL 4.2 or newer (its ChangeLog says 4.2.0 added a public ML-KEM API) or use OpenSSL 3.5+."),
    "wolfssl": ("Sube a wolfSSL 5.8.0 o más nueva (su ChangeLog: 5.8.0 pasó de las APIs Kyber a las de ML-KEM) o usa OpenSSL 3.5+.",
                "Move to wolfSSL 5.8.0 or newer (its ChangeLog: 5.8.0 moved from the Kyber APIs to ML-KEM APIs) or use OpenSSL 3.5+."),
    "mbedtls": ("Mbed TLS no menciona ML-KEM ni ML-DSA en su ChangeLog (solo la firma con hash LMS). Si necesitas criptografía "
                "postcuántica, usa OpenSSL 3.5+, wolfSSL 5.8+ o liboqs.",
                "Mbed TLS does not mention ML-KEM or ML-DSA in its ChangeLog (only LMS hash signatures). If you need post-quantum "
                "cryptography, use OpenSSL 3.5+, wolfSSL 5.8+ or liboqs."),
}


def es_manifiesto_cpp(nombre: str) -> bool:
    n = nombre.lower()
    return n in NOMBRES or n.endswith((".cmake", ".wrap"))


def _vers(texto: str) -> Optional[tuple[int, int]]:
    # R41 (F41-02/03): `(?<!\d)` evita la búsqueda cuadrática en una tira larga de dígitos; los enteros se topan
    m = re.search(r"(?<!\d)(\d+)[._](\d+)", texto)
    return (_int(m.group(1)), _int(m.group(2))) if m else None


def _int(s: str) -> int:
    """R41 (F41-02): una versión de miles de dígitos (límite de `int()`) no tumba el escaneo."""
    return int(s) if len(s) <= 18 else 10 ** 18


def _emitir(lib: str, version: Optional[tuple[int, int]], version_txt: str, tipo: str, ec: str, rel: str,
            linea: int, fragmento: str, vistos: set) -> Optional[Hallazgo]:
    """`tipo`: 'fija' (versión exacta) o 'minimo' (versión mínima). Devuelve el hallazgo o None."""
    clave = (lib, linea)
    if clave in vistos:
        return None
    if lib == "liboqs":
        vistos.add(clave)
        es, arr_es, en, arr_en = T_PQ
        fmt = {"nombre": "liboqs"}
        h = Hallazgo(regla="PQC-DEP-010", nivel="verde", categoria="dependencia", algoritmo="librería postcuántica liboqs",
                     explicacion_es=es.format(**fmt), arreglo_es=arr_es, explicacion_en=en.format(**fmt), arreglo_en=arr_en,
                     archivo=rel, linea=linea, fragmento=fragmento.strip()[:200],
                     evidencia={"familia": "DEP", "ecosistema": ec, "paquete": "liboqs"})
        return h
    if lib == "openssl":
        if version is None or version >= OPENSSL_MINIMA:
            return None
        vistos.add(clave)
        verbo = "fija" if tipo == "fija" else "pide como mínimo"
        donde = {"cmake": "Este CMake", "conan": "Este archivo de Conan", "vcpkg": "Este vcpkg.json", "meson": "Este meson.build"}[ec]
        fmt = {"donde": donde, "verbo": verbo, "version": version_txt}
        fmt_en = {"donde": {"cmake": "This CMake file", "conan": "This Conan file", "vcpkg": "This vcpkg.json",
                            "meson": "This meson.build"}[ec],
                  "verbo": "pins" if tipo == "fija" else "requires at least", "version": version_txt}
        base = hallazgo_openssl(version_txt, rel, linea, fragmento, ec)
        base.explicacion_es = T_OPENSSL_MANIF[0].format(**fmt)
        base.arreglo_es = T_OPENSSL_MANIF[1]
        base.explicacion_en = T_OPENSSL_MANIF[2].format(**fmt_en)
        base.arreglo_en = T_OPENSSL_MANIF[3]
        base.algoritmo = f"OpenSSL {version_txt} (anterior a 3.5)"
        base.evidencia = {"familia": "DEP", "ecosistema": ec, "paquete": "openssl", "version": version_txt,
                          "tipo_version": tipo}
        return base
    if lib in _MINIMA and (version is None or version >= _MINIMA[lib]):
        return None
    if lib in _MINIMA and version is None:
        return None
    if lib == "mbedtls" or lib in _MINIMA:
        vistos.add(clave)
        bonito = _NOMBRE_BONITO[lib]
        v = version_txt
        donde = {"cmake": "Este CMake", "conan": "Este archivo de Conan", "vcpkg": "Este vcpkg.json", "meson": "Este meson.build"}[ec]
        donde_en = {"cmake": "This CMake file", "conan": "This Conan file", "vcpkg": "This vcpkg.json", "meson": "This meson.build"}[ec]
        a_es, a_en = _ARREGLOS[lib]
        T = T_MBEDTLS if lib == "mbedtls" else T_LIB_VIEJA
        fmt = {"lib": bonito, "version": f" {v}" if v else "", "arreglo_es": a_es, "arreglo_en": a_en}
        return Hallazgo(
            regla="PQC-DEP-020", nivel="amarillo", categoria="dependencia", algoritmo=f"{bonito} {v}".strip(),
            explicacion_es=T[0].format(donde=donde, **fmt), arreglo_es=a_es,
            explicacion_en=T[2].format(donde=donde_en, **fmt), arreglo_en=a_en,
            archivo=rel, linea=linea, fragmento=fragmento.strip()[:200],
            evidencia={"familia": "DEP", "ecosistema": ec, "paquete": lib, **({"version": v} if v else {})})
    return None


# --------------------------------------------------------------------------- CMake
_CMD = re.compile(r"\b(find_package|FetchContent_Declare|ExternalProject_Add|pkg_check_modules|pkg_search_module)\s*\(", re.I)
_LIB_EN_TEXTO = re.compile(r"(?:^|[/_\-\s\"'])(openssl|liboqs|libressl|wolfssl|mbed-?tls|boringssl)(?=$|[/_\-.\s\"'])", re.I)


def _sin_comentarios_hash(texto: str) -> list[str]:
    out = []
    for l in texto.splitlines():
        en_c = None
        corte = len(l)
        for i, ch in enumerate(l):
            if en_c:
                if ch == en_c:
                    en_c = None
            elif ch in "\"'":
                en_c = ch
            elif ch == "#":
                corte = i
                break
        out.append(l[:corte])
    return out


def _cuerpo(lineas: list[str], i: int, j: int) -> tuple[str, int]:
    """Texto entre los paréntesis del comando que abre en la línea i, columna j; devuelve (cuerpo, última línea)."""
    prof, buf = 0, []
    for k in range(i, len(lineas)):
        for ch_i, ch in enumerate(lineas[k][j if k == i else 0:]):
            if ch == "(":
                prof += 1
                if prof == 1:
                    continue
            elif ch == ")":
                prof -= 1
                if prof == 0:
                    return "".join(buf), k
            if prof >= 1:
                buf.append(ch)
        buf.append("\n")
    return "".join(buf), len(lineas) - 1


def _version_de_fuente(lib: str, cuerpo: str) -> tuple[Optional[tuple[int, int]], str]:
    """Versión escrita en un URL o GIT_TAG del cuerpo de FetchContent/ExternalProject."""
    for clave in ("GIT_TAG", "URL", "GIT_REPOSITORY"):
        m = re.search(clave + r"\s+[\"']?([^\s\"')]+)", cuerpo)
        if not m or clave == "GIT_REPOSITORY":
            continue
        v = m.group(1).split("/")[-1] if clave == "URL" else m.group(1)
        nombre = {"mbedtls": "mbed-?tls", "liboqs": "liboqs"}.get(lib, lib)
        m2 = re.search(nombre + r"[-_]v?(\d+)[._](\d+)(?:[._](\d+))?", v, re.I) or \
            re.search(r"(?<![\w.])v(\d+)\.(\d+)(?:\.(\d+))?", v)
        if m2:
            partes = [p for p in m2.groups() if p is not None]
            return (int(partes[0]), int(partes[1])), ".".join(partes)
    return None, ""


def _cmake(texto: str, rel: str) -> list[Hallazgo]:
    lineas = _sin_comentarios_hash(texto)
    crudas = texto.splitlines()
    salida, vistos = [], set()
    for i, l in enumerate(lineas):
        for m in _CMD.finditer(l):
            cmd = m.group(1).lower()
            cuerpo, _ = _cuerpo(lineas, i, m.end() - 1)
            toks = cuerpo.split()
            if not toks:
                continue
            primero = toks[0].strip("\"'").lower()
            if cmd == "find_package":
                lib = _LIB.get(primero)
                if lib is None and primero == "oqs":
                    lib = None
                if lib is None:
                    continue
                ver = next((t for t in toks[1:2] if re.fullmatch(r"\d+(?:\.\d+){0,3}", t)), None)
                v = _vers(ver) if ver else None
                h = _emitir(lib, v, ver or "", "minimo", "cmake", rel, i + 1, crudas[i], vistos)
            elif cmd in ("pkg_check_modules", "pkg_search_module"):
                h = None
                for t in toks[1:]:
                    mm = re.match(r"[\"']?(openssl|liboqs|libressl|wolfssl|mbedtls)(?:\s*(?:>=|=)\s*([\d.]+))?", t, re.I)
                    if not mm:
                        continue
                    lib = _LIB[mm.group(1).lower()]
                    ver = mm.group(2)
                    nuevo = _emitir(lib, _vers(ver) if ver else None, ver or "", "minimo", "cmake", rel, i + 1, crudas[i], vistos)
                    h = nuevo or h
                # `pkg_check_modules(X openssl>=3.0)` también puede venir con el operador suelto: `>= 3.0`
                if h is None:
                    mm = re.search(r"\b(openssl|liboqs|libressl|wolfssl|mbedtls)\s*>=\s*([\d.]+)", cuerpo, re.I)
                    if mm:
                        h = _emitir(_LIB[mm.group(1).lower()], _vers(mm.group(2)), mm.group(2), "minimo", "cmake", rel, i + 1,
                                    crudas[i], vistos)
            else:  # FetchContent_Declare / ExternalProject_Add
                lib = _LIB.get(primero)
                if lib is None:
                    mm = re.search(r"(?:GIT_REPOSITORY|URL)\s+[\"']?\S*?(openssl/openssl|open-quantum-safe/liboqs|libressl|wolfssl/wolfssl|"
                                   r"mbed-?tls|google/boringssl|openssl-\d)", cuerpo, re.I)
                    if not mm:
                        continue
                    pista = mm.group(1).lower()
                    lib = ("openssl" if pista.startswith("openssl") else "liboqs" if "liboqs" in pista else
                           "libressl" if "libressl" in pista else "wolfssl" if "wolfssl" in pista else
                           "mbedtls" if "mbed" in pista else "boringssl")
                v, v_txt = _version_de_fuente(lib, cuerpo)
                h = _emitir(lib, v, v_txt, "fija", "cmake", rel, i + 1, crudas[i], vistos)
            if h:
                salida.append(h)
    return salida


# --------------------------------------------------------------------------- Conan
_CONAN = re.compile(r"[\"']?\b(openssl|liboqs|libressl|wolfssl|mbedtls|boringssl)/(\[[^\]]*\]|[\w.+\-]+)(?:@[\w./\-]*)?")


def _conan_version(v: str) -> tuple[Optional[tuple[int, int]], str, str]:
    if v.startswith("["):
        # rango: se toma la cota inferior (`>=1.1`, `~1.1`, `^3.0`); un rango solo con `<` no dice mínimo
        m = re.search(r"(?:>=|>|~|\^|=)?\s*(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?", v)   # R41 (F41-03)
        if not m or re.match(r"\[\s*<", v):
            return None, "", "minimo"
        return (_int(m.group(1)), _int(m.group(2))), ".".join(g for g in m.groups() if g), "minimo"
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", v)
    if not m:
        return None, "", "fija"   # por ejemplo `openssl/1.1.1w` si cuadra, o `cci.2020...`
    return (_int(m.group(1)), _int(m.group(2))), v, "fija"


def _conan(texto: str, rel: str, es_py: bool) -> list[Hallazgo]:
    salida, vistos = [], set()
    seccion = None
    for i, l in enumerate(texto.splitlines(), 1):
        t = l.split("#", 1)[0] if not es_py else re.sub(r"\s#.*$", "", l)
        if not es_py:
            s = t.strip()
            if s.startswith("["):
                seccion = s.strip("[]").lower()
                continue
            if seccion not in ("requires", "tool_requires", "build_requires"):
                continue
            if seccion != "requires":
                continue
        elif re.search(r"tool_requires|build_requires", t):
            continue
        for m in _CONAN.finditer(t):
            lib = _LIB[m.group(1)]
            v, v_txt, tipo = _conan_version(m.group(2))
            h = _emitir(lib, v, v_txt, tipo, "conan", rel, i, l, vistos)
            if h:
                salida.append(h)
    return salida


# --------------------------------------------------------------------------- vcpkg
def _linea_json(lineas: list[str], nombre: str, desde: int) -> int:
    for k in range(desde, len(lineas)):
        if re.search(r"[\"']" + re.escape(nombre) + r"[\"']", lineas[k]):
            return k + 1
    return desde + 1


def _vcpkg(texto: str, rel: str) -> list[Hallazgo]:
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    if not isinstance(datos, dict):
        return []
    lineas = texto.splitlines()
    salida, vistos = [], set()

    def desde(clave: str) -> int:
        for k, l in enumerate(lineas):
            if re.search(r"[\"']" + clave + r"[\"']\s*:", l):
                return k
        return 0

    deps = datos.get("dependencies")
    ini = desde("dependencies")
    for d in deps if isinstance(deps, list) else []:
        nombre = d if isinstance(d, str) else d.get("name") if isinstance(d, dict) else None
        if not isinstance(nombre, str) or nombre.lower() not in _LIB:
            continue
        lib = _LIB[nombre.lower()]
        ver = d.get("version>=") if isinstance(d, dict) and isinstance(d.get("version>="), str) else None
        n = _linea_json(lineas, nombre, ini)
        h = _emitir(lib, _vers(ver) if ver else None, ver or "", "minimo", "vcpkg", rel, n, lineas[n - 1], vistos)
        if h:
            salida.append(h)
    ovr = datos.get("overrides")
    ini = desde("overrides")
    for d in ovr if isinstance(ovr, list) else []:
        if not isinstance(d, dict) or not isinstance(d.get("name"), str) or d["name"].lower() not in _LIB:
            continue
        ver = d.get("version") if isinstance(d.get("version"), str) else d.get("version-string")
        if not isinstance(ver, str):
            continue
        n = _linea_json(lineas, d["name"], ini)
        h = _emitir(_LIB[d["name"].lower()], _vers(ver), ver, "fija", "vcpkg", rel, n, lineas[n - 1], vistos)
        if h:
            salida.append(h)
    return salida


# --------------------------------------------------------------------------- Meson
_MESON = re.compile(r"\bdependency\s*\(\s*[\"'](openssl|liboqs|libressl|wolfssl|mbedtls)[\"']([^)]*)\)", re.I | re.S)


def _meson(texto: str, rel: str) -> list[Hallazgo]:
    limpio = "\n".join(_sin_comentarios_hash(texto))
    crudas = texto.splitlines()
    salida, vistos = [], set()
    for m in _MESON.finditer(limpio):
        lib = _LIB[m.group(1).lower()]
        linea = limpio.count("\n", 0, m.start()) + 1
        mv = re.search(r"version\s*:\s*(\[[^\]]*\]|[\"'][^\"']*[\"'])", m.group(2))
        v, v_txt = None, ""
        if mv:
            cotas = re.findall(r"(>=|==|=|>)?\s*(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?", mv.group(1))  # R41 (F41-03)
            cotas = [c for c in cotas if c[0] != "" or "<" not in mv.group(1)]
            if cotas:
                op, a, b, c = cotas[0]
                v, v_txt = (int(a), int(b)), ".".join(x for x in (a, b, c) if x)
        h = _emitir(lib, v, v_txt, "minimo", "meson", rel, linea, crudas[linea - 1], vistos)
        if h:
            salida.append(h)
    return salida


# --------------------------------------------------------------------------- Meson: subprojects/*.wrap (R19.28)
_WRAP_URL_LIB = re.compile(r"(openssl/openssl|open-quantum-safe/liboqs|libressl|wolfssl|mbed-?tls|google/boringssl|openssl-\d)", re.I)


def _lib_de_pista(pista: str) -> Optional[str]:
    p = pista.lower()
    for clave, lib in (("liboqs", "liboqs"), ("openssl", "openssl"), ("libressl", "libressl"), ("wolfssl", "wolfssl"),
                       ("mbedtls", "mbedtls"), ("mbed-tls", "mbedtls"), ("boringssl", "boringssl")):
        if clave in p:
            return lib
    return None


def _wrap(texto: str, rel: str, nombre: str) -> list[Hallazgo]:
    """`.wrap` de Meson: `[wrap-file]` (`directory`, `source_url`, `source_filename`) y `[wrap-git]` (`url`, `revision`)."""
    crudas = texto.splitlines()
    seccion, datos, nums = "", {}, {}
    for i, l in enumerate(_sin_comentarios_hash(texto), 1):
        s = l.strip()
        m = re.match(r"^\[([\w\-.]+)\]$", s)
        if m:
            seccion = m.group(1).lower()
            continue
        m = re.match(r"^([\w\-]+)\s*=\s*(.*)$", s)
        if m and seccion in ("wrap-file", "wrap-git"):
            datos.setdefault(m.group(1).lower(), m.group(2).strip().strip("\"'"))
            nums.setdefault(m.group(1).lower(), i)
    if not datos:
        return []
    stem = nombre.lower().rsplit(".", 1)[0]
    lib = _lib_de_pista(stem) or next((_lib_de_pista(datos[k]) for k in ("source_url", "url", "directory") if k in datos
                                      and _WRAP_URL_LIB.search(datos[k])), None)
    if lib is None:
        return []
    v, v_txt, num = None, "", None
    claves = ("source_url", "directory", "source_filename") if "source_url" in datos or "directory" in datos or "source_filename" in datos \
        else ("revision",)
    for k in claves:
        if k not in datos:
            continue
        valor = datos[k].split("/")[-1]
        nombre_lib = {"mbedtls": "mbed-?tls", "liboqs": "liboqs"}.get(lib, lib)
        m = re.search(nombre_lib + r"[-_]v?(\d+)[._](\d+)(?:[._](\d+))?", valor, re.I) or \
            (re.search(r"(?<![\w.])v(\d+)\.(\d+)(?:\.(\d+))?", valor) if k == "revision" else None)
        if m:
            partes = [x for x in m.groups() if x is not None]
            v, v_txt, num = (int(partes[0]), int(partes[1])), ".".join(partes), nums[k]
            break
    vistos: set = set()
    if num is None:   # sin versión escrita (por ejemplo `revision = HEAD` o un hash): solo liboqs se reconoce (verde)
        num = nums.get("source_url") or nums.get("url") or 1
    h = _emitir(lib, v, v_txt, "fija", "meson", rel, num, crudas[num - 1] if 0 < num <= len(crudas) else "", vistos)
    if not h:
        return []
    h.explicacion_es = h.explicacion_es.replace("Este meson.build", "Este archivo .wrap de Meson")
    h.explicacion_en = h.explicacion_en.replace("This meson.build", "This Meson .wrap file")
    return [h]


def escanear(nombre: str, texto: str, rel: str) -> list[Hallazgo]:
    n = nombre.lower()
    if n.endswith(".wrap"):
        return _wrap(texto, rel, nombre)
    if n == "cmakelists.txt" or n.endswith(".cmake"):
        return _cmake(texto, rel)
    if n == "conanfile.txt":
        return _conan(texto, rel, False)
    if n == "conanfile.py":
        return _conan(texto, rel, True)
    if n == "vcpkg.json":
        return _vcpkg(texto, rel)
    if n == "meson.build":
        return _meson(texto, rel)
    return []
