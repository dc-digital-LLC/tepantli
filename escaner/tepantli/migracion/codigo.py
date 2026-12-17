"""`pqc-scan arreglar codigo ARCHIVO:LINEA`: DIFF SUGERIDO para TLS en código (y guía para llaves).

NUNCA escribe en el archivo original: solo imprime el diff, o con `--copia CARPETA` escribe una copia.
Aquí no hay `--aplicar`: el cambio en el código lo hace el programador (o su IA) revisándolo.

Qué hace, por lenguaje (solo la línea indicada; si la lista de curvas ocupa varias líneas, da guía en texto):
- Go: `CurvePreferences: []tls.CurveID{...}` -> agrega `tls.X25519MLKEM768` (Go 1.24+, ya es el valor por defecto con la lista vacía).
- Java: `jdk.tls.namedGroups` / `setNamedGroups(...)` -> `X25519MLKEM768` primero y las clásicas después.
- Node: `ecdhCurve: '...'` -> `X25519MLKEM768:X25519:prime256v1` (las curvas viejas quedan de respaldo).
- Python: `set_ecdh_curve(...)` fuerza UNA curva clásica; se sugiere `set_groups("X25519MLKEM768:X25519:prime256v1")` solo si el contexto
  la tiene (Python 3.15+, tag v3.15.0 de cpython) y se deja la llamada vieja como respaldo.
- .NET: no hay API de grupos en el código; solo guía (depende de OpenSSL 3.5+ / Windows).

Versiones: solo las que tienen fuente en project docs (R19.16 confirmó Go 1.24, Node 22.20/24.5/25.0, Python 3.15 y JDK 27 JEP 527;
antes: OpenSSL 3.5, Go 1.24 `crypto/mlkem`, JDK 24 JEP 496, .NET 10, `cryptography` 47/48). Lo demás dice "por confirmar".
Solo biblioteca estándar; sin red.
"""
from __future__ import annotations
from ..estado import crear_carpeta

import difflib
import re
from dataclasses import dataclass, field
from pathlib import Path

from .mensajes import traducir as _msg

HIBRIDO = "X25519MLKEM768"
LENGUAJES = {".go": "go", ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
             ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".tsx": "node", ".jsx": "node",
             ".mts": "node", ".cts": "node", ".py": "python", ".pyw": "python", ".cs": "dotnet"}

# Texto por lenguaje para llaves RSA/ECDSA/DH en código (versiones: solo las que tienen fuente en project docs).
GUIA_LLAVES = {
    "go": "Go 1.24 trae el paquete estándar `crypto/mlkem` (ML-KEM-768 y 1024): `mlkem.GenerateKey768()`, "
          "`ek.Encapsulate()`, `dk.Decapsulate(ct)`. ML-DSA en la biblioteca estándar: por confirmar; mientras "
          "tanto usa una implementación revisada y deja el algoritmo en configuración.",
    "java": "JDK 24 (JEP 496) trae ML-KEM: `KeyPairGenerator.getInstance(\"ML-KEM\")` (\"ML-KEM-768\" por defecto) y "
            "`KEM.getInstance(\"ML-KEM\")`. ML-DSA (JEP 497) también apunta a JDK 24, pero que se haya entregado ahí es "
            "por confirmar; con JDK anteriores usa BouncyCastle 1.79+.",
    "dotnet": ".NET 10 trae `System.Security.Cryptography.MLKem` y `MLDsa` (más `SlhDsa`); en Linux requiere OpenSSL 3.5+ "
              "(o Windows con CNG con PQC). `MLDsa`, `SlhDsa` y `CompositeMLDsa` están marcadas [Experimental] (SYSLIB5006). "
              "Revisa `IsSupported` antes de usarlas.",
    "python": "La librería `cryptography` agrega módulos ML-KEM y ML-DSA (`...hazmat.primitives.asymmetric.mlkem` y `.mldsa`) "
              "desde la versión 47.0.0 (con AWS-LC o BoringSSL) y también al compilar contra OpenSSL 3.5.0+ desde la 48.0.0; "
              "los nombres exactos de las clases: por confirmar. Alternativa: liboqs-python.",
    "node": "Node no trae ML-KEM/ML-DSA estable en esta guía: por confirmar. Para código propio usa "
            "`@noble/post-quantum` (MIT) y, en TLS, deja que OpenSSL 3.5+ negocie X25519MLKEM768.",
}
OTRO_LLAVES = ("Para cifrar o acordar llaves usa ML-KEM-768 (FIPS 203), de preferencia híbrido con X25519; para firmar usa "
               "ML-DSA-65 (FIPS 204) o SLH-DSA (FIPS 205). OpenSSL 3.5 trae ML-KEM, ML-DSA y SLH-DSA en su proveedor por defecto.")


@dataclass
class Sugerencia:
    archivo: str
    linea: int
    lenguaje: str | None
    original: str = ""
    nuevo: str = ""
    cambios: list[str] = field(default_factory=list)
    notas: list[str] = field(default_factory=list)
    guia: list[str] = field(default_factory=list)

    @property
    def hay_diff(self) -> bool:
        return self.nuevo != self.original

    def diff(self, idioma: str = "es") -> str:
        actual, sugerido = ("current", "suggested") if idioma == "en" else ("actual", "sugerido")
        return "".join(difflib.unified_diff(
            self.original.splitlines(keepends=True), self.nuevo.splitlines(keepends=True),
            fromfile=f"{self.archivo} ({actual})", tofile=f"{self.archivo} ({sugerido})"))


def _partir(linea: str) -> tuple[str, str]:
    if linea.endswith("\r\n"):
        return linea[:-2], "\r\n"
    if linea.endswith("\n"):
        return linea[:-1], "\n"
    return linea, ""


def lenguaje_de(archivo: str) -> str | None:
    return LENGUAJES.get(Path(archivo).suffix.lower())


def _lista(valor: str, sep: str) -> list[str]:
    return [x.strip() for x in valor.split(sep) if x.strip()]


# ---------------------------------------------------------------- por lenguaje: cada función cambia UNA línea
def _go(c: str):
    m = re.search(r"(CurvePreferences\s*:?=?\s*\[\]tls\.CurveID\s*\{)([^}]*)(\})", c)
    if not m:
        return None
    previas = [x.strip() for x in m.group(2).split(",") if x.strip()]
    resto = [x for x in previas if x not in ("tls.X25519MLKEM768",)]
    if "tls.X25519" not in resto:
        resto.append("tls.X25519")
    if not any(x.startswith("tls.CurveP256") for x in resto):
        resto.append("tls.CurveP256")
    nuevo = ["tls.X25519MLKEM768"] + resto
    if previas == nuevo:
        return c, [], []
    return (c[:m.start(2)] + ", ".join(nuevo) + c[m.end(2):],
            [f"CurvePreferences: {', '.join(previas) or '(vacía)'} → {', '.join(nuevo)}"],
            _NOTAS_GO)


_NOTAS_GO = ["Go 1.24 o más nuevo (fuente: tag go1.24.0 de golang/go; project docs, R19.16): `tls.X25519MLKEM768` existe desde Go 1.24 y "
             "`crypto/tls` YA lo incluye por defecto cuando `CurvePreferences` está vacío. Con un Go anterior este código no compila.",
             "Una lista explícita en `CurvePreferences` lo EXCLUYE si no lo nombras (doc de `Config.CurvePreferences`); el orden de la lista se ignora: "
             "Go elige con su propio orden de preferencia, así que basta con incluirlo. La alternativa más simple es borrar `CurvePreferences`.",
             "Si el `go.mod` de tu módulo dice `go 1.23` o menos, `GODEBUG=tlsmlkem=0` es el valor por defecto (tabla `internal/godebugs`: `tlsmlkem`, "
             "`Changed: 24, Old: \"0\"`): con ese go.mod hay que subir la directiva `go` a 1.24 para que el híbrido vuelva a ser el valor por defecto."]


def _java(c: str):
    m = re.search(r"(jdk\.tls\.namedGroups\W{1,6})([A-Za-z0-9_,\s\-]+)", c)
    if m is None:
        m = re.search(r"(setNamedGroups\s*\(\s*new\s+String\s*\[\s*\]\s*\{\s*)([^}]*)(\})", c)
        sep_comilla = True
    else:
        sep_comilla = False
    if not m:
        return None
    previas_txt = m.group(2)
    if sep_comilla:
        previas = [x.strip().strip('"') for x in previas_txt.split(",") if x.strip()]
        if HIBRIDO in previas:
            return c, [], []
        nuevo = [HIBRIDO] + previas
        nuevo_txt = ", ".join(f'"{x}"' for x in nuevo)
        return (c[:m.start(2)] + nuevo_txt + c[m.end(2):],
                [f"setNamedGroups: se antepone {HIBRIDO} a {', '.join(previas) or '(vacía)'}"], _NOTAS_JAVA)
    comilla = ""  # el valor puede venir entre comillas; solo cambiamos los nombres
    previas = [x.strip() for x in previas_txt.split(",") if x.strip()]
    if HIBRIDO in previas:
        return c, [], []
    nuevo = [HIBRIDO] + previas
    # Conserva lo que sigue al valor (comilla de cierre, paréntesis, etc.).
    return (c[:m.start(2)] + ", ".join(nuevo) + c[m.end(2):],
            [f"jdk.tls.namedGroups: se antepone {HIBRIDO} a {', '.join(previas) or '(vacía)'}"], _NOTAS_JAVA)


_NOTAS_JAVA = ["JDK 27 o más nuevo (JEP 527 «TLS 1.3 Hybrid Key Exchange», commit 8314323 de openjdk/jdk, 2026-01-20; el nombre `X25519MLKEM768` está "
               "en `NamedGroup.java` de jdk-27-ga y no en jdk-26-ga; project docs, R19.16): ahí el híbrido ya va PRIMERO en la lista por defecto de JSSE, "
               "así que una lista propia que no lo nombra lo deja fuera.",
               "En jdk-21-ga, jdk-25-ga y jdk-27-ga los nombres que el JDK no conoce se ignoran (`// ignore unknown groups`) y solo falla con "
               "`IllegalArgumentException` si NINGUNO es válido: por eso ponerlo primero y dejar las clásicas detrás es seguro también en un JDK anterior "
               "(simplemente no se usa). `jdk.tls.namedGroups` es propiedad de SISTEMA (`-D`), no de `java.security`."]


def _node(c: str):
    m = re.search(r"(ecdhCurve\s*:\s*)(['\"])([^'\"]*)(['\"])", c)
    if not m:
        return None
    previas = _lista(m.group(3), ":")
    if HIBRIDO.lower() in (x.lower() for x in previas):
        return c, [], []
    resto = [x for x in previas if x.lower() not in ("auto",)]
    bajas = [x.lower() for x in resto]
    if "x25519" not in bajas:
        resto.insert(0, "X25519")
    if not {"prime256v1", "p-256"} & set(bajas):
        resto.append("prime256v1")
    nuevo = [HIBRIDO] + resto
    return (c[:m.start(3)] + ":".join(nuevo) + c[m.end(3):],
            [f"ecdhCurve: «{m.group(3)}» → «{':'.join(nuevo)}»"],
            _NOTAS_NODE)


_NOTAS_NODE = ["Node con OpenSSL 3.5 (fuente: `deps/openssl/openssl/VERSION.dat` de nodejs/node en cada tag; project docs, R19.16): la primera versión de "
               "cada línea es 22.20.0, 24.5.0 y 25.0.0 (la línea 20 se quedó en OpenSSL 3.0). `ecdhCurve` acepta una lista separada por `:` y su valor por "
               "defecto es `'auto'` (doc de `tls.createSecureContext()`).",
               "Con una versión de Node anterior a esas, X25519MLKEM768 no existe en su OpenSSL: qué hace Node con un nombre de curva que no conoce: por confirmar; "
               "en ese caso borra `ecdhCurve` (queda `'auto'`) o súbelo a una versión de la lista. Comprueba con `pqc-scan red HOST`."]


def _python(c: str):
    m = re.match(r"^(\s*)([\w.\[\]]*\.)?set_ecdh_curve\s*\(", c)
    if not m or c.lstrip().startswith("#"):
        return None
    sang, recv = m.group(1), (m.group(2) or "")[:-1]
    if not recv or c.count("(") != c.count(")"):
        return c, [], list(_NOTAS_PY) + ["Esa llamada ocupa varias líneas o no se ve sobre qué contexto es: no sugiero un diff, aplícalo tú."]
    nuevo = (f"{sang}if hasattr({recv}, \"set_groups\"):   # Python 3.15 o más nuevo; X25519MLKEM768 necesita OpenSSL 3.5+\n"
             f"{sang}    {recv}.set_groups(\"{HIBRIDO}:X25519:prime256v1\")\n"
             f"{sang}else:\n"
             f"{sang}    {c.strip()}")
    return (nuevo, [f"set_ecdh_curve(...) queda como respaldo; con `set_groups` (Python 3.15+) se ofrece {HIBRIDO} primero"], list(_NOTAS_PY))


_NOTAS_PY = ["Python 3.15 (fuente: `Doc/library/ssl.rst` del tag v3.15.0 de python/cpython; project docs, R19.16): agrega `SSLContext.set_groups(groups)` "
             "(cadena en el formato de grupos de OpenSSL, `versionadded:: 3.15`), `SSLContext.get_groups()` y `SSLSocket.group()`. En Python 3.14 y "
             "anteriores solo existe `set_ecdh_curve(curve_name)`, que fija UNA curva clásica y deja fuera a X25519MLKEM768.",
             "X25519MLKEM768 en `set_groups` necesita que el OpenSSL de tu Python sea 3.5 o más nuevo. Si no necesitas fijar la curva, lo más simple es borrar "
             "la llamada y dejar la lista por defecto de OpenSSL. Comprueba con `pqc-scan red HOST` o `SSLSocket.group()`."]


def _dotnet(c: str):
    return None


_FUNCIONES = {"go": _go, "java": _java, "node": _node, "python": _python, "dotnet": _dotnet}

GUIA_TLS = {
    "dotnet": "Para .NET no hay un cambio de código sugerido: en las fuentes del proyecto no consta una API de grupos TLS "
              "(por confirmar). El intercambio lo negocia la librería del sistema; en Linux, con OpenSSL 3.5+ el grupo "
              "X25519MLKEM768 va primero por defecto. Comprueba con `pqc-scan red HOST`.",
}


def sugerir(archivo: str | Path, linea: int, texto: str | None = None) -> Sugerencia:
    ruta = Path(archivo)
    if texto is None:
        texto = ruta.read_bytes().decode("utf-8", errors="surrogateescape")
    lineas = texto.splitlines(keepends=True)
    if not 1 <= linea <= len(lineas):
        raise ValueError(f"la línea {linea} no existe en {ruta} (tiene {len(lineas)})")
    leng = lenguaje_de(str(ruta))
    s = Sugerencia(str(archivo), linea, leng)
    contenido, salto = _partir(lineas[linea - 1])
    s.original = lineas[linea - 1]
    s.nuevo = s.original
    ya_python = (leng == "python" and linea >= 3 and lineas[linea - 2].strip() == "else:" and "set_groups" in lineas[linea - 3])
    if ya_python:   # la llamada vieja ya es el `else` de un `set_groups`: nada que cambiar
        s.notas = ["Esa línea ya está detrás de un `set_groups` con X25519MLKEM768: nada que cambiar."]
    elif leng and (r := _FUNCIONES[leng](contenido)) is not None:
        nueva, cambios, notas = r
        s.nuevo = nueva.replace("\n", salto or "\n") + salto
        s.cambios, s.notas = cambios, notas
        if not cambios and not notas:
            s.notas = ["Esa línea ya ofrece X25519MLKEM768: nada que cambiar."]
    elif leng in GUIA_TLS:
        s.guia.append(GUIA_TLS[leng])
    if not s.hay_diff:
        s.guia.append(GUIA_LLAVES.get(leng or "", OTRO_LLAVES) if not s.notas else "")
        s.guia = [g for g in s.guia if g]
    return s


def _analizar(archivo: str) -> tuple[str, int]:
    base, sep, n = archivo.rpartition(":")
    if not sep or not n.isdigit() or not base:
        raise ValueError("usa ARCHIVO:LINEA, por ejemplo servidor.go:42")
    return base, int(n)


def _main(args) -> int:
    ruta_txt, linea = _analizar(args.destino)
    ruta = Path(ruta_txt)
    antes = ruta.read_bytes()
    s = sugerir(ruta, linea)
    idi = getattr(args, "_idioma", "es")
    en = idi == "en"
    if en:
        print(f"File: {ruta}  line {linea}  language: {s.lenguaje or 'unknown'}")
    else:
        print(f"Archivo: {ruta}  línea {linea}  lenguaje: {s.lenguaje or 'desconocido'}")
    if s.hay_diff:
        print("Suggested change:" if en else "Cambio sugerido:")
        for c in s.cambios:
            print(f"  - {_msg(c, idi)}")
        print()
        print(s.diff(idi), end="")
        print()
    for n in s.notas:
        print(f"{'Warning' if en else 'Aviso'}: {_msg(n, idi)}")
    for g in s.guia:
        print(f"{'Guide' if en else 'Guía'}: {_msg(g, idi)}")
    if s.hay_diff and args.copia:
        carpeta = Path(args.copia)
        crear_carpeta(carpeta)
        destino = carpeta / ruta.name
        if destino.resolve() == ruta.resolve():
            raise ValueError("la carpeta de la copia no puede ser la del original")
        lineas = antes.decode("utf-8", errors="surrogateescape").splitlines(keepends=True)
        lineas[linea - 1] = s.nuevo
        destino.write_bytes("".join(lineas).encode("utf-8", errors="surrogateescape"))
        print(f"Copy with the change: {destino}  (the original was not touched)" if en
              else f"Copia con el cambio: {destino}  (el original no se tocó)")
    elif s.hay_diff:
        print("I changed nothing and I will not: this command only suggests. Apply the change yourself (or your AI) and scan "
              "again with `pqc-scan` to check it." if en else
              "No cambié nada ni lo haré: este comando solo sugiere. Aplica el cambio tú (o tu IA) y vuelve a "
              "escanear con `pqc-scan` para comprobarlo.")
    return 0


def registrar(asub) -> None:
    p = asub.add_parser("codigo", help="Diff SUGERIDO para TLS en código (Go, Java, Node, Python, .NET); nunca escribe el original",
                        description="Muestra un diff sugerido para ofrecer X25519MLKEM768 primero. Nunca modifica el archivo: "
                                    "solo imprime, o con --copia escribe una copia.")
    p.add_argument("destino", metavar="ARCHIVO:LINEA")
    p.add_argument("--copia", metavar="CARPETA", help="escribe una copia con el cambio dentro de CARPETA; no toca el original")
    p.set_defaults(ejecutar=_main)
