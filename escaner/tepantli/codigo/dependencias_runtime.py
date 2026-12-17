"""Versión del lenguaje declarada que no trae TLS híbrido postcuántico (PQC-DEP-030 a 035).

No dice que el código esté mal: dice que la versión del lenguaje que el proyecto declara todavía no trae (o apaga) el
intercambio híbrido con ML-KEM, y que lo que hay que hacer es SUBIR el lenguaje. Solo lee texto, sin red.

- Go (`go.mod`): la directiva `go` por debajo de 1.24 deja `tlsmlkem=0` por defecto aunque se compile con un Go más
  nuevo; `godebug tlsmlkem=0` en `go.mod` o `//go:debug tlsmlkem=0` en un `.go` lo apaga a propósito.
- Node (`package.json` `engines.node`, `.nvmrc`, `.node-version`): OpenSSL 3.5 llega en Node 22.20.0, 24.5.0 y 25.0.0
  (la línea 20 sigue en OpenSSL 3.0). Se mira el mínimo que el rango permite.
- Python (`pyproject.toml` `requires-python` o `tool.poetry` `python`, `.python-version`): `SSLContext.set_groups` llega
  en 3.15. Es solo informativo: el valor por defecto de OpenSSL 3.5 no depende de esta función.
- Java (`pom.xml` `maven.compiler.release`/`<release>`, Gradle `toolchain languageVersion`, `.java-version`): el
  híbrido entra en la lista por defecto con JDK 27 (JEP 527).

Fuentes: project docs (R19.16 y R19.26). Rust y .NET no se tocan aquí. Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-077: TLS 1.2 máximo, WireGuard sin PSK, tlsmlkem=0 = rojo «alto»
import json
import re
from typing import Optional

from ..modelo import Hallazgo
from .reglas import IGNORAR

_GUIA_ES = " En `pqc-scan arreglar` esto es solo guía: el escáner no cambia la versión de tu lenguaje."
_GUIA_EN = " In `pqc-scan arreglar` this is guidance only: the scanner does not change your language version."

T: dict[str, tuple[str, str, str, str]] = {
    "GO": (
        "`go.mod` declara `go {v}`: con una directiva `go` por debajo de 1.24, Go deja `tlsmlkem=0` por defecto y las conexiones TLS no usan el intercambio híbrido postcuántico (`X25519MLKEM768`), aunque se compile con un Go más nuevo. No es un error de tu código: es la versión del lenguaje.",
        "Sube el lenguaje: cambia la línea `go` de `go.mod` a `go 1.24` o más nueva (y compila con Go 1.24+), prueba, y listo; no hay que cambiar el código." + _GUIA_ES,
        "`go.mod` declares `go {v}`: with a `go` directive below 1.24, Go keeps `tlsmlkem=0` by default and TLS connections do not use the post-quantum hybrid exchange (`X25519MLKEM768`), even when built with a newer Go. It is not a bug in your code: it is the language version.",
        "Upgrade the language: change the `go` line in `go.mod` to `go 1.24` or newer (and build with Go 1.24+), test, done; no code change is needed." + _GUIA_EN,
    ),
    "GO_DEBUG": (
        "Está fijado `tlsmlkem=0` ({donde}): eso apaga a propósito el intercambio híbrido postcuántico (`X25519MLKEM768`) de Go en este programa.",
        "Si no lo necesitas por un cliente o servidor que falla con el híbrido, quita esa línea y usa Go 1.24 o más nuevo. Si sí lo necesitas, anótalo con fecha para revisarlo." + _GUIA_ES,
        "`tlsmlkem=0` is set ({donde}): that deliberately turns off Go's post-quantum hybrid exchange (`X25519MLKEM768`) in this program.",
        "If you do not need it for a peer that fails with the hybrid, remove that line and use Go 1.24 or newer. If you do need it, note it with a date so you review it later." + _GUIA_EN,
    ),
    "NODE": (
        "{donde} permite Node {v}: esa versión no trae OpenSSL 3.5, así que no tiene el intercambio híbrido postcuántico (`X25519MLKEM768`) por defecto. OpenSSL 3.5 llega en Node 22.20.0, 24.5.0 y 25.0.0 (la línea 20 sigue en OpenSSL 3.0). No es un error de tu código: es la versión del lenguaje.",
        "Sube el lenguaje: pide Node 22.20.0 o más nuevo (por ejemplo `\"node\": \">=22.20.0\"`, `.nvmrc` con `22.20.0` o `24.5.0`), prueba, y listo." + _GUIA_ES,
        "{donde} allows Node {v}: that version does not ship OpenSSL 3.5, so it does not have the post-quantum hybrid exchange (`X25519MLKEM768`) by default. OpenSSL 3.5 arrives in Node 22.20.0, 24.5.0 and 25.0.0 (the 20 line stays on OpenSSL 3.0). It is not a bug in your code: it is the language version.",
        "Upgrade the language: require Node 22.20.0 or newer (for example `\"node\": \">=22.20.0\"`, `.nvmrc` with `22.20.0` or `24.5.0`), test, done." + _GUIA_EN,
    ),
    "PY": (
        "{donde} permite Python {v}: la función `SSLContext.set_groups` (para elegir grupos TLS, incluido el híbrido) llega en Python 3.15. Aviso informativo: no hace falta para usar el valor por defecto de OpenSSL 3.5; solo importa si quieres fijar los grupos desde Python.",
        "Si necesitas fijar los grupos TLS desde Python, sube el lenguaje a 3.15 o más nuevo. Si usas los valores por defecto, no hay nada urgente." + _GUIA_ES,
        "{donde} allows Python {v}: the `SSLContext.set_groups` function (to choose TLS groups, including the hybrid) arrives in Python 3.15. Informational notice: it is not needed to use the OpenSSL 3.5 default; it only matters if you want to pin the groups from Python.",
        "If you need to pin TLS groups from Python, upgrade the language to 3.15 or newer. If you use the defaults, nothing is urgent." + _GUIA_EN,
    ),
    "JAVA": (
        "{donde} compila para Java {v}: el intercambio híbrido postcuántico (`X25519MLKEM768`) entra en la lista por defecto de TLS con JDK 27 (JEP 527). Con una versión menor no está por defecto. No es un error de tu código: es la versión del lenguaje.",
        "Sube el lenguaje: planea JDK 27 o más nuevo (`release` / `languageVersion` / `.java-version` en 27), prueba, y listo." + _GUIA_ES,
        "{donde} targets Java {v}: the post-quantum hybrid exchange (`X25519MLKEM768`) enters the default TLS list with JDK 27 (JEP 527). On an older version it is not the default. It is not a bug in your code: it is the language version.",
        "Upgrade the language: plan for JDK 27 or newer (`release` / `languageVersion` / `.java-version` set to 27), test, done." + _GUIA_EN,
    ),
    "V_GO": (
        "`go.mod` declara `go {v}`: Go 1.24 o más nuevo ya trae el intercambio híbrido postcuántico (`X25519MLKEM768`) por defecto. Bien hecho.",
        "Nada que cambiar. Si no pusiste `tlsmlkem=0`, ya lo usas.",
        "`go.mod` declares `go {v}`: Go 1.24 or newer already ships the post-quantum hybrid exchange (`X25519MLKEM768`) by default. Well done.",
        "Nothing to change. If you did not set `tlsmlkem=0`, you already use it.",
    ),
    "V_NODE": (
        "{donde} pide Node {v}: desde 22.20.0, 24.5.0 y 25.0.0 Node trae OpenSSL 3.5 con el híbrido postcuántico. Bien hecho.",
        "Nada que cambiar. No fijes `ecdhCurve` en una lista sin `X25519MLKEM768`.",
        "{donde} requires Node {v}: from 22.20.0, 24.5.0 and 25.0.0 Node ships OpenSSL 3.5 with the post-quantum hybrid. Well done.",
        "Nothing to change. Do not pin `ecdhCurve` to a list without `X25519MLKEM768`.",
    ),
    "V_PY": (
        "{donde} pide Python {v}: Python 3.15 o más nuevo tiene `SSLContext.set_groups`. Bien hecho.",
        "Nada que cambiar. Si fijas grupos, incluye `X25519MLKEM768`.",
        "{donde} requires Python {v}: Python 3.15 or newer has `SSLContext.set_groups`. Well done.",
        "Nothing to change. If you pin groups, include `X25519MLKEM768`.",
    ),
    "V_JAVA": (
        "{donde} usa Java {v}: JDK 27 o más nuevo trae el híbrido `X25519MLKEM768` en la lista por defecto (JEP 527). Bien hecho.",
        "Nada que cambiar. No fijes `jdk.tls.namedGroups` en una lista sin `X25519MLKEM768`.",
        "{donde} uses Java {v}: JDK 27 or newer has `X25519MLKEM768` in the default list (JEP 527). Well done.",
        "Nothing to change. Do not pin `jdk.tls.namedGroups` to a list without `X25519MLKEM768`.",
    ),
    # Resúmenes para las fichas (REGLAS.md y la página de cobertura).
    "FICHA_GO": (
        "La versión del lenguaje que declara el proyecto no trae TLS híbrido: Go (directiva `go` de `go.mod` menor que 1.24, donde `tlsmlkem=0` es el valor por defecto).",
        "Sube el lenguaje a Go 1.24 o más nuevo; no hay que cambiar el código. Solo guía en `arreglar`.",
        "The declared language version does not ship hybrid TLS: Go (`go` directive in `go.mod` below 1.24, where `tlsmlkem=0` is the default).",
        "Upgrade the language to Go 1.24 or newer; no code change needed. Guidance only in `arreglar`.",
    ),
    "FICHA_VERSION": (
        "La versión del lenguaje que declara el proyecto no trae TLS híbrido: Node (`engines.node`, `.nvmrc`, `.node-version` que permiten versiones sin OpenSSL 3.5; llega en 22.20.0, 24.5.0 y 25.0.0), Python (`requires-python`, `.python-version` menor que 3.15; informativo) y Java (`maven.compiler.release`, `<release>`, `toolchain languageVersion`, `.java-version` menor que 27, JEP 527).",
        "Sube el lenguaje a la versión que lo trae; no hay que cambiar el código. Solo guía en `arreglar`.",
        "The declared language version does not ship hybrid TLS: Node (`engines.node`, `.nvmrc`, `.node-version` allowing versions without OpenSSL 3.5; arrives in 22.20.0, 24.5.0 and 25.0.0), Python (`requires-python`, `.python-version` below 3.15; informational) and Java (`maven.compiler.release`, `<release>`, `toolchain languageVersion`, `.java-version` below 27, JEP 527).",
        "Upgrade the language to the version that has it; no code change needed. Guidance only in `arreglar`.",
    ),
    "FICHA_VERDE": (
        "La versión del lenguaje que declara el proyecto ya trae TLS híbrido: Go 1.24 o más nuevo, Node 22.20.0 / 24.5.0 / 25.0.0 o más nuevo, Python 3.15 o más nuevo, JDK 27 o más nuevo.",
        "Nada que cambiar.",
        "The declared language version already ships hybrid TLS: Go 1.24 or newer, Node 22.20.0 / 24.5.0 / 25.0.0 or newer, Python 3.15 or newer, JDK 27 or newer.",
        "Nothing to change.",
    ),
}

NODE_MIN = {22: (22, 20, 0), 24: (24, 5, 0)}   # 25 o más: desde 25.0.0
GO_MIN, PY_MIN, JAVA_MIN = (1, 24), (3, 15), 27


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


def _h(regla: str, nivel: str, alg: str, clave: str, rel: str, linea: int, frag: str, eco: str, v: str, **fmt) -> Hallazgo:
    return Hallazgo(regla=regla, nivel=nivel, categoria="dependencia", algoritmo=alg, archivo=rel, linea=linea,
                    fragmento=frag.strip()[:200],
                    evidencia={"familia": "DEP", "ecosistema": eco, "version": v, **fmt.pop("_ev", {})},
                    **_t(clave, v=v, **fmt))


# --------------------------------------------------------------------------- versiones
def _nums(s: str) -> Optional[tuple[int, ...]]:
    m = re.match(r"^v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?", s.strip())
    if not m:
        return None
    # R41 (F41-02): miles de dígitos = ValueError de `int()`; se topa (nadie publica una versión así)
    return tuple((int(g) if len(g) <= 18 else 10 ** 18) if g.isdigit() else 0 for g in m.groups() if g is not None)


def _minimo_rango(rango: str, npm: bool) -> Optional[tuple[int, ...]]:
    """Versión más baja que el rango permite (None si no se puede saber o no hay límite inferior).

    npm: `||` separa alternativas (se toma la más baja) y el espacio une condiciones (se toma el mayor límite inferior).
    PEP 440 / Poetry: la coma une condiciones; `^` y `~` de Poetry cuentan como `>=`."""
    alternativas = rango.split("||") if npm else [rango]
    minimos: list[tuple[int, ...]] = []
    for alt in alternativas:
        alt = re.sub(r"\s*-\s+", " - ", alt.strip())
        if " - " in alt:
            alt = ">=" + alt.split(" - ")[0]
        partes = [p for p in re.split(r"[,\s]+", alt) if p] if not npm else [p for p in re.split(r"\s+", alt) if p]
        # `>= 3.9` con espacio: se une el operador con su número
        unidas, i = [], 0
        while i < len(partes):
            if re.fullmatch(r"(?:>=|<=|>|<|==|~=|\^|~|=)", partes[i]) and i + 1 < len(partes):
                unidas.append(partes[i] + partes[i + 1])
                i += 2
            else:
                unidas.append(partes[i])
                i += 1
        inferior: Optional[tuple[int, ...]] = None
        for p in unidas:
            m = re.match(r"^(>=|>|\^|~=|~|==|=)?\s*v?(\d.*)$", p)
            if not m or (m.group(1) or "") in ("<", "<="):
                continue
            n = _nums(m.group(2))
            if n is not None and (inferior is None or n > inferior):
                inferior = n
        if inferior is None:
            return None  # sin límite inferior: permite cualquier versión vieja, pero no se sabe cuál
        minimos.append(inferior)
    return min(minimos) if minimos else None


def _node_trae(v: tuple[int, ...], parcial_es_ultimo: bool) -> bool:
    """True si esa versión mínima de Node trae OpenSSL 3.5.

    `.nvmrc` con `22` o `22.20` (sin parche) se instala como el último de esa línea (`parcial_es_ultimo`); en un
    rango de `engines.node`, `>=22` permite 22.0.0 y por eso NO cuenta."""
    mayor = v[0]
    if mayor >= 25:
        return True
    if mayor in NODE_MIN:
        if len(v) == 1 and parcial_es_ultimo:
            return True
        return tuple(v) + (0,) * (3 - len(v)) >= NODE_MIN[mayor]
    return False


def _fmt(v: tuple[int, ...]) -> str:
    return ".".join(str(x) for x in v)


# --------------------------------------------------------------------------- Go
_GO_DIR = re.compile(r"^\s*go\s+(\d+\.\d+(?:\.\d+)?)\s*(?://.*)?$")
_GODEBUG_LINEA = re.compile(r"\btlsmlkem\s*=\s*0\b")


def _go_mod(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    en_godebug = False
    crudas = texto.splitlines()
    for i, l in enumerate(crudas, 1):
        s = l.split("//", 1)[0].strip()
        m = _GO_DIR.match(l)
        if m:
            v = _nums(m.group(1))
            if v is not None and tuple(v[:2]) < GO_MIN:
                out.append(_h("PQC-DEP-030", "amarillo", f"Go {m.group(1)} sin TLS híbrido por defecto", "GO", rel, i, l,
                              "golang", m.group(1)))
            elif v is not None:
                out.append(_h("PQC-DEP-035", "verde", f"Go {m.group(1)} con TLS híbrido por defecto", "V_GO", rel, i, l,
                              "golang", m.group(1)))
            continue
        if re.match(r"^godebug\s*\($", s):
            en_godebug = True
            continue
        if en_godebug and s == ")":
            en_godebug = False
            continue
        if (en_godebug or s.startswith("godebug ")) and _GODEBUG_LINEA.search(s):
            out.append(_h("PQC-DEP-031", _uso.nivel(_uso.SECRETO), "tlsmlkem=0 (híbrido apagado)", "GO_DEBUG", rel, i, l, "golang",
                          "tlsmlkem=0", donde="directiva `godebug` de `go.mod`"))
    return [h for h in out if not IGNORAR.search(crudas[(h.linea or 1) - 1])]


def go_debug(texto: str, rel: str) -> list[Hallazgo]:
    """`//go:debug tlsmlkem=0` en un archivo `.go`."""
    if not rel.lower().endswith(".go") or "tlsmlkem" not in texto:
        return []
    crudas = texto.splitlines()
    return [_h("PQC-DEP-031", _uso.nivel(_uso.SECRETO), "tlsmlkem=0 (híbrido apagado)", "GO_DEBUG", rel, i, l, "golang", "tlsmlkem=0",
               donde="directiva `//go:debug` en el código")
            for i, l in enumerate(crudas, 1)
            if re.match(r"^\s*//go:debug\s+.*\btlsmlkem\s*=\s*0\b", l) and not IGNORAR.search(l)]


# --------------------------------------------------------------------------- Node
def _node_valor(rel: str, linea: int, frag: str, rango: str, donde: str, ultimo: bool) -> list[Hallazgo]:
    v = _minimo_rango(rango, True)
    if v is None:
        if re.fullmatch(r"[\s*xX]*|>=?\s*0(?:\.0)?(?:\.0)?", rango.strip() or "*"):
            return [_h("PQC-DEP-032", "amarillo", "Node sin OpenSSL 3.5 permitido", "NODE", rel, linea, frag, "npm",
                       "cualquiera", donde=donde)]
        return []
    if _node_trae(v, ultimo):
        return [_h("PQC-DEP-035", "verde", f"Node {_fmt(v)} con OpenSSL 3.5", "V_NODE", rel, linea, frag, "npm", _fmt(v),
                   donde=donde)]
    return [_h("PQC-DEP-032", "amarillo", f"Node {_fmt(v)} sin OpenSSL 3.5", "NODE", rel, linea, frag, "npm", _fmt(v),
               donde=donde)]


def _package_json(texto: str, rel: str) -> list[Hallazgo]:
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    eng = datos.get("engines") if isinstance(datos, dict) else None
    rango = eng.get("node") if isinstance(eng, dict) else None
    if not isinstance(rango, str):
        return []
    crudas = texto.splitlines()
    linea = next((i for i, l in enumerate(crudas, 1) if re.search(r'"node"\s*:', l)), 1)
    return _node_valor(rel, linea, crudas[linea - 1] if crudas else "", rango, "`engines.node` de `package.json`", False)


def _version_archivo(texto: str) -> tuple[int, str]:
    for i, l in enumerate(texto.splitlines(), 1):
        s = l.split("#", 1)[0].strip()
        if s:
            return i, s
    return 0, ""


def _nvmrc(texto: str, rel: str, nombre: str) -> list[Hallazgo]:
    i, s = _version_archivo(texto)
    if not s or not re.match(r"^v?\d", s):
        return []  # `lts/*`, `node`, `latest`...: no se sabe la versión
    n = _nums(s)
    if n is None:
        return []
    return _node_valor(rel, i, s, s, f"`{nombre}`", True)


# --------------------------------------------------------------------------- Python
def _py_valor(rel: str, linea: int, frag: str, rango: str, donde: str) -> list[Hallazgo]:
    v = _minimo_rango(rango, False)
    if v is None or len(v) < 2:
        return []
    vv = _fmt(v)
    if tuple(v[:2]) < PY_MIN:
        return [_h("PQC-DEP-033", "verde", f"Python {vv} (set_groups llega en 3.15)", "PY", rel, linea, frag, "pypi", vv,
                   donde=donde, _ev={"informativo": True})]
    return [_h("PQC-DEP-035", "verde", f"Python {vv} con set_groups", "V_PY", rel, linea, frag, "pypi", vv, donde=donde)]


def _pyproject(texto: str, rel: str) -> list[Hallazgo]:
    seccion = ""
    for i, l in enumerate(texto.splitlines(), 1):
        s = l.split("#", 1)[0].strip()
        m_sec = re.match(r"^\[([^\]]+)\]$", s)
        if m_sec:
            seccion = m_sec.group(1).strip()
            continue
        m = re.match(r"""^(requires-python|python)\s*=\s*["']([^"']+)["']""", s)
        if m and ((seccion == "project" and m.group(1) == "requires-python")
                  or (seccion == "tool.poetry.dependencies" and m.group(1) == "python")):
            return _py_valor(rel, i, l, m.group(2), f"`{m.group(1)}` de `pyproject.toml`")
    return []


def _python_version(texto: str, rel: str) -> list[Hallazgo]:
    i, s = _version_archivo(texto)
    if not re.match(r"^\d+\.\d+", s):
        return []  # nombres de entorno (`venv-app`, `pypy3.10`) no son una versión
    return _py_valor(rel, i, s, "==" + s, "`.python-version`")


# --------------------------------------------------------------------------- Java
def _java_valor(rel: str, linea: int, frag: str, n: int, donde: str) -> list[Hallazgo]:
    if n < JAVA_MIN:
        return [_h("PQC-DEP-034", "amarillo", f"Java {n} sin híbrido por defecto", "JAVA", rel, linea, frag, "maven", str(n),
                   donde=donde)]
    return [_h("PQC-DEP-035", "verde", f"Java {n} con híbrido por defecto", "V_JAVA", rel, linea, frag, "maven", str(n),
               donde=donde)]


def _java_n(s: str) -> Optional[int]:
    m = re.match(r"^(?:1\.(\d+)|(\d+))", s.strip())
    return int(m.group(1) or m.group(2)) if m else None


def _pom(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for m in re.finditer(r"<(maven\.compiler\.release|release)>\s*(\d+(?:\.\d+)*)\s*</\1>", texto):
        n = _java_n(m.group(2))
        if n is not None:
            linea = texto.count("\n", 0, m.start()) + 1
            out += _java_valor(rel, linea, texto.splitlines()[linea - 1], n, f"`<{m.group(1)}>` de `pom.xml`")
    return out


_GRADLE_TC = re.compile(r"languageVersion(?:\s*=|\.set\()?\s*(?:JavaLanguageVersion\.of\(\s*(\d+)\s*\)|\s*(\d+))")


def _gradle(texto: str, rel: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    crudas = texto.splitlines()
    for i, l in enumerate(crudas, 1):
        s = l.split("//", 1)[0]
        m = _GRADLE_TC.search(s)
        if m:
            out += _java_valor(rel, i, l, int(m.group(1) or m.group(2)), "`toolchain` `languageVersion` de Gradle")
    return [h for h in out if not IGNORAR.search(crudas[(h.linea or 1) - 1])]


def _java_version(texto: str, rel: str) -> list[Hallazgo]:
    i, s = _version_archivo(texto)
    m = re.search(r"(?:^|[-@])(?:1\.(\d+)|(\d+))(?:[.\-+]|$)", s)
    if not s or not m:
        return []
    return _java_valor(rel, i, s, int(m.group(1) or m.group(2)), "`.java-version`")


# --------------------------------------------------------------------------- entrada
NOMBRES = {".nvmrc", ".node-version", ".python-version", ".java-version"}


def escanear(nombre: str, texto: str, rel: str) -> list[Hallazgo]:
    """Hallazgos de versión del lenguaje para un manifiesto; [] si el archivo no es de los que se miran."""
    n = nombre.lower()
    if n == "go.mod":
        return _go_mod(texto, rel)
    if n == "package.json":
        return _package_json(texto, rel)
    if n in (".nvmrc", ".node-version"):
        return _nvmrc(texto, rel, n)
    if n == "pyproject.toml":
        return _pyproject(texto, rel)
    if n == ".python-version":
        return _python_version(texto, rel)
    if n == "pom.xml":
        return _pom(texto, rel)
    if n.startswith("build.gradle"):
        return _gradle(texto, rel)
    if n == ".java-version":
        return _java_version(texto, rel)
    return []
