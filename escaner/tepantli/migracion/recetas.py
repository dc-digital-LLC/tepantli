"""Tienda mínima de recetas de arreglo en TOML (R27.3 / O-050).

Una receta es un archivo `.toml` con una de dos formas, para ciertos lenguajes/extensiones:
- **sustitución** (`buscar`/`reemplazar`, regex): cambia el texto de las líneas que coinciden;
- **nota guiada** (`buscar` + `nota_es`/`nota_en` + `comentario`): NO cambia código; antepone una línea de comentario
  (mismo sangrado) a cada línea que coincide, con lo que hay que decidir a mano. Es la forma honesta cuando no hay un
  reemplazo PQC estándar y confirmado en esa librería. Es idempotente (no repite la nota) y nunca toca llaves.
NO ejecuta código: no hay `eval`, ni plantillas con lógica, ni comandos; el texto de reemplazo solo admite referencias a
grupos (`\\1`, `\\g<1>`) y `\\\\`. Escrita desde cero. El TOML se lee con `toml_min.py` (lector propio del subconjunto
necesario, igual en Python 3.10 y posteriores, sin dependencias; ver su encabezado).

Campos: id, titulo_es, titulo_en, descripcion_es, descripcion_en, licencia (MIT, Apache-2.0, BSD-2-Clause,
BSD-3-Clause o CC0-1.0), extensiones, buscar, y: reemplazar (cada uno un texto o una lista del mismo largo) O bien
nota_es, nota_en y comentario (`#` o `//`). Al menos un `[[ejemplo]]` con `antes` y `despues` (en las notas, el
ejemplo se escribe con la nota en español). Opcionales: `excepto_si` (regex: si el archivo coincide, la receta queda
como GUÍA y no cambia nada) y `aviso_es`/`aviso_en`. La propia carga prueba cada ejemplo: si el resultado no es el
esperado, la receta se rechaza.

Límites contra regex catastróficas (documentados también en FLUJO.md):
- patrón de hasta 300 caracteres; hasta 10 reglas; sin referencias hacia atrás (`\\1` dentro del patrón);
- se rechaza un grupo con repetición o alternancia que a su vez se repite sin tope (p. ej. `(a+)+`, `(a|b)*`) y
  más de 4 repeticiones sin tope en un patrón;
- se aplica LÍNEA POR LÍNEA: las líneas de más de 4000 caracteres se saltan (se avisa) y un solo archivo no pasa de
  512 KB; un reloj de 5 segundos corta el trabajo entre línea y línea. Límite honesto: Python no puede interrumpir
  una sola coincidencia de regex ya empezada; por eso importan el tope de línea y las reglas de arriba;
- el archivo de la receta no pasa de 64 KB.

Carpetas: recetas integradas en el paquete (`recetas_datos/`) y `.pqc/recetas/` dentro de la raíz del repo del usuario
(sin enlaces simbólicos y sin salir de la raíz; lo que no cumple se ignora con aviso). Sin red.
"""
from __future__ import annotations

import importlib.resources
import os
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..seguro import abrir_sin_enlaces
from . import toml_min

LICENCIAS = ("MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0")
MAX_PATRON = 300
MAX_REGLAS = 10
MAX_ILIMITADOS = 4
MAX_REEMPLAZO = 500
MAX_TEXTO = 2000
MAX_EJEMPLOS = 20
MAX_RECETA_BYTES = 64 * 1024
MAX_ARCHIVO_BYTES = 512 * 1024
MAX_LINEA = 4000
MAX_SEGUNDOS = 5.0
CARPETA_USUARIO = (".pqc", "recetas")

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_EXT = re.compile(r"\.[A-Za-z0-9]{1,10}")
_CLAVES_TEXTO = ("id", "titulo_es", "titulo_en", "descripcion_es", "descripcion_en", "licencia")
_CLAVES = set(_CLAVES_TEXTO) | {"extensiones", "buscar", "reemplazar", "ejemplo", "excepto_si", "aviso_es", "aviso_en",
                                 "nota_es", "nota_en", "comentario"}
MAX_NOTA = 400
COMENTARIOS = ("#", "//")
MARCA_NOTA = "TEPANTLI-NOTA"
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_REEMPLAZO_OK = re.compile(r"(?:[^\\]|\\\\|\\[1-9]|\\g<[0-9]+>)*")


class RecetaInvalida(ValueError):
    """Motivo del rechazo, en español y en inglés."""

    def __init__(self, es: str, en: str):
        super().__init__(es)
        self.es, self.en = es, en

    def texto(self, idioma: str) -> str:
        return self.en if idioma == "en" else self.es


@dataclass
class Receta:
    id: str
    titulo_es: str
    titulo_en: str
    descripcion_es: str
    descripcion_en: str
    licencia: str
    extensiones: tuple[str, ...]
    buscar: tuple[str, ...]
    reemplazar: tuple[str, ...]
    ejemplos: tuple[tuple[str, str], ...]
    excepto_si: tuple[str, ...] = ()
    aviso_es: str = ""
    aviso_en: str = ""
    nota_es: str = ""
    nota_en: str = ""
    comentario: str = ""
    origen: str = "integrada"  # "integrada" o la ruta relativa dentro de la raíz
    _rx: tuple = field(default=(), repr=False)
    _rx_excepto: tuple = field(default=(), repr=False)

    def titulo(self, idioma: str) -> str:
        return self.titulo_en if idioma == "en" else self.titulo_es

    def descripcion(self, idioma: str) -> str:
        return self.descripcion_en if idioma == "en" else self.descripcion_es

    def es_nota(self) -> bool:
        return bool(self.nota_es)

    def nota(self, idioma: str) -> str:
        return self.nota_en if idioma == "en" else self.nota_es

    def aviso(self, idioma: str) -> str:
        return self.aviso_en if idioma == "en" else self.aviso_es


@dataclass
class Resultado:
    nuevo: str
    lineas: list[int] = field(default_factory=list)  # líneas (desde 1) que cambiaron
    sustituciones: int = 0
    omitidas: int = 0  # líneas demasiado largas que se saltaron
    guia: str = ""  # motivo (ES) por el que NO se cambió nada (coincidió `excepto_si`); vacío si se aplicó


@dataclass
class Carga:
    recetas: list[Receta] = field(default_factory=list)
    rechazadas: list[tuple[str, RecetaInvalida]] = field(default_factory=list)  # (origen, motivo)
    notas: list[tuple[str, str]] = field(default_factory=list)  # (es, en)


def disponible() -> bool:
    """El lector TOML es propio: siempre hay recetas (Python 3.10 incluido)."""
    return True


# ------------------------------------------------------------------ revisión del patrón
_LLAVES = re.compile(r"\{(\d*)(,?)(\d*)\}")


def _riesgo_patron(p: str) -> tuple[str, str] | None:
    """Revisión simple (no es una prueba formal) de patrones con riesgo de retroceso exponencial."""
    if re.search(r"\\[1-9]|\(\?P=|\\k<|\(\?\(", p):
        return ("referencias hacia atrás o condicionales en el patrón", "backreferences or conditionals in the pattern")
    pila: list[list[bool]] = []  # [tiene repetición sin tope, tiene alternancia]
    ultimo: list[bool] | None = None
    ilim, i, n = 0, 0, len(p)
    while i < n:
        c = p[i]
        if c == "\\":
            i += 2
            ultimo = None
        elif c == "[":
            j = i + 1
            if j < n and p[j] == "^":
                j += 1
            if j < n and p[j] == "]":
                j += 1
            while j < n and p[j] != "]":
                j += 2 if p[j] == "\\" else 1
            i, ultimo = j + 1, None
        elif c == "(":
            pila.append([False, False])
            i += 1
            if p.startswith("?", i):  # (?:  (?=  (?!  (?<=  (?<!  (?P<nombre>
                if p.startswith(("?<=", "?<!"), i):
                    i += 3
                elif p.startswith("?P<", i):
                    j = p.find(">", i)
                    i = j + 1 if j >= 0 else n
                else:
                    i += 2
            ultimo = None
        elif c == ")":
            g = pila.pop() if pila else [False, False]
            if pila and g[0]:
                pila[-1][0] = True
            ultimo = g
            i += 1
        elif c == "|":
            if pila:
                pila[-1][1] = True
            i += 1
            ultimo = None
        elif c in "*+" or (c == "{" and (m := _LLAVES.match(p, i)) and m.group(2) and not m.group(3)):
            if ultimo is not None and (ultimo[0] or ultimo[1]):
                return ("un grupo con repetición o alternancia que a su vez se repite sin tope (riesgo de regex catastrófica)",
                        "a group with repetition or alternation that is itself repeated without limit (catastrophic-regex risk)")
            ilim += 1
            if pila:
                pila[-1][0] = True
            i += 1 if c in "*+" else m.end() - i
            ultimo = None
        elif c == "{" and (m := _LLAVES.match(p, i)):
            i, ultimo = m.end(), None
        else:
            i += 1
            ultimo = None
    if ilim > MAX_ILIMITADOS:
        return (f"más de {MAX_ILIMITADOS} repeticiones sin tope en un patrón",
                f"more than {MAX_ILIMITADOS} unbounded repetitions in one pattern")
    return None


def _compilar(p: str, campo: str) -> re.Pattern:
    if not isinstance(p, str) or not p:
        raise RecetaInvalida(f"`{campo}` debe ser un texto no vacío", f"`{campo}` must be a non-empty string")
    if len(p) > MAX_PATRON:
        raise RecetaInvalida(f"el patrón de `{campo}` mide {len(p)} caracteres; el tope es {MAX_PATRON} (protege contra regex enormes)",
                             f"the `{campo}` pattern is {len(p)} characters long; the limit is {MAX_PATRON} (guards against huge regexes)")
    r = _riesgo_patron(p)
    if r:
        raise RecetaInvalida(f"patrón de `{campo}` rechazado: {r[0]}", f"`{campo}` pattern rejected: {r[1]}")
    try:
        return re.compile(p)
    except (re.error, RecursionError, OverflowError) as e:
        raise RecetaInvalida(f"el patrón de `{campo}` no es una regex válida ({type(e).__name__})",
                             f"the `{campo}` pattern is not a valid regex ({type(e).__name__})")


def _lista(v, campo: str, tope: int) -> tuple:
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not v or any(not isinstance(x, str) for x in v):
        raise RecetaInvalida(f"`{campo}` debe ser un texto o una lista de textos", f"`{campo}` must be a string or a list of strings")
    if len(v) > tope:
        raise RecetaInvalida(f"`{campo}` tiene más de {tope} elementos", f"`{campo}` has more than {tope} items")
    return tuple(v)


# ------------------------------------------------------------------ carga y validación
def _texto(d: dict, k: str) -> str:
    v = d.get(k)
    if v is None:
        raise RecetaInvalida(f"falta el campo obligatorio `{k}`", f"required field `{k}` is missing")
    if not isinstance(v, str) or not v.strip():
        raise RecetaInvalida(f"`{k}` debe ser un texto no vacío", f"`{k}` must be a non-empty string")
    if len(v) > MAX_TEXTO or _CONTROL.search(v):
        raise RecetaInvalida(f"`{k}` es demasiado largo o trae caracteres de control", f"`{k}` is too long or has control characters")
    return v


def validar(datos: dict, origen: str = "integrada") -> Receta:
    """Valida un diccionario ya leído del TOML y prueba sus ejemplos. Lanza `RecetaInvalida` con el motivo."""
    if not isinstance(datos, dict):
        raise RecetaInvalida("el archivo no es una tabla TOML", "the file is not a TOML table")
    extra = sorted(set(datos) - _CLAVES)
    if extra:
        raise RecetaInvalida(f"campos que no existen: {', '.join(extra)}", f"unknown fields: {', '.join(extra)}")
    t = {k: _texto(datos, k) for k in _CLAVES_TEXTO}
    if not _ID.fullmatch(t["id"]):
        raise RecetaInvalida("`id` solo admite minúsculas, números, punto, guion y guion bajo (máximo 64)",
                             "`id` only allows lowercase letters, digits, dot, hyphen and underscore (max 64)")
    if t["licencia"] not in LICENCIAS:
        raise RecetaInvalida(f"licencia «{t['licencia']}» no permitida; solo {', '.join(LICENCIAS)}",
                             f"license \"{t['licencia']}\" is not allowed; only {', '.join(LICENCIAS)}")
    ext = _lista(datos.get("extensiones"), "extensiones", 10) if "extensiones" in datos else None
    if ext is None:
        raise RecetaInvalida("falta el campo obligatorio `extensiones`", "required field `extensiones` is missing")
    if any(not _EXT.fullmatch(e) for e in ext):
        raise RecetaInvalida("cada extensión debe verse como `.py`", "each extension must look like `.py`")
    if "buscar" not in datos:
        raise RecetaInvalida("falta el campo obligatorio `buscar`", "required field `buscar` is missing")
    buscar = _lista(datos["buscar"], "buscar", MAX_REGLAS)
    rx = tuple(_compilar(b, "buscar") for b in buscar)
    nota_es = nota_en = comentario = ""
    reempl: tuple[str, ...] = ()
    if "nota_es" in datos or "nota_en" in datos or "comentario" in datos:
        if "reemplazar" in datos:
            raise RecetaInvalida("una receta es de sustitución (`reemplazar`) o de nota (`nota_es`/`nota_en`/`comentario`), no las dos",
                                 "a recipe is either a replacement (`reemplazar`) or a note (`nota_es`/`nota_en`/`comentario`), not both")
        for k in ("nota_es", "nota_en", "comentario"):
            if k not in datos:
                raise RecetaInvalida(f"una receta de nota necesita `{k}`", f"a note recipe needs `{k}`")
        nota_es, nota_en, comentario = _texto(datos, "nota_es"), _texto(datos, "nota_en"), _texto(datos, "comentario")
        if comentario not in COMENTARIOS:
            raise RecetaInvalida("`comentario` solo puede ser `#` o `//`", "`comentario` can only be `#` or `//`")
        if "\n" in nota_es + nota_en or len(nota_es) > MAX_NOTA or len(nota_en) > MAX_NOTA:
            raise RecetaInvalida(f"la nota va en una sola línea de hasta {MAX_NOTA} caracteres", f"the note is a single line of up to {MAX_NOTA} characters")
    else:
        if "reemplazar" not in datos:
            raise RecetaInvalida("falta `reemplazar` (o `nota_es`/`nota_en`/`comentario`)", "`reemplazar` (or `nota_es`/`nota_en`/`comentario`) is missing")
        reempl = _lista(datos["reemplazar"], "reemplazar", MAX_REGLAS)
        if len(buscar) != len(reempl):
            raise RecetaInvalida("`buscar` y `reemplazar` deben tener el mismo número de elementos",
                                 "`buscar` and `reemplazar` must have the same number of items")
    for r, x in zip(reempl, rx):
        if len(r) > MAX_REEMPLAZO or _CONTROL.search(r) or not _REEMPLAZO_OK.fullmatch(r):
            raise RecetaInvalida("`reemplazar` solo admite texto, `\\1`, `\\g<1>` y `\\\\` (sin saltos de línea ni otras barras)",
                                 "`reemplazar` only allows plain text, `\\1`, `\\g<1>` and `\\\\` (no line breaks or other backslashes)")
        for g in re.findall(r"\\([1-9])|\\g<([0-9]+)>", r):
            if int(g[0] or g[1]) > x.groups:
                raise RecetaInvalida("`reemplazar` usa un grupo que el patrón no tiene", "`reemplazar` uses a group the pattern does not have")
    excepto = _lista(datos["excepto_si"], "excepto_si", MAX_REGLAS) if "excepto_si" in datos else ()
    rx_exc = tuple(_compilar(e, "excepto_si") for e in excepto)
    aviso_es, aviso_en = datos.get("aviso_es", ""), datos.get("aviso_en", "")
    if bool(aviso_es) != bool(aviso_en):
        raise RecetaInvalida("`aviso_es` y `aviso_en` van juntos", "`aviso_es` and `aviso_en` go together")
    if aviso_es:
        aviso_es, aviso_en = _texto(datos, "aviso_es"), _texto(datos, "aviso_en")
    ej = datos.get("ejemplo")
    if ej is None or ej == []:
        raise RecetaInvalida("falta al menos un ejemplo `[[ejemplo]]` (antes → después)", "at least one `[[ejemplo]]` (before → after) is required")
    if not isinstance(ej, list) or any(not isinstance(e, dict) for e in ej) or len(ej) > MAX_EJEMPLOS:
        raise RecetaInvalida(f"`ejemplo` debe ser una lista de tablas (máximo {MAX_EJEMPLOS})", f"`ejemplo` must be a list of tables (max {MAX_EJEMPLOS})")
    ejemplos = []
    for e in ej:
        if set(e) != {"antes", "despues"} or not all(isinstance(e[k], str) for k in e) or any(len(e[k]) > MAX_TEXTO for k in e):
            raise RecetaInvalida("cada ejemplo necesita exactamente `antes` y `despues` (textos)",
                                 "each example needs exactly `antes` and `despues` (strings)")
        ejemplos.append((e["antes"], e["despues"]))
    receta = Receta(t["id"], t["titulo_es"], t["titulo_en"], t["descripcion_es"], t["descripcion_en"], t["licencia"],
                    ext, buscar, reempl, tuple(ejemplos), excepto, aviso_es, aviso_en,
                    nota_es, nota_en, comentario, origen, rx, rx_exc)
    cambia = False
    for n, (antes, despues) in enumerate(receta.ejemplos, 1):
        obtenido = aplicar_texto(receta, antes).nuevo
        if receta.es_nota():
            aplicar_texto(receta, antes, "en")  # la versión en inglés también debe poder aplicarse
            if aplicar_texto(receta, obtenido).nuevo != obtenido:
                raise RecetaInvalida(f"el ejemplo {n}: la nota no es idempotente (al aplicarla otra vez cambia)",
                                     f"example {n}: the note is not idempotent (applying it again changes the text)")
        if obtenido != despues:
            raise RecetaInvalida(f"el ejemplo {n} no da el resultado esperado (la receta no hace lo que dice)",
                                 f"example {n} does not give the expected result (the recipe does not do what it says)")
        cambia = cambia or antes != despues
    if not cambia:
        raise RecetaInvalida("ningún ejemplo muestra un cambio (antes y después son iguales)",
                             "no example shows a change (before and after are equal)")
    return receta


def leer_receta(contenido: bytes, origen: str = "integrada") -> Receta:
    if len(contenido) > MAX_RECETA_BYTES:
        raise RecetaInvalida(f"el archivo de la receta pasa de {MAX_RECETA_BYTES // 1024} KB", f"the recipe file is over {MAX_RECETA_BYTES // 1024} KB")
    try:
        datos = toml_min.cargar(contenido)
    except toml_min.ErrorToml as e:
        raise RecetaInvalida(f"TOML no admitido o mal escrito ({e.texto('es')})", f"unsupported or malformed TOML ({e.texto('en')})")
    return validar(datos, origen)


# ------------------------------------------------------------------ aplicar a un texto (sin ejecutar nada)
def aplicar_texto(receta: Receta, texto: str, idioma: str = "es") -> Resultado:
    inicio = time.monotonic()
    lineas = texto.split("\n")
    res = Resultado(nuevo=texto)
    omit = 0
    for rx in receta._rx_excepto:
        for ln in lineas:
            if len(ln) <= MAX_LINEA and rx.search(ln):
                res.guia = "el archivo trae algo que la receta no sabe cambiar sin romperlo: queda solo como guía (no se cambió nada)"
                return res
    salida: list[str] = []
    for i, ln in enumerate(lineas):
        if time.monotonic() - inicio > MAX_SEGUNDOS:
            raise TimeoutError(f"la receta pasó de {MAX_SEGUNDOS:g} s; no se cambió nada")
        if len(ln) > MAX_LINEA:
            omit += 1
            salida.append(ln)
            continue
        if receta.es_nota():
            if any(rx.search(ln) for rx in receta._rx):
                previa = lineas[i - 1] if i else ""
                if f"{MARCA_NOTA} {receta.id}:" not in previa:
                    sangre = ln[:len(ln) - len(ln.lstrip(" \t"))]
                    salida.append(f"{sangre}{receta.comentario} {MARCA_NOTA} {receta.id}: {receta.nota(idioma)}")
                    res.lineas.append(i + 1)
                    res.sustituciones += 1
            salida.append(ln)
            continue
        nuevo = ln
        for rx, rep in zip(receta._rx, receta.reemplazar):
            nuevo, n = rx.subn(rep, nuevo)
            res.sustituciones += n
        if nuevo != ln:
            lineas[i] = nuevo
            res.lineas.append(i + 1)
    res.omitidas = omit
    res.nuevo = "\n".join(salida if receta.es_nota() else lineas)
    return res


# ------------------------------------------------------------------ carpetas
def _integradas(carga: Carga) -> None:
    try:
        base = importlib.resources.files(__package__).joinpath("recetas_datos")
        archivos = sorted((x for x in base.iterdir() if x.name.endswith(".toml")), key=lambda x: x.name)
    except (OSError, ModuleNotFoundError, FileNotFoundError):
        return
    for a in archivos:
        _agregar(carga, a.read_bytes(), f"integrada:{a.name}", "integrada")


def _agregar(carga: Carga, contenido: bytes, nombre: str, origen: str) -> None:
    try:
        r = leer_receta(contenido, origen)
    except RecetaInvalida as e:
        carga.rechazadas.append((nombre, e))
        return
    if any(x.id == r.id for x in carga.recetas):
        carga.rechazadas.append((nombre, RecetaInvalida(f"el id «{r.id}» ya existe; se queda la primera", f"id \"{r.id}\" already exists; the first one stays")))
        return
    carga.recetas.append(r)


def _carpeta_usuario(raiz: Path, carga: Carga) -> None:
    raiz_real = raiz.resolve()
    actual = raiz
    for parte in CARPETA_USUARIO:
        actual = actual / parte
        if actual.is_symlink():
            carga.notas.append((f"se ignora {actual}: es un enlace simbólico", f"{actual} ignored: it is a symbolic link"))
            return
        if not actual.exists():
            return
    if not actual.is_dir():
        return
    try:
        actual.resolve().relative_to(raiz_real)
    except ValueError:
        carga.notas.append((f"se ignora {actual}: queda fuera de la raíz", f"{actual} ignored: it is outside the root"))
        return
    for p in sorted(actual.iterdir(), key=lambda x: x.name):
        if not p.name.endswith(".toml"):
            continue
        rel = f"{CARPETA_USUARIO[0]}/{CARPETA_USUARIO[1]}/{p.name}"
        if p.is_symlink():
            carga.notas.append((f"se ignora {rel}: es un enlace simbólico", f"{rel} ignored: it is a symbolic link"))
            continue
        try:
            p.resolve().relative_to(raiz_real)
            fd = abrir_sin_enlaces(p, os.O_RDONLY)   # R45: también donde no hay O_NOFOLLOW
            with os.fdopen(fd, "rb") as f:
                contenido = f.read(MAX_RECETA_BYTES + 1)
        except (ValueError, OSError):
            carga.notas.append((f"se ignora {rel}: no está dentro de la raíz o no se puede leer", f"{rel} ignored: not inside the root or unreadable"))
            continue
        _agregar(carga, contenido, rel, rel)


def cargar_todas(raiz: str | Path | None = None) -> Carga:
    """Integradas + `.pqc/recetas/` de `raiz` (si se da). Nunca lanza por una receta mala: la anota en `rechazadas`."""
    carga = Carga()
    _integradas(carga)
    if raiz is not None:
        _carpeta_usuario(Path(raiz), carga)
    return carga
