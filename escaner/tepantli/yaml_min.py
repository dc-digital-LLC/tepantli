"""Lector YAML mínimo y propio para `tepantli-politica.yml` y `tepantli-sistemas.yml` (O-059, R35).

Por qué existe: el paquete no depende de PyYAML (solo lo usan las pruebas). Se lee SOLO este subconjunto, igual en
toda versión de Python, y todo lo demás se RECHAZA con un error claro (ES/EN) y número de línea:

- comentarios `# ...` (fuera de comillas) y líneas en blanco; un `---` inicial opcional;
- `llave: valor` y mapas anidados por sangría de espacios (sin tabuladores);
- listas `- valor` y listas de mapas (`- llave: valor` con más llaves sangradas debajo);
- listas en línea `[a, b]` de valores simples;
- valores: texto sin comillas, "entre comillas dobles" (escapes `\\ \" \n \t`), 'entre comillas simples',
  enteros, `true`/`false`, `null`/`~`/vacío. Las fechas `2030-12-31` se quedan como texto.
Se rechazan: anclas, alias, etiquetas `!`, bloques `|` y `>`, llaves `{}`, llaves repetidas, llaves con `?`.
No ejecuta nada. Topes: 256 KB, 5000 líneas, 12 niveles.
"""
from __future__ import annotations

MAX_BYTES = 256 * 1024
MAX_LINEAS = 5000
MAX_NIVELES = 12


class YamlInvalido(ValueError):
    pass


def _err(n: int, es: str, en: str) -> YamlInvalido:
    return YamlInvalido(f"línea {n}: {es} / line {n}: {en}")


def _quitar_comentario(s: str, n: int) -> str:
    comilla = ""
    i = 0
    while i < len(s):
        c = s[i]
        if comilla:
            if comilla == '"' and c == "\\":
                i += 2
                continue
            if c == comilla:
                comilla = ""
        elif c in "\"'" and (i == 0 or s[i - 1] in " \t[,:-"):
            comilla = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
        i += 1
    if comilla:
        raise _err(n, "comillas sin cerrar", "unclosed quote")
    return s.rstrip()


_ESC = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "/": "/"}


def _texto_doble(s: str, n: int) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 1
            if i >= len(s) or s[i] not in _ESC:
                raise _err(n, "escape no permitido en texto con comillas dobles", "escape not allowed in a double-quoted text")
            out.append(_ESC[s[i]])
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _escalar(s: str, n: int):
    s = s.strip()
    if s == "" or s in ("null", "~"):
        return None
    if s[0] == '"':
        if len(s) < 2 or s[-1] != '"' or (s[-2] == "\\" and not s[-3:-1] == "\\\\"):
            raise _err(n, "texto con comillas dobles mal cerrado", "malformed double-quoted text")
        return _texto_doble(s[1:-1], n)
    if s[0] == "'":
        if len(s) < 2 or s[-1] != "'":
            raise _err(n, "texto con comillas simples mal cerrado", "malformed single-quoted text")
        return s[1:-1].replace("''", "'")
    if s[0] in "&*!|>{}@`%":
        raise _err(n, f"no se admite «{s[0]}» (anclas, alias, etiquetas, bloques y llaves no se usan aquí)",
                   f"«{s[0]}» is not supported (anchors, aliases, tags, blocks and braces are not used here)")
    if s in ("true", "True"):
        return True
    if s in ("false", "False"):
        return False
    if s.lstrip("-").isdigit() and s.isascii() and s not in ("-",):   # S38-06: «²» es isdigit() pero int() falla
        if len(s) > 18:   # S38-06: un número enorme daba un ValueError sin línea (tope de dígitos de Python)
            raise _err(n, "número demasiado grande", "number too large")
        return int(s)
    return s


def _lista_en_linea(s: str, n: int) -> list:
    if not s.endswith("]"):
        raise _err(n, "lista en línea sin cerrar (va en una sola línea)", "inline list not closed (it must be on one line)")
    cuerpo, piezas, actual, comilla = s[1:-1], [], [], ""
    for c in cuerpo:
        if comilla:
            actual.append(c)
            if c == comilla:
                comilla = ""
        elif c in "\"'":
            comilla = c
            actual.append(c)
        elif c == ",":
            piezas.append("".join(actual))
            actual = []
        elif c in "[]":
            raise _err(n, "listas anidadas en línea no se admiten", "nested inline lists are not supported")
        else:
            actual.append(c)
    ultima = "".join(actual)
    if ultima.strip() or piezas:
        piezas.append(ultima)
    return [_escalar(p, n) for p in piezas]


def _valor(s: str, n: int):
    s = s.strip()
    if s.startswith("["):
        return _lista_en_linea(s, n)
    return _escalar(s, n)


def _partir_llave(texto: str, n: int):
    """`llave: resto` -> (llave, resto) o None si no es un par."""
    comilla = ""
    for i, c in enumerate(texto):
        if comilla:
            if c == comilla:
                comilla = ""
        elif c in "\"'" and i == 0:
            comilla = c
        elif c == ":" and (i + 1 == len(texto) or texto[i + 1] == " "):
            llave = texto[:i].strip()
            if llave[:1] in "\"'":
                llave = str(_escalar(llave, n))
            if not llave or llave[0] in "?[{&*!|>":
                raise _err(n, "llave no permitida", "key not allowed")
            return llave, texto[i + 1:].strip()
    return None


def leer(texto: str) -> dict:
    """Devuelve el documento como dict. Un documento vacío da {}."""
    if len(texto.encode("utf-8", "replace")) > MAX_BYTES:
        raise YamlInvalido("archivo demasiado grande / file too large")
    crudas = texto.lstrip("\ufeff").splitlines()
    if len(crudas) > MAX_LINEAS:
        raise YamlInvalido("demasiadas líneas / too many lines")
    lineas: list[tuple[int, int, str]] = []        # (n, sangría, contenido)
    for n, l in enumerate(crudas, 1):
        if "\t" in l[: len(l) - len(l.lstrip())]:
            raise _err(n, "sangría con tabuladores (usa espacios)", "tab indentation (use spaces)")
        if any(ord(c) < 32 and c != "\t" for c in l):
            raise _err(n, "carácter de control", "control character")
        c = _quitar_comentario(l, n)
        if not c.strip() or (c.strip() == "---" and not lineas):
            continue
        if c.strip() in ("---", "..."):
            raise _err(n, "un solo documento por archivo", "one document per file")
        lineas.append((n, len(c) - len(c.lstrip(" ")), c.strip()))
    if not lineas:
        return {}
    val, pos = _bloque(lineas, 0, lineas[0][1], 0)
    if pos != len(lineas):
        n = lineas[pos][0]
        raise _err(n, "sangría inesperada", "unexpected indentation")
    if not isinstance(val, dict):
        raise YamlInvalido("el documento debe ser un mapa (llave: valor) / the document must be a mapping (key: value)")
    return val


def _bloque(ls, i, sangria, nivel):
    if nivel > MAX_NIVELES:
        raise YamlInvalido("demasiados niveles / too many nesting levels")
    n, ind, cont = ls[i]
    if cont.startswith("- ") or cont == "-":
        return _lista(ls, i, sangria, nivel)
    return _mapa(ls, i, sangria, nivel)


def _mapa(ls, i, sangria, nivel, primero=None):
    """`primero`: (n, texto) de una primera llave ya consumida en la línea `- llave: v` de una lista."""
    d: dict = {}
    pendiente = [primero] if primero else []
    while pendiente or i < len(ls):
        if pendiente:
            n, cont = pendiente.pop()
            ind = sangria
        else:
            n, ind, cont = ls[i]
            if ind < sangria:
                break
            if ind > sangria:
                raise _err(n, "sangría inesperada", "unexpected indentation")
            if cont.startswith("-"):
                break
            i += 1
        par = _partir_llave(cont, n)
        if par is None:
            raise _err(n, "se esperaba «llave: valor»", "expected «key: value»")
        k, resto = par
        if k in d:
            raise _err(n, f"llave repetida «{k}»", f"duplicate key «{k}»")
        if resto:
            d[k] = _valor(resto, n)
        elif i < len(ls) and (ls[i][1] > sangria or (ls[i][1] == sangria and ls[i][2].startswith("-") and not pendiente)):
            d[k], i = _bloque(ls, i, ls[i][1], nivel + 1)
        else:
            d[k] = None
    return d, i


def _lista(ls, i, sangria, nivel):
    out: list = []
    while i < len(ls):
        n, ind, cont = ls[i]
        if ind < sangria:
            break
        if ind > sangria:
            raise _err(n, "sangría inesperada", "unexpected indentation")
        if not (cont.startswith("- ") or cont == "-"):
            break
        resto = cont[1:].strip()
        i += 1
        if not resto:
            if i < len(ls) and ls[i][1] > sangria:
                v, i = _bloque(ls, i, ls[i][1], nivel + 1)
                out.append(v)
            else:
                out.append(None)
            continue
        par = _partir_llave(resto, n) if resto[0] != "[" else None
        if par is not None:
            hondo = sangria + (len(cont) - len(resto))   # donde empieza la primera llave, tras «- »
            if i < len(ls) and ls[i][1] > sangria:
                hondo = ls[i][1]
            m, i = _mapa(ls, i, hondo, nivel + 1, primero=(n, resto))
            out.append(m)
        else:
            out.append(_valor(resto, n))
    return out, i
