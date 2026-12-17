"""Lector TOML mínimo y propio para las recetas de arreglo (R27.3 / O-050).

Por qué existe: el producto declara Python >=3.10 y `tomllib` es de 3.11+; no se agregan dependencias. En vez de
desactivar las recetas en 3.10, se lee SOLO el subconjunto de TOML que usan las recetas, igual en toda versión:

- comentarios `# ...` y líneas en blanco;
- `llave = valor` con llave simple (`A-Za-z0-9_-`), sin repetir;
- valor: texto entre comillas dobles (escapes `\\\\ \\" \\n \\t \\r \\uXXXX \\UXXXXXXXX`), texto literal entre comillas
  simples (sin escapes), o lista de textos `[ "a", 'b', ]` (puede partirse en varias líneas, con comentarios);
- `[[nombre]]` para una lista de tablas (los ejemplos).

Todo lo demás se RECHAZA con un error claro (ES/EN) y número de línea: números, booleanos, fechas, tablas `[x]`,
llaves con punto, tablas en línea, textos de varias líneas (`\"\"\"`), caracteres de control, llaves repetidas.
No ejecuta nada y no usa regex sobre el texto del usuario (barrido de un solo paso, tiempo lineal).
Topes: archivo 64 KB, línea 8000 caracteres, 200 llaves, 50 tablas `[[...]]`, 200 elementos por lista, texto de 8000.
"""
from __future__ import annotations

MAX_BYTES = 64 * 1024
MAX_LINEA = 8000
MAX_CLAVES = 200
MAX_TABLAS = 50
MAX_ITEMS = 200
MAX_TEXTO = 8000

_CLAVE_OK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_ESCAPES = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "r": "\r"}
_HEX = frozenset("0123456789abcdefABCDEF")


class ErrorToml(ValueError):
    """Error de lectura con motivo en español e inglés y la línea (desde 1)."""

    def __init__(self, es: str, en: str, linea: int):
        super().__init__(f"línea {linea}: {es}")
        self.es, self.en, self.linea = es, en, linea

    def texto(self, idioma: str) -> str:
        return f"line {self.linea}: {self.en}" if idioma == "en" else f"línea {self.linea}: {self.es}"


class _Lector:
    def __init__(self, s: str):
        self.s, self.i, self.n, self.linea = s, 0, len(s), 1

    def error(self, es: str, en: str) -> ErrorToml:
        return ErrorToml(es, en, self.linea)

    def _peek(self) -> str:
        return self.s[self.i] if self.i < self.n else ""

    def _espacios(self) -> None:
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def _comentario_o_fin_de_linea(self) -> None:
        """Tras un valor: solo espacios, comentario y salto de línea."""
        self._espacios()
        if self._peek() == "#":
            self._saltar_comentario()
        c = self._peek()
        if c == "":
            return
        if c == "\n":
            self.i += 1
            self.linea += 1
            return
        raise self.error("sobra texto después del valor", "unexpected text after the value")

    def _saltar_comentario(self) -> None:
        while self.i < self.n and self.s[self.i] != "\n":
            if _control(self.s[self.i]):
                raise self.error("carácter de control en un comentario", "control character in a comment")
            self.i += 1

    def clave(self) -> str:
        ini = self.i
        while self.i < self.n and self.s[self.i] in _CLAVE_OK:
            self.i += 1
        if self.i == ini:
            raise self.error("se esperaba un nombre de llave simple (letras, números, _ o -)",
                             "a simple key name was expected (letters, digits, _ or -)")
        if self.i - ini > 64:
            raise self.error("nombre de llave demasiado largo", "key name too long")
        return self.s[ini:self.i]

    def texto_doble(self) -> str:
        self.i += 1  # comilla de apertura
        if self.s.startswith('""', self.i):
            raise self.error('los textos de varias líneas (""") no se admiten; usa \\n', 'multi-line strings (""") are not supported; use \\n')
        salida: list[str] = []
        while True:
            if self.i >= self.n or self.s[self.i] == "\n":
                raise self.error("texto sin cerrar", "unterminated string")
            c = self.s[self.i]
            if c == '"':
                self.i += 1
                return "".join(salida)
            if c == "\\":
                self.i += 1
                e = self._peek()
                if e in _ESCAPES:
                    salida.append(_ESCAPES[e])
                    self.i += 1
                elif e in ("u", "U"):
                    largo = 4 if e == "u" else 8
                    h = self.s[self.i + 1:self.i + 1 + largo]
                    if len(h) != largo or any(x not in _HEX for x in h):
                        raise self.error("escape \\u inválido", "invalid \\u escape")
                    cp = int(h, 16)
                    if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF or (cp < 32 and cp not in (9, 10, 13)) or cp == 127:
                        raise self.error("escape Unicode no permitido", "Unicode escape not allowed")
                    salida.append(chr(cp))
                    self.i += 1 + largo
                else:
                    raise self.error("escape desconocido en el texto", "unknown escape in the string")
            elif _control(c):
                raise self.error("carácter de control sin escapar en el texto", "unescaped control character in the string")
            else:
                salida.append(c)
                self.i += 1
            if len(salida) > MAX_TEXTO:
                raise self.error(f"texto de más de {MAX_TEXTO} caracteres", f"string over {MAX_TEXTO} characters")

    def texto_literal(self) -> str:
        self.i += 1
        if self.s.startswith("''", self.i):
            raise self.error("los textos de varias líneas (''') no se admiten", "multi-line strings (''') are not supported")
        ini = self.i
        while self.i < self.n and self.s[self.i] != "'":
            c = self.s[self.i]
            if c == "\n":
                raise self.error("texto sin cerrar", "unterminated string")
            if _control(c):
                raise self.error("carácter de control en el texto", "control character in the string")
            self.i += 1
        if self.i >= self.n:
            raise self.error("texto sin cerrar", "unterminated string")
        t = self.s[ini:self.i]
        self.i += 1
        if len(t) > MAX_TEXTO:
            raise self.error(f"texto de más de {MAX_TEXTO} caracteres", f"string over {MAX_TEXTO} characters")
        return t

    def lista(self) -> list[str]:
        self.i += 1
        items: list[str] = []
        while True:
            # blancos, saltos de línea y comentarios dentro de la lista
            while self.i < self.n and self.s[self.i] in " \t\n#":
                if self.s[self.i] == "#":
                    self._saltar_comentario()
                    continue
                if self.s[self.i] == "\n":
                    self.linea += 1
                self.i += 1
            c = self._peek()
            if c == "]":
                self.i += 1
                return items
            if c not in ('"', "'"):
                raise self.error("las listas solo admiten textos", "lists only accept strings")
            if len(items) >= MAX_ITEMS:
                raise self.error(f"lista de más de {MAX_ITEMS} elementos", f"list over {MAX_ITEMS} items")
            items.append(self.texto_doble() if c == '"' else self.texto_literal())
            while self.i < self.n and self.s[self.i] in " \t\n#":
                if self.s[self.i] == "#":
                    self._saltar_comentario()
                    continue
                if self.s[self.i] == "\n":
                    self.linea += 1
                self.i += 1
            c = self._peek()
            if c == ",":
                self.i += 1
            elif c != "]":
                raise self.error("se esperaba «,» o «]» en la lista", "expected \",\" or \"]\" in the list")

    def valor(self):
        c = self._peek()
        if c == '"':
            return self.texto_doble()
        if c == "'":
            return self.texto_literal()
        if c == "[":
            return self.lista()
        raise self.error("solo se admiten textos y listas de textos (sin números, booleanos, fechas ni tablas en línea)",
                         "only strings and lists of strings are supported (no numbers, booleans, dates or inline tables)")


def _control(c: str) -> bool:
    o = ord(c)
    return (o < 32 and c != "\t") or o == 127


def cargar(contenido: str | bytes) -> dict:
    """Lee el subconjunto y devuelve un `dict` (las `[[x]]` son listas de dict). Lanza `ErrorToml`."""
    if isinstance(contenido, bytes):
        if len(contenido) > MAX_BYTES:
            raise ErrorToml(f"el archivo pasa de {MAX_BYTES // 1024} KB", f"the file is over {MAX_BYTES // 1024} KB", 1)
        try:
            contenido = contenido.decode("utf-8")
        except UnicodeDecodeError:
            raise ErrorToml("el archivo no es UTF-8", "the file is not UTF-8", 1)
    if len(contenido) > MAX_BYTES:
        raise ErrorToml(f"el archivo pasa de {MAX_BYTES // 1024} KB", f"the file is over {MAX_BYTES // 1024} KB", 1)
    if contenido.startswith("\ufeff"):
        contenido = contenido[1:]
    contenido = contenido.replace("\r\n", "\n")
    if "\r" in contenido:
        raise ErrorToml("salto de línea «\\r» suelto", "stray carriage return", 1)
    for k, ln in enumerate(contenido.split("\n"), 1):
        if len(ln) > MAX_LINEA:
            raise ErrorToml(f"línea de más de {MAX_LINEA} caracteres", f"line over {MAX_LINEA} characters", k)
    r = _Lector(contenido)
    raiz: dict = {}
    actual = raiz
    claves, tablas = 0, 0
    while r.i < r.n:
        r._espacios()
        c = r._peek()
        if c == "":
            break
        if c == "\n":
            r.i += 1
            r.linea += 1
            continue
        if c == "#":
            r._saltar_comentario()
            continue
        if c == "[":
            if not r.s.startswith("[[", r.i):
                raise r.error("las tablas [x] no se admiten; solo [[x]]", "[x] tables are not supported; only [[x]]")
            r.i += 2
            r._espacios()
            nombre = r.clave()
            r._espacios()
            if not r.s.startswith("]]", r.i):
                raise r.error("se esperaba «]]»", "expected \"]]\"")
            r.i += 2
            r._comentario_o_fin_de_linea()
            tablas += 1
            if tablas > MAX_TABLAS:
                raise r.error(f"más de {MAX_TABLAS} tablas [[...]]", f"more than {MAX_TABLAS} [[...]] tables")
            lst = raiz.setdefault(nombre, [])
            if not isinstance(lst, list):
                raise r.error(f"«{nombre}» ya es una llave normal", f"\"{nombre}\" is already a plain key")
            actual = {}
            lst.append(actual)
            continue
        k = r.clave()
        r._espacios()
        if r._peek() == ".":
            raise r.error("las llaves con punto no se admiten", "dotted keys are not supported")
        if r._peek() != "=":
            raise r.error("se esperaba «=» después de la llave", "expected \"=\" after the key")
        r.i += 1
        r._espacios()
        if k in actual or (actual is raiz and k in raiz):
            raise r.error(f"la llave «{k}» está repetida", f"key \"{k}\" is repeated")
        claves += 1
        if claves > MAX_CLAVES:
            raise r.error(f"más de {MAX_CLAVES} llaves", f"more than {MAX_CLAVES} keys")
        actual[k] = r.valor()
        r._comentario_o_fin_de_linea()
    return raiz
