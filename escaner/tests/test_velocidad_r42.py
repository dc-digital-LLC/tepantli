"""O-089 (R42): las versiones aceleradas de `_limpiar_comentarios`, `_tapar_mensajes` y `_tapar_prosa` dan
exactamente lo mismo que las de la ronda 41 (copiadas aquí como referencia), con datos sintéticos de casos borde."""
import functools
import random
import re

import pytest

from tepantli.codigo import escaner as E
from tepantli.codigo import iac
from tepantli.codigo.iac import _COMILLAS, _FIN_COMILLA_D, _FIN_COMILLA_S, _INTERESANTE, _ESPECIALES


# ---- referencia: código de la ronda 41 (sin el camino rápido) ----
def _limpiar_ref(texto: str, estilo: str) -> tuple[str, ...]:
    """Devuelve las líneas sin comentarios (`#`, y `//` y `/* */` en Terraform).

    Respeta las comillas: un `#` dentro de "..." no es comentario. Las líneas
    conservan su número (un comentario completo queda vacío).
    """
    salida: list[str] = []
    en_bloque = False
    en_ruby = False
    for linea in texto.splitlines():
        if estilo == "hash":  # bloques `=begin` ... `=end` de Ruby
            if linea.startswith("=begin"):
                en_ruby = True
            if en_ruby:
                if linea.startswith("=end"):
                    en_ruby = False
                salida.append("")
                continue
        if not en_bloque and not _ESPECIALES.search(linea):
            salida.append(linea)  # sin `#` ni `/` no hay comentario que quitar (las comillas solo protegen a esos dos)
            continue
        res: list[str] = []
        comilla = ""
        ultimo = ""      # último carácter que quedó en `res`
        i = 0
        n = len(linea)
        while i < n:
            if en_bloque:
                k = linea.find("*/", i)
                if k < 0:
                    break
                en_bloque = False
                i = k + 2
                continue
            if comilla:
                m = (_FIN_COMILLA_D if comilla == '"' else _FIN_COMILLA_S).search(linea, i)
                if m is None:
                    res.append(linea[i:])
                    break
                k = m.start()
                c = linea[k]
                if c == "\\" and k + 1 < n:
                    res.append(linea[i:k + 2])
                    ultimo = linea[k + 1]
                    i = k + 2
                    continue
                res.append(linea[i:k + 1])
                ultimo = c
                if c == comilla:
                    comilla = ""
                i = k + 1
                continue
            m = _INTERESANTE.search(linea, i)
            if m is None:
                res.append(linea[i:])
                break
            k = m.start()
            if k > i:
                res.append(linea[i:k])
                ultimo = linea[k - 1]
            i = k
            c = linea[i]
            if c in "\"'" and (c == '"' or not ultimo or not ultimo.isalnum()):
                comilla = c
            elif (c == "#" and estilo != "c" and (i == 0 or linea[i - 1].isspace())
                  and not (estilo == "php" and linea.startswith("#[", i))):
                break
            elif estilo in ("tf", "php", "c") and linea.startswith("//", i) and (i == 0 or linea[i - 1] != ":"):
                break
            elif estilo in ("tf", "php", "c") and linea.startswith("/*", i):
                en_bloque = True
                i += 2
                continue
            res.append(c)
            ultimo = c
            i += 1
        salida.append("".join(res))
    return tuple(salida)


def _mensajes_ref(linea: str) -> str:
    """Tapa el texto de los mensajes de error o log (`raise X("... RSA ...")`, `fmt.Errorf("...")`).

    Un algoritmo que solo se nombra en el texto de un mensaje no es un uso. Si el nombre está
    dentro de una expresión del texto (`f"{rsa.generate(...)}"`, `${...}`) NO se tapa.
    """
    if "-----BEGIN" in linea:
        return linea
    for m in E._CADENA.finditer(linea):
        antes = linea[max(0, m.start() - 200):m.start()].rstrip()  # solo lo cercano: sin esto, una línea enorme era cuadrática
        # el mensaje es el argumento: lo que va antes termina en la llamada (o en `raise Algo(`, etc.)
        if not E._MENSAJE.search(antes[-60:]) and not re.search(r"\b(?:raise|throw)\s+(?:new\s+)?[\w.:]+\s*[(,]?$", antes):
            continue
        ini, fin = m.start() + 1, m.end() - 1
        texto = linea[ini:fin]
        # tapa lo que no está dentro de `{...}` ni `${...}`
        tapado, prof = [], 0
        for k, c in enumerate(texto):
            if c == "{" and not texto.startswith("{{", k):
                prof += 1
            if prof > 0:
                tapado.append(c)
            else:
                tapado.append(" ")
            if c == "}" and prof > 0:
                prof -= 1
        linea = linea[:ini] + "".join(tapado) + linea[fin:]
    return linea


def _prosa_ref(linea: str, rel: str) -> str:
    """Tapa el texto descriptivo que solo nombra algoritmos (O-003): cadenas literales que son prosa y los
    valores de claves descriptivas (`description:`, `summary:`...) en YAML/JSON/TOML."""
    if " " not in linea or "-----BEGIN" in linea:
        return linea
    if rel.lower().endswith(E._EXT_DESCRIPTIVAS):
        m = E._CLAVE_DESCRIPTIVA.match(linea)
        if m:
            valor = m.group(2)
            if valor[:1] in "\"'" and valor[-1:] == valor[:1] and len(valor) >= 2:
                valor = valor[1:-1]
            if E.es_prosa(valor) and valor not in (">", "|"):
                ini = linea.index(valor, len(m.group(1)) - 1 if len(m.group(1)) else 0)
                return E._tapar_rango(linea, ini, ini + len(valor))
    for m in list(E._CADENA.finditer(linea)):
        if m.group(0)[0] == "`":
            continue    # plantillas de JS: pueden llevar código
        ini, fin = m.start() + 1, m.end() - 1
        if E.es_prosa(linea[ini:fin]):
            linea = E._tapar_rango(linea, ini, fin)
    return linea


# ---- datos sintéticos ----
ESTILOS = ["hash", "tf", "php", "c"]
CASOS = [
    "plain = 1",
    "x = 1  # comentario",
    "# todo comentario",
    "url = 'http://a.b/c'  # fin",
    'y = "a # b" # c',
    'y = "a \\" # b" # c',
    "z = 'it\\'s # no' # si",
    "z = it's # comentario",
    "a = b // c",
    "a = b //c /* d",
    "http://x.y//z",
    ":///x // y",
    "a /* b */ c // d",
    "a /* b",
    "sigue dentro */ resto // fin",
    "/* uno */ /* dos */ x",
    "x = 1 /* a */ # b",
    "#[Attribute] class X {}",
    "x #[no] y",
    "a#b # c",
    "<<EOF",
    "texto con # y // y /* dentro",
    "=begin",
    "=end",
    "dentro de ruby # no importa",
    "cmd \"a\" 'b' # \"c\"",
    "`tick # no` # si",
    "\ttab\t# c",
    "",
    "   ",
]


def _mezcla(rng, n):
    return "\n".join(rng.choice(CASOS) for _ in range(n))


@pytest.mark.parametrize("estilo", ESTILOS + ["json"])
def test_limpiar_comentarios_igual_a_la_de_r41(estilo):
    rng = random.Random(42)
    for _ in range(300):
        texto = _mezcla(rng, rng.randint(1, 12))
        assert iac._limpiar_comentarios.__wrapped__(texto, estilo) == _limpiar_ref(texto, estilo), (estilo, texto)
    for c in CASOS:
        assert iac._limpiar_comentarios.__wrapped__(c, estilo) == _limpiar_ref(c, estilo), (estilo, c)


@pytest.mark.parametrize("estilo", ESTILOS)
def test_limpiar_comentarios_caracteres_al_azar(estilo):
    rng = random.Random(7)
    alfabeto = list("ab #/*:'\"\\[]=\n\t") + ["//", "/*", "*/", "#["]
    for _ in range(1500):
        texto = "".join(rng.choice(alfabeto) for _ in range(rng.randint(1, 40)))
        assert iac._limpiar_comentarios.__wrapped__(texto, estilo) == _limpiar_ref(texto, estilo), (estilo, texto)


LINEAS = [
    'raise ValueError("falla RSA aqui")',
    'raise ValueError(f"falla {rsa.generate()} aqui")',
    'fmt.Errorf("no se pudo usar MD5: %v", err)',
    'log.Printf("usando SHA1 para firmar")',
    'x = "esto es un texto descriptivo que habla de RSA y de SHA-1 con palabras comunes"',
    "x = 'otro texto descriptivo sobre DES y 3DES para personas lectoras'",
    "x = `plantilla ${rsa} con texto descriptivo largo sobre algo`",
    'print("a // b"); y = "# no"',
    'msg = "comillas \\" escapadas RSA \\" fin" # c',
    "-----BEGIN RSA PRIVATE KEY-----",
    'description: "Este servicio usa RSA para firmar los mensajes de la tienda"',
    "description: Texto sobre SHA-1 que describe el servicio completo aqui",
    "plain RSA.generate(2048)",
    "cat <<EOF",
    "  texto del heredoc con RSA y MD5 dentro de una frase normal larga",
    "EOF",
    "",
    "a b",
    'throw new Error("RSA 1024 no es seguro") // nota',
    '"{{ literal }}" and "{x} RSA {y}"',
    "panic(\"MD5\"); println!(\"SHA1 {}\", x)",
]


@pytest.mark.parametrize("rel", ["a.py", "a.yaml", "a.json", "a.toml", "a.go", "Dockerfile"])
def test_tapar_mensajes_y_prosa_igual_a_los_de_r41(rel):
    for l in LINEAS:
        assert E._tapar_mensajes(l) == _mensajes_ref(l), l
        assert E._tapar_prosa(l, rel) == _prosa_ref(l, rel), (rel, l)
    rng = random.Random(3)
    trozos = ['"', "'", "`", " RSA ", " md5 ", "raise ", "log.Printf(", "{", "}", "${", "//", "#", "\\", "texto de ejemplo para personas ", "("]
    for _ in range(2000):
        l = "".join(rng.choice(trozos) for _ in range(rng.randint(1, 12)))
        assert E._tapar_mensajes(l) == _mensajes_ref(l), l
        assert E._tapar_prosa(l, rel) == _prosa_ref(l, rel), (rel, l)
