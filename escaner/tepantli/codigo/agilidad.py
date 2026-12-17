"""Reglas de agilidad criptográfica (R36 / O-065, punto #22): el algoritmo está fijo en el código.
Cryptographic-agility rules: the algorithm is hard-wired in the code.

Dos reglas, de pocas falsas alarmas a propósito (solo APIs genéricas donde el algoritmo es un texto, nunca un nombre de
función como `rsa.generate_private_key`, y solo algoritmos de llave pública, que son los que habrá que cambiar):

- PQC-AGIL-001 (amarillo): un nombre de algoritmo de llave pública escrito LITERAL y pasado directo a la API
  (`KeyPairGenerator.getInstance("RSA")`, `crypto.generateKeyPairSync('ec', ...)`, `jwt.encode(..., algorithm="RS256")`),
  sin variable ni configuración. Es un consejo para pasarlo a configuración; el algoritmo en sí ya lo marcan las reglas
  PQC-RSA/ECC/DH/DSA.
- PQC-AGIL-002 (amarillo, `evidencia.estado = "desconocido"`, R35.5): el algoritmo llega por una variable o un valor de
  configuración que no se puede leer sin ejecutar el programa. Nunca cuenta como verde: «revísalo a mano».

No lee ni guarda el código: el fragmento solo sale con --incluir-fragmento. Todo local. Escrito desde cero para Tepantli.
Lista de APIs escrita de memoria sobre las APIs públicas de JCA, Node.js y PyJWT: por confirmar (project docs).
"""
from __future__ import annotations

import re

from ..modelo import Hallazgo
from .iac import limpiar_comentarios

IGNORAR = re.compile(r"pqc-scan:\s*(?:ignorar|ignore)\b", re.IGNORECASE)

_EXT_JAVA = (".java", ".kt", ".kts", ".scala", ".groovy")
_EXT_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_EXT_PY = (".py", ".pyw")

# Algoritmos de llave pública (solo los que habrá que cambiar por ML-KEM / ML-DSA / SLH-DSA), ya normalizados.
_PUBLICOS = re.compile(
    r"^(?:rsa(?:/.*)?|ec|ecdsa|ecdh|dsa|dh|diffiehellman|x25519|x448|ed25519|ed448|eddsa|xdh|"
    r"sha\d*with(?:rsa|ecdsa|dsa)|(?:rs|ps|es)(?:256|384|512)|rsa-sha\d+)$", re.IGNORECASE)

# Java/Kotlin: Clase.getInstance(ARG) de las clases que ELIGEN algoritmo de llave pública o firma.
_JAVA = re.compile(r"\b(?:KeyPairGenerator|KeyFactory|Signature|KeyAgreement)\s*\.\s*getInstance\s*\(\s*([^,)]+)")
# Node: crypto.generateKeyPair(Sync)('rsa'| x), createSign / createVerify / createDiffieHellman no (es DH por tamaño).
_NODE = re.compile(r"\b(?:generateKeyPair(?:Sync)?|createSign|createVerify)\s*\(\s*([^,)]+)")
# PyJWT: jwt.encode(..., algorithm=X) y jwt.decode(..., algorithms=[X])
_PYJWT = re.compile(r"\bjwt\s*\.\s*(?:encode|decode)\s*\(.*?\balgorithms?\s*=\s*\[?\s*([^,\])]+)")

_LITERAL = re.compile(r"""^(['"])(.*)\1$""")
# Una expresión que no es literal ni número: variable, atributo, llamada, concatenación...
_EXPRESION = re.compile(r"^[A-Za-z_][\w.\[\]()'\"$ ]*$")

T = {
    "FIJO": (
        "El algoritmo de llave pública (`{alg}`) está escrito fijo en el código y se pasa directo a la API, sin variable ni "
        "configuración. Cambiarlo por uno postcuántico obligará a editar y volver a publicar el programa.",
        "Sácalo a una configuración o a una constante única (por ejemplo `PQC_SIGN_ALG` en una variable de entorno o un "
        "archivo de ajustes) para poder cambiarlo sin tocar el código. Esto es solo un consejo de agilidad: el algoritmo en "
        "sí ya lo marcan las reglas de RSA, curvas elípticas, DH o DSA.",
        "The public-key algorithm (`{alg}`) is written as a literal in the code and passed straight to the API, with no "
        "variable or configuration. Moving to a post-quantum one will mean editing and re-releasing the program.",
        "Move it to a setting or a single constant (for example `PQC_SIGN_ALG` in an environment variable or a settings file) "
        "so it can change without touching the code. This is only an agility tip: the algorithm itself is already flagged by "
        "the RSA, elliptic-curve, DH or DSA rules."),
    "VARIABLE": (
        "El algoritmo llega por una variable o configuración (`{alg}`) y no se puede saber cuál es sin ejecutar el programa. "
        "No se da por bueno ni por malo: queda como «desconocido».",
        "Revisa a mano de dónde sale el valor y qué algoritmos se permiten. Si es configurable, es buena señal de agilidad: "
        "confirma que ninguna configuración use RSA, curvas elípticas, DH o DSA sin respaldo postcuántico.",
        "The algorithm comes from a variable or a setting (`{alg}`) and cannot be known without running the program. It is "
        "treated as neither good nor bad: it stays as \"unknown\".",
        "Check by hand where the value comes from and which algorithms are allowed. If it is configurable that is a good "
        "agility sign: confirm that no setting uses RSA, elliptic curves, DH or DSA without a post-quantum fallback."),
}

# (id, nivel, clave, qué detecta ES, EN) para el catálogo REGLAS.md
CATALOGO = (
    ("PQC-AGIL-001", "amarillo", "FIJO",
     "Agilidad: nombre de algoritmo de llave pública escrito literal y pasado directo a la API (Java getInstance, Node generateKeyPair/createSign, PyJWT algorithm=), sin variable ni configuración",
     "Agility: public-key algorithm name written as a literal and passed straight to the API (Java getInstance, Node generateKeyPair/createSign, PyJWT algorithm=), with no variable or configuration"),
    ("PQC-AGIL-002", "amarillo", "VARIABLE",
     "Agilidad: el algoritmo llega por una variable o configuración y no se puede saber cuál es (estado «desconocido»; nunca verde)",
     "Agility: the algorithm comes from a variable or setting and cannot be known (state \"unknown\"; never green)"),
)


def _estilo(rel: str) -> str | None:
    n = rel.lower()
    if n.endswith(_EXT_PY):
        return "hash"
    if n.endswith(_EXT_JAVA + _EXT_JS):
        return "tf"
    return None


def _hallazgo(regla: str, clave: str, alg: str, rel: str, num: int, linea: str, extra: dict) -> Hallazgo:
    ee, ea, ne, na = T[clave]
    ev = {"familia": "AGIL", **extra}
    return Hallazgo(
        regla=regla, nivel="amarillo", categoria="codigo", algoritmo=alg, archivo=rel, linea=num,
        fragmento=linea.strip()[:200], evidencia=ev,
        explicacion_es=ee.format(alg=alg), arreglo_es=ea, explicacion_en=ne.format(alg=alg), arreglo_en=na)


def _clasificar(arg: str) -> tuple[str, str] | None:
    """('literal', nombre) si el argumento es un texto literal de llave pública; ('variable', texto) si es una expresión;
    None si es un literal de otra cosa (AES, SHA-256...: no es asunto de agilidad postcuántica) o algo que no se entiende."""
    arg = arg.strip()
    m = _LITERAL.match(arg)
    if m:
        return ("literal", m.group(2)) if _PUBLICOS.match(m.group(2).strip()) else None
    if re.search(r"\bKEY_ALGORITHM_\w+$", arg):     # constante conocida de Android/Java (KeyProperties.KEY_ALGORITHM_EC): no es «desconocido»
        return None
    if _EXPRESION.match(arg) and not arg.isdigit() and arg not in ("null", "None", "nil", "true", "false"):
        return ("variable", arg[:40])
    return None


def revisar(texto: str, rel: str) -> list[Hallazgo]:
    estilo = _estilo(rel)
    if estilo is None:
        return []
    n = rel.lower()
    patrones = []
    if n.endswith(_EXT_JAVA):
        patrones.append(_JAVA)
    if n.endswith(_EXT_JS):
        patrones.append(_NODE)
    if n.endswith(_EXT_PY):
        patrones.append(_PYJWT)
    if not patrones or not re.search(r"getInstance|generateKeyPair|createSign|createVerify|jwt", texto):
        return []
    crudas = texto.splitlines()
    out: list[Hallazgo] = []
    for i, linea in enumerate(limpiar_comentarios(texto, estilo)):
        if not linea.strip() or IGNORAR.search(crudas[i]) or "AndroidKeyStore" in linea:
            continue      # Android Keystore: ya lo cubren PQC-AND/KT (no se duplica el aviso)
        for pat in patrones:
            m = pat.search(linea)
            if not m:
                continue
            c = _clasificar(m.group(1))
            if c is None:
                continue
            tipo, valor = c
            if tipo == "literal":
                out.append(_hallazgo("PQC-AGIL-001", "FIJO", valor, rel, i + 1, crudas[i], {"agilidad": "fijo"}))
            else:
                out.append(_hallazgo("PQC-AGIL-002", "VARIABLE", valor, rel, i + 1, crudas[i],
                                     {"estado": "desconocido", "agilidad": "variable"}))
            break
    return out
