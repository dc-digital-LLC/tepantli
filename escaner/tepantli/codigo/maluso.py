"""Mal uso de cifrado en el código (R40.1): el algoritmo está bien, pero se usa mal.
Cryptographic misuse in code: the algorithm is fine, but it is used wrongly.

Cuatro reglas, de pocas falsas alarmas a propósito (solo Python, Java/Kotlin, JavaScript/TypeScript y Go):

- PQC-MALUSO-001 (rojo): IV o nonce FIJO (literal, en ceros) al cifrar con GCM, ChaCha20-Poly1305, CCM, OCB o CTR.
  Con el mismo nonce y la misma llave dos veces, se pueden recuperar datos y falsificar mensajes (NIST SP 800-38D pide
  que el IV de GCM no se repita nunca con la misma llave; por confirmar, la página de NIST no abrió).
- PQC-MALUSO-002 (amarillo): IV fijo en CBC (o en un modo que no se ve en el archivo). Mensajes que empiezan igual dan
  el mismo cifrado: se nota qué se repite.
- PQC-MALUSO-003 (amarillo): sal fija en PBKDF2 o scrypt (también argon2 de Go y `PBEKeySpec`/`PBEParameterSpec` de
  Java). Con la misma sal para todos, una sola tabla de contraseñas sirve contra todos (NIST SP 800-132; por confirmar).
  HKDF NO se marca: RFC 5869 §3.1 acepta una sal fija o ninguna.
- PQC-MALUSO-004 (rojo): llave simétrica escrita en el código (AES o ChaCha20) como literal de bytes o de texto.

Qué cuenta como «fijo» (solo esto; todo lo demás no avisa):
  - escrito directo en la llamada: `b"..."`, `bytes(12)`, `"...".encode()` (Python); `new byte[16]`, `new byte[]{...}`,
    `"...".getBytes()`, `ByteArray(12)` (Java/Kotlin); `Buffer.alloc(16)`, `Buffer.from("...")`, `'...'` (Node);
    `make([]byte, 12)`, `[]byte("...")`, `[]byte{...}` (Go);
  - o un nombre asignado UNA sola vez en el archivo a uno de esos valores y que no aparece en ninguna otra línea fuera de
    esa asignación y de las llamadas de cifrado. Si el nombre se usa en otra parte (`rand.Read(nonce)`,
    `random.nextBytes(iv)`, `crypto.randomFillSync(iv)`, `nonce[4:] = ...`), puede que se rellene: no se avisa.
  Lo que viene de `os.urandom`, `secrets`, `SecureRandom`, `crypto.randomBytes` o `rand.Read` nunca es «fijo».

Privacidad: el fragmento del hallazgo sale con TODOS los literales tapados (`<oculto>`), nunca con el valor de la llave,
la sal o el IV; y, como en todo el escáner, solo sale si se pide `--incluir-fragmento`. Los archivos de prueba se marcan
con el contexto «prueba» que ya pone el escáner (no se repite aquí). Todo local. Escrito desde cero para Tepantli;
nombres de API escritos sobre la documentación pública de pyca/cryptography, PyCryptodome, JCA, Node y Go: por confirmar
(project docs).
"""
from __future__ import annotations

import re

from ..modelo import Hallazgo
from .iac import limpiar_comentarios
from .reglas import IGNORAR

FAMILIA = "MALUSO"

_EXT = {
    "py": (".py", ".pyw"),
    "java": (".java", ".kt", ".kts", ".scala", ".groovy"),
    "js": (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"),
    "go": (".go",),
}

# --------------------------------------------------------------------------- textos (ES, arreglo ES, EN, arreglo EN)
T = {
    "NONCE_AEAD": (
        "El nonce o IV de un cifrado {modo} está fijo en el código (escrito literal o en ceros). Si se cifra dos veces "
        "con la misma llave y el mismo nonce, quien vea los dos mensajes puede sacar datos de ellos y, en GCM, falsificar "
        "mensajes nuevos. La guía de NIST para GCM pide que el IV no se repita nunca con la misma llave (por confirmar).",
        "Genera un nonce nuevo y aleatorio en cada cifrado (`os.urandom(12)`, `SecureRandom.nextBytes`, "
        "`crypto.randomBytes(12)`, `rand.Read`) y guárdalo junto al mensaje cifrado (no es secreto). Si cifras muchísimos "
        "mensajes con la misma llave, usa un contador que nunca se repita o cambia la llave a tiempo.",
        "The nonce or IV of a {modo} cipher is fixed in the code (written as a literal or all zeros). If two messages are "
        "encrypted with the same key and nonce, anyone who sees both can recover data from them and, with GCM, forge new "
        "messages. NIST's GCM guidance requires the IV never to repeat under the same key (to be confirmed).",
        "Generate a fresh random nonce for every encryption (`os.urandom(12)`, `SecureRandom.nextBytes`, "
        "`crypto.randomBytes(12)`, `rand.Read`) and store it next to the ciphertext (it is not secret). If you encrypt a "
        "huge number of messages under one key, use a counter that never repeats or rotate the key in time."),
    "IV_CBC": (
        "El IV de un cifrado {modo} está fijo en el código (escrito literal o en ceros). Con el mismo IV, dos mensajes que "
        "empiezan igual dan el mismo cifrado: quien los vea sabe qué se repite. En CBC el IV debe ser impredecible.",
        "Genera un IV aleatorio nuevo en cada cifrado (16 bytes de `os.urandom`, `SecureRandom`, `crypto.randomBytes` o "
        "`rand.Read`) y guárdalo junto al mensaje cifrado. Mejor aún: pasa a AES-GCM o ChaCha20-Poly1305 con un nonce "
        "nuevo cada vez, que además detectan si alguien cambió el mensaje.",
        "The IV of a {modo} cipher is fixed in the code (written as a literal or all zeros). With the same IV, two "
        "messages that start the same give the same ciphertext: anyone who sees them learns what repeats. In CBC the IV "
        "must be unpredictable.",
        "Generate a fresh random IV for every encryption (16 bytes from `os.urandom`, `SecureRandom`, "
        "`crypto.randomBytes` or `rand.Read`) and store it next to the ciphertext. Better still: move to AES-GCM or "
        "ChaCha20-Poly1305 with a fresh nonce each time, which also detect if someone changed the message."),
    "SAL": (
        "La sal de {kdf} está fija en el código. Con la misma sal para todas las contraseñas, un atacante arma una sola "
        "tabla y la usa contra todas a la vez. La guía de NIST para derivar llaves de contraseñas pide una sal aleatoria "
        "de al menos 128 bits por cada contraseña (por confirmar).",
        "Genera una sal aleatoria nueva (16 bytes o más) para cada contraseña o llave derivada y guárdala junto al "
        "resultado (no es secreta). Usa `os.urandom(16)`, `SecureRandom`, `crypto.randomBytes(16)` o `rand.Read`.",
        "The {kdf} salt is fixed in the code. With the same salt for every password, an attacker builds one table and "
        "uses it against all of them at once. NIST's guidance on password-based key derivation asks for a random salt of "
        "at least 128 bits per password (to be confirmed).",
        "Generate a fresh random salt (16 bytes or more) for every password or derived key and store it next to the "
        "result (it is not secret). Use `os.urandom(16)`, `SecureRandom`, `crypto.randomBytes(16)` or `rand.Read`."),
    "LLAVE": (
        "La llave de cifrado ({alg}) está escrita en el código. Quien vea el código, una copia del programa o el "
        "repositorio puede descifrar todo lo que se cifró con ella. (El valor no se muestra en este reporte.)",
        "Saca la llave del código: guárdala en un servicio de llaves (KMS, Key Vault, Vault) o en una variable de entorno "
        "o archivo protegido, genera una llave nueva con un generador aleatorio seguro y vuelve a cifrar los datos. "
        "Considera la llave vieja como expuesta.",
        "The encryption key ({alg}) is written in the code. Anyone who sees the code, a copy of the program or the "
        "repository can decrypt everything encrypted with it. (The value is not shown in this report.)",
        "Move the key out of the code: keep it in a key service (KMS, Key Vault, Vault) or in an environment variable or "
        "protected file, generate a new key with a secure random generator and re-encrypt the data. Treat the old key "
        "as exposed."),
}

# (id, nivel, clave, qué detecta ES, EN) para el catálogo REGLAS.md
CATALOGO = (
    ("PQC-MALUSO-001", "rojo", "NONCE_AEAD",
     "Mal uso: nonce o IV fijo (literal o en ceros) al cifrar con GCM, ChaCha20-Poly1305, CCM, OCB o CTR (Python, Java/Kotlin, Node, Go)",
     "Misuse: fixed nonce or IV (literal or all zeros) when encrypting with GCM, ChaCha20-Poly1305, CCM, OCB or CTR (Python, Java/Kotlin, Node, Go)"),
    ("PQC-MALUSO-002", "amarillo", "IV_CBC",
     "Mal uso: IV fijo (literal o en ceros) en CBC o en un modo que no se ve en el archivo (Python, Java/Kotlin, Node, Go)",
     "Misuse: fixed IV (literal or all zeros) in CBC or in a mode not visible in the file (Python, Java/Kotlin, Node, Go)"),
    ("PQC-MALUSO-003", "amarillo", "SAL",
     "Mal uso: sal fija en PBKDF2, scrypt o argon2 (PBEKeySpec en Java); HKDF no se marca (su norma acepta una sal fija)",
     "Misuse: fixed salt in PBKDF2, scrypt or argon2 (PBEKeySpec in Java); HKDF is not flagged (its standard allows a fixed salt)"),
    ("PQC-MALUSO-004", "rojo", "LLAVE",
     "Mal uso: llave de AES o ChaCha20 escrita en el código como literal (el valor nunca se muestra)",
     "Misuse: AES or ChaCha20 key written in the code as a literal (the value is never shown)"),
)
_NIVEL = {i: n for i, n, *_ in CATALOGO}

# --------------------------------------------------------------------------- qué es un valor fijo
_FIJO = {
    "py": re.compile(
        r"^(?:r?b(['\"])[^'\"]*\1(?:\s*\*\s*\d+)?"                       # b"\x00" * 12, b"0123456789abcdef"
        r"|(?:bytes|bytearray)\(\s*\d+\s*\)"                              # bytes(12)
        r"|(?:bytes|bytearray)\(\s*\[[\dxXa-fA-F\s,]*\]\s*(?:\*\s*\d+)?\s*\)"   # bytes([0] * 12)
        r"|bytes\.fromhex\(\s*(['\"])[0-9a-fA-F ]*\2\s*\)"
        r"|(['\"])[^'\"{}]*\3\.encode\(\s*(?:(['\"])[\w-]+\4)?\s*\))$"),    # "texto".encode()
    "java": re.compile(
        r"^(?:new\s+byte\s*\[\s*[\w.]+\s*\]"                              # new byte[16] (ceros)
        r"|new\s+byte\s*\[\s*\]\s*\{[^}]*\}"                              # new byte[]{1, 2, 3}
        r"|\"[^\"]*\"\s*\.\s*(?:getBytes|toByteArray)\(.*\)"              # "texto".getBytes(...)
        r"|ByteArray\(\s*[\w.]+\s*\)"                                     # Kotlin ByteArray(12) (ceros)
        r"|byteArrayOf\([\dxXa-fA-F\s,]*\))$"),
    "js": re.compile(
        r"^(?:Buffer\.alloc\(\s*[\w.]+\s*(?:,\s*(?:\d+|(['\"])[^'\"]*\1))?\s*\)"       # Buffer.alloc(16)
        r"|Buffer\.from\(\s*(['\"`])[^'\"`$]*\2\s*(?:,\s*['\"]\w+['\"])?\s*\)"         # Buffer.from("...")
        r"|Buffer\.from\(\s*\[[\dxXa-fA-F\s,]*\]\s*\)"
        r"|new\s+Uint8Array\(\s*\d+\s*\)"
        r"|(['\"])[^'\"]*\3)$"),                                                       # '...' (texto directo)
    "go": re.compile(
        r"^(?:make\(\s*\[\]byte\s*,[^()]*(?:\([^()]*\)[^()]*)*\)"                               # make([]byte, 12) (ceros)
        r"|\[\]byte\(\s*\"[^\"]*\"\s*\)"                                  # []byte("...")
        r"|\[\]byte\{[^}]*\})$"),
}
# Asignación de un nombre: `x = ...`, `x := ...`, `byte[] x = ...`, `const x = ...`, `val x = ...`, `X: bytes = ...`
_ASIGNA = re.compile(r"^\s*(?:(?:final|static|private|public|protected|const|let|var|val)\s+)*"
                     r"(?:[\w.<>\[\]]+\s+)?(\w+)\s*(?::\s*[\w\[\]]+\s*)?(?::=|=)\s*(.+?)\s*;?\s*$")

# --------------------------------------------------------------------------- llamadas que se revisan
# (lenguaje, regex de la llamada hasta el paréntesis que abre, qué revisa, índice o nombre del argumento, modo/kdf)
# «modo» None = se decide con el resto de la llamada o del archivo.
_PY_AEAD = r"(?:AESGCM|ChaCha20Poly1305|AESCCM|AESOCB3)"
_LLAMADAS = [
    # Python: pyca/cryptography
    ("py", re.compile(r"\bmodes\.(GCM|CBC|CTR)\s*\("), "iv", 0, None),
    ("py", re.compile(r"\b" + _PY_AEAD + r"\s*\([^()]*\)\s*\.\s*encrypt\s*\("), "iv", 0, "AEAD"),
    ("py", re.compile(r"\b(" + _PY_AEAD + r")\s*\("), "llave", 0, None),
    ("py", re.compile(r"\balgorithms\.(AES|ChaCha20)\s*\("), "llave", 0, None),
    ("py", re.compile(r"\bPBKDF2HMAC\s*\("), "sal", "salt", "PBKDF2"),
    ("py", re.compile(r"\bScrypt\s*\("), "sal", "salt", "scrypt"),
    ("py", re.compile(r"\bhashlib\.pbkdf2_hmac\s*\("), "sal", 2, "PBKDF2"),
    ("py", re.compile(r"\bhashlib\.scrypt\s*\("), "sal", "salt", "scrypt"),
    # Python: PyCryptodome
    ("py", re.compile(r"\bAES\.new\s*\("), "pycrypto", None, None),
    ("py", re.compile(r"\bChaCha20_Poly1305\.new\s*\("), "iv", "nonce", "ChaCha20-Poly1305"),
    ("py", re.compile(r"(?<![.\w])PBKDF2\s*\("), "sal", 1, "PBKDF2"),
    ("py", re.compile(r"(?<![.\w])scrypt\s*\("), "sal", 1, "scrypt"),
    # Java / Kotlin (JCA)
    ("java", re.compile(r"(?:\bnew\s+)?\bIvParameterSpec\s*\("), "iv", 0, None),
    ("java", re.compile(r"(?:\bnew\s+)?\bGCMParameterSpec\s*\("), "iv", 1, "GCM"),
    ("java", re.compile(r"(?:\bnew\s+)?\bSecretKeySpec\s*\("), "llave_java", 0, None),
    ("java", re.compile(r"(?:\bnew\s+)?\bPBEKeySpec\s*\("), "sal", 1, "PBKDF2"),
    ("java", re.compile(r"(?:\bnew\s+)?\bPBEParameterSpec\s*\("), "sal", 0, "PBE"),
    # Node (node:crypto)
    ("js", re.compile(r"\bcreate(?:Cipher|Decipher)iv\s*\("), "node", None, None),
    ("js", re.compile(r"\bpbkdf2(?:Sync)?\s*\("), "sal", 1, "PBKDF2"),
    ("js", re.compile(r"\bscrypt(?:Sync)?\s*\("), "sal", 1, "scrypt"),
    # Go
    ("go", re.compile(r"(?<!secretbox)(?<!box)\.Seal\s*\("), "iv", 1, "AEAD"),
    ("go", re.compile(r"\bcipher\.NewCBC(?:En|De)crypter\s*\("), "iv", 1, "CBC"),
    ("go", re.compile(r"\bcipher\.NewCTR\s*\("), "iv", 1, "CTR"),
    ("go", re.compile(r"\baes\.NewCipher\s*\("), "llave", 0, "AES"),
    ("go", re.compile(r"\bchacha20poly1305\.NewX?\s*\("), "llave", 0, "ChaCha20-Poly1305"),
    ("go", re.compile(r"\bpbkdf2\.Key\s*\("), "sal_go", None, "PBKDF2"),
    ("go", re.compile(r"\bscrypt\.Key\s*\("), "sal", 1, "scrypt"),
    ("go", re.compile(r"\bargon2\.(?:ID)?Key\s*\("), "sal", 1, "argon2"),
]
# modo -> regla (CBC y lo desconocido amarillo; lo demás rojo)
_ROJOS = ("GCM", "CTR", "CCM", "OCB", "CHACHA20-POLY1305", "AEAD")


def _lenguaje(rel: str) -> str | None:
    n = rel.lower()
    for leng, exts in _EXT.items():
        if n.endswith(exts):
            return leng
    return None


def _argumentos(linea: str, ini: int) -> list[str]:
    """Argumentos de nivel superior desde `ini` (justo después del paréntesis que abre) hasta el que cierra.
    Respeta comillas y paréntesis/corchetes/llaves anidados. Si la llamada sigue en otra línea, devuelve lo que hay."""
    args, prof, actual, comilla, i = [], 0, [], None, ini
    while i < len(linea):
        c = linea[i]
        if comilla:
            actual.append(c)
            if c == "\\" and i + 1 < len(linea):
                actual.append(linea[i + 1])
                i += 2
                continue
            if c == comilla:
                comilla = None
        elif c in "'\"`":
            comilla = c
            actual.append(c)
        elif c in "([{":
            prof += 1
            actual.append(c)
        elif c in ")]}":
            if prof == 0:
                args.append("".join(actual).strip())
                return args
            prof -= 1
            actual.append(c)
        elif c == "," and prof == 0:
            args.append("".join(actual).strip())
            actual = []
        else:
            actual.append(c)
        i += 1
    if "".join(actual).strip():
        args.append("".join(actual).strip())
    return args


def _arg(args: list[str], cual):
    """Argumento por posición (int) o por nombre (`salt=`, `nonce=`): primero por nombre, después por posición."""
    if isinstance(cual, str):
        for a in args:
            m = re.match(r"^" + cual + r"\s*[=:]\s*(.+)$", a)
            if m:
                return m.group(1).strip()
        return None
    if cual is None or cual >= len(args):
        return None
    a = args[cual]
    return None if re.match(r"^\w+\s*=(?!=)", a) else a   # un argumento con nombre no cuenta por posición


class _Archivo:
    def __init__(self, texto: str, rel: str, leng: str):
        self.leng = leng
        self.texto = texto
        estilo = "hash" if leng == "py" else "tf"
        self.lineas = limpiar_comentarios(texto, estilo)
        self.crudas = texto.splitlines()
        self._indice = None
        self.fijos: dict[str, int] = {}      # nombre -> línea (índice) de su única asignación a un valor fijo
        asignados: dict[str, int] = {}
        for i, l in enumerate(self.lineas):
            m = _ASIGNA.match(l)
            if not m:
                continue
            nombre, valor = m.group(1), m.group(2)
            asignados[nombre] = asignados.get(nombre, 0) + 1
            if self._literal(valor):
                self.fijos[nombre] = i
        self.fijos = {n: i for n, i in self.fijos.items() if asignados[n] == 1}

    def _literal(self, valor: str) -> bool:
        return bool(_FIJO[self.leng].match(valor.strip()))

    def fijo(self, valor: str | None, i: int) -> bool:
        """True si el valor es un literal fijo, o un nombre con una sola asignación fija (ver `revisar`)."""
        if not valor:
            return False
        valor = valor.strip()
        if self._literal(valor):
            return True
        return bool(re.fullmatch(r"\w+", valor)) and valor in self.fijos

    def nombre(self, valor: str) -> str | None:
        v = valor.strip()
        return v if re.fullmatch(r"\w+", v) and v in self.fijos else None

    def solo_en(self, nombre: str, permitidas: set[int]) -> bool:
        """El nombre no aparece en ninguna línea fuera de su asignación y de las llamadas revisadas."""
        if self._indice is None:   # nombre -> líneas donde aparece como palabra suelta (una sola pasada: sin costo cuadrático)
            self._indice = {}
            for i, l in enumerate(self.lineas):
                for t in set(re.findall(r"(?<![\w.])\w+", l)):
                    self._indice.setdefault(t, set()).add(i)
        return not (self._indice.get(nombre, set()) - permitidas - {self.fijos[nombre]})


def _modo_java(texto: str) -> str:
    """Modo del archivo para `IvParameterSpec` (el modo no va en la misma llamada)."""
    hay = {m.upper() for m in re.findall(r"['\"][A-Za-z0-9-]+/(CBC|GCM|CTR|CCM)/", texto)}
    if re.search(r"['\"]ChaCha20-Poly1305['\"]", texto, re.IGNORECASE):
        hay.add("CHACHA20-POLY1305")
    if len(hay) == 1:
        return hay.pop()
    return "CBC" if "CBC" in hay else "?"    # varios modos o ninguno: amarillo


def _modo_node(alg: str | None) -> str | None:
    """Modo por el nombre del cifrado de Node; None si es ECB (no lleva IV)."""
    if not alg:
        return "?"
    m = re.match(r"^['\"`]([\w-]+)['\"`]$", alg.strip())
    if not m:
        return "?"
    a = m.group(1).lower()
    if "ecb" in a:
        return None
    for modo in ("gcm", "ccm", "ocb", "ctr", "cbc"):
        if a.endswith(modo) or f"-{modo}" in a:
            return modo.upper()
    if a.startswith("chacha20-poly1305"):
        return "CHACHA20-POLY1305"
    if a.startswith("aes") or a.startswith("chacha20"):
        return "?"
    return None   # otros cifrados: ya los ve PQC-SIM (o no son de este tema)


def _nombre_modo(modo: str) -> str:
    return {"AEAD": "AEAD (GCM o ChaCha20-Poly1305)", "CHACHA20-POLY1305": "ChaCha20-Poly1305",
            "?": "por bloques"}.get(modo, modo)


def _nombre_modo_en(modo: str) -> str:
    return {"AEAD": "AEAD (GCM or ChaCha20-Poly1305)", "CHACHA20-POLY1305": "ChaCha20-Poly1305",
            "?": "block"}.get(modo, modo)


_TAPAR = re.compile(r"""r?b?(['"`])(?:\\.|(?!\1).)*\1|\{[^{}]*\}|\[\s*[\dxXa-fA-F]+(?:\s*,\s*[\dxXa-fA-F]+)+\s*\]""")


def tapar(linea: str) -> str:
    """Fragmento sin valores: todo texto entre comillas y todo arreglo literal sale como `<oculto>` (privacidad)."""
    t = _TAPAR.sub("<oculto>", linea.strip())
    m = re.search(r"""['"`]""", t)   # comilla que no cerró (cadena de varias líneas, `\"\"\"`): lo que sigue se tapa también
    if m:
        t = t[:m.start()] + "<oculto>"
    return t[:200]


def _hallazgo(regla: str, clave: str, alg: str, rel: str, num: int, cruda: str, fmt_es: dict, fmt_en: dict) -> Hallazgo:
    ee, ea, ne, na = T[clave]
    return Hallazgo(
        regla=regla, nivel=_NIVEL[regla], categoria="codigo", algoritmo=alg, archivo=rel, linea=num,
        fragmento=tapar(cruda), evidencia={"familia": FAMILIA, "primitiva": "ae" if regla == "PQC-MALUSO-001" else
                                           ("kdf" if regla == "PQC-MALUSO-003" else "block-cipher"),
                                           "mal_uso": clave.lower()},
        explicacion_es=ee.format(**fmt_es), arreglo_es=ea, explicacion_en=ne.format(**fmt_en), arreglo_en=na)


def _iv(modo: str, cruda, rel, num) -> Hallazgo:
    modo = modo.upper()
    regla, clave = ("PQC-MALUSO-001", "NONCE_AEAD") if modo in _ROJOS else ("PQC-MALUSO-002", "IV_CBC")
    alg = {"CHACHA20-POLY1305": "ChaCha20-Poly1305", "AEAD": "AEAD", "?": "IV fijo"}.get(modo, modo)
    alg = alg if alg == "IV fijo" else f"{alg} con nonce fijo" if regla.endswith("1") else f"{alg} con IV fijo"
    return _hallazgo(regla, clave, alg, rel, num, cruda, {"modo": _nombre_modo(modo)}, {"modo": _nombre_modo_en(modo)})


def revisar(texto: str, rel: str) -> list[Hallazgo]:
    leng = _lenguaje(rel)
    if leng is None or not re.search(r"(?i)gcm|cbc|ctr|chacha|aes|iv|nonce|salt|pbkdf2|scrypt|argon2|pbe|seal", texto):
        return []
    a = _Archivo(texto, rel, leng)
    llamadas = [c for c in _LLAMADAS if c[0] == leng]
    if leng == "py":   # `aead = AESGCM(llave)` y después `aead.encrypt(nonce, ...)`
        objs = set(re.findall(r"\b(\w+)\s*=\s*" + _PY_AEAD + r"\s*\(", texto))
        if objs:
            llamadas.append(("py", re.compile(r"(?<![\w.])(?:" + "|".join(sorted(objs)) + r")\s*\.\s*encrypt\s*\("),
                             "iv", 0, "AEAD"))
    # O-080: un patrón que no coincide en todo el archivo no puede coincidir en una línea (ninguno usa anclas).
    junto = "\n".join(a.lineas)
    llamadas = [c for c in llamadas if c[1].search(junto)]
    if not llamadas:
        return []
    # candidatos: (línea, hallazgo, nombres de los que depende)
    cand: list[tuple[int, Hallazgo, list[str]]] = []
    for i, linea in enumerate(a.lineas):
        if not linea.strip() or (i < len(a.crudas) and IGNORAR.search(a.crudas[i])):
            continue
        cruda, num = a.crudas[i] if i < len(a.crudas) else linea, i + 1
        vistas: set[str] = set()
        for _, pat, que, cual, extra in llamadas:
            for m in pat.finditer(linea):
                args = _argumentos(linea, m.end())
                h, valor = None, None
                if que == "iv":
                    valor = _arg(args, cual)
                    if a.fijo(valor, i):
                        modo = extra or (m.group(1) if m.groups() else None) or _modo_java(a.texto)
                        h = _iv(modo, cruda, rel, num)
                elif que == "pycrypto":                  # AES.new(llave, AES.MODE_X, iv | nonce=...)
                    modo_m = re.search(r"\bMODE_(\w+)", args[1] if len(args) > 1 else "")
                    modo = modo_m.group(1).upper() if modo_m else "?"
                    if a.fijo(_arg(args, 0), i):
                        valor = _arg(args, 0)
                        h = _hallazgo("PQC-MALUSO-004", "LLAVE", "AES", rel, num, cruda, {"alg": "AES"}, {"alg": "AES"})
                    elif modo in ("GCM", "CCM", "OCB", "CTR", "EAX", "CBC", "CFB", "OFB"):
                        valor = _arg(args, "nonce") or _arg(args, "iv") or _arg(args, 2)
                        if a.fijo(valor, i):
                            h = _iv("CBC" if modo in ("CBC", "CFB", "OFB") else modo, cruda, rel, num)
                elif que == "llave":
                    valor = _arg(args, cual)
                    if a.fijo(valor, i):
                        alg = extra or m.group(1)
                        alg = "ChaCha20" if "ChaCha" in alg else "AES"
                        h = _hallazgo("PQC-MALUSO-004", "LLAVE", alg, rel, num, cruda, {"alg": alg}, {"alg": alg})
                elif que == "llave_java":
                    alg_m = re.match(r"^\"(AES|ChaCha20)[\"/]", _arg(args, 1) or "", re.IGNORECASE)
                    valor = _arg(args, 0)
                    if alg_m and len(args) == 2 and a.fijo(valor, i):
                        alg = "AES" if alg_m.group(1).upper() == "AES" else "ChaCha20"
                        h = _hallazgo("PQC-MALUSO-004", "LLAVE", alg, rel, num, cruda, {"alg": alg}, {"alg": alg})
                elif que == "node":                      # createCipheriv(alg, llave, iv)
                    modo = _modo_node(_arg(args, 0))
                    if modo is None:
                        continue
                    if a.fijo(_arg(args, 1), i):
                        valor = _arg(args, 1)
                        h = _hallazgo("PQC-MALUSO-004", "LLAVE", "AES", rel, num, cruda, {"alg": "AES"}, {"alg": "AES"})
                    elif a.fijo(_arg(args, 2), i):
                        valor = _arg(args, 2)
                        h = _iv(modo, cruda, rel, num)
                elif que in ("sal", "sal_go"):
                    if que == "sal_go":                  # x/crypto: Key(pw, sal, ...); crypto/pbkdf2: Key(h, pw, sal, ...)
                        cual = 2 if re.match(r"^[\w.]+\.New\w*$", _arg(args, 0) or "") else 1
                    valor = _arg(args, cual)
                    if a.fijo(valor, i):
                        h = _hallazgo("PQC-MALUSO-003", "SAL", f"{extra} con sal fija", rel, num, cruda,
                                      {"kdf": extra}, {"kdf": extra})
                if h is None or h.regla in vistas:
                    continue
                vistas.add(h.regla)
                cand.append((i, h, [n for n in [a.nombre(valor or "")] if n]))
    # Un nombre que aparece fuera de su asignación y de las llamadas revisadas puede rellenarse: no se avisa.
    permitidas: dict[str, set[int]] = {}
    for i, _, nombres in cand:
        for n in nombres:
            permitidas.setdefault(n, set()).add(i)
    return [h for i, h, nombres in cand if all(a.solo_en(n, permitidas[n]) for n in nombres)]
