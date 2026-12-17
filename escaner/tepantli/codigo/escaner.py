"""Motor del escáner de código: recorre la carpeta, aplica las reglas y junta
los hallazgos de código y de dependencias.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import bisect
import fnmatch
import functools
import os
import re
import stat
from pathlib import Path
from typing import Callable, Iterable, Optional

try:  # Python 3.11+
    from re import _constants as _C
    from re import _parser as _P
except ImportError:  # pragma: no cover
    import sre_constants as _C  # type: ignore[no-redef]
    import sre_parse as _P  # type: ignore[no-redef]

from .. import semaforo_uso as _S
from ..modelo import Hallazgo, contexto_de_ruta
from . import lenguajes as L
from . import almacenes, cribado
from . import opensslcnf
from . import agilidad, azure_iac, maluso, certcloud, dnssec, grupos, iac, openpgp, jwtcfg, windows, kms, rustls_kx, pki, malla, movil, scripts, servicios, sbom, simetrico, vpn
from . import reglas as R
from .dependencias import es_manifiesto, escanear_dockerfile, escanear_manifiesto

MAX_BYTES = 2 * 1024 * 1024  # archivos más grandes se saltan
PREFILTRO = True  # False: prueba cada regla en cada línea (más lento; las pruebas comparan que dé lo mismo)

CARPETAS_IGNORADAS = {
    "node_modules", ".git", ".hg", ".svn", "venv", ".venv", "env", ".env", "dist", "build",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".idea",
    ".gradle", "target", "vendor", "bower_components", ".next", ".nuxt", "coverage", "site-packages",
}

# extensión -> tipo de archivo (el tipo hoy solo decide si se escanea)
EXTENSIONES = {
    # lenguajes principales
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".go": "go",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java", ".gradle": "java",
    ".sc": "java", ".sbt": "java",                      # R21.1: Scala (Ammonite/Mill/sbt)
    ".clj": "otro", ".cljs": "otro", ".cljc": "otro", ".edn": "otro",   # R21.1: Clojure
    # otros lenguajes (las reglas genéricas también sirven)
    ".c": "otro", ".h": "otro", ".cc": "otro", ".cpp": "otro", ".hpp": "otro", ".rs": "otro", ".cs": "otro",
    ".php": "otro", ".rb": "otro", ".swift": "otro", ".m": "otro", ".dart": "otro", ".ex": "otro", ".exs": "otro", ".erl": "otro", ".hrl": "otro", ".escript": "otro",
    ".cxx": "otro", ".hh": "otro", ".mm": "otro", ".phtml": "otro", ".rake": "otro", ".gemspec": "otro",
    # R15.1: VB.NET, VB6, Delphi/Object Pascal, Perl y Lua
    ".vb": "otro", ".bas": "otro", ".cls": "otro", ".frm": "otro", ".pas": "otro", ".dpr": "otro",
    ".pl": "otro", ".pm": "otro", ".t": "otro", ".lua": "otro",
    # configuración
    ".conf": "config", ".cnf": "config", ".cfg": "config", ".ini": "config", ".yaml": "config", ".yml": "config",
    ".sql": "sql", ".ipynb": "config",
    ".toml": "config", ".properties": "config", ".xml": "config", ".tf": "config", ".hcl": "config",
    ".zone": "config", ".service": "config", ".bicep": "config", ".env": "config", ".plist": "config", ".caddyfile": "config", ".ovpn": "config",
    # scripts
    ".reg": "config", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell", ".bat": "shell", ".cmd": "shell",
    # llaves y certificados
    ".pem": "pem", ".crt": "pem", ".cer": "pem", ".key": "pem", ".pub": "pem", ".csr": "pem",
}
NOMBRES = {
    "rakefile": "otro", "dockerfile": "shell", "makefile": "shell", "jenkinsfile": "shell", "vagrantfile": "shell",
    "sshd_config": "config", "ssh_config": "config", "authorized_keys": "pem", "known_hosts": "pem",
    "id_rsa": "pem", "id_dsa": "pem", "id_ecdsa": "pem", "id_ed25519": "pem",
    "main.cf": "config", "master.cf": "config", "java.security": "config", "caddyfile": "config",
    "web.config": "config", "applicationhost.config": "config", "nginx.conf": "config", "httpd.conf": "config", "apache2.conf": "config", ".htaccess": "config",
}


def tipo_archivo(nombre: str) -> Optional[str]:
    """Tipo de archivo a escanear, o None si no se escanea."""
    n = nombre.lower()
    if n in NOMBRES:
        return NOMBRES[n]
    if n.startswith("dockerfile") or n.endswith(".dockerfile"):
        return "shell"
    # archivos de sitios de nginx/apache sin extensión viven en sites-available, etc.
    return EXTENSIONES.get(os.path.splitext(n)[1])


def leer_patrones_ignorar(raiz: Path) -> list[str]:
    """Lee `.pqcignore` (un patrón tipo glob por línea, # para comentarios)."""
    archivo = raiz / ".pqcignore"
    if not archivo.is_file():
        return []
    # R41 (F41-06): sin seguir un enlace (`.pqcignore -> /archivo/de/fuera`) y con tope de 1 MB
    from ..seguro import leer_sin_enlaces
    try:
        crudo = leer_sin_enlaces(archivo, 1 << 20)
    except OSError:
        return []
    patrones = []
    for linea in crudo.decode("utf-8", errors="replace").splitlines():
        linea = linea.strip()
        if linea and not linea.startswith("#"):
            patrones.append(linea)
    return patrones


def excluido(rel: str, patrones: Iterable[str]) -> bool:
    for p in patrones:
        p = p.strip()
        while p.startswith("./"):
            p = p[2:]
        p = p.rstrip("/")
        if p.endswith("/**"):
            p = p[:-3]
        if not p:
            continue
        if fnmatch.fnmatch(rel, p) or rel.startswith(p + "/") or fnmatch.fnmatch(rel, p + "/*"):
            return True
        if "/" not in p and any(fnmatch.fnmatch(parte, p) for parte in rel.split("/")):
            return True
    return False


def _es_binario(datos: bytes) -> bool:
    return b"\x00" in datos[:8192]


def leer_texto(ruta: Path) -> Optional[str]:
    """Lee un archivo de texto; None si es binario, muy grande o ilegible."""
    try:
        with open(ruta, "rb") as f:
            # un solo `fstat` y se descarta un binario con solo leer el principio (antes se leía entero)
            if os.fstat(f.fileno()).st_size > MAX_BYTES:
                return None
            cabeza = f.read(8192)
            utf16 = cabeza.startswith((b"\xff\xfe", b"\xfe\xff"))   # `.reg` exportado por Windows: UTF-16 con BOM
            if not utf16 and _es_binario(cabeza):
                return None
            datos = cabeza + f.read() if len(cabeza) == 8192 else cabeza
    except OSError:
        return None
    if utf16:
        return datos.decode("utf-16", errors="replace")
    return datos.decode("utf-8", errors="replace")


def _tapar(texto: str, ini: int, fin: int) -> str:
    return texto[:ini] + " " * (fin - ini) + texto[fin:]


def _hallazgo(regla: R.Regla, algoritmo: str, familia: str, primitiva: str, textos: dict,
              rel: str, num: int, linea: str, nivel: Optional[str] = None,
              id_regla: Optional[str] = None, extra: Optional[dict] = None) -> Hallazgo:
    evidencia = {"familia": familia, "primitiva": primitiva}
    if extra:
        evidencia.update(extra)
    return Hallazgo(
        regla=id_regla or regla.id,
        nivel=nivel or regla.nivel,
        categoria="codigo",
        algoritmo=algoritmo,
        archivo=rel,
        linea=num,
        fragmento=linea.strip()[:200],
        evidencia=evidencia,
        **textos,
    )


ESTILO_COMENTARIO = {
    "hash": (".py", ".pyw", ".pyi", ".rb", ".rake", ".gemspec", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml",
             ".conf", ".cnf", ".cfg", ".ini", ".ps1", ".properties", ".service", ".env", ".ovpn", ".ex", ".exs"),
    "c": (".go", ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".js", ".mjs", ".cjs", ".jsx", ".ts",
          ".tsx", ".mts", ".cts", ".sc", ".sbt", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh", ".cs", ".swift", ".dart",
          ".m", ".mm"),
    "php": (".php", ".phtml"),
}


def _estilo(rel: str) -> Optional[str]:
    n = rel.lower()
    if L.lenguaje_de(rel) == "groovy" and not n.endswith((".groovy", ".gradle")):
        return "c"   # R21.1: `Jenkinsfile` (Groovy; su tipo sigue siendo `shell` para lo demás)
    for estilo, exts in ESTILO_COMENTARIO.items():
        if n.endswith(exts):
            return estilo
    return None


def _docstrings(lineas: list[str]) -> set[int]:
    """Índices de líneas que son docstrings de Python (comillas triples justo después de `def`/`class`/inicio)."""
    marcadas: set[int] = set()
    previa = ""  # última línea con código
    i, n = 0, len(lineas)
    while i < n:
        t = lineas[i].strip()
        m = re.match(r"^[rRuU]?(\"\"\"|\'\'\')", t)
        if m and (previa == "" or previa.endswith(":")):
            delim = m.group(1)
            j = i
            if t.count(delim) < 2:
                j = i + 1
                while j < n and delim not in lineas[j]:
                    j += 1
            marcadas.update(range(i, min(j, n - 1) + 1))
            i = j + 1
            previa = "doc"
            continue
        if t and not t.startswith("#"):
            previa = t
        i += 1
    return marcadas


def _interior_de_triples(lineas: list[str]) -> set[int]:
    """Índices de líneas que quedan ENTRE las comillas triples de Python (ni la que abre ni la que cierra)."""
    dentro: set[int] = set()
    delim, abre = "", 0
    for i, l in enumerate(lineas):
        pos = 0
        while True:
            if not delim:
                m = re.search(r"\"\"\"|\'\'\'", l[pos:])
                if not m:
                    break
                delim, abre, pos = m.group(0), i, pos + m.end()
            else:
                k = l.find(delim, pos)
                if k < 0:
                    break
                dentro.update(range(abre + 1, i))
                delim, pos = "", k + 3
    return dentro


def _sin_comentarios(texto: str, rel: str, lineas: list[str]) -> list[str]:
    """Líneas sin comentarios ni docstrings (misma cantidad de líneas)."""
    estilo = _estilo(rel)
    if estilo is None and L.lenguaje_de(rel) in L.CON_COMENTARIOS_PROPIOS:
        propias = L.sin_comentarios(texto, L.lenguaje_de(rel))  # VB `'`, Delphi `{ }`, Perl POD, Lua `--[[ ]]`
        return propias if propias is not None and len(propias) == len(lineas) else lineas
    tipo_scr = scripts.tipo_script(rel)
    if estilo is None and tipo_scr in ("ps", "bat", "sql"):
        extra = scripts.sin_comentarios(texto, tipo_scr)  # `<# #>` de PowerShell, REM/:: de .bat, /* */ y -- de SQL
        return extra if len(extra) == len(lineas) else lineas
    if estilo is None:
        return lineas
    limpias = iac.limpiar_comentarios(texto, estilo)
    if tipo_scr in ("ps", "bat", "sql"):
        extra = scripts.sin_comentarios(texto, tipo_scr)
        if len(extra) == len(limpias):
            limpias = [a if a == b else "" for a, b in zip(limpias, extra)]
    if len(limpias) != len(lineas):
        return lineas
    if L.lenguaje_de(rel) == "groovy" and not rel.lower().endswith((".groovy", ".gradle")):
        # Jenkinsfile: dentro de `sh` los comentarios son de shell (`#`)
        limpias = ["" if x.lstrip().startswith("#") else x for x in limpias]
    if rel.lower().endswith((".py", ".pyw", ".pyi")):
        for k in _docstrings(lineas):
            limpias[k] = ""
        for k in _interior_de_triples(lineas):
            if limpias[k].strip() and es_prosa(limpias[k].strip()):
                limpias[k] = ""   # texto para personas dentro de una cadena de comillas triples (R38)
    return limpias


_CADENA = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`[^`\n]*`')
_MENSAJE = re.compile(
    r"(?:\braise\b|\bthrow\b|\bpanic\s*\(|\bErrorf?\s*\(|Exception\s*\(|Error\s*\(|\bFatalf?\s*\(|"
    r"\berrors\.New\s*\(|\bfmt\.(?:Errorf|Printf|Println|Sprintf)\s*\(|\blog\w*\.\w+\s*\(|"
    r"\blogging\.\w+\s*\(|\bconsole\.\w+\s*\(|\bprint(?:ln|f)?\s*\(|\bputs\b|\bwarn\w*\s*\(|"
    r"\bLogf\s*\(|\bSkipf?\s*\(|\bfail\s*\(|\bunreachable!\s*\(|\b(?:eprintln|format|write|bail|anyhow|panic|"
    r"println|debug|info|warn|error|trace)!\s*\(|"
    r"\bMsgBox\s*\(?|\bShowMessage\s*\(|\b(?:die|croak|confess)\s*\(?|\berror\s*\()\s*$")


_TIENE_COMILLA = re.compile(r"[\"'`]").search


def _tapar_mensajes(linea: str) -> str:
    """Tapa el texto de los mensajes de error o log (`raise X("... RSA ...")`, `fmt.Errorf("...")`).

    Un algoritmo que solo se nombra en el texto de un mensaje no es un uso. Si el nombre está
    dentro de una expresión del texto (`f"{rsa.generate(...)}"`, `${...}`) NO se tapa.
    """
    if "-----BEGIN" in linea or not _TIENE_COMILLA(linea):
        return linea   # sin comillas no hay cadena que tapar (O-089: la mayoría de las líneas)
    for m in _CADENA.finditer(linea):
        antes = linea[max(0, m.start() - 200):m.start()].rstrip()  # solo lo cercano: sin esto, una línea enorme era cuadrática
        # el mensaje es el argumento: lo que va antes termina en la llamada (o en `raise Algo(`, etc.)
        if not _MENSAJE.search(antes[-60:]) and not re.search(r"\b(?:raise|throw)\s+(?:new\s+)?[\w.:]+\s*[(,]?$", antes):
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


# Mensaje partido en dos renglones: `log.debug(` en uno y el texto solo en el siguiente (R34, O-047).
_SOLO_CADENAS = re.compile(r"""^\s*(?:(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')\s*\+?\s*)+[,)]*\s*;?\s*$""")
_LLAMADA_DEBUG = re.compile(r"\b_?debug\s*\(\s*$")


def _tapar_mensaje_suelto(linea: str, anterior: str) -> str:
    """Tapa una línea que solo trae el texto de un mensaje cuya llamada abrió en la línea anterior.

    Ejemplo: `log.debug(` y abajo `'Received DH GEX Group'`. Solo si la línea son únicamente cadenas
    (sin código) y el renglón de arriba termina en la llamada de mensaje abierta. Con `{...}` no se tapa.
    """
    antes = anterior.rstrip()
    if not antes.endswith("(") or not _SOLO_CADENAS.match(linea) or "{" in linea:
        return linea
    if not (_MENSAJE.search(antes[-60:]) or _LLAMADA_DEBUG.search(antes[-60:])):
        return linea
    for m in _CADENA.finditer(linea):
        linea = linea[:m.start() + 1] + " " * (m.end() - m.start() - 2) + linea[m.end() - 1:]
    return linea


# Base64 incrustado (R34, O-047): `...lMd5mfnt...` dentro de un blob no es MD5. Una «palabra» de 40 o más
# caracteres base64 con dígitos, muchos cambios de mayúscula/minúscula/dígito y `+`/`/` (o muy larga) es un blob.
_BASE64 = re.compile(r"[A-Za-z0-9+/]{40,}")
_PREFIJO_PIN = re.compile(r"^[A-Za-z]{2,7}\d{0,3}/")   # `sha1/AAAA...` (pin de OkHttp): el algoritmo va antes de la /


def _clase(c: str) -> int:
    return 0 if c.isupper() else 1 if c.islower() else 2 if c.isdigit() else 3


def _es_blob(t: str) -> bool:
    digitos = sum(c.isdigit() for c in t)
    if digitos < 3:
        return False
    if "+" not in t and "/" not in t and (len(t) < 56 or digitos < 6 or digitos * 16 < len(t)):
        return False    # sin `+` ni `/` puede ser un identificador camelCase largo (`testECDSA521...`)
    cambios = sum(1 for a, b in zip(t, t[1:]) if _clase(a) != _clase(b))
    return cambios * 3 >= len(t)


def _tapar_base64(linea: str) -> str:
    if len(linea) < 40:
        return linea
    for m in _BASE64.finditer(linea):
        t = m.group(0)
        if not _es_blob(t):
            continue
        p = _PREFIJO_PIN.match(t)
        ini = m.start() + (p.end() if p else 0)
        linea = linea[:ini] + " " * (m.end() - ini) + linea[m.end():]
    return linea


# --- Prosa (R27, orden O-003): texto para personas que solo NOMBRA algoritmos ---------------------------
_PALABRA_CRIPTO = frozenset({
    "rsa", "dsa", "ecdsa", "ecdh", "dh", "md5", "sha", "sha1", "sha2", "aes", "des", "rc4", "tls", "ssl", "ssh",
    "pem", "der", "jwt", "hmac", "pgp", "gpg", "ecc", "ec", "ed25519", "x25519", "pkcs", "cbc", "ecb", "gcm"})
_COMANDOS = frozenset({
    "openssl", "ssh-keygen", "ssh", "keytool", "gpg", "gpg2", "certbot", "curl", "wget", "sudo", "apt", "apt-get",
    "pip", "npm", "step", "cfssl", "git", "docker", "kubectl", "nmap", "sslscan", "testssl", "certutil", "cosign",
    "minisign", "age", "ssh-keyscan", "ssh-add", "ssh-copy-id", "sh", "bash", "python", "python3", "make"})
_RARO_EN_PROSA = re.compile(r"[=${}\\|<>\[\];@#*^~`]|/|\w\(|:(?=\S)|(?:TLSv|SSLv|PROTOCOL_|TLS_|SSL_)")
_PALABRA_LIMPIA = re.compile(r"^[\w'\u00C0-\u024F.,;:¿?¡!()%+&-]+$")
_CLAVE_DESCRIPTIVA = re.compile(
    r"""^(\s*(?:-\s+)?["']?(?:description|descripcion|descripción|summary|help|help_text|title|titulo|título|name|"""
    r"""label|about|message|text|note|notes|usage|short_description|long_description|desc)["']?\s*:\s*)(.+?)\s*$""",
    re.IGNORECASE)
_MARCADOR = re.compile(r"\{[A-Za-z_]\w*\}")
_EXT_DESCRIPTIVAS = (".yaml", ".yml", ".json", ".toml")


def es_prosa(texto: str) -> bool:
    """True si el texto es una frase para personas (no un comando, un nombre de cifrado ni un parámetro).

    Conservador: pide 3 o más palabras, al menos 2 palabras comunes en minúsculas (que no sean nombres de
    algoritmo), sin símbolos de código (`=`, `$`, `{`, `/`, `|`, llamadas `f(`, banderas `-x`) ni nombres de
    protocolo (`TLSv1`) y que no empiece con un comando (`openssl ...`). Ante la duda devuelve False.
    """
    texto = _MARCADOR.sub("X", texto)     # `{com}` de str.format: un marcador, no código
    palabras = texto.split()
    if len(palabras) < 3 or _RARO_EN_PROSA.search(texto) or palabras[0].lower() in _COMANDOS:
        return False
    comunes = 0
    for w in palabras:
        if w.startswith("-") or len(w) >= 24 or not _PALABRA_LIMPIA.match(w):
            return False    # una «palabra» larga es una llave en base64 o un nombre de cifrado, no prosa
        n = w.strip(".,;:¿?¡!()%+&'\"")
        if len(n) >= 3 and n.isalpha() and n.islower() and n not in _PALABRA_CRIPTO:
            comunes += 1
    return comunes >= 2


def _tapar_rango(linea: str, ini: int, fin: int) -> str:
    """Tapa linea[ini:fin] con espacios, salvo lo que va dentro de `{...}` (interpolación)."""
    texto, tapado, prof = linea[ini:fin], [], 0
    for k, c in enumerate(texto):
        if c == "{" and not texto.startswith("{{", k):
            prof += 1
        tapado.append(c if prof > 0 else " ")
        if c == "}" and prof > 0:
            prof -= 1
    return linea[:ini] + "".join(tapado) + linea[fin:]


def _tapar_prosa(linea: str, rel: str) -> str:
    """Tapa el texto descriptivo que solo nombra algoritmos (O-003): cadenas literales que son prosa y los
    valores de claves descriptivas (`description:`, `summary:`...) en YAML/JSON/TOML."""
    if " " not in linea or "-----BEGIN" in linea:
        return linea
    if rel.lower().endswith(_EXT_DESCRIPTIVAS):
        m = _CLAVE_DESCRIPTIVA.match(linea)
        if m:
            valor = m.group(2)
            if valor[:1] in "\"'" and valor[-1:] == valor[:1] and len(valor) >= 2:
                valor = valor[1:-1]
            if es_prosa(valor) and valor not in (">", "|"):
                ini = linea.index(valor, len(m.group(1)) - 1 if len(m.group(1)) else 0)
                return _tapar_rango(linea, ini, ini + len(valor))
    if not _TIENE_COMILLA(linea):
        return linea
    for m in list(_CADENA.finditer(linea)):
        if m.group(0)[0] == "`":
            continue    # plantillas de JS: pueden llevar código
        ini, fin = m.start() + 1, m.end() - 1
        if es_prosa(linea[ini:fin]):
            linea = _tapar_rango(linea, ini, fin)
    return linea


_DECLARACION = re.compile(r"^\s*(?:namespace|package)\s+[\w.\\]+\s*[;{]?\s*$")
# R38: renglones de YAML/TOML que solo nombran rutas o carpetas, no algoritmos: `- "dsa/**"` (filtro de rutas de CI),
# `- 'lib/x/diffie_hellman_sha1.rb'` (lista de archivos de rubocop), `working-directory: ed25519`, `name: ed448`.
_RUTA_ELEMENTO = re.compile(r"""^\s*(?:-\s*)?["']?[\w@.{}$/-]*[/*][\w@.{}$/*-]*["']?\s*,?\s*$""")
_RUTA_CON_LLAVE = re.compile(r"\.(?:pem|key|crt|cer|der|pub|p12|pfx|jks|keystore|csr|asc|gpg)[\"']?\s*,?\s*$", re.I)
_CLAVE_CI = re.compile(r"""^\s*(?:-\s*)?(?:name|working-directory|directory|path|paths):\s*\S""")


def _solo_ruta_o_nombre(linea: str, rel: str) -> bool:
    n = rel.replace("\\", "/").lower()
    if not n.endswith((".yml", ".yaml", ".toml")):
        return False
    if _RUTA_ELEMENTO.match(linea) and not _RUTA_CON_LLAVE.search(linea):
        return True
    return ".github/" in "/" + n and bool(_CLAVE_CI.match(linea))


_ALREDEDOR = re.compile(r"\^|\$|\\A|\\Z")


@functools.lru_cache(maxsize=None)
def _filtrable(patron) -> bool:
    """True si el patrón solo depende del texto que coincide (se puede probar en todo el archivo de una vez)."""
    if _ALREDEDOR.search(patron.pattern) is None:
        return True
    # O-080: un `^` dentro de una clase negada (`[^\\n]`) no ancla nada; se mira el patrón ya analizado.
    try:
        return not _tiene_ancla(_P.parse(patron.pattern, patron.flags))
    except Exception:   # un patrón raro nunca debe romper el escaneo: se queda por línea
        return False


def _tiene_ancla(nodos) -> bool:
    """True si algún nodo del patrón analizado es un ancla de inicio o de fin (`^`, `$`, `\\A`, `\\Z`)."""
    for op, av in nodos:
        if op is _C.AT:
            if av not in (_C.AT_BOUNDARY, _C.AT_NON_BOUNDARY):
                return True
        elif op is _C.SUBPATTERN:
            if _tiene_ancla(av[-1]):
                return True
        elif op is _C.BRANCH:
            if any(_tiene_ancla(r) for r in av[1]):
                return True
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT) or op.name in ("POSSESSIVE_REPEAT",):
            if _tiene_ancla(av[2]):
                return True
        elif op.name == "ATOMIC_GROUP":
            if _tiene_ancla(av):
                return True
        elif op in (_C.ASSERT, _C.ASSERT_NOT):
            if _tiene_ancla(av[1]):
                return True
        elif op is _C.GROUPREF_EXISTS:
            if any(_tiene_ancla(x) for x in av[1:] if x is not None):
                return True
    return False


def _tapa(regla: R.Regla) -> bool:
    """Reglas cuyo texto se tapa al encontrarlo: lo postcuántico, la nube y el Kyber de borrador
    (`X25519Kyber768Draft00` ya avisa en amarillo; su `X25519` no es otra curva suelta, R34)."""
    return regla.nivel == "verde" or regla.familia == "NUBE" or regla.id == "PQC-PQ-005"


def escanear_texto(texto: str, rel: str) -> list[Hallazgo]:
    """Aplica todas las reglas a un texto. `rel` es la ruta que sale en el reporte."""
    lineas = texto.splitlines()
    # Reglas que dependen del archivo completo (p. ej. TLS 1.2 sin grupo híbrido).
    verdes_l, clasicas_l = L.reglas_para(L.lenguaje_de(rel))
    # Orden: verdes (propias y generales), nube, reglas del lenguaje (más específicas), genéricas y
    # cifrado simétrico débil (R16.1; familias propias, no compiten con las demás).
    base = R.VERDES + verdes_l + R.NUBE + clasicas_l + R.CLASICAS + simetrico.REGLAS + simetrico.REGLAS_MD
    activas = [r for r in base if not (r.salvo_archivo and r.salvo_archivo.search(texto))]
    licencia = L.lineas_de_licencia(lineas) if L.lenguaje_de(rel) or rel.lower().endswith(
        (".java", ".go", ".js", ".ts", ".scala", ".dart")) else set()
    hallazgos: list[Hallazgo] = []
    limpias = _sin_comentarios(texto, rel, lineas)
    # Primera pasada: la línea tal como la verán las reglas (sin comentarios ni mensajes).
    previas: list[Optional[str]] = []
    for i, original in enumerate(lineas):
        if R.IGNORAR.search(original) or i in licencia:
            previas.append(None)
            continue
        linea = _tapar_prosa(_tapar_mensajes(limpias[i]), rel)
        if i:
            linea = _tapar_mensaje_suelto(linea, limpias[i - 1])
        linea = _tapar_base64(linea)
        if "-----BEGIN" in original:
            linea = original
        elif not linea.strip():
            # comentario o docstring (`original` con texto) o línea en blanco: ninguna regla encuentra nada
            previas.append(None)
            continue
        elif _DECLARACION.match(linea) or _solo_ruta_o_nombre(linea, rel):
            previas.append(None)  # `namespace X\\DSA;` / `package x.rsa;` / `- "dsa/**"` solo nombran carpetas
            continue
        previas.append(linea)
    # Una regla sin coincidencia en ninguna línea del archivo no puede coincidir en una línea suelta
    # (se prueba en el archivo completo de una vez). Excepción: las reglas con `^`/`$` (cambian en el
    # archivo completo) y las líneas donde una regla verde/de nube tapa texto, que cambian mientras se revisan.
    vivas = [i for i, l in enumerate(previas) if l is not None]
    blob = "\n".join(previas[i] for i in vivas)
    inicios, pos = [], 0
    for i in vivas:
        inicios.append(pos)
        pos += len(previas[i]) + 1
    if PREFILTRO:
        # Cribado (R19.33): una regla cuya palabra obligatoria no está en el texto no puede coincidir en ninguna línea.
        crib = cribado.Cribador(blob)
        activas = [r for r in activas if crib.puede(r.patron)]
    candidatas: dict[int, set[int]] = {}   # regla -> líneas donde puede empezar una coincidencia
    for r in activas:
        if not PREFILTRO or not _filtrable(r.patron):
            continue
        lin: set[int] = set()
        # O-080: si la palabra obligatoria de la regla sale pocas veces, solo se miran esas líneas (el resultado
        # lo decide igual la búsqueda por línea de abajo); si sale mucho, se busca en el archivo completo.
        pos = crib.posiciones(r.patron, max(16, len(vivas) // 8)) if PREFILTRO else None
        if pos is not None:
            for x in pos:
                lin.add(vivas[bisect.bisect_right(inicios, x) - 1])
            candidatas[id(r)] = lin
            continue
        m = r.patron.search(blob)
        while m is not None:
            lin.add(vivas[bisect.bisect_right(inicios, m.start()) - 1])
            m = r.patron.search(blob, m.start() + 1)
        candidatas[id(r)] = lin
    presentes = [r for r in activas if id(r) not in candidatas or candidatas[id(r)]]
    tapadoras = [r for r in presentes if _tapa(r)]
    mutables: set[int] = set()
    for r in tapadoras:
        mutables |= candidatas[id(r)] if id(r) in candidatas else {i for i in vivas if r.patron.search(previas[i])}
    # O-089: las reglas de cada línea (en el orden de `presentes`) se arman una vez, no con un recorrido por línea.
    libres = [j for j, r in enumerate(presentes) if id(r) not in candidatas]
    libres_reglas = [presentes[j] for j in libres]
    extras: dict[int, list[int]] = {}
    for j, r in enumerate(presentes):
        if id(r) in candidatas:
            for i in candidatas[id(r)]:
                extras.setdefault(i, []).append(j)

    def _reglas_de_linea(i: int) -> list:
        ex = extras.get(i)
        if not ex:
            return libres_reglas
        return [presentes[j] for j in sorted(libres + ex)]

    for i in vivas:
        original = lineas[i]
        linea = previas[i]
        num = i + 1
        vistas: set[str] = set()
        for regla in (presentes if i in mutables else _reglas_de_linea(i)):
            m = regla.patron.search(linea)
            if m is None:
                continue
            if _tapa(regla):
                # Tapar TODO lo postcuántico para que no lo lean las reglas rojas.
                for cand in regla.patron.finditer(linea):
                    linea = _tapar(linea, cand.start(), cand.end())
            if regla.nombrar:
                algoritmo, familia, primitiva = regla.nombrar(m)
            else:
                algoritmo, familia, primitiva = regla.algoritmo, regla.familia, regla.primitiva
            if regla.id == "PQC-PQ-001":
                # Con un grupo híbrido en la línea, las curvas clásicas que lo
                # acompañan son el respaldo para clientes viejos: no se marcan.
                vistas.update({"ECC", "DH"})
            if familia in vistas:
                continue
            vistas.add(familia)
            textos = {
                "explicacion_es": regla.explicacion_es, "arreglo_es": regla.arreglo_es,
                "explicacion_en": regla.explicacion_en, "arreglo_en": regla.arreglo_en,
            }
            nivel, id_regla, extra = None, None, {}
            if regla.id == "PQC-SSH-001":
                textos = R.textos_ssh(algoritmo)
            elif regla.id == "PQC-TLS-001":
                textos = {k: v.replace("TLS 1.0/1.1 o SSL", algoritmo).replace("TLS 1.0/1.1 or SSL", algoritmo)
                          for k, v in textos.items()}
            elif regla.nivel == "verde" and familia != "NUBE":
                textos = R.textos_pq(algoritmo)
            if familia == "NUBE":
                extra["politica_nube"] = m.group(0).split("=")[-1].split(":")[-1].strip(" \"'")
            if familia in ("SHA1", "MD5") and not regla.id.startswith("PQC-HMAC") and R.parece_huella(original, rel):
                nivel = "amarillo"
                textos = R.textos_huella(algoritmo)
                extra["contexto"] = "huella"
            if familia == "RSA" and not algoritmo.startswith("RSA ("):
                bits = R.tamano_rsa(original, lineas[i + 1:], lineas[:i])
                if bits:
                    algoritmo = f"RSA-{bits}"
                    extra["tamano"] = bits
                    if bits < 2048:
                        id_regla = R.RSA_CORTA_ID
                        textos = R.textos_rsa_corta(bits)
            if nivel is None and id_regla is None and regla.nivel == "rojo" and familia in _S.FAMILIAS:
                # Criterio único (O-074): firma amarillo; cifrado, intercambio o uso desconocido rojo.
                nivel = _S.nivel(R.uso_codigo(regla.id, primitiva))
            if regla.id in _S.REGLAS_TLS12_CODIGO and _S.tls12_es_minimo(original):
                # O-077: TLS 1.2 como máximo/fijo es rojo «alto» (no puede usar X25519MLKEM768); como MÍNIMO o junto a
                # TLS 1.3 no impide el híbrido: queda amarillo (sin falsa alarma en `minimum_version = TLSv1_2`).
                nivel = "amarillo"
                extra["tls12_minimo"] = True
            if familia == "PQ" and algoritmo in R.NIVEL_NIST:
                extra["nivel_nist"] = R.NIVEL_NIST[algoritmo]
            hallazgos.append(_hallazgo(regla, algoritmo, familia, primitiva, textos, rel, num, original,
                                       nivel=nivel, id_regla=id_regla, extra=extra))
    return _con_iac(_un_pem_por_archivo(_sin_imports_redundantes(hallazgos, lineas)), texto, rel)


def _un_pem_por_archivo(hallazgos: list[Hallazgo]) -> list[Hallazgo]:
    """Una cadena de certificados con 5 bloques PEM es un solo aviso, no cinco."""
    visto = False
    salida = []
    for h in hallazgos:
        if h.regla == "PQC-PEM-004":
            if visto:
                continue
            visto = True
        salida.append(h)
    return salida


def _con_iac(hallazgos: list[Hallazgo], texto: str, rel: str) -> list[Hallazgo]:
    """Suma las reglas de infraestructura (PQC-IAC-*) y quita duplicados y comentarios."""
    nuevos, comentadas, cifrados, protocolos = iac.revisar(texto, rel)
    svc, cubiertas_svc = servicios.revisar(texto, rel)
    mal, cubiertas_mal = malla.revisar(texto, rel)
    vp, cubiertas_vpn = vpn.revisar(texto, rel)
    dn, cubiertas_dn = dnssec.revisar(texto, rel)
    pg, cubiertas_pg = openpgp.revisar_texto(texto, rel)
    svc, cubiertas_svc = (svc + mal + vp + dn + pg,
                          cubiertas_svc | cubiertas_mal | cubiertas_vpn | cubiertas_dn | cubiertas_pg)
    scr, cubiertas_scr = scripts.revisar(texto, rel)
    nuevos = [h for h in nuevos if h.linea not in cubiertas_svc and h.linea not in cubiertas_scr] + svc + scr
    hallazgos = scripts.filtrar_genericas(hallazgos, cubiertas_scr)
    km, cubiertas_km = kms.revisar(texto, rel)
    nuevos = nuevos + km
    hallazgos = kms.filtrar_genericas(hallazgos, cubiertas_km)
    cc, cubiertas_cc = certcloud.revisar(texto, rel)
    nuevos = [h for h in nuevos if not (h.linea in cubiertas_cc and h.regla == "PQC-IAC-011")] + cc
    hallazgos = [h for h in hallazgos if not (h.linea in cubiertas_cc and h.nivel != "verde")]
    pk, cubiertas_pk = pki.revisar(texto, rel)
    nuevos = [h for h in nuevos if not (h.linea in cubiertas_pk and h.regla == "PQC-IAC-010")] + pk
    hallazgos = pki.filtrar_genericas(hallazgos, cubiertas_pk)
    rk, cubiertas_rk = rustls_kx.revisar(texto, rel)
    nuevos = nuevos + rk
    if rk:
        hallazgos = [h for h in hallazgos if not (h.linea in cubiertas_rk and h.nivel != "verde")]
    jw, cubiertas_jw = jwtcfg.revisar(texto, rel)
    jw = pki.filtrar_genericas(jw, cubiertas_pk)
    jw = [h for h in jw if h.linea not in cubiertas_km]  # `kty: RSA` de Key Vault ya lo explica PQC-KMS-*
    nuevos = nuevos + jw
    hallazgos = jwtcfg.filtrar_genericas(hallazgos, cubiertas_jw)
    wn, cubiertas_wn = windows.revisar(texto, rel)
    nuevos = nuevos + wn
    hallazgos = [h for h in hallazgos if not (h.linea in cubiertas_wn and h.regla.startswith(("PQC-ECC-", "PQC-RSA-", "PQC-PQ-", "PQC-SIM-", "PQC-TLS", "PQC-IAC-")))]
    az, cubiertas_az = azure_iac.revisar(texto, rel)
    if az:
        nuevos = [h for h in nuevos if not (h.linea in cubiertas_az and h.nivel != "verde")] + az
        hallazgos = [h for h in hallazgos if not (h.linea in cubiertas_az and h.nivel != "verde")]
    por_linea: dict[int, set[str]] = {}
    for h in nuevos:
        por_linea.setdefault(h.linea or 0, set()).add(h.evidencia.get("familia", ""))
    salida = []
    for h in hallazgos:
        if h.linea in comentadas:
            continue
        fam = h.evidencia.get("familia")
        if h.linea in cifrados or (fam == "TLS" and h.linea in protocolos):
            continue  # `ECDHE-RSA-AES...` es un cifrado, no una llave RSA suelta; el protocolo ya lo dice IAC
        if h.linea in cubiertas_svc and h.categoria == "codigo":
            continue  # PQC-SVC-* ya explica esta línea (p. ej. `jdk.tls.disabledAlgorithms` con SHA1)
        propias = por_linea.get(h.linea or 0, set())
        if (fam == "TLS" and propias) or (fam == "PQ" and "PQ" in propias):
            continue  # la regla IAC de la misma línea ya lo dice, con su arreglo
        salida.append(h)
    moviles = movil.revisar(texto, rel)
    lm = {h.linea for h in moviles}
    salida = [h for h in salida if not (h.linea in lm and h.evidencia.get("familia") in ("TLS", "SHA1"))]
    return grupos.combinar(salida + nuevos + moviles + agilidad.revisar(texto, rel) + maluso.revisar(texto, rel), grupos.revisar(texto, rel))


def _sin_imports_redundantes(hallazgos: list[Hallazgo], lineas: list[str]) -> list[Hallazgo]:
    """Un `import rsa` solo cuenta si no hay otro indicio de la misma familia en el archivo."""
    def es_import(h: Hallazgo) -> bool:
        return bool(h.linea) and bool(R.LINEA_IMPORT.search(lineas[h.linea - 1]))
    con_uso = {h.evidencia.get("familia") for h in hallazgos if not es_import(h)}
    return [h for h in hallazgos
            if not (es_import(h) and h.nivel != "verde" and h.evidencia.get("familia") in con_uso)]


ARCHIVOS_DE_POLITICA = ("tepantli-politica.yml", "tepantli-sistemas.yml")   # solo en la raíz


def iterar_archivos(raiz: Path, excluir: Iterable[str] = ()) -> Iterable[tuple[Path, str]]:
    """Devuelve (ruta, ruta_relativa_posix) de los archivos a revisar."""
    patrones = list(excluir) + leer_patrones_ignorar(raiz)
    if raiz.is_file():
        yield raiz, raiz.name
        return
    base = str(raiz)
    corte = len(base) + (0 if base.endswith(os.sep) else 1)
    for carpeta, subcarpetas, archivos in os.walk(base):
        # ruta relativa de la carpeta como texto (más rápido que `Path.relative_to` por cada archivo)
        rel_dir = carpeta[corte:].replace(os.sep, "/") if len(carpeta) >= corte else ""
        pref = rel_dir + "/" if rel_dir else ""
        subcarpetas[:] = sorted(
            d for d in subcarpetas
            if d not in CARPETAS_IGNORADAS and not d.endswith(".egg-info")
            and not excluido(pref + d, patrones)
        )
        for nombre in sorted(archivos):
            rel = pref + nombre
            if rel in ARCHIVOS_DE_POLITICA:   # tu política habla de RSA, ECC...: no es criptografía en uso
                continue
            if patrones and excluido(rel, patrones):
                continue
            ruta = Path(carpeta, nombre)
            # R41 (F41-01): ni enlaces ni nada que no sea archivo normal (una FIFO dejaba el escaneo esperando para
            # siempre en `open`). Un solo `lstat`, igual que el `islink` de antes.
            try:
                if not stat.S_ISREG(os.lstat(ruta).st_mode):
                    continue
            except OSError:
                continue
            yield ruta, rel


def _cadena_logica(cadena: list, raiz: int, leer) -> Optional[list]:
    """R25.5: si `settings.gradle(.kts)` cambia carpetas con `projectDir` (solo literales), la cadena de proyectos de la
    que se hereda `ext` sigue la ruta de proyecto (`:a:b` -> `:a` -> raíz) y no las carpetas de arriba.
    `cadena`: [(carpeta, prefijo)] de la carpeta del proyecto a la raíz del build (`raiz` = índice de la raíz).
    Devuelve la nueva cadena [(carpeta, prefijo)] o None para conservar el comportamiento de carpetas (sin cambios literales,
    proyecto no identificable o ambiguo). Nada fuera de la carpeta escaneada ni enlaces simbólicos; no se evalúa nada."""
    from . import dependencias_gradle as G
    carpeta0, pref0 = cadena[0]
    raiz_dir, pref_raiz = cadena[raiz]
    # carpeta escaneada = carpeta0 menos las partes de su prefijo
    n = len([x for x in pref0.split("/") if x])
    base = carpeta0
    for _ in range(n):
        base = base.parent
    texto = "\n".join(t for t in (leer(raiz_dir / "settings.gradle"), leer(raiz_dir / "settings.gradle.kts")) if t)
    if not texto:
        return None
    incluidas, cambios = G.settings_proyectos(texto)
    if not cambios:
        return None
    try:
        base_real = os.path.realpath(base)
    except OSError:
        return None

    def dentro(p: str) -> bool:
        r = os.path.realpath(p)
        return r == base_real or r.startswith(base_real + os.sep)

    def carpeta_de(ruta_proy: str) -> Optional[str]:
        if ruta_proy in cambios:
            lit = cambios[ruta_proy]
            if os.path.isabs(lit) or re.match(r"[A-Za-z]:", lit):
                return None
            d = os.path.normpath(os.path.join(raiz_dir, lit))
        else:
            d = os.path.join(raiz_dir, *ruta_proy.strip(":").split(":"))
        return d if dentro(d) else None  # fuera de lo escaneado: no se lee

    conocidas = set(incluidas) | set(cambios)
    propia = os.path.realpath(carpeta0)
    duenas = [p for p in conocidas if (c := carpeta_de(p)) is not None and os.path.realpath(c) == propia]
    if len(duenas) != 1 or propia == os.path.realpath(raiz_dir):
        return None
    partes = [x for x in duenas[0].split(":") if x]
    salida, vistos = [(carpeta0, pref0)], {propia}
    for i in range(len(partes) - 1, 0, -1):
        c = carpeta_de(":" + ":".join(partes[:i]))
        if c is None or os.path.islink(c):
            continue
        real = os.path.realpath(c)
        if real in vistos:
            continue  # ciclo o carpeta repetida
        vistos.add(real)
        rel = os.path.relpath(c, base).replace(os.sep, "/")
        salida.append((Path(c), "" if rel == "." else rel + "/"))
    if os.path.realpath(raiz_dir) not in vistos:
        salida.append((raiz_dir, pref_raiz))
    return salida


def _props_gradle(ruta: Path, rel: str) -> Optional[dict]:
    """R22.5 y R23.2: variables de versión que un subproyecto puede usar sin definirlas él. Solo lectura local.

    Qué ve cada proyecto (R24.3, docs.gradle.org, ver project docs):
    - `ext` de los ancestros (del padre hasta la raíz): sí, sin tope de niveles; hermanos y otros árboles no.
    - `gradle.properties`: solo el de la carpeta del propio proyecto y el de la raíz del build (la carpeta con
      `settings.gradle(.kts)`); el de una carpeta intermedia no se lee.
    - `buildSrc`: solo en la raíz del build, y solo sus clases (`object Versions { const val bc = ".." }`);
      el `ext` de su propio build es de otro build y no se ve.
    Si no hay `settings.gradle(.kts)` en las carpetas de arriba (raíz desconocida) se conserva lo conservador de
    R23.2: hasta 3 carpetas arriba, sin inventar nada. La más cercana gana. Cada entrada lleva su archivo."""
    from . import dependencias_gradle as G
    carpeta, partes = ruta.parent, rel.replace("\\", "/").split("/")[:-1]
    salida: dict = {}

    def _leer(p: Path):
        if p.is_file() and not os.path.islink(p):
            return leer_texto(p)
        return None

    def _agrega(defs: dict, archivo: str):
        for k, v in defs.items():
            salida.setdefault(k, (*v[:3], archivo))

    # carpetas de abajo hacia arriba (hasta la carpeta escaneada) y dónde está la raíz del build
    cadena, c, p = [], carpeta, list(partes)
    while True:
        cadena.append((c, "/".join(p) + "/" if p else ""))
        if not p:
            break
        c, p = c.parent, p[:-1]
    raiz = next((i for i, (d, _) in enumerate(cadena)
                 if any((d / n).is_file() for n in ("settings.gradle", "settings.gradle.kts"))), None)
    if raiz is not None:
        cadena = cadena[:raiz + 1]
        logica = _cadena_logica(cadena, raiz, _leer)
        if logica is not None:
            cadena, raiz = logica, len(logica) - 1
    else:
        cadena = cadena[:4]
    for i, (carpeta, pref) in enumerate(cadena):
        es_raiz = raiz is not None and i == raiz
        if raiz is None or i == 0 or es_raiz:
            t = _leer(carpeta / "gradle.properties")
            if t is not None:
                _agrega(G.propiedades(t), pref + "gradle.properties")
        for nom in ("build.gradle", "build.gradle.kts"):
            if i == 0 and nom == ruta.name:
                continue  # el archivo que se está leyendo ya trae sus propias variables
            t = _leer(carpeta / nom)
            if t is not None:
                _agrega(G.definiciones_buildsrc(t), pref + nom)
        bs = carpeta / "buildSrc"
        if (raiz is None or es_raiz) and bs.is_dir() and not os.path.islink(bs):
            vistos = 0
            for rd, dirs, archivos in os.walk(bs):
                dirs[:] = sorted(d for d in dirs if d not in ("build", ".gradle") and not os.path.islink(Path(rd, d)))
                for nom in sorted(archivos):
                    if not nom.endswith((".gradle", ".gradle.kts", ".kt", ".kts", ".groovy")) or vistos >= 50:
                        continue
                    vistos += 1
                    pp = Path(rd, nom)
                    t = _leer(pp)
                    if t is not None:
                        # solo las clases de buildSrc (`Versions.bc`); su `ext` es de otro build y no se ve
                        d = {k: v for k, v in G.definiciones_buildsrc(t).items() if "." in k and not k.startswith(("ext.", "extra.", "rootProject."))}
                        _agrega(d, pref + pp.relative_to(carpeta).as_posix())
    return salida or None


def _revisable(nombre: str, rel: str) -> bool:
    """True si el escáner leería este archivo (por su nombre); sirve para avisar si se salta por tamaño."""
    return (almacenes.es_almacen_binario(nombre) or scripts.es_cuaderno(nombre) or sbom.es_sbom(nombre)
            or es_manifiesto(nombre) or tipo_archivo(nombre) is not None
            or iac.es_config_servidor(rel) or opensslcnf.es_openssl_cnf(nombre) or nombre.lower().endswith(".json"))


def aviso_tamano(rel: str, tam: int) -> Hallazgo:
    """Aviso informativo (verde) de un archivo saltado por tamaño. Solo lleva nombre y tamaños, nunca contenido."""
    kb, tope = -(-tam // 1024), max(1, MAX_BYTES // 1024)
    return Hallazgo(
        regla="PQC-INFO-TAMANO", nivel="verde", categoria="codigo", algoritmo="(no revisado)",
        archivo=rel,
        explicacion_es=f"Archivo no revisado: pesa {kb} KB y el tope es {tope} KB (--max-kb). No se leyó su contenido.",
        arreglo_es="Si quieres que se revise, sube el tope con --max-kb (por ejemplo --max-kb 10240).",
        explicacion_en=f"File not scanned: it is {kb} KB and the limit is {tope} KB (--max-kb). Its content was not read.",
        arreglo_en="To scan it, raise the limit with --max-kb (for example --max-kb 10240).",
        evidencia={"tamano_kb": kb, "tope_kb": tope, "saltado": True},
    )


def aviso_no_revisado(rel: str, tipo: str) -> Hallazgo:
    """Archivo que falló con un error imprevisto y se saltó (O-079). Amarillo: no se pudo confirmar; solo lleva ruta y tipo."""
    return Hallazgo(
        regla="PQC-INFO-NOREVISADO", nivel="amarillo", categoria="codigo", algoritmo="(no revisado)",
        archivo=rel,
        explicacion_es=f"Archivo no revisado: el escáner tuvo un error imprevisto ({tipo}) y lo saltó. No se pudo confirmar que esté libre de criptografía vieja.",
        arreglo_es="Revisa ese archivo a mano o reporta el error (sin subir tu código) para que el escáner lo lea.",
        explicacion_en=f"File not scanned: the scanner hit an unexpected error ({tipo}) and skipped it. It could not be confirmed free of old cryptography.",
        arreglo_en="Check that file by hand or report the error (without uploading your code) so the scanner can read it.",
        evidencia={"error": tipo, "saltado": True},
    )


def escanear_archivo(ruta: Path, rel: str, contrasena_p12: Optional[bytes] = None) -> list[Hallazgo]:
    nombre = ruta.name
    # un solo tope para todos los lectores (código, JSON/JWT, SBOM, cuadernos, almacenes, IaC, scripts)
    if _revisable(nombre, rel):
        try:
            tam = ruta.stat().st_size
        except OSError:
            return []
        if tam > MAX_BYTES:
            return [aviso_tamano(rel, tam)]
    if almacenes.es_almacen_binario(nombre):
        binario = almacenes.escanear_binario(ruta, rel, contrasena_p12)
        if binario is not None:
            return binario
    if scripts.es_cuaderno(nombre):
        try:
            if ruta.stat().st_size > MAX_BYTES:
                return []
            return scripts.escanear_cuaderno(ruta.read_bytes().decode("utf-8", errors="replace"), rel)
        except OSError:
            return []
    if sbom.es_sbom(nombre):
        texto = leer_texto(ruta)
        try:
            return sbom.escanear(texto, rel) if texto is not None else []
        except sbom.SbomMalFormado:
            return []  # un SBOM roto dentro del repo no detiene el escaneo
    if openpgp.es_archivo_openpgp(nombre):
        try:
            if ruta.stat().st_size > openpgp.MAX_BYTES:
                return [aviso_tamano(rel, ruta.stat().st_size)]
            return openpgp.escanear(ruta.read_bytes(), rel)
        except OSError:
            return []
    if nombre.lower() == "go.sum" and ruta.with_name("go.mod").is_file():
        return []  # el mismo módulo ya sale en el go.mod de la misma carpeta (sin avisos repetidos)
    if es_manifiesto(nombre):
        texto = leer_texto(ruta)
        if texto is None:
            return []
        deps = escanear_manifiesto(nombre, texto, rel, _props_gradle(ruta, rel) if nombre.lower().startswith("build.gradle") else None)
        if L.lenguaje_de(nombre) in ("groovy", "scala", "clojure"):
            # R21.1: build.gradle, build.sbt, deps.edn... también traen código (tareas, `KeyPairGenerator`...)
            return deps + escanear_texto(texto, rel)
        return deps
    if tipo_archivo(nombre) is None and (iac.es_config_servidor(rel) or dnssec.es_archivo_dnssec(nombre)):
        texto = leer_texto(ruta)
        return escanear_texto(texto, rel) if texto is not None else []
    if tipo_archivo(nombre) is None:
        if nombre.lower().endswith(".json"):  # plantillas de CloudFormation en JSON
            texto = leer_texto(ruta)
            if texto is not None and (iac.es_plantilla_cloudformation(texto) or kms.es_plantilla_azure(texto)
                                      or azure_iac.es_plantilla_arm(texto) or azure_iac.es_politica_certificado_kv(texto)):
                return escanear_texto(texto, rel)
            if texto is not None:  # JWKS, exportaciones de Keycloak/Auth0 y JSON de configuración de apps
                pk, cub_pk = pki.revisar(texto, rel)  # ca.json de step-ca
                return pk + pki.filtrar_genericas(jwtcfg.revisar(texto, rel)[0], cub_pk)
        return []
    texto = leer_texto(ruta)
    if texto is None:
        return []
    hallazgos = escanear_texto(texto, rel)
    alm = almacenes.escanear_texto_almacenes(texto, rel, tipo_archivo(nombre), nombre)
    if alm:
        # lo que ya explicó el módulo de almacenes reemplaza al aviso genérico de PEM en esa línea
        lineas = {h.linea for h in alm if h.linea}
        hallazgos = [h for h in hallazgos if not (h.regla.startswith("PQC-PEM-") and h.linea in lineas)]
    if nombre.lower().startswith("dockerfile") or nombre.lower().endswith(".dockerfile"):
        hallazgos = hallazgos + escanear_dockerfile(texto, rel)
    if nombre.lower().endswith(".go"):  # `//go:debug tlsmlkem=0` (R19.26)
        from . import dependencias_runtime
        hallazgos = hallazgos + dependencias_runtime.go_debug(texto, rel)
    if nombre.lower() == "conanfile.py":  # además del código, sus `requires` (R19.1)
        from . import dependencias_cpp
        hallazgos = hallazgos + dependencias_cpp.escanear(nombre, texto, rel)
    if opensslcnf.es_openssl_cnf(nombre):  # R27.1: openssl.cnf (y sus `.include` dentro de la raíz)
        ssl = opensslcnf.escanear(ruta, rel)
        # lo que explica la regla de openssl.cnf reemplaza al aviso genérico de la misma línea
        lineas = {h.linea for h in ssl if h.archivo == rel}
        hallazgos = [h for h in hallazgos if h.linea not in lineas] + ssl
    return hallazgos + alm


def _iniciar_trabajador(max_bytes: int, contrasena_p12: Optional[bytes]) -> None:
    global MAX_BYTES, _CONTRASENA_P12
    MAX_BYTES = max_bytes
    _CONTRASENA_P12 = contrasena_p12


_CONTRASENA_P12: Optional[bytes] = None


def _trabajo(par: tuple[str, str]) -> list[Hallazgo]:
    """Revisa un archivo (se usa dentro de un proceso hijo)."""
    return _revisar_uno(Path(par[0]), par[1], _CONTRASENA_P12)


def _revisar_uno(archivo: Path, rel: str, contrasena_p12: Optional[bytes]) -> list[Hallazgo]:
    try:
        encontrados = escanear_archivo(archivo, rel, contrasena_p12)
    except (ValueError, TypeError, IndexError, KeyError, AttributeError, OverflowError, RecursionError, OSError) as e:
        # R41 (O-079): un solo archivo hostil (número de miles de dígitos, ASN.1 roto, nombre de 4 KB en un `.include`...)
        # ya no tumba el escaneo de todo el repo: se salta, se avisa por stderr (sin contenido) y se sigue.
        import sys
        from ..seguro import limpio
        tipo = type(e).__name__
        print(f"Aviso: no se pudo revisar {limpio(rel, 200)} ({tipo}); se saltó y el escaneo siguió. / "
              f"Warning: could not scan {limpio(rel, 200)} ({tipo}); it was skipped and the scan went on.", file=sys.stderr)
        # El archivo saltado NO puede dejar el semáforo en verde sin decirlo: sale como hallazgo amarillo (sin contenido).
        return [aviso_no_revisado(rel, tipo)]
    ctx = contexto_de_ruta(rel)
    if ctx != "produccion":
        for h in encontrados:
            h.contexto = ctx
    return encontrados


ARCHIVOS_PARA_PARALELO = 500


def escanear_ruta(ruta: str | os.PathLike, excluir: Iterable[str] = (),
                  solo: Optional[dict[str, set[int]]] = None,
                  contrasena_p12: Optional[bytes] = None,
                  progreso: Optional[Callable[[int, int], None]] = None,
                  procesos: Optional[int] = 1, max_bytes: Optional[int] = None,
                  detener: Optional[Callable[[], Optional[str]]] = None,
                  estado: Optional[dict] = None) -> list[Hallazgo]:
    """Escanea una carpeta (o un archivo).

    `detener()`: se llama después de cada archivo; si devuelve un texto (p. ej. "tiempo" o "cancelado") el escaneo
    termina ahí y devuelve lo que alcanzó. Si se da `estado`, se llena con `parcial`, `motivo`, `archivos` y `total`
    (así quien llama sabe que el resultado está incompleto). Lo usa el conector MCP (tiempo máximo y cancelación).

    `progreso(hechos, total)`: se llama después de cada archivo (lo usa el conector MCP para
    avisar en proyectos grandes). No recibe nombres ni código.

    `solo`: si se da, {ruta_relativa: {líneas}}; solo se revisan esos archivos y
    solo se reportan hallazgos en esas líneas (modo diff).

    `procesos`: cuántos procesos usar (1 = el comportamiento de siempre). El resultado es el mismo
    y en el mismo orden. `max_bytes`: tamaño máximo por archivo (por defecto `MAX_BYTES`).
    """
    global MAX_BYTES
    raiz = Path(ruta)
    if not raiz.exists():
        raise FileNotFoundError(f"no existe la ruta: {ruta}")
    hallazgos: list[Hallazgo] = []
    lista = [(a, r) for a, r in iterar_archivos(raiz, excluir) if solo is None or r in solo]
    if estado is not None:
        estado.update(parcial=False, motivo=None, archivos=0, total=len(lista))
    anterior = MAX_BYTES
    limite = MAX_BYTES if max_bytes is None else max_bytes
    resultados: Iterable[list[Hallazgo]]
    pool = None
    if procesos is None:   # automático: según núcleos (máximo 8) y solo si hay muchos archivos
        procesos = min(os.cpu_count() or 1, 8) if len(lista) >= ARCHIVOS_PARA_PARALELO else 1
    if procesos > 1 and len(lista) > 1:
        import multiprocessing
        modo = "fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn"
        pool = multiprocessing.get_context(modo).Pool(min(procesos, len(lista)), _iniciar_trabajador,
                                                      (limite, contrasena_p12))
        resultados = pool.imap(_trabajo, [(str(a), r) for a, r in lista],
                               chunksize=max(8, min(64, len(lista) // (procesos * 16))))
    else:
        MAX_BYTES = limite
        resultados = (_revisar_uno(a, r, contrasena_p12) for a, r in lista)
    try:
        for hechos, ((archivo, rel), encontrados) in enumerate(zip(lista, resultados), 1):
            if solo is not None:
                lineas = solo[rel]
                encontrados = [h for h in encontrados if h.linea in lineas]
            hallazgos.extend(encontrados)
            if progreso is not None:
                progreso(hechos, len(lista))
            if estado is not None:
                estado.update(archivos=hechos, total=len(lista))
            if detener is not None:
                motivo = detener()
                if motivo:
                    if estado is not None:
                        estado.update(parcial=hechos < len(lista), motivo=motivo)
                    break
    finally:
        if pool is not None:
            pool.terminate()
            pool.join()
        MAX_BYTES = anterior
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    hallazgos.sort(key=lambda h: (orden[h.nivel], h.archivo or "", h.linea or 0))
    return hallazgos
