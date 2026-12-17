"""Revisión de dependencias: requirements*.txt, pyproject.toml, package.json,
go.mod, pom.xml, build.gradle(.kts), Cargo.toml, *.csproj, composer.json,
Gemfile y Package.swift. También los archivos de bloqueo (R6.1): package-lock.json,
yarn.lock, pnpm-lock.yaml, poetry.lock, Pipfile.lock, go.sum, Cargo.lock,
composer.lock y Gemfile.lock, y el OpenSSL fijado en un Dockerfile (PQC-DEP-003).

Marca librerías de criptografía clásica conocidas como AMARILLO ("revisar
uso": tenerlas no significa que se usen mal, pero hay que ver para qué) y las
librerías postcuánticas como VERDE. El uso concreto (RS256, ES256...) lo marca
el escáner de código.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import bisect
import functools
import json
import re
from typing import Optional

from ..modelo import Hallazgo

# ecosistema -> {nombre normalizado: qué tiene}
CLASICAS = {
    "pypi": {
        "pycryptodome": "RSA, ECC, DSA, SHA-1, MD5", "pycryptodomex": "RSA, ECC, DSA, SHA-1, MD5",
        "pycrypto": "RSA, DSA, MD5 (además está abandonada y tiene fallas conocidas)",
        "rsa": "RSA", "ecdsa": "ECDSA", "starkbank-ecdsa": "ECDSA", "fastecdsa": "ECDSA",
        "python-jose": "JWT con RSA/ECDSA", "paramiko": "SSH con RSA/ECDSA/Ed25519",
        "pyopenssl": "RSA, ECC, TLS", "m2crypto": "RSA, ECC, TLS", "pynacl": "X25519/Ed25519",
        "tinyec": "ECC", "coincurve": "ECC secp256k1",
    },
    "npm": {
        "node-rsa": "RSA", "jsrsasign": "RSA, ECDSA", "elliptic": "ECC", "node-forge": "RSA, SHA-1, MD5",
        "jsencrypt": "RSA", "tweetnacl": "X25519/Ed25519", "@noble/curves": "ECC",
        "@noble/ed25519": "Ed25519", "@noble/secp256k1": "ECC secp256k1", "secp256k1": "ECC secp256k1",
        "crypto-js": "MD5, SHA-1 y cifrados viejos", "md5": "MD5", "sha1": "SHA-1",
        "ssh2": "SSH con RSA/ECDSA", "eccrypto": "ECC",
    },
    "golang": {
        "golang.org/x/crypto": "SSH, curve25519, ed25519 y otros clásicos",
        "github.com/btcsuite/btcd/btcec": "ECC secp256k1", "github.com/btcsuite/btcd/btcec/v2": "ECC secp256k1",
        "github.com/decred/dcrd/dcrec/secp256k1": "ECC secp256k1",
        "github.com/decred/dcrd/dcrec/secp256k1/v4": "ECC secp256k1",
    },
    "maven": {
        "com.jcraft:jsch": "SSH con RSA/DSA (versión original sin mantenimiento)",
        "com.github.mwiede:jsch": "SSH con RSA/ECDSA",
        "org.bouncycastle:bcprov-jdk15on": "RSA/ECC; versión vieja sin ML-KEM ni ML-DSA",
        "org.bouncycastle:bcpkix-jdk15on": "RSA/ECC; versión vieja sin ML-KEM ni ML-DSA",
        "org.bouncycastle:bcprov-jdk15to18": "RSA/ECC",
    },
}
PQ = {
    "pypi": {"liboqs-python", "oqs", "pqcrypto", "dilithium-py", "pqc",
             "crystals-dilithium", "pyoqs-sdk", "quantcrypt"},
    "npm": {"@noble/post-quantum", "crystals-dilithium", "mlkem", "@openpgp/pqc"},
    "golang": {"github.com/open-quantum-safe/liboqs-go", "github.com/cloudflare/circl"},
    "maven": {"org.openquantumsafe:liboqs-java"},
}
# Ecosistemas de R3.1 (nombres en minúsculas; en crates se cambia "_" por "-").
CLASICAS.update({
    "crates": {
        "rsa": "RSA", "ring": "RSA, ECDSA, Ed25519, X25519", "p256": "ECC P-256", "p384": "ECC P-384",
        "p521": "ECC P-521", "k256": "ECC secp256k1", "secp256k1": "ECC secp256k1",
        "ed25519-dalek": "Ed25519", "x25519-dalek": "X25519", "curve25519-dalek": "Curve25519",
        "ed25519": "Ed25519", "ed25519-compact": "Ed25519", "ecdsa": "ECDSA", "elliptic-curve": "ECC",
        "dsa": "DSA", "openssl": "RSA, ECC, TLS (enlace a OpenSSL; revisa qué versión y qué se usa)",
        "sha1": "SHA-1", "sha-1": "SHA-1", "md5": "MD5", "md-5": "MD5",
        "jsonwebtoken": "JWT con RSA/ECDSA", "ssh-key": "SSH con RSA/ECDSA/Ed25519",
        "russh": "SSH con RSA/ECDSA/Ed25519", "thrussh": "SSH con RSA/Ed25519", "ssh2": "SSH con RSA/ECDSA",
    },
    "nuget": {
        "bouncycastle.cryptography": "RSA/ECC (las versiones recientes también traen ML-KEM/ML-DSA; revisa cuál usas)",
        "bouncycastle.netcore": "RSA/ECC; versión vieja sin ML-KEM ni ML-DSA",
        "bouncycastle": "RSA/ECC; versión vieja sin ML-KEM ni ML-DSA",
        "portable.bouncycastle": "RSA/ECC; versión vieja sin ML-KEM ni ML-DSA",
        "system.identitymodel.tokens.jwt": "JWT con RSA/ECDSA", "microsoft.identitymodel.tokens": "JWT con RSA/ECDSA",
        "jose-jwt": "JWT con RSA/ECDSA", "nsec.cryptography": "Ed25519/X25519", "sodium.core": "Ed25519/X25519",
        "chaos.nacl": "Ed25519/X25519", "ssh.net": "SSH con RSA/ECDSA/Ed25519", "renci.sshnet": "SSH con RSA/ECDSA",
        "jwt": "JWT con RSA/ECDSA",
    },
    "packagist": {
        "phpseclib/phpseclib": "RSA, ECC, DH, DSA y SSH; ninguna versión (3.0.59 ni 4.0.4) trae ML-KEM ni ML-DSA", "paragonie/sodium_compat": "Ed25519/X25519",
        "paragonie/halite": "X25519/Ed25519", "paragonie/ecc": "ECC", "firebase/php-jwt": "JWT con RSA/ECDSA",
        "lcobucci/jwt": "JWT con RSA/ECDSA", "web-token/jwt-framework": "JWT con RSA/ECDSA",
        "web-token/jwt-library": "JWT con RSA/ECDSA", "namshi/jose": "JWT con RSA/ECDSA",
        "mdanter/ecc": "ECC", "phpecc/phpecc": "ECC", "kornrunner/secp256k1": "ECC secp256k1",
        "spomky-labs/php-aes-gcm": None,
    },
    "rubygems": {
        "jwt": "JWT con RSA/ECDSA", "json-jwt": "JWT con RSA/ECDSA", "jwe": "JWT/JWE con RSA/ECDSA",
        "rbnacl": "Ed25519/X25519", "ed25519": "Ed25519", "x25519": "X25519", "net-ssh": "SSH con RSA/ECDSA/Ed25519",
        "ecdsa": "ECDSA", "openssl": "RSA, ECC, TLS (enlace a OpenSSL: ML-KEM y ML-DSA solo si el OpenSSL del sistema es 3.5 o más nuevo; la gema 4.0.2 no los trae por su cuenta)", "rsa": "RSA", "ruby-jwt": "JWT con RSA/ECDSA",
    },
    "swiftpm": {
        "swift-crypto": "RSA, P-256/384/521, Curve25519, SHA-1, MD5", "cryptoswift": "RSA, SHA-1, MD5 y cifrados viejos",
        "jwt-kit": "JWT con RSA/ECDSA", "swiftjwt": "JWT con RSA/ECDSA", "josswift": "JWT con RSA/ECDSA",
        "swift-nio-ssh": "SSH con ECDSA/Ed25519", "swiftecc": "ECC",
        "secp256k1.swift": "ECC secp256k1", "cryptosecp256k1": "ECC secp256k1",
    },
})
CLASICAS["pub"] = {   # Dart y Flutter (R19.11)
    "pointycastle": "RSA, ECC, DH, DSA y otros clásicos (además de AES y hashes)",
    "cryptography": "RSA, ECDSA, Ed25519, X25519 (además de AES y hashes)",
    "cryptography_flutter": "RSA, ECDSA, Ed25519, X25519 con las APIs nativas del teléfono",
}
CLASICAS["packagist"] = {k: v for k, v in CLASICAS["packagist"].items() if v}
# Librerías postcuánticas de los ecosistemas nuevos: se reconocen por nombre.
_PQ_NOMBRE = re.compile(
    r"(?:^|[/._\-])(?:ml-?kem|ml-?dsa|slh-?dsa|fn-?dsa|kyber|dilithium|sphincs\+?|falcon-?pq|liboqs|oqs|pqc|pqcrypto"
    r"|post-?quantum|fips20[345]|xwing)(?:$|[/._\-0-9])")
ECOS_NUEVOS = {"crates", "nuget", "packagist", "rubygems", "swiftpm", "pub"}

# BouncyCastle trae ML-KEM/ML-DSA desde la 1.79 (paquetes *-jdk18on).
BC_MINIMA = (1, 79)

T_CLASICA = (
    "La dependencia {nombre} trae criptografía clásica ({que}) que no es postcuántica.",
    "Revisa para qué se usa. Si cifra, firma o intercambia llaves, planea el cambio a ML-KEM / ML-DSA "
    "(por ejemplo con liboqs o, en Java, BouncyCastle 1.79+).",
    "The dependency {nombre} provides classic cryptography ({que}) that is not post-quantum.",
    "Check what it is used for. If it encrypts, signs or exchanges keys, plan the move to ML-KEM / ML-DSA "
    "(for example with liboqs or, in Java, BouncyCastle 1.79+).",
)
T_BC = (
    "BouncyCastle {version} es anterior a la 1.79, la primera con ML-KEM, ML-DSA y SLH-DSA (con esos nombres) en su proveedor y su API ligera, según sus notas de versión.",
    "Actualiza a org.bouncycastle:bcprov-jdk18on 1.79 o más nueva (incluye ML-KEM, ML-DSA y SLH-DSA).",
    "BouncyCastle {version} predates 1.79, the first with ML-KEM, ML-DSA and SLH-DSA (under those names) in its provider and lightweight API, per its release notes.",
    "Upgrade to org.bouncycastle:bcprov-jdk18on 1.79 or newer (it includes ML-KEM, ML-DSA and SLH-DSA).",
)
# BouncyCastle para C# (R19.19): ML-KEM, ML-DSA y SLH-DSA llegaron en la 2.5.0 (ReleaseNotes.md de bc-csharp).
BC_NET_MINIMA = (2, 5)
T_BC_NET = (
    "BouncyCastle.Cryptography {version} es anterior a la 2.5.0: no trae ML-KEM, ML-DSA ni SLH-DSA.",
    "Actualiza a BouncyCastle.Cryptography 2.5.0 o más nueva (sus notas de la versión 2.5.0: \"Added support for the PQC "
    "algorithms ML-DSA (including pre-hash), ML-KEM, and SLH-DSA\"). En .NET 10 también existen `MLKem` y `MLDsa` en el sistema.",
    "BouncyCastle.Cryptography {version} predates 2.5.0: it has no ML-KEM, ML-DSA or SLH-DSA.",
    "Upgrade to BouncyCastle.Cryptography 2.5.0 or newer (its 2.5.0 release notes: \"Added support for the PQC algorithms "
    "ML-DSA (including pre-hash), ML-KEM, and SLH-DSA\"). .NET 10 also has `MLKem` and `MLDsa` built in.",
)
# rustls (R19.19): el grupo híbrido X25519MLKEM768 está en el proveedor aws-lc-rs desde la 0.23.22.
RUSTLS_MINIMA = (0, 23, 22)
T_RUSTLS = (
    "rustls {version} es anterior a la 0.23.22, la primera en ofrecer el grupo híbrido X25519MLKEM768 (proveedor aws-lc-rs): "
    "con esa versión el intercambio de llaves TLS no tiene protección contra computadoras cuánticas.",
    "Sube a rustls 0.23.22 o más nueva con el proveedor `aws_lc_rs` (a partir de la 0.23.27 su `prefer-post-quantum` viene "
    "en las funciones por defecto y pone X25519MLKEM768 primero).",
    "rustls {version} predates 0.23.22, the first to offer the hybrid X25519MLKEM768 group (aws-lc-rs provider): with that "
    "version the TLS key exchange has no protection against quantum computers.",
    "Upgrade to rustls 0.23.22 or newer with the `aws_lc_rs` provider (from 0.23.27 its `prefer-post-quantum` feature is "
    "in the default features and puts X25519MLKEM768 first).",
)
# OpenSSL: ML-KEM / ML-DSA / SLH-DSA llegaron en la serie 3.5 según fuentes secundarias
# (prensa y blogs). POR CONFIRMAR en openssl.org (no se pudo abrir): ver project docs.
OPENSSL_MINIMA = (3, 5)
T_OPENSSL = (
    "El Dockerfile fija OpenSSL {version}, anterior a la serie {minima} (por confirmar), que según "
    "fuentes secundarias es la primera con ML-KEM, ML-DSA y SLH-DSA. Esa versión no los trae.",
    "Revisa la versión en openssl.org y, si puedes, sube a OpenSSL {minima} o más nueva (confirma en la "
    "imagen base que el paquete exista). Mientras tanto queda en amarillo.",
    "The Dockerfile pins OpenSSL {version}, older than the {minima} series (to be confirmed), which "
    "secondary sources report as the first with ML-KEM, ML-DSA and SLH-DSA. That version does not have them.",
    "Check the version on openssl.org and, if you can, move to OpenSSL {minima} or newer (confirm the "
    "package exists in your base image). It stays yellow until then.",
)
# Paquetes con "kyber" en el nombre: Kyber de borrador (predecesor de ML-KEM), no el estándar FIPS 203.
_KYBER = re.compile(r"kyber")
T_KYBER = (
    "La dependencia {nombre} es una librería Kyber, el borrador que antecedió a ML-KEM. Es obsoleto: no es "
    "compatible con ML-KEM (FIPS 203) y IANA marca como OBSOLETE los grupos TLS X25519Kyber768Draft00.",
    "Cambia a una librería con ML-KEM (FIPS 203): liboqs reciente, OpenSSL 3.5+, BouncyCastle 1.79+ o la "
    "librería estándar de tu lenguaje. Si el paquete ya implementa ML-KEM, revisa que uses esa parte.",
    "The dependency {nombre} is a Kyber library, the draft that preceded ML-KEM. It is obsolete: not compatible "
    "with ML-KEM (FIPS 203), and IANA marks the X25519Kyber768Draft00 TLS group as OBSOLETE.",
    "Move to a library with ML-KEM (FIPS 203): recent liboqs, OpenSSL 3.5+, BouncyCastle 1.79+ or your language's "
    "standard library. If the package already implements ML-KEM, make sure you use that part.",
)
T_PQ = (
    "La dependencia {nombre} es una librería postcuántica. Bien.",
    "Nada que cambiar; verifica que de verdad se use para cifrar o firmar.",
    "The dependency {nombre} is a post-quantum library. Good.",
    "Nothing to change; make sure it is actually used to encrypt or sign.",
)

MANIFIESTOS = {".nvmrc", ".node-version", ".python-version", ".java-version", "pubspec.yaml", "cmakelists.txt", "conanfile.txt", "vcpkg.json", "meson.build", "pyproject.toml", "package.json", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts",
               "cargo.toml", "composer.json", "gemfile", "package.swift", "directory.packages.props",
               "packages.config", "build.sbt", "build.sc", "project.clj", "deps.edn", "bb.edn", "dependencies.scala"}
EXT_MANIFIESTO = (".csproj", ".fsproj", ".vbproj")
LOCKFILES = {"pubspec.lock", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
             "pipfile.lock", "go.sum", "cargo.lock", "composer.lock", "gemfile.lock"}


def es_manifiesto(nombre: str) -> bool:
    n = nombre.lower()
    return n in MANIFIESTOS or n.endswith((".gradle", ".gradle.kts", ".sbt", ".versions.toml")) or n in LOCKFILES or n.endswith(EXT_MANIFIESTO) or n.endswith((".cmake", ".wrap")) or (n.startswith("requirements") and n.endswith((".txt", ".in")))


def _norm_py(nombre: str) -> str:
    return re.sub(r"[-_.]+", "-", nombre).lower()


def _version(texto: Optional[str]) -> Optional[tuple[int, ...]]:
    if not texto:
        return None
    m = re.search(r"(?<!\d)(\d+)\.(\d+)", texto)   # R41 (F41-02/03): igual que `_triple`
    return (_entero_version(m.group(1)), _entero_version(m.group(2))) if m else None


@functools.lru_cache(maxsize=2)
def _saltos(texto: str) -> list[int]:
    """Posiciones de todos los saltos de línea (se calcula una vez por archivo)."""
    return [m.start() for m in re.finditer("\n", texto)]


@functools.lru_cache(maxsize=2)
def _lineas(texto: str) -> tuple[str, ...]:
    return tuple(texto.splitlines())


def _numero_de_linea(texto: str, pos: int) -> int:
    """Igual que `texto.count("\\n", 0, pos) + 1`, pero sin recorrer el texto cada vez (R19.41)."""
    return bisect.bisect_left(_saltos(texto), pos) + 1


class _IndiceComillas:
    """Índice exacto de las apariciones de textos que empiezan y terminan en `"` (R20.1).

    `texto.find(aguja, desde)` recorre el texto desde `desde` cada vez; con miles de dependencias eso es cuadrático.
    Una aguja con m comillas (la primera y la última son sus extremos) solo puede empezar en una comilla del texto y
    cubre exactamente m comillas seguidas: se guarda, por cada comilla, el tramo hasta la m-ésima comilla siguiente.
    El tramo es igual a la aguja si y solo si la aguja aparece ahí, así que da las mismas posiciones que `find`
    (también las que se traslapan y los nombres repetidos o que son subcadena de otro).
    """

    def __init__(self, texto: str) -> None:
        self.texto = texto
        self.comillas = [m.start() for m in re.finditer('"', texto)]
        self._por_m: dict[int, dict[str, list[int]]] = {}

    def _tabla(self, m: int) -> dict[str, list[int]]:
        t = self._por_m.get(m)
        if t is None:
            t = {}
            q, texto = self.comillas, self.texto
            for i in range(len(q) - m + 1):
                t.setdefault(texto[q[i]:q[i + m - 1] + 1], []).append(q[i])
            self._por_m[m] = t
        return t

    def buscar(self, aguja: str, desde: int) -> int:
        """Igual que `texto.find(aguja, desde)` (-1 si no está)."""
        if desde < 0 or len(aguja) < 2 or aguja[0] != '"' or aguja[-1] != '"':
            return self.texto.find(aguja, desde)
        lista = self._tabla(aguja.count('"')).get(aguja)
        if not lista:
            return -1
        k = bisect.bisect_left(lista, max(desde, 0))
        return lista[k] if k < len(lista) else -1


@functools.lru_cache(maxsize=2)
def _indice_comillas(texto: str) -> _IndiceComillas:
    return _IndiceComillas(texto)


def _buscar(texto: str, aguja: str, desde: int = 0) -> int:
    return _indice_comillas(texto).buscar(aguja, desde)


def _linea_de(texto: str, aguja: str, desde: int = 0) -> int:
    """Número de línea (1..n) donde aparece `aguja`; 1 si no se encuentra."""
    pos = _buscar(texto, aguja, desde)
    return _numero_de_linea(texto, pos) if pos >= 0 else 1


def _entero_version(s: str) -> int:
    """R41 (F41-02): una «versión» de miles de dígitos no tumba el escaneo (límite de `int()` de Python 3.11+)."""
    return int(s) if len(s) <= 18 else 10 ** 18


def _triple(texto: Optional[str]) -> Optional[tuple[int, int, Optional[int]]]:
    # R41 (F41-03): `(?<!\d)` = solo se empieza al inicio de una tira de dígitos (sin él, 20 000 dígitos sin punto
    # tardaban 1 s y 2 MB, horas: búsqueda cuadrática). Encuentra lo mismo que antes.
    m = re.search(r"(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?", texto or "")
    return (_entero_version(m.group(1)), _entero_version(m.group(2)),
            _entero_version(m.group(3)) if m.group(3) else None) if m else None


def _hallazgo(eco: str, nombre: str, version: Optional[str], rel: str, linea: int, fragmento: str,
              exacta: bool = False) -> Optional[Hallazgo]:
    """`exacta`: la versión viene de un archivo de bloqueo (es la que se instala), no de un rango."""
    clave = _norm_py(nombre) if eco == "pypi" else nombre
    if eco in ECOS_NUEVOS:
        clave = nombre.lower()
        if eco == "crates":
            clave = clave.replace("_", "-")
    t3 = _triple(version)
    if eco == "nuget" and clave == "bouncycastle.cryptography" and t3 and t3[:2] < BC_NET_MINIMA:
        es, arr_es, en, arr_en = T_BC_NET
        nivel, regla, alg = "amarillo", "PQC-DEP-021", f"BouncyCastle.Cryptography {version}"
        fmt = {"version": version}
    elif eco == "crates" and clave == "rustls" and t3 and (
            t3[:2] < RUSTLS_MINIMA[:2]
            or (exacta and t3[2] is not None and t3[:2] == RUSTLS_MINIMA[:2] and t3[2] < RUSTLS_MINIMA[2])):
        # En Cargo.toml `0.23.10` es un mínimo (se puede resolver a una más nueva): solo marca la serie anterior a 0.23.
        es, arr_es, en, arr_en = T_RUSTLS
        nivel, regla, alg = "amarillo", "PQC-DEP-022", f"rustls {version}"
        fmt = {"version": version}
    elif _KYBER.search(clave):
        es, arr_es, en, arr_en = T_KYBER
        nivel, regla, alg = "amarillo", "PQC-DEP-004", f"librería Kyber (obsoleta) {nombre}"
        fmt = {"nombre": nombre}
    elif eco in ECOS_NUEVOS and _PQ_NOMBRE.search(clave.replace("_", "-")):
        es, arr_es, en, arr_en = T_PQ
        nivel, regla, alg = "verde", "PQC-DEP-010", f"librería postcuántica {nombre}"
        fmt = {"nombre": nombre}
    elif eco in ("pypi", "npm") and (clave in PQ[eco] or clave.startswith("crystals-")):
        es, arr_es, en, arr_en = T_PQ
        nivel, regla, alg = "verde", "PQC-DEP-010", f"librería postcuántica {nombre}"
        fmt = {"nombre": nombre}
    elif clave in PQ.get(eco, set()):
        es, arr_es, en, arr_en = T_PQ
        nivel, regla, alg = "verde", "PQC-DEP-010", f"librería postcuántica {nombre}"
        fmt = {"nombre": nombre}
    elif eco == "maven" and clave.startswith("org.bouncycastle:") and clave.endswith("-jdk18on"):
        v = _version(version)
        if v is None or v >= BC_MINIMA:
            return None
        es, arr_es, en, arr_en = T_BC
        nivel, regla, alg = "amarillo", "PQC-DEP-002", f"BouncyCastle {version}"
        fmt = {"version": version}
    elif clave in CLASICAS.get(eco, {}):
        que = CLASICAS[eco][clave]
        es, arr_es, en, arr_en = T_CLASICA
        nivel, regla, alg = "amarillo", "PQC-DEP-001", f"librería {nombre}"
        fmt = {"nombre": nombre, "que": que}
    else:
        return None
    evidencia = {"familia": "DEP", "ecosistema": eco, "paquete": nombre}
    if version:
        evidencia["version"] = version
    return Hallazgo(
        regla=regla, nivel=nivel, categoria="dependencia", algoritmo=alg,
        explicacion_es=es.format(**fmt), arreglo_es=arr_es.format(**fmt),
        explicacion_en=en.format(**fmt), arreglo_en=arr_en.format(**fmt),
        archivo=rel, linea=linea, fragmento=fragmento.strip()[:200], evidencia=evidencia,
    )


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?:([<>=!~]=?|===)\s*([^\s;#,]+))?")


def _requirements(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    for i, linea in enumerate(texto.splitlines(), 1):
        limpia = linea.split("#", 1)[0]
        if not limpia.strip() or limpia.lstrip().startswith("-"):
            continue
        m = _REQ.match(limpia)
        if m:
            h = _hallazgo("pypi", m.group(1), m.group(3), rel, i, linea)
            if h:
                salida.append(h)
    return salida


def _pyproject(texto: str, rel: str) -> list[Hallazgo]:
    """Busca dependencias en `[project] dependencies`, `[project.optional-dependencies]`,
    `[dependency-groups]`, `[build-system] requires` y `[tool.poetry.*dependencies]`.
    Se hace línea por línea para conservar el número de línea y no depender de
    tomllib (Python 3.10 no lo trae)."""
    salida: list[Hallazgo] = []
    seccion = ""
    en_lista = False

    def revisar(cadenas: list[str], i: int, linea: str) -> None:
        for c in cadenas:
            m = _REQ.match(c)
            if m:
                h = _hallazgo("pypi", m.group(1), m.group(3), rel, i, linea)
                if h:
                    salida.append(h)

    for i, linea in enumerate(texto.splitlines(), 1):
        s = linea.split("#", 1)[0].strip()
        sin_cadenas = re.sub(r"\"[^\"]*\"|'[^']*'", "", s)
        if en_lista:
            revisar(re.findall(r"[\"']([^\"']+)[\"']", s), i, linea)
            if "]" in sin_cadenas:
                en_lista = False
            continue
        m_sec = re.match(r"^\[([^\]]+)\]$", s)
        if m_sec:
            seccion = m_sec.group(1).strip()
            continue
        m = re.match(r"^([\w.\-\"']+)\s*=\s*(.*)$", s)
        if not m:
            continue
        clave = m.group(1).strip("\"'")
        valor = m.group(2)
        lista_dep = (
            (seccion == "project" and clave == "dependencies")
            or (seccion == "build-system" and clave == "requires")
            or seccion in ("project.optional-dependencies", "dependency-groups")
        )
        if lista_dep and valor.startswith("["):
            revisar(re.findall(r"[\"']([^\"']+)[\"']", valor), i, linea)
            en_lista = "]" not in re.sub(r"\"[^\"]*\"|'[^']*'", "", valor)
        elif re.match(r"^tool\.poetry\.(?:[\w.\-]+\.)?dependencies$", seccion) and clave.lower() != "python":
            v = re.search(r"[\"']([^\"']+)[\"']", valor)
            h = _hallazgo("pypi", clave, v.group(1) if v else None, rel, i, linea)
            if h:
                salida.append(h)
    return salida


def _package_json(texto: str, rel: str) -> list[Hallazgo]:
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    salida = []
    for seccion in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = datos.get(seccion) or {}
        if not isinstance(deps, dict):
            continue
        inicio = _buscar(texto, f'"{seccion}"')
        for nombre, version in deps.items():
            aguja = f'"{nombre}"'
            linea = _linea_de(texto, aguja, max(inicio, 0))
            frag = _lineas(texto)[linea - 1] if _lineas(texto) else aguja
            h = _hallazgo("npm", nombre, str(version), rel, linea, frag)
            if h:
                salida.append(h)
    return salida


def _go_mod(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    en_bloque = False
    for i, linea in enumerate(texto.splitlines(), 1):
        s = linea.split("//", 1)[0].strip()
        if s.startswith("require ("):
            en_bloque = True
            continue
        if en_bloque and s == ")":
            en_bloque = False
            continue
        m = None
        if en_bloque:
            m = re.match(r"^(\S+)\s+(\S+)", s)
        elif s.startswith("require "):
            m = re.match(r"^require\s+(\S+)\s+(\S+)", s)
        if m:
            h = _hallazgo("golang", m.group(1), m.group(2), rel, i, linea)
            if h:
                salida.append(h)
    return salida


def _pom(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", texto, re.S):
        bloque = m.group(1)
        g = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", bloque)
        a = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", bloque)
        v = re.search(r"<version>\s*([^<\s]+)\s*</version>", bloque)
        if not (g and a):
            continue
        pos = m.start(1) + a.start()
        linea = _numero_de_linea(texto, pos)
        h = _hallazgo("maven", f"{g.group(1)}:{a.group(1)}", v.group(1) if v else None, rel, linea,
                      _lineas(texto)[linea - 1])
        if h:
            salida.append(h)
    return salida


_GRADLE = re.compile(r"[\"']([\w.\-]+):([\w.\-]+)(?::([\w.\-+]+|\$\{[^}\"']+\}|\$[\w.]+))?[\"']")
# R21.1: notación de mapa de Groovy: `compile group: 'org.bouncycastle', name: 'bcprov-jdk15on', version: '1.70'`
_GRADLE_MAPA = re.compile(r"\bgroup\s*[:=]\s*[\"']([\w.\-]+)[\"']\s*,\s*name\s*[:=]\s*[\"']([\w.\-]+)[\"']"
                          r"(?:\s*,\s*version\s*[:=]\s*[\"']([\w.\-+]+|\$\{[^}\"']+\}|\$[\w.]+)[\"'])?")
# R21.1: sbt: `"org.bouncycastle" % "bcprov-jdk15on" % "1.70"` (con `%%` o `%%%` el artefacto lleva sufijo de Scala)
_SBT = re.compile(r"[\"']([\w.\-]+)[\"']\s*%{1,3}\s*[\"']([\w.\-]+)[\"'](?:\s*%\s*[\"']([\w.\-+]+)[\"'])?")
# R21.1: Clojure: `[org.bouncycastle/bcprov-jdk15on "1.70"]` (Leiningen) y `org.bouncycastle/bcprov-jdk15on {:mvn/version "1.70"}` (deps.edn)
_CLJ = re.compile(r"([A-Za-z][\w.\-]*)/([\w.\-]+)\s+(?:\"([\w.\-+]+)\"|\{[^{}]*?:mvn/version\s+\"([\w.\-+]+)\")")


def _sin_comentario_linea(linea: str, marca: str) -> str:
    """Quita el comentario de una línea de manifiesto (`//` en Groovy/sbt, `;` en Clojure) respetando las comillas."""
    comilla = ""
    for i, c in enumerate(linea):
        if comilla:
            if c == comilla:
                comilla = ""
        elif c in "\"'":
            comilla = c
        elif linea.startswith(marca, i):
            return linea[:i]
    return linea


def _gradle(texto: str, rel: str, props: Optional[dict] = None) -> list[Hallazgo]:
    """`props`: propiedades de gradle.properties (nombre -> (valor, línea, texto)) y `rel_props` va en la clave `__rel__`."""
    from . import dependencias_gradle as G
    activas = []
    en_bloque = False
    for i, linea in enumerate(texto.splitlines(), 1):
        # R21.1: los comentarios no cuentan (`//` y `/* */`)
        if en_bloque:
            if "*/" not in linea:
                continue
            linea, en_bloque = linea.split("*/", 1)[1], False
        activa = _sin_comentario_linea(linea, "//")
        if "/*" in activa:
            activa, en_bloque = activa.split("/*", 1)[0], "*/" not in activa.split("/*", 1)[1]
        activas.append((i, linea, activa))
    props = dict(props or {})
    rel_props = props.pop("__rel__", None)
    locales = G.definiciones_gradle(activas)
    salida = []
    for i, linea, activa in activas:
        for pat in (_GRADLE, _GRADLE_MAPA, _SBT):
            for m in pat.finditer(activa):
                version, donde, ln, frag = m.group(3), rel, i, linea
                if version and version.startswith("$"):
                    r = G.resolver(version, locales, props)
                    if r is None:
                        version = None  # variable que no se puede resolver: no se inventa versión
                    else:
                        version, ln, frag, de_props = r
                        donde = de_props if isinstance(de_props, str) else (rel_props if (de_props and rel_props) else rel)
                h = _hallazgo("maven", f"{m.group(1)}:{m.group(2)}", version, donde, ln, frag)
                if h:
                    salida.append(h)
    return salida


def _catalogo_gradle(texto: str, rel: str) -> list[Hallazgo]:
    """R22.5: `gradle/libs.versions.toml`. La línea es donde está la versión (en [versions] si usa `version.ref`)."""
    from . import dependencias_gradle as G
    salida = []
    for modulo, version, ln, frag in G.catalogo(texto):
        h = _hallazgo("maven", modulo, version, rel, ln, frag)
        if h:
            salida.append(h)
    return salida


def _clojure_deps(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    for i, linea in enumerate(texto.splitlines(), 1):
        for m in _CLJ.finditer(_sin_comentario_linea(linea, ";")):
            h = _hallazgo("maven", f"{m.group(1)}:{m.group(2)}", m.group(3) or m.group(4), rel, i, linea)
            if h:
                salida.append(h)
    return salida


_SECCION_CARGO = re.compile(
    r"^(?:workspace\.)?(?:dev-|build-)?dependencies$|^target\.[^\]]+\.(?:dev-|build-)?dependencies$")


# rustls: las funciones de Cargo que traen el proveedor aws-lc-rs (con X25519MLKEM768 por defecto).
# Cargo.toml de rustls 0.23.49: `aws_lc_rs`, su alias `aws-lc-rs`, `fips` y `prefer-post-quantum` activan `aws_lc_rs`.
_RUSTLS_AWS = {"aws_lc_rs", "aws-lc-rs", "fips", "prefer-post-quantum"}
T_RUSTLS_SIN_AWS = (
    "rustls {version} se pide con `default-features = false` y sin la función `aws_lc_rs`: queda sin el proveedor aws-lc-rs, que es el que "
    "ofrece el grupo híbrido X25519MLKEM768 (el proveedor `ring` no ofrece ML-KEM). El intercambio de llaves TLS no tendría protección "
    "contra computadoras cuánticas, salvo que otro crate (por ejemplo `rustls-post-quantum`) ponga ese grupo.",
    "Agrega la función `aws_lc_rs` (`features = [\"aws_lc_rs\"]`; `prefer-post-quantum` y `fips` también la activan) o el crate "
    "`rustls-post-quantum`, con rustls 0.23.22 o más nueva. Si ya lo pones en otro crate del proyecto, ignora este aviso.",
    "rustls {version} is requested with `default-features = false` and without the `aws_lc_rs` feature: it has no aws-lc-rs provider, "
    "which is the one offering the hybrid X25519MLKEM768 group (the `ring` provider has no ML-KEM). The TLS key exchange would have no "
    "protection against quantum computers, unless another crate (for example `rustls-post-quantum`) adds that group.",
    "Add the `aws_lc_rs` feature (`features = [\"aws_lc_rs\"]`; `prefer-post-quantum` and `fips` also enable it) or the `rustls-post-quantum` "
    "crate, with rustls 0.23.22 or newer. If you already do it in another crate of the project, ignore this notice.",
)
_SIN_AWS_NOMBRES = {"aws-lc-rs", "rustls-post-quantum"}


def _hallazgo_rustls_sin_aws(version: str, rel: str, linea: int, fragmento: str, por: str) -> Hallazgo:
    es, arr_es, en, arr_en = T_RUSTLS_SIN_AWS
    return Hallazgo(
        regla="PQC-DEP-023", nivel="amarillo", categoria="dependencia", algoritmo=f"rustls {version} sin aws_lc_rs".strip(),
        explicacion_es=es.format(version=version), arreglo_es=arr_es, explicacion_en=en.format(version=version), arreglo_en=arr_en,
        archivo=rel, linea=linea, fragmento=fragmento.strip()[:200],
        evidencia={"familia": "DEP", "ecosistema": "crates", "paquete": "rustls", "version": version, "evidencia": por})


def _cargo_atributos(cuerpo: str) -> dict:
    """version, default-features, features, package y workspace de una dependencia (tabla en línea o texto de la tabla)."""
    d: dict = {}
    m = re.search(r"\bversion\s*=\s*[\"']([^\"']+)[\"']", cuerpo)
    d["version"] = m.group(1) if m else None
    if d["version"] is None:
        m = re.match(r"\s*[\"']([^\"']+)[\"']\s*$", cuerpo)
        d["version"] = m.group(1) if m else None
    m = re.search(r"\bdefault[-_]features\s*=\s*(true|false)", cuerpo)
    d["default_features"] = None if not m else m.group(1) == "true"
    m = re.search(r"\bfeatures\s*=\s*\[([^\]]*)\]", cuerpo, re.S)
    d["features"] = {x.strip().strip("\"'") for x in m.group(1).split(",") if x.strip()} if m else set()
    m = re.search(r"\bpackage\s*=\s*[\"']([\w\-]+)[\"']", cuerpo)
    d["package"] = m.group(1) if m else None
    d["workspace"] = bool(re.search(r"\bworkspace\s*=\s*true", cuerpo))
    return d


def _cargo(texto: str, rel: str) -> list[Hallazgo]:
    """Cargo.toml: `[dependencies]` (línea o tabla en línea), `[dependencies.x]` (tabla aparte) y `[workspace.dependencies]`."""
    salida = []
    seccion, seccion_tabla = "", None   # seccion_tabla = (nombre, línea, cabecera, texto acumulado)
    deps: list[tuple[str, dict, int, str, bool]] = []   # (nombre, atributos, línea, fragmento, es_workspace)

    def cerrar() -> None:
        nonlocal seccion_tabla
        if seccion_tabla:
            nombre, num, cab, cuerpo, ws = seccion_tabla
            a = _cargo_atributos(cuerpo)
            deps.append((a["package"] or nombre, a, num, cab, ws))
        seccion_tabla = None

    for i, linea in enumerate(texto.splitlines(), 1):
        s = linea.split("#", 1)[0].strip()
        if not s:
            continue
        m = re.match(r"^\[\s*([^\]]+?)\s*\]$", s)
        if m:
            cerrar()
            seccion = m.group(1)
            m2 = re.match(r"^((?:workspace\.)?(?:dev-|build-)?dependencies|target\.[^\]]+?\.(?:dev-|build-)?dependencies)\.([\w\-]+)$", seccion)
            if m2:
                seccion_tabla = (m2.group(2), i, linea, "", m2.group(1).startswith("workspace."))
            continue
        if seccion_tabla:
            n_, num, cab, cuerpo, ws = seccion_tabla
            seccion_tabla = (n_, num, cab, cuerpo + "\n" + s, ws)
            continue
        if _SECCION_CARGO.match(seccion):
            m = re.match(r"^([\w\-]+)(?:\.workspace)?\s*=\s*(.*)$", s)
            if m:
                a = _cargo_atributos(m.group(2))
                deps.append((a["package"] or m.group(1), a, i, linea, seccion.startswith("workspace.")))
    cerrar()
    nombres = {n for n, *_ in deps}
    for nombre, a, num, frag, ws in deps:
        h = _hallazgo("crates", nombre, a["version"], rel, num, frag)
        if h:
            salida.append(h)
        # rustls (serie 0.23) sin la función aws_lc_rs. En `[workspace.dependencies]` no se mira: cada crate del
        # proyecto puede sumar funciones (`features = ["aws_lc_rs"]`) y aquí no se ven.
        t3 = _triple(a["version"])
        if (nombre == "rustls" and not ws and a["default_features"] is False and t3 and t3[:2] == (0, 23)
                and not (a["features"] & _RUSTLS_AWS) and "custom-provider" not in a["features"]
                and not (nombres & _SIN_AWS_NOMBRES)):
            salida.append(_hallazgo_rustls_sin_aws(a["version"], rel, num, frag, "default-features = false"))
    return salida


def _csproj(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    for m in re.finditer(r"<(?:PackageReference|PackageVersion|GlobalPackageReference)\b([^>]*?)(/?)>", texto, re.I):
        attrs = m.group(1)
        n = re.search(r"Include\s*=\s*\"([^\"]+)\"", attrs, re.I)
        if not n:
            continue
        v = re.search(r"Version\s*=\s*\"([^\"]+)\"", attrs, re.I)
        if not v and not m.group(2):
            v = re.search(r"<Version>\s*([^<\s]+)\s*</Version>", texto[m.end():m.end() + 300], re.I)
        linea = _numero_de_linea(texto, m.start())
        h = _hallazgo("nuget", n.group(1), v.group(1) if v else None, rel, linea, _lineas(texto)[linea - 1])
        if h:
            salida.append(h)
    for m in re.finditer(r"<package\b[^>]*\bid\s*=\s*\"([^\"]+)\"(?:[^>]*\bversion\s*=\s*\"([^\"]+)\")?", texto, re.I):
        linea = _numero_de_linea(texto, m.start())
        h = _hallazgo("nuget", m.group(1), m.group(2), rel, linea, _lineas(texto)[linea - 1])
        if h:
            salida.append(h)
    return salida


def _composer(texto: str, rel: str) -> list[Hallazgo]:
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    salida = []
    lineas = texto.splitlines()
    for seccion in ("require", "require-dev"):
        deps = datos.get(seccion) or {}
        if not isinstance(deps, dict):
            continue
        inicio = _buscar(texto, f'"{seccion}"')
        for nombre, version in deps.items():
            linea = _linea_de(texto, f'"{nombre}"', max(inicio, 0))
            h = _hallazgo("packagist", nombre, str(version), rel, linea, lineas[linea - 1] if lineas else nombre)
            if h:
                salida.append(h)
    return salida


def _gemfile(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    for i, linea in enumerate(texto.splitlines(), 1):
        m = re.match(r"^\s*gem\s+[\"']([\w.\-]+)[\"'](?:\s*,\s*[\"']([^\"']+)[\"'])?", linea.split("#", 1)[0])
        if m:
            h = _hallazgo("rubygems", m.group(1), m.group(2), rel, i, linea)
            if h:
                salida.append(h)
    return salida


def _pubspec(texto: str, rel: str) -> list[Hallazgo]:
    """pubspec.yaml: paquetes de `dependencies`, `dev_dependencies` y `dependency_overrides` (R19.11)."""
    salida, en = [], False
    for i, linea in enumerate(texto.splitlines(), 1):
        sin = linea.split("#", 1)[0].rstrip()
        if not sin.strip():
            continue
        if not sin.startswith((" ", "\t")):
            en = sin.rstrip(":") in ("dependencies", "dev_dependencies", "dependency_overrides") and sin.endswith(":")
            continue
        m = re.match(r"^  ([\w.\-]+)\s*:\s*(.*)$", sin)
        if en and m:
            ver = m.group(2).strip().strip("\"'")
            h = _hallazgo("pub", m.group(1), ver or None, rel, i, linea)
            if h:
                salida.append(h)
    return salida


def _package_swift(texto: str, rel: str) -> list[Hallazgo]:
    salida = []
    for i, linea in enumerate(texto.splitlines(), 1):
        m = re.search(r"\.package\s*\(\s*(?:name:\s*[\"']([^\"']+)[\"']\s*,\s*)?url:\s*[\"']([^\"']+)[\"']", linea)
        if not m:
            continue
        nombre = m.group(2).rstrip("/")
        nombre = nombre.rsplit("/", 1)[-1]
        nombre = nombre[:-4] if nombre.endswith(".git") else nombre
        v = re.search(r"(?:from:|exact:|\.upToNextMajor\(from:|\.upToNextMinor\(from:)\s*[\"']([^\"']+)[\"']", linea)
        h = _hallazgo("swiftpm", nombre, v.group(1) if v else None, rel, i, linea)
        if h:
            salida.append(h)
    return salida


# ---------------------------------------------------------------- archivos de bloqueo (R6.1)
def _lock_hallazgos(eco: str, items, texto: str, rel: str) -> list[Hallazgo]:
    """items: (nombre, versión, línea). Un hallazgo por paquete (el primero que aparece)."""
    lineas = texto.splitlines()
    vistos, salida = set(), []
    for nombre, version, num in items:
        if (nombre, version) in vistos:
            continue
        vistos.add((nombre, version))
        h = _hallazgo(eco, nombre, version, rel, num, lineas[num - 1] if 0 < num <= len(lineas) else nombre, exacta=True)
        if h:
            h.evidencia["archivo_bloqueo"] = True
            salida.append(h)
    return salida


def _lock_package_lock(texto, rel):
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    items = []
    for ruta, info in (datos.get("packages") or {}).items():
        if ruta and isinstance(info, dict) and "node_modules/" in ruta:
            nombre = ruta.rsplit("node_modules/", 1)[1]
            items.append((nombre, info.get("version"), _linea_de(texto, f'"{ruta}"')))

    def v1(deps):
        for nombre, info in (deps or {}).items():
            if isinstance(info, dict):
                items.append((nombre, info.get("version"), _linea_de(texto, f'"{nombre}"')))
                v1(info.get("dependencies"))
    if not datos.get("packages"):
        v1(datos.get("dependencies"))
    return _lock_hallazgos("npm", items, texto, rel)


def _lock_yarn(texto, rel):
    items, nombre_act = [], None
    for i, linea in enumerate(texto.splitlines(), 1):
        if linea and not linea[0].isspace() and not linea.startswith("#") and linea.rstrip().endswith(":"):
            primero = linea.rstrip()[:-1].split(",")[0].strip().strip("\"'")
            m = re.match(r"^(@?[^@\s]+)@", primero)
            nombre_act = m.group(1) if m else None
        elif nombre_act:
            m = re.match(r"^\s+version:?\s+[\"']?([^\"'\s]+)", linea)
            if m:
                items.append((nombre_act, m.group(1), i - 0))
                nombre_act = None
    return _lock_hallazgos("npm", items, texto, rel)


def _lock_pnpm(texto, rel):
    items = []
    en_paquetes = False
    for i, linea in enumerate(texto.splitlines(), 1):
        if re.match(r"^(packages|snapshots):\s*$", linea):
            en_paquetes = True
            continue
        if linea and not linea[0].isspace() and not linea.startswith("#"):
            en_paquetes = False
        if not en_paquetes:
            continue
        m = re.match(r"^\s{1,4}[\"']?/?((?:@[\w.\-]+/)?[\w.\-]+)(?:@|/)(\d[^:\"'()\s_]*)", linea)
        if m:
            items.append((m.group(1), m.group(2), i))
    return _lock_hallazgos("npm", items, texto, rel)


def _lock_toml_paquetes(eco, texto, rel):
    items, nombre, num = [], None, 0
    for i, linea in enumerate(texto.splitlines(), 1):
        s = linea.strip()
        if s == "[[package]]":
            nombre = None
            continue
        m = re.match(r"^name\s*=\s*[\"']([^\"']+)[\"']", s)
        if m:
            nombre, num = m.group(1), i
            continue
        m = re.match(r"^version\s*=\s*[\"']([^\"']+)[\"']", s)
        if m and nombre:
            items.append((nombre, m.group(1), num))
            nombre = None
    return _lock_hallazgos(eco, items, texto, rel)


def _lock_pipfile(texto, rel):
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    items = []
    for sec in ("default", "develop"):
        for nombre, info in (datos.get(sec) or {}).items():
            v = info.get("version") if isinstance(info, dict) else None
            items.append((nombre, (v or "").lstrip("=") or None, _linea_de(texto, f'"{nombre}"')))
    return _lock_hallazgos("pypi", items, texto, rel)


def _lock_go_sum(texto, rel):
    items = []
    for i, linea in enumerate(texto.splitlines(), 1):
        m = re.match(r"^(\S+)\s+(v[^\s/]+?)(/go\.mod)?\s+h1:", linea)
        if m and not m.group(3):  # las líneas `/go.mod h1:` son solo el grafo de módulos, no código que se use
            items.append((m.group(1), m.group(2), i))
    return _lock_hallazgos("golang", items, texto, rel)


def _lock_composer(texto, rel):
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return []
    items = []
    for sec in ("packages", "packages-dev"):
        for p in datos.get(sec) or []:
            if isinstance(p, dict) and p.get("name"):
                items.append((p["name"], p.get("version"), _linea_de(texto, f'"name": "{p["name"]}"')))
    return _lock_hallazgos("packagist", items, texto, rel)


def _lock_gemfile(texto, rel):
    items = []
    for i, linea in enumerate(texto.splitlines(), 1):
        m = re.match(r"^ {4}([\w.\-]+) \(([^)\s,]+)\)\s*$", linea)
        if m:
            items.append((m.group(1), m.group(2), i))
    return _lock_hallazgos("rubygems", items, texto, rel)


def _lock_pubspec(texto: str, rel: str) -> list[Hallazgo]:
    items, nombre, num = [], None, 0
    for i, linea in enumerate(texto.splitlines(), 1):
        m = re.match(r"^  ([\w.\-]+):\s*$", linea)
        if m:
            nombre, num = m.group(1), i
            continue
        m = re.match(r"^    version:\s*[\"']?([^\"'\s]+)", linea)
        if m and nombre:
            items.append((nombre, m.group(1), num))
            nombre = None
    return _lock_hallazgos("pub", items, texto, rel)


def _lock_rustls_sin_aws(texto: str, rel: str) -> list[Hallazgo]:
    """Cargo.lock: rustls 0.23.22 o más nueva cuyas dependencias no incluyen aws-lc-rs (usa otro proveedor, por ejemplo ring)
    y ningún paquete del bloqueo es aws-lc-rs ni rustls-post-quantum."""
    paquetes, actual = [], None
    for i, linea in enumerate(texto.splitlines(), 1):
        if linea.strip() == "[[package]]":
            actual = {"deps": [], "num": i, "en_deps": False}
            paquetes.append(actual)
            continue
        if actual is None:
            continue
        m = re.match(r"^name\s*=\s*[\"']([^\"']+)[\"']", linea)
        if m:
            actual["nombre"], actual["num"] = m.group(1), i
        m = re.match(r"^version\s*=\s*[\"']([^\"']+)[\"']", linea)
        if m:
            actual["version"] = m.group(1)
        if re.match(r"^dependencies\s*=\s*\[", linea):
            actual["en_deps"] = actual["tiene_deps"] = True
        if actual["en_deps"]:
            actual["deps"] += re.findall(r"[\"']([\w\-]+)(?: [^\"']*)?[\"']", linea.split("=", 1)[-1] if "=" in linea else linea)
            if "]" in linea:
                actual["en_deps"] = False
    nombres = {p.get("nombre") for p in paquetes}
    if nombres & _SIN_AWS_NOMBRES:
        return []
    salida = []
    lineas = texto.splitlines()
    for p in paquetes:
        t3 = _triple(p.get("version"))
        if p.get("nombre") == "rustls" and t3 and t3[:2] == (0, 23) and t3[2] is not None and t3[2] >= RUSTLS_MINIMA[2]:
            if p.get("tiene_deps") and "aws-lc-rs" not in p["deps"]:   # un rustls real siempre lista dependencias
                h = _hallazgo_rustls_sin_aws(p["version"], rel, p["num"], lineas[p["num"] - 1], "Cargo.lock")
                h.evidencia["archivo_bloqueo"] = True
                salida.append(h)
    return salida


def _lockfile(n: str, texto: str, rel: str) -> list[Hallazgo]:
    if n == "pubspec.lock":
        return _lock_pubspec(texto, rel)
    if n in ("package-lock.json", "npm-shrinkwrap.json"):
        return _lock_package_lock(texto, rel)
    if n == "yarn.lock":
        return _lock_yarn(texto, rel)
    if n == "pnpm-lock.yaml":
        return _lock_pnpm(texto, rel)
    if n == "poetry.lock":
        return _lock_toml_paquetes("pypi", texto, rel)
    if n == "cargo.lock":
        return _lock_toml_paquetes("crates", texto, rel) + _lock_rustls_sin_aws(texto, rel)
    if n == "pipfile.lock":
        return _lock_pipfile(texto, rel)
    if n == "go.sum":
        return _lock_go_sum(texto, rel)
    if n == "composer.lock":
        return _lock_composer(texto, rel)
    return _lock_gemfile(texto, rel)


# ---------------------------------------------------------------- OpenSSL en Dockerfile (R6.1)
_PAQ_SSL = r"(?:openssl|libssl-dev|libssl3|openssl-dev|openssl-devel)"
_DOCKER_PATRONES = (
    re.compile(r"\b(?:ENV|ARG)\s+OPENSSL_(?:VERSION|VER)\s*[= ]\s*[\"']?(\d+\.\d+(?:\.\d+)?[a-z]?)", re.I),
    re.compile(r"(?<![\w-])" + _PAQ_SSL + r"=(?:\d+:)?(\d+\.\d+(?:\.\d+)?[a-z]?)"),
    re.compile(r"(?<![\w-])" + _PAQ_SSL + r"-(\d+\.\d+(?:\.\d+)?[a-z]?)(?:\.tar\.gz|-r\d)"),
    re.compile(r"^\s*FROM\s+(?:\S*/)?openssl[\w.\-]*:v?(\d+\.\d+(?:\.\d+)?[a-z]?)", re.I),
)


def hallazgo_openssl(version: str, rel: str, linea: int, fragmento: str, ecosistema: str) -> Hallazgo:
    """PQC-DEP-003: OpenSSL anterior a OPENSSL_MINIMA (amarillo, versión por confirmar)."""
    fmt = {"version": version, "minima": ".".join(map(str, OPENSSL_MINIMA))}
    es, arr_es, en, arr_en = T_OPENSSL
    return Hallazgo(
        regla="PQC-DEP-003", nivel="amarillo", categoria="dependencia",
        algoritmo=f"OpenSSL {version} (anterior a {fmt['minima']}, por confirmar)",
        explicacion_es=es.format(**fmt), arreglo_es=arr_es.format(**fmt),
        explicacion_en=en.format(**fmt), arreglo_en=arr_en.format(**fmt),
        archivo=rel, linea=linea, fragmento=fragmento.strip()[:200],
        evidencia={"familia": "DEP", "ecosistema": ecosistema, "paquete": "openssl",
                   "version": version, "por_confirmar": True})


def escanear_dockerfile(texto: str, rel: str) -> list[Hallazgo]:
    """OpenSSL con versión fijada y anterior a OPENSSL_MINIMA (amarillo, versión por confirmar).
    Solo lo que está escrito en el archivo: no se adivina la versión que trae una imagen base."""
    salida, vistos = [], set()
    logico, inicio = "", 0
    bloques = []
    for i, linea in enumerate(texto.splitlines(), 1):
        if not logico:
            inicio = i
        if linea.rstrip().endswith("\\"):
            logico += linea.rstrip()[:-1] + " "
            continue
        bloques.append((inicio, logico + linea))
        logico = ""
    if logico:
        bloques.append((inicio, logico))
    for num, bloque in bloques:
        if bloque.lstrip().startswith("#"):
            continue
        for pat in _DOCKER_PATRONES:
            for m in pat.finditer(bloque):
                v = _version(m.group(1))
                if v is None or v >= OPENSSL_MINIMA or (num, m.group(1)) in vistos:
                    continue
                vistos.add((num, m.group(1)))
                salida.append(hallazgo_openssl(m.group(1), rel, num, bloque, "docker"))
    return salida


def escanear_manifiesto(nombre: str, texto: str, rel: str, props: Optional[dict] = None) -> list[Hallazgo]:
    """`props`: propiedades de gradle.properties ya leídas (solo para build.gradle[.kts]; ver `dependencias_gradle`)."""
    from . import dependencias_runtime  # versión del lenguaje sin TLS híbrido (R19.26)
    return _escanear_manifiesto(nombre, texto, rel, props) + dependencias_runtime.escanear(nombre, texto, rel)


def _escanear_manifiesto(nombre: str, texto: str, rel: str, props: Optional[dict] = None) -> list[Hallazgo]:
    n = nombre.lower()
    if n.endswith(".versions.toml"):
        return _catalogo_gradle(texto, rel)
    if n in LOCKFILES:
        return _lockfile(n, texto, rel)
    if n in ("cmakelists.txt", "conanfile.txt", "vcpkg.json", "meson.build") or n.endswith((".cmake", ".wrap")):
        from . import dependencias_cpp  # C/C++ (R19.1)
        return dependencias_cpp.escanear(nombre, texto, rel)
    if n == "pyproject.toml":
        return _pyproject(texto, rel)
    if n == "package.json":
        return _package_json(texto, rel)
    if n == "go.mod":
        return _go_mod(texto, rel)
    if n == "pom.xml":
        return _pom(texto, rel)
    if n == "cargo.toml":
        return _cargo(texto, rel)
    if n.endswith(EXT_MANIFIESTO) or n in ("directory.packages.props", "packages.config"):
        return _csproj(texto, rel)
    if n == "composer.json":
        return _composer(texto, rel)
    if n == "gemfile":
        return _gemfile(texto, rel)
    if n == "package.swift":
        return _package_swift(texto, rel)
    if n == "pubspec.yaml":
        return _pubspec(texto, rel)
    if n.startswith("build.gradle") or n.endswith((".gradle", ".gradle.kts", ".sbt")) or n in ("build.sc", "dependencies.scala"):
        return _gradle(texto, rel, props)
    if n in ("project.clj", "deps.edn", "bb.edn"):
        return _clojure_deps(texto, rel)
    if n.startswith("requirements"):
        return _requirements(texto, rel)
    return []
