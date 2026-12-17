"""Reglas específicas por lenguaje (Rust, C#, PHP, Ruby, Kotlin, Swift, C/C++, VB.NET, VB6,
Delphi/Object Pascal, Perl y Lua).

Se aplican ADEMÁS de las genéricas de `reglas.py`, y van antes que ellas: así
`RSA.Create(2048)` (C#) o `RsaPrivateKey::new(&mut rng, 2048)` (Rust) salen con
su regla propia, y nombres que la regla genérica no ve (`ECDiffieHellman`,
`k256::`, `Insecure.SHA1`, `EVP_PKEY_EC`, `XWing`...) también se marcan.

También viven aquí:
  - el tamaño de llave por lenguaje (`private_key_bits`, `kSecAttrKeySizeInBits`...)
  - las huellas típicas de cada lenguaje (`md5_file`, `Digest::SHA1.file`...)
  - el recorte de los comentarios de licencia del encabezado de un archivo
  - los comentarios de VB (`'`, `Rem`), Delphi (`//`, `{ }`, `(* *)`), Perl (`#`, POD,
    `__END__`) y Lua (`--`, `--[[ ]]`), que no tienen estilo propio en el motor

Todo este archivo fue escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re
from typing import Optional

from .. import semaforo_uso as _uso   # O-078: criterio único de TLS 1.2 fijo
from . import reglas as _R
from .reglas import _HIBRIDO_RE, Regla, _nombrar_pq, _r, _regla

# extensión -> lenguaje (solo los que tienen reglas propias)
POR_EXTENSION = {
    ".rs": "rust", ".cs": "csharp", ".php": "php", ".phtml": "php",
    ".rb": "ruby", ".rake": "ruby", ".gemspec": "ruby",
    ".swift": "swift", ".kt": "kotlin", ".kts": "kotlin",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c", ".m": "c", ".mm": "c",
    # R15.1: lenguajes comunes en empresas chicas y medianas de México
    ".vb": "vbnet", ".bas": "vb6", ".cls": "vb6", ".frm": "vb6",
    ".pas": "delphi", ".dpr": "delphi",
    ".pl": "perl", ".pm": "perl", ".t": "perl",
    ".lua": "lua",
    # R19.11: Android en Java y Flutter/Dart
    ".java": "java", ".dart": "dart",
    # R19.46: Erlang y Elixir
    ".erl": "erlang", ".hrl": "erlang", ".escript": "erlang", ".ex": "elixir", ".exs": "elixir",
    # R21.1: Scala, Groovy (y Jenkinsfile) y Clojure; Kotlin y Java ya estaban
    ".scala": "scala", ".sc": "scala", ".sbt": "scala",
    ".groovy": "groovy", ".gradle": "groovy",
    ".clj": "clojure", ".cljs": "clojure", ".cljc": "clojure", ".edn": "clojure",
}


def lenguaje_de(nombre: str) -> Optional[str]:
    n = nombre.lower()
    if n in ("rakefile", "gemfile"):
        return "ruby"
    if n == "jenkinsfile" or n.startswith("jenkinsfile."):   # R21.1: la canalización de Jenkins es Groovy
        return "groovy"
    i = n.rfind(".")
    return POR_EXTENSION.get(n[i:]) if i >= 0 else None


# --------------------------------------------------------------------- nombres
def _n(alg: str, fam: str, prim: str):
    return lambda m: (alg, fam, prim)


def _curva_de(texto: str) -> Optional[str]:
    t = texto.lower().replace("-", "").replace("_", "")
    m = re.search(r"(?:secp|prime|nistp|p)(192|224|256|384|521)(?:r1|v1)?(?![0-9k])", t)
    if m:
        return f"ECC P-{m.group(1)}"
    if "secp256k1" in t or "k256" in t:
        return "ECC secp256k1"
    return None


def _nombrar_ec_generico(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0)
    low = t.lower().replace("-", "").replace("_", "")
    if low.startswith("opensslkeytype"):     # PHP: OPENSSL_KEYTYPE_X25519, _ED25519, _X448, _ED448 (php-src, openssl.stub.php)
        t = low[len("opensslkeytype"):]
        return {"x25519": ("X25519", "ECC", "key-agree"), "ed25519": ("Ed25519", "ECC", "signature"),
                "x448": ("X448", "ECC", "key-agree"), "ed448": ("Ed448", "ECC", "signature")}.get(
                    t, ("ECC", "ECC", "other"))
    if low.startswith("sodiumcryptosign"):
        return "Ed25519", "ECC", "signature"
    if low.startswith(("sodiumcryptobox", "sodiumcryptokx", "sodiumcryptoscalarmult")):
        return "X25519", "ECC", "key-agree"
    if "448" in low:
        return ("X448", "ECC", "key-agree") if "x448" in low else ("Ed448", "ECC", "signature")
    if "25519" in low:
        if "keyagreement" in low or "agreement" in low or low.startswith("x25519"):
            return "X25519", "ECC", "key-agree"
        if low.startswith("curve25519"):
            return "Curve25519", "ECC", "other"
        return "Ed25519", "ECC", "signature"
    curva = _curva_de(t)
    if curva:
        # O-074: si el texto también dice que firma (ECDSA, Signing), el uso se ve: firma (amarillo).
        firma = ("ecdsa" in low or "sign" in low.replace("assign", "")) and not ("ecdh" in low or "agreement" in low)
        return curva, "ECC", "signature" if firma else "other"
    if "ecdh" in low or "diffiehellman" in low or "agreement" in low:
        return "ECDH", "ECC", "key-agree"
    if "ecdsa" in low or "sign" in low.replace("assign", ""):
        return "ECDSA", "ECC", "signature"
    return "ECC", "ECC", "other"


def _nombrar_tls_ver(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0).lower().replace("_", "").replace(".", "")
    if "ssl2" in t or "sslv2" in t or "ssl2" in t:
        return "SSLv2", "TLS", "protocol"
    if "ssl3" in t or "sslv3" in t or "ksslprotocol3" in t:
        return "SSLv3", "TLS", "protocol"
    if re.search(r"(tls11|tlsv11|tlsv1_?1|ktlsprotocol11)", t) or t.endswith("tls11"):
        return "TLS 1.1", "TLS", "protocol"
    return "TLS 1.0", "TLS", "protocol"


def _nombrar_dh_dsa(m: re.Match) -> tuple[str, str, str]:
    if "dsa" in m.group(0).lower() and "dh" not in m.group(0).lower().replace("dsa", ""):
        return "DSA", "DSA", "signature"
    return "DH", "DH", "key-agree"


def _nombrar_pq_ext(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0)
    low = t.lower().replace("-", "").replace("_", "")
    if "xwing" in low:
        return "X-Wing (X25519 + ML-KEM-768)", "PQ", "kem"
    if "falcon" in low:
        return "FN-DSA", "PQ", "signature"
    if "fips203" in low:
        return "ML-KEM", "PQ", "kem"
    if "fips204" in low:
        return "ML-DSA", "PQ", "signature"
    if "fips205" in low or "sphincs" in low:
        return "SLH-DSA", "PQ", "signature"
    return _nombrar_pq(m)


def _nombrar_win_ec(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0).upper()
    firma = "DSA" in t
    base = "ECDSA" if firma else "ECDH"
    return (f"{base} P-{m.group('c')}" if m.group("c") else base), "ECC", ("signature" if firma else "key-agree")


def _nombrar_perl_ec(m: re.Match) -> tuple[str, str, str]:
    n = m.group("n")
    if n.endswith("Ed25519"):
        return "Ed25519", "ECC", "signature"
    if n.endswith(("X25519", "Curve25519")):
        return "X25519", "ECC", "key-agree"
    return (_curva_de(m.group("c")) if m.group("c") else None) or "ECC", "ECC", "other"


# ----------------------------------------------------------------------- reglas
def _l(id_: str, langs: tuple[str, ...], nivel: str, familia: str, algoritmo: str, patron: str, textos: str,
       primitiva: str = "unknown", nombrar=None, fmt: Optional[dict] = None, flags: int = 0,
       salvo_archivo: Optional[re.Pattern] = None) -> Regla:
    return _regla(id_, nivel, familia, algoritmo, _r(patron, flags), textos, primitiva=primitiva,
                  nombrar=nombrar, fmt=fmt, lenguajes=langs, salvo_archivo=salvo_archivo)


RUST = ("rust",)
CSHARP = ("csharp", "vbnet")    # las clases de .NET se llaman igual en C# y en VB.NET
PHP = ("php",)
RUBY = ("ruby",)
SWIFT = ("swift",)
KOTLIN = ("kotlin",)
JAVA = ("java",)
JCA = ("java", "kotlin", "scala", "groovy")   # R39: las clases `*Spec` de JCA se escriben igual en estos cuatro
DART = ("dart",)
C = ("c", "delphi")             # Delphi llama a OpenSSL con los mismos nombres (encabezados de Indy)
WINDOWS = ("c", "vb6", "vbnet", "delphi")   # CryptoAPI / CNG / CAPICOM de Windows
DELPHI = ("delphi",)
PERL = ("perl",)
LUA = ("lua",)
SCALA_GROOVY_CLJ = ("scala", "groovy", "clojure")   # R21.1: misma JCA/BouncyCastle de Java, otra sintaxis
ERLANG = ("erlang", "elixir")   # R19.46: los dos usan las mismas librerías de la máquina virtual (crypto, public_key, ssl)

# Textos propios de R19.46 (se agregan a la tabla de textos de `reglas.py`).
_R.T.update({
    "PHP_SIGN_SHA1": (
        "`openssl_sign` / `openssl_verify` sin el parámetro del algoritmo usan SHA-1: en php-src (`ext/openssl`, "
        "`openssl.stub.php`) el valor por defecto de `$algorithm` es `OPENSSL_ALGO_SHA1`. SHA-1 ya está roto hoy (se "
        "pueden fabricar colisiones) y la firma sigue siendo de una llave clásica (RSA o curva elíptica).",
        "Pasa el algoritmo a propósito: `OPENSSL_ALGO_SHA256` o, mejor, `OPENSSL_ALGO_SHA384`. La firma con RSA o EC "
        "sigue sin ser postcuántica: deja el algoritmo configurable para cambiar a ML-DSA cuando tu PHP y tu OpenSSL "
        "(3.5 o más nuevo) lo ofrezcan; `ext/openssl` de php-src no trae ML-DSA a 2026-12-13.",
        "`openssl_sign` / `openssl_verify` without the algorithm parameter use SHA-1: in php-src (`ext/openssl`, "
        "`openssl.stub.php`) the default of `$algorithm` is `OPENSSL_ALGO_SHA1`. SHA-1 is already broken today "
        "(collisions can be crafted) and the signature is still made with a classical key (RSA or elliptic curve).",
        "Pass the algorithm on purpose: `OPENSSL_ALGO_SHA256` or, better, `OPENSSL_ALGO_SHA384`. An RSA or EC signature "
        "is still not post-quantum: keep the algorithm configurable so you can switch to ML-DSA when your PHP and your "
        "OpenSSL (3.5 or newer) offer it; php-src `ext/openssl` has no ML-DSA as of 2026-12-13.",
    ),
    "PHP_SEAL": (
        "`openssl_seal` / `openssl_open` envuelven la llave simétrica con la llave pública de cada destinatario "
        "(`EVP_SealInit` / `EVP_OpenInit` en php-src, `ext/openssl`). Si esas llaves son RSA o de curva elíptica, la "
        "envoltura se rompe con una computadora cuántica: lo que se cifra hoy se puede guardar y abrir después.",
        "Revisa qué llaves usan los destinatarios. `ext/openssl` de php-src no trae ML-KEM a 2026-12-13: mientras tu "
        "pila no lo ofrezca, usa RSA de 3072 bits o más, un cifrado simétrico de 256 bits y deja el algoritmo "
        "configurable para cambiar a ML-KEM.",
        "`openssl_seal` / `openssl_open` wrap the symmetric key with each recipient's public key (`EVP_SealInit` / "
        "`EVP_OpenInit` in php-src, `ext/openssl`). If those keys are RSA or elliptic curve, the wrapping is broken by "
        "a quantum computer: what is encrypted today can be stored and opened later.",
        "Check which keys the recipients use. php-src `ext/openssl` has no ML-KEM as of 2026-12-13: until your stack "
        "offers it, use RSA of 3072 bits or more, a 256-bit symmetric cipher, and keep the algorithm configurable so "
        "you can switch to ML-KEM.",
    ),
    "PHP_SSH2": (
        "`SSH2` / `SFTP` de phpseclib negocian el intercambio de llaves con curve25519, ecdh-sha2-nistp* y "
        "Diffie-Hellman: la lista de `getSupportedKEXAlgorithms()` (phpseclib 4.0.4) no incluye ningún intercambio "
        "postcuántico (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`). Estas sesiones SSH no quedan protegidas contra "
        "«guardar hoy, descifrar después».",
        "phpseclib no tiene cómo activarlo. Para transferencias sensibles usa el cliente `ssh` / `sftp` de OpenSSH 9.9 o "
        "más nuevo (`mlkem768x25519-sha256`) y revisa `KexAlgorithms` en el servidor.",
        "phpseclib's `SSH2` / `SFTP` negotiate the key exchange with curve25519, ecdh-sha2-nistp* and Diffie-Hellman: "
        "the `getSupportedKEXAlgorithms()` list (phpseclib 4.0.4) has no post-quantum exchange "
        "(`mlkem768x25519-sha256`, `sntrup761x25519-sha512`). These SSH sessions are not protected against "
        "\"store now, decrypt later\".",
        "phpseclib has no way to turn it on. For sensitive transfers use the OpenSSH `ssh` / `sftp` client 9.9 or newer "
        "(`mlkem768x25519-sha256`) and check `KexAlgorithms` on the server.",
    ),
})

_B = r"(?<![A-Za-z0-9_])"      # borde izquierdo sin guion bajo (para crates y funciones)

VERDES_LENG: list[Regla] = [
    _l("PQC-PQ-010", RUST + C + CSHARP + SWIFT + KOTLIN + PHP + RUBY, "verde", "PQ", "ML-KEM",
       r"(?<![A-Za-z0-9])(?:XWing(?:MLKEM768X25519)?|X-Wing|fips20[345]|pqcrypto[_-](?!kyber)\w+|libcrux[_-]ml[_-](?:kem|dsa)"
       r"|pqc[_-]dilithium)(?![A-Za-z0-9])",
       "PQ", primitiva="kem", nombrar=_nombrar_pq_ext, fmt={"alg": "ML-KEM / ML-DSA"}, flags=re.IGNORECASE),
]

def _nombrar_erlang_ec(m: re.Match) -> tuple[str, str, str]:
    """Erlang/Elixir: `crypto:generate_key(ecdh, secp256r1)`, `eddsa`/`ed25519`, `x25519`... -> nombre normalizado."""
    d = m.groupdict()
    curva = d.get("c") or d.get("c2") or ""
    low = curva.lower()
    if low in ("x25519", "x448"):
        return low.upper(), "ECC", "key-agree"
    if low in ("ed25519", "ed448"):
        return ("Ed25519" if low == "ed25519" else "Ed448"), "ECC", "signature"
    if d.get("t") in ("eddh", "eddsa") and not low:
        return ("EdDSA" if d["t"] == "eddsa" else "X25519/X448"), "ECC", "other"
    return (_curva_de(curva) or "ECC"), "ECC", "other"


CLASICAS_LENG: list[Regla] = [
    # ============================== Rust ==============================
    _l("PQC-RS-001", RUST, "rojo", "RSA", "RSA",
       r"\b(?:RsaPrivateKey|RsaPublicKey|RsaKeyPair|Rsa::generate|openssl::rsa|rsa::(?:pkcs1v15|pkcs1|pss|oaep)"
       r"|RSA_(?:PKCS1|PSS)_\w+|RSA_PSS_SHA\d+|KeySize::Rsa(?:2048|3072|4096|8192))\b", "RSA", primitiva="pke"),
    _l("PQC-RS-002", RUST, "rojo", "ECC", "ECC",
       r"\b(?:p256|p384|p521|k256)::\w+|\b(?:ed25519|x25519|curve25519)[_-]dalek\b|\bed25519_compact\b"
       r"|\bECDSA_P(?:256|384|521)\w*|\bECDH_P(?:256|384)\b|\bEcdsaKeyPair\b|\bEd25519KeyPair\b"
       r"|\bring::agreement\b|\bagreement::X25519\b|\bsecp256k1::\w+|\bsignature::ED25519\b",
       "ECC", primitiva="signature", nombrar=_nombrar_ec_generico),
    # ============================== C# / .NET ==============================
    _l("PQC-CS-001", CSHARP, "rojo", "RSA", "RSA",
       r"\bRSA\.Create\b|\bRSA(?:CryptoServiceProvider|Cng|OpenSsl|SignaturePadding|EncryptionPadding|Parameters"
       r"|PKCS1\w+|OAEP\w*)\b|\bRsa(?:KeyPairGenerator|KeyGenerationParameters|SecurityKey|Engine)\b"
       r"|\bRSA\.(?:ImportParameters|ImportFromPem|ExportRSA\w*)\b|\bGetRSA(?:Public|Private)Key\b|\bCngAlgorithm\.Rsa\b|\bPKCS1MaskGenerationMethod\b",
       "RSA", primitiva="pke"),
    _l("PQC-CS-002", CSHARP, "rojo", "ECC", "ECC",
       r"\bECDsa(?:Cng|OpenSsl)?\b|\bECDiffieHellman\w*|\bECCurve\b|\bECParameters\b|\bECDomainParameters\b"
       r"|\bECKeyPairGenerator\b|\bEC(?:Private|Public)KeyParameters\b|\bEd25519\w*|\bX25519\w*"
       r"|\bnistP(?:256|384|521)\b|\bECDsaSecurityKey\b|\bGetECDsa(?:Public|Private)Key\b"
       r"|\bCngAlgorithm\.ECD(?:sa|iffieHellman)P(?:256|384|521)\b|\bCngKeyBlobFormat\.Ecc\w+\b",
       "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    _l("PQC-CS-003", CSHARP, "rojo", "DH", "DH",
       r"\bDH(?:KeyPairGenerator|BasicKeyPairGenerator|Parameters|PublicKeyParameters|PrivateKeyParameters)\b"
       r"|\bDSA(?:CryptoServiceProvider|Cng|OpenSsl)\b|\bDsa(?:KeyPairGenerator|Signer)\b",
       "DH", primitiva="key-agree", nombrar=_nombrar_dh_dsa),
    _l("PQC-CS-004", CSHARP, "rojo", "TLS", "TLS 1.0",
       r"\b(?:SslProtocols|SecurityProtocolType)\.(?:Ssl2|Ssl3|Tls|Tls11)\b", "TLS_VIEJO",
       primitiva="protocol", nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}),
    _l("PQC-CS-005", CSHARP, _uso.nivel(_uso.SECRETO), "TLS", "TLS 1.2",
       r"\b(?:SslProtocols|SecurityProtocolType)\.Tls12\b", "TLS12", primitiva="protocol",
       nombrar=_n("TLS 1.2", "TLS", "protocol")),
    _l("PQC-CS-006", CSHARP, "rojo", "TLS", "Verificación de certificados apagada",
       r"\b(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback)\s*\+?=\s*"
       r"(?:\([^()]*\)\s*=>\s*true\b|delegate\s*(?:\([^()]*\))?\s*\{\s*return\s+true\b|Function\s*\([^()]*\)\s*True\b)"
       r"|\bDangerousAcceptAnyServerCertificateValidator\b",
       "VERIFICACION_APAGADA", primitiva="protocol", flags=re.IGNORECASE),
    # ============================== PHP ==============================
    _l("PQC-PHP-001", PHP, "rojo", "RSA", "RSA",
       r"\bOPENSSL_KEYTYPE_RSA\b|phpseclib[34]?\\Crypt\\RSA\b|\bRSA::(?:createKey|load\w*|loadPrivateKey|loadPublicKey)\b"
       r"|\bCrypt_RSA\b|\bopenssl_(?:public|private)_(?:encrypt|decrypt)\s*\("
       r"|\bopenssl_pkey_new\s*\(\s*(?:\)|\[?\s*['\"]private_key_bits)",
       "RSA", primitiva="pke"),
    _l("PQC-PHP-002", PHP, "rojo", "ECC", "ECC",
       r"\bOPENSSL_KEYTYPE_EC\b(?:[^\n]*?(?P<c>prime\d{3}v1|secp\d{3}[rk]1))?|\bphpseclib[34]?\\Crypt\\EC\b"
       r"|\bEC::createKey\b|\bopenssl_pkey_derive\b|\bOPENSSL_KEYTYPE_(?:X25519|ED25519|X448|ED448)\b|\bsodium_crypto_(?:sign|box|kx|scalarmult)\w*",
       # O-074: sin curva, el uso sale del nombre (sodium_crypto_sign firma; box/kx intercambian llaves).
       "ECC", primitiva="other", nombrar=lambda m: ((_curva_de(m.group("c")), "ECC", "other") if m.group("c") else
                                                  _nombrar_ec_generico(m))),
    _l("PQC-PHP-003", PHP, "rojo", "DH", "DH",
       r"\bOPENSSL_KEYTYPE_(?:DH|DSA)\b|\bopenssl_dh_compute_key\b|\bphpseclib[34]?\\Crypt\\(?:DH|DSA)\b",
       "DH", primitiva="key-agree",
       nombrar=lambda m: (("DSA", "DSA", "signature") if "DSA" in m.group(0) else ("DH", "DH", "key-agree"))),
    _l("PQC-PHP-004", PHP, "rojo", "TLS", "TLS 1.0",
       r"\bSTREAM_CRYPTO_METHOD_(?:SSLv2|SSLv3|TLSv1_0|TLSv1_1)(?:_CLIENT|_SERVER)?\b"
       r"|\bCURL_SSLVERSION_(?:SSLv2|SSLv3|TLSv1_0|TLSv1_1|TLSv1)\b", "TLS_VIEJO",
       primitiva="protocol", nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}),
    # R19.46: openssl_sign/verify con SHA-1 por defecto, openssl_seal y phpseclib SSH
    _l("PQC-PHP-005", PHP, "rojo", "SHA1", "SHA-1 (por defecto de openssl_sign)",
       r"\bopenssl_(?:sign|verify)\s*\(\s*[^,()\n]+,\s*&?[^,()\n]+,\s*[^,()\n]+\)", "PHP_SIGN_SHA1",
       primitiva="hash", nombrar=lambda m: ("SHA-1", "SHA1", "hash")),
    _l("PQC-PHP-006", PHP, "amarillo", "RSA", "openssl_seal con llaves clásicas",
       r"\bopenssl_(?:seal|open)\s*\(", "PHP_SEAL", primitiva="pke",
       nombrar=lambda m: ("RSA/EC (openssl_seal)", "RSA", "pke")),
    _l("PQC-PHP-007", PHP, "amarillo", "TLS", "SSH sin intercambio postcuántico",
       r"\bnew\s+(?:\\?phpseclib[34]?\\Net\\)?(?:SSH2|SFTP)\s*\(|\bphpseclib[34]?\\Net\\(?:SSH2|SFTP)\b", "PHP_SSH2",
       primitiva="protocol", nombrar=lambda m: ("SSH sin KEX postcuántico", "TLS", "protocol")),
    # ============================== Ruby ==============================
    _l("PQC-RB-001", RUBY, "rojo", "RSA", "RSA",
       r"\bOpenSSL::PKey::RSA\b|\bJWT\.(?:encode|decode)\b[^\n]*['\"]RS\d{3}['\"]|\bOpenSSL::PKey\.generate_key\(\s*['\"]RSA['\"]",
       "RSA", primitiva="pke"),
    _l("PQC-RB-002", RUBY, "rojo", "ECC", "ECC",
       r"\bOpenSSL::PKey::EC(?:::Point)?\b(?:[^\n]*?(?P<c>prime\d{3}v1|secp\d{3}[rk]1))?|\bOpenSSL::PKey::(?:X25519|Ed25519)\b"
       r"|\bRbNaCl::(?:Signatures::Ed25519|GroupElement|PrivateKey|Box)\b|\bOpenSSL::PKey\.generate_key\(\s*['\"](?:EC|X25519|ED25519)['\"]",
       "ECC", primitiva="other", nombrar=lambda m: (_curva_de(m.group("c")) if m.groupdict().get("c") else
                                                  _nombrar_ec_generico(m)[0], "ECC", "other")),
    _l("PQC-RB-003", RUBY, "rojo", "DH", "DH",
       r"\bOpenSSL::PKey::(?:DH|DSA)\b", "DH", primitiva="key-agree",
       nombrar=lambda m: (("DSA", "DSA", "signature") if m.group(0).endswith("DSA") else ("DH", "DH", "key-agree"))),
    _l("PQC-RB-004", RUBY, "rojo", "TLS", "TLS 1.0",
       r"(?<![A-Za-z0-9])(?:OpenSSL::SSL::)?(?:SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)\b|:(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b",
       "TLS_VIEJO", primitiva="protocol", nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}),
    # ============================== Swift ==============================
    _l("PQC-SW-001", SWIFT, "rojo", "RSA", "RSA",
       r"\bkSecAttrKeyTypeRSA\b|\bkSecKeyAlgorithmRSA\w+|\b_RSA\.(?:Signing|Encryption)\b|\bSecKeyAlgorithm\.rsa\w+",
       "RSA", primitiva="pke"),
    _l("PQC-SW-002", SWIFT, "rojo", "ECC", "ECC",
       r"\b(?:P256|P384|P521)\.(?:Signing|KeyAgreement)\b|\bCurve25519\.(?:Signing|KeyAgreement)\b"
       r"|\bkSecAttrKeyTypeEC(?:SECPrimeRandom)?\b|\bkSecKeyAlgorithmEC(?:DSA|DH|IES)\w+",
       "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    _l("PQC-SW-003", SWIFT, "rojo", "TLS", "TLS 1.0",
       r"\bkSSLProtocol[23]\b|\bkTLSProtocol11?\b|\.TLSv1[01]\b", "TLS_VIEJO",
       primitiva="protocol", nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}),
    # ============================== Kotlin / Android ==============================
    _l("PQC-KT-001", KOTLIN, "rojo", "RSA", "RSA",
       r"\bKEY_ALGORITHM_RSA\b|\bKeyProperties\.(?:SIGNATURE_PADDING_RSA\w+|ENCRYPTION_PADDING_RSA\w+)"
       r"|\bRSAKeyGenParameterSpec\b|\bRSAPublicKeySpec\b",
       "RSA", primitiva="pke"),
    _l("PQC-KT-002", KOTLIN, "rojo", "ECC", "ECC",
       r"\bKEY_ALGORITHM_EC\b|\bECGenParameterSpec\b|\bECParameterSpec\b|\bECPublicKeySpec\b|\bXDHParameterSpec\b"
       r"|\bEdECParameterSpec\b|\bKEY_ALGORITHM_XDH\b",
       "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    # ============================== JCA: clases *Spec (R39, O-071) ==============================
    # Las especificaciones de llaves y parámetros no llevan el nombre del algoritmo entre comillas: se reconocen por la clase.
    _l("PQC-JCA-001", JCA, "rojo", "RSA", "RSA",
       r"\b(?:new\s+)?(?:OAEP|PSS)ParameterSpec\s*\(|\bAlgorithmParameters\.getInstance\s*\(\s*\"(?:OAEP|PSS|RSASSA-PSS)\"",
       "RSA", primitiva="pke"),
    _l("PQC-JCA-002", JCA, "rojo", "ECC", "ECC",
       r"\b(?:new\s+)?(?:EC(?:GenParameter|Parameter|PrivateKey|PublicKey)Spec|ECField(?:Fp|F2m)|EllipticCurve"
       r"|XEC(?:Private|Public)KeySpec|EdEC(?:Private|Public)KeySpec)\s*\(",
       "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    _l("PQC-JCA-003", JCA, "rojo", "DH", "DH",
       r"\b(?:new\s+)?DH(?:GenParameter|Parameter|PrivateKey|PublicKey)Spec\s*\("
       r"|\bKEM\.getInstance\s*\(\s*\"DHKEM\"", "DH", primitiva="key-agree", nombrar=_nombrar_dh_dsa),
    # ============================== Android en Java (R19.11) ==============================
    # Las constantes de `KeyProperties` (AndroidKeyStore) no llevan el nombre del algoritmo entre comillas.
    _l("PQC-AND-001", JAVA, "rojo", "RSA", "RSA",
       r"\bKeyProperties\.(?:KEY_ALGORITHM_RSA|SIGNATURE_PADDING_RSA\w+|ENCRYPTION_PADDING_RSA\w+)\b",
       "RSA", primitiva="pke"),
    _l("PQC-AND-002", JAVA, "rojo", "ECC", "ECC",
       r"\bKeyProperties\.KEY_ALGORITHM_(?:EC|XDH)\b", "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    # ============================== Scala, Groovy y Clojure (R21.1) ==============================
    # Las reglas genéricas ya ven `getInstance("RSA")`, `new SHA1Digest()`, `"TLSv1"`... Aquí solo lo que cambia con la
    # sintaxis: Groovy llama sin paréntesis (`getInstance 'EC'`) y Clojure por interop (`(KeyPairGenerator/getInstance "EC")`).
    _l("PQC-JVM-001", SCALA_GROOVY_CLJ, "rojo", "ECC", "ECC",
       r"\bgetInstance\s*\(?\s*[\"']EC[\"']", "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    # ============================== Swift: HPKE (R19.11) ==============================
    _l("PQC-SW-004", SWIFT, "rojo", "ECC", "ECC",
       r"\.(?:P256|P384|P521)_HKDF_SHA\d+\b|\.Curve25519_HKDF_SHA256\b",
       "ECC", primitiva="key-agree",
       # HPKE siempre es intercambio de llaves (KEM): el nombre sale de la curva, el uso no (O-074).
       nombrar=lambda m: (_nombrar_ec_generico(m)[0].replace("Ed25519", "X25519"), "ECC", "key-agree")),
    # ============================== Dart / Flutter: pointycastle y cryptography (R19.11) ==============================
    _l("PQC-DART-001", DART, "rojo", "RSA", "RSA",
       r"\b(?:RSAKeyGenerator|RSAKeyGeneratorParameters|RSASigner|RSAEngine|RSAPrivateKey|RSAPublicKey|PSSSigner"
       r"|OAEPEncoding|PKCS1Encoding)\b|\bRsa(?:Pss|SsaPkcs1v15)\s*\(",
       "RSA", primitiva="pke"),
    _l("PQC-DART-002", DART, "rojo", "ECC", "ECC",
       r"\b(?:ECKeyGenerator|ECKeyGeneratorParameters|ECDSASigner|NormalizedECDSASigner|ECDHBasicAgreement"
       r"|ECDHKeyDerivator|ECPrivateKey|ECPublicKey|ECCurve_\w+)\b|\bEc(?:dh|dsa)\.p(?:256|384|521)\s*\(",
       "ECC", primitiva="other", nombrar=_nombrar_ec_generico),
    # ============================== C / C++ (OpenSSL) ==============================
    _l("PQC-C-001", C, "rojo", "RSA", "RSA",
       r"\bRSA_(?:generate_key(?:_ex)?|new|sign|verify|public_encrypt|public_decrypt|private_encrypt|private_decrypt"
       r"|size|check_key|set0_key)\b|\bEVP_PKEY_RSA(?:_PSS)?\b|\bEVP_RSA_gen\b|\bEVP_PKEY_CTX_set_rsa_\w+"
       r"|\bRSA_PKCS1_(?:OAEP_|PSS_)?PADDING\b|\bEVP_PKEY_Q_keygen\s*\([^)]*\"RSA\"|\bd2i_RSA\w*|\bPEM_read\w*RSA\w*",
       "RSA", primitiva="pke"),
    _l("PQC-C-002", C, "rojo", "ECC", "ECC",
       r"\bEC_KEY_new_by_curve_name\s*\(\s*(?:NID_)?(?P<c>X9_62_prime\d{3}v1|secp\d{3}[rk]1|brainpoolP\d+r1)"
       r"|\bEC_GROUP_new_by_curve_name\s*\(\s*(?:NID_)?(?P<c2>X9_62_prime\d{3}v1|secp\d{3}[rk]1)"
       r"|\bEC_KEY_(?:new|generate_key|check_key)\b|\bEVP_PKEY_(?:EC|ED25519|ED448|X25519|X448)\b"
       r"|\bECDSA_(?:sign|do_sign|verify|do_verify|SIG_\w+)\b|\bECDH_compute_key\b|\bEC_POINT_\w+"
       r"|\bEVP_PKEY_Q_keygen\s*\([^)]*\"(?:EC|ED25519|ED448|X25519|X448)\""
       # R39 (O-071): llamadas de ec.h / evp.h con el nombre de la curva en una variable, y lectura/escritura de llaves EC
       r"|\bEC_KEY_new_by_curve_name(?:_ex)?\b|\bEC_GROUP_(?:new|set)\w*|\bEVP_EC_gen\b|\bEVP_PKEY_CTX_set_ec\w*"
       r"|\bEVP_PKEY_(?:assign|set1|get0|get1)_EC_KEY\b|\bEC_KEY_set_(?:private|public)_key\w*"
       r"|\bEC_KEY_(?:oct2key|oct2priv|priv2oct|key2buf|set_group)\b"
       r"|\b(?:PEM_(?:read|write)(?:_bio)?_|d2i_|i2d_)(?:ECPrivateKey|ECParameters|ECPKParameters|EC_PUBKEY|ECDSA_SIG)\w*",
       "ECC", primitiva="other",
       nombrar=lambda m: ((_curva_de(m.group("c") or m.group("c2")) or "ECC", "ECC", "other")
                          if (m.group("c") or m.group("c2")) else _nombrar_ec_generico(m))),
    _l("PQC-C-003", C, "rojo", "DH", "DH",
       r"\bDH_(?:new|generate_parameters(?:_ex)?|generate_key|compute_key|get_2048_256)\b|\bEVP_PKEY_DHX?\b"
       r"|\bDSA_(?:new|generate_key|generate_parameters(?:_ex)?|sign|verify|do_sign)\b|\bEVP_PKEY_DSA\b"
       # R39 (O-071): dh.h / dsa.h y los ajustes de EVP_PKEY_CTX
       r"|\bDH_(?:new_by_nid|set0_\w+|get0_\w+|set_length|check\w*|size|bits)\b"
       r"|\bDSA_(?:set0_\w+|get0_\w+|do_verify|size|bits|SIG_\w+)\b"
       r"|\bEVP_PKEY_CTX_set0?_dhx?_\w+|\bEVP_PKEY_CTX_set_dsa_\w+|\bEVP_PKEY_(?:assign|set1|get0|get1)_(?:DSA|DH)\b"
       r"|\b(?:PEM_(?:read|write)(?:_bio)?_|d2i_|i2d_)(?:DSA(?:PrivateKey|params|_PUBKEY|PublicKey)\w*|DHparams|DHxparams)\b",
       "DH", primitiva="key-agree", nombrar=_nombrar_dh_dsa),
    _l("PQC-C-004", C, "rojo", "TLS", "TLS 1.0",
       r"\b(?:SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION|SSLv3_(?:client_|server_)?method|TLSv1_(?:client_|server_)?method"
       r"|TLSv1_1_(?:client_|server_)?method)\b", "TLS_VIEJO",
       primitiva="protocol", nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}),
    # ============================== Windows: CryptoAPI, CNG y CAPICOM (VB6, VB.NET, Delphi, C/C++) ==============
    _l("PQC-WIN-001", WINDOWS, "rojo", "RSA", "RSA",
       r"\bCALG_RSA_(?:KEYX|SIGN)\b|\bBCRYPT_RSA(?:_SIGN)?_ALGORITHM\b", "RSA", primitiva="pke"),
    _l("PQC-WIN-002", WINDOWS, "rojo", "ECC", "ECC",
       r"\bCALG_ECDSA\b|\bCALG_ECDH(?:_EPHEM)?\b|\bBCRYPT_ECD(?:SA|H)(?:_P(?P<c>256|384|521))?_ALGORITHM\b",
       "ECC", primitiva="other", nombrar=_nombrar_win_ec),
    _l("PQC-WIN-003", WINDOWS, "rojo", "DH", "DH",
       r"\bCALG_DH_(?:SF|EPHEM)\b|\bCALG_DSS_SIGN\b|\bBCRYPT_(?:DH|DSA)_ALGORITHM\b", "DH", primitiva="key-agree",
       nombrar=lambda m: (("DSA", "DSA", "signature") if re.search("DSS|DSA", m.group(0)) else ("DH", "DH", "key-agree"))),
    _l("PQC-WIN-004", WINDOWS, "rojo", "SHA1", "SHA-1",
       r"\bCALG_SHA1?\b|\bBCRYPT_SHA1_ALGORITHM\b|\bCAPICOM_HASH_ALGORITHM_SHA1\b", "SHA1", primitiva="hash"),
    _l("PQC-WIN-005", WINDOWS, "rojo", "MD5", "MD5",
       r"\bCALG_MD5\b|\bBCRYPT_MD5_ALGORITHM\b|\bCAPICOM_HASH_ALGORITHM_MD5\b", "MD5", primitiva="hash"),
    # ============================== Delphi / Object Pascal ==============================
    _l("PQC-PAS-001", DELPHI, "rojo", "TLS", "TLS 1.0",
       r"\bsslv(?:SSLv23|SSLv2|SSLv3|TLSv1_1|TLSv1)\b", "TLS_VIEJO", primitiva="protocol",
       nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}, flags=re.IGNORECASE),
    _l("PQC-PAS-002", DELPHI, _uso.nivel(_uso.SECRETO), "TLS", "TLS 1.2",
       r"\bsslvTLSv1_2\b", "TLS12", primitiva="protocol", flags=re.IGNORECASE, salvo_archivo=_HIBRIDO_RE),
    _l("PQC-PAS-003", DELPHI, "rojo", "MD5", "MD5",
       r"\bTIdHashMessageDigest5\b", "MD5", primitiva="hash", flags=re.IGNORECASE),
    _l("PQC-PAS-004", DELPHI, "rojo", "TLS", "Verificación de certificados apagada",
       r"\bVerifyMode\s*:=\s*\[\s*\]", "VERIFICACION_APAGADA", primitiva="protocol", flags=re.IGNORECASE),
    # ============================== Perl ==============================
    _l("PQC-PL-001", PERL, "rojo", "RSA", "RSA",
       r"\bCrypt::(?:OpenSSL::RSA|PK::RSA|RSA)\b", "RSA", primitiva="pke"),
    _l("PQC-PL-002", PERL, "rojo", "ECC", "ECC",
       r"\bCrypt::(?P<n>PK::(?:ECC|Ed25519|X25519)|OpenSSL::EC|Ed25519|Curve25519)\b"
       r"(?:[^\n]*?(?P<c>secp\d{3}[rk]1|prime\d{3}v1|nistp\d{3}))?",
       "ECC", primitiva="other", nombrar=_nombrar_perl_ec),
    _l("PQC-PL-003", PERL, "rojo", "DH", "DH",
       r"\bCrypt::(?:PK::(?:DH|DSA)|OpenSSL::DSA|DH|DSA)\b", "DH", primitiva="key-agree",
       nombrar=lambda m: (("DSA", "DSA", "signature") if m.group(0).endswith("DSA") else ("DH", "DH", "key-agree"))),
    _l("PQC-PL-004", PERL, "rojo", "TLS", "Verificación de certificados apagada",
       r"\bSSL_verify_mode['\"]?\s*=>\s*(?:&?(?:IO::Socket::SSL::)?SSL_VERIFY_NONE\b|0x0*0\b|0(?![\w.]))"
       r"|\bverify_hostname['\"]?\s*=>\s*0(?![\w.])|\bPERL_LWP_SSL_VERIFY_HOSTNAME['\"]?\}\s*=\s*['\"]?0(?![\w.])",
       "VERIFICACION_APAGADA", primitiva="protocol"),
    # ============================== Lua (LuaSec, luaossl) ==============================
    _l("PQC-LUA-001", LUA, "rojo", "TLS", "TLS 1.0",
       r"\bprotocol\s*=\s*[\"'](?:sslv2|sslv3|tlsv1_1|tlsv1)[\"']", "TLS_VIEJO", primitiva="protocol",
       nombrar=_nombrar_tls_ver, fmt={"v": "TLS 1.0/1.1 o SSL"}),
    _l("PQC-LUA-002", LUA, _uso.nivel(_uso.SECRETO), "TLS", "TLS 1.2",
       r"\bprotocol\s*=\s*[\"']tlsv1_2[\"']", "TLS12", primitiva="protocol", salvo_archivo=_HIBRIDO_RE),
    _l("PQC-LUA-003", LUA, "rojo", "TLS", "Verificación de certificados apagada",
       r"\bverify\s*=\s*\{?\s*[\"']none[\"']", "VERIFICACION_APAGADA", primitiva="protocol"),
    _l("PQC-LUA-004", LUA, "rojo", "RSA", "RSA",
       r"\bpkey\.new\s*\(?\s*\{[^\n]*?\btype\s*=\s*[\"']RSA[\"']", "RSA", primitiva="pke"),
    _l("PQC-LUA-005", LUA, "rojo", "ECC", "ECC",
       r"\bpkey\.new\s*\(?\s*\{[^\n]*?\btype\s*=\s*[\"']EC[\"'](?:[^\n]*?\bcurve\s*=\s*[\"'](?P<c>[\w-]+)[\"'])?",
       "ECC", primitiva="other",
       nombrar=lambda m: ((_curva_de(m.group("c")) if m.group("c") else None) or "ECC", "ECC", "other")),
    _l("PQC-LUA-006", LUA, "rojo", "DH", "DH",
       r"\bpkey\.new\s*\(?\s*\{[^\n]*?\btype\s*=\s*[\"'](?:DSA|DH)[\"']", "DH", primitiva="key-agree",
       nombrar=lambda m: (("DSA", "DSA", "signature") if "DSA" in m.group(0) else ("DH", "DH", "key-agree"))),
    # ============================== Erlang y Elixir (R19.46: crypto, public_key) ==============================
    # Fuentes: OTP (erlang/otp, `lib/crypto/src/crypto.erl`, `lib/public_key/src/public_key.erl`): `crypto:generate_key/2,3`
    # con `rsa`, `ecdh`, `eddsa`, `eddh`, `dh`; `public_key:generate_key/1` con `{rsa, Bits, Exp}`, `{namedCurve, Curva}`.
    _l("PQC-ERL-001", ERLANG, "rojo", "RSA", "RSA",
       r"(?<![A-Za-z0-9_])(?:crypto)[:.](?:generate_key|sign|verify|public_encrypt|private_decrypt|private_encrypt|public_decrypt"
       r"|compute_key)\s*\(\s*:?rsa\b|\bpublic_key[:.]generate_key\s*\(\s*\{\s*:?rsa\b"
       r"|#?'RSA(?:Private|Public)Key'|:RSA(?:Private|Public)Key\b|\{\s*:?rsa\s*,\s*\d{3,5}\s*,\s*\d+\s*\}",
       "RSA", primitiva="pke"),
    _l("PQC-ERL-002", ERLANG, "rojo", "ECC", "ECC",
       r"(?<![A-Za-z0-9_])crypto[:.](?:generate_key|sign|verify|compute_key)\s*\(\s*:?(?P<t>ecdh|eddh|eddsa|ecdsa)\b"
       r"(?:\s*,\s*:?(?P<c>[a-z][a-z0-9_]*))?|\bpublic_key[:.]generate_key\s*\(\s*\{\s*:?namedCurve\b"
       r"(?:\s*,\s*(?:\?|:)?(?P<c2>[a-z][a-z0-9_]*))?|#?'ECPrivateKey'|:ECPrivateKey\b",
       "ECC", primitiva="other",
       nombrar=lambda m: _nombrar_erlang_ec(m)),
    _l("PQC-ERL-003", ERLANG, "rojo", "DH", "DH",
       r"(?<![A-Za-z0-9_])crypto[:.](?:generate_key|compute_key)\s*\(\s*:?dh\b|(?<![A-Za-z0-9_])crypto[:.](?:sign|verify)\s*\(\s*:?dss\b"
       r"|#?'DSAPrivateKey'|:DSAPrivateKey\b|\bpublic_key[:.]generate_key\s*\(\s*\{\s*:?dsa\b",
       "DH", primitiva="key-agree",
       nombrar=lambda m: (("DSA", "DSA", "signature") if re.search(r"dss|DSA|dsa", m.group(0)) else ("DH", "DH", "key-agree"))),
]

TODAS_LENG: list[Regla] = VERDES_LENG + CLASICAS_LENG

# R19.14: en Swift el reemplazo viene en CryptoKit 26.0 (confirmado en developer.apple.com; the pending-items list §32 P5).
_NOTA_CK_ES = (" En Swift, CryptoKit trae ML-KEM (MLKEM768/1024), ML-DSA (MLDSA65/87) y el híbrido XWingMLKEM768X25519"
               " desde iOS/macOS 26.0 (CryptoKit 26.0); en versiones más viejas no están.")
_NOTA_CK_EN = (" In Swift, CryptoKit ships ML-KEM (MLKEM768/1024), ML-DSA (MLDSA65/87) and the hybrid XWingMLKEM768X25519"
               " since iOS/macOS 26.0 (CryptoKit 26.0); older versions do not have them.")
import dataclasses as _dc
for _lista in (CLASICAS_LENG, TODAS_LENG):
    for _i, _rg in enumerate(_lista):
        if _rg.id in ("PQC-SW-001", "PQC-SW-002", "PQC-SW-004"):
            _lista[_i] = _dc.replace(_rg, arreglo_es=_rg.arreglo_es + _NOTA_CK_ES, arreglo_en=_rg.arreglo_en + _NOTA_CK_EN)


def reglas_para(lenguaje: Optional[str]) -> tuple[list[Regla], list[Regla]]:
    """(verdes, clásicas) propias del lenguaje."""
    if not lenguaje:
        return [], []
    return ([r for r in VERDES_LENG if lenguaje in r.lenguajes],
            [r for r in CLASICAS_LENG if lenguaje in r.lenguajes])


# ------------------------------------------------------------- tamaño de llave
def _tam(p: str, flags: int = 0) -> re.Pattern:
    return _r(p, flags)


# En la misma línea (el número es el grupo 1).
TAM_LINEA = [
    _tam(r"RSA_PKCS1_(\d{4})_\d+_"),                                          # ring: tamaño mínimo
    _tam(r"RsaPrivateKey::new\s*\([^,()]+,\s*(\d{3,5})(?!\d)"),               # Rust rsa
    _tam(r"Rsa::generate\s*\(\s*(\d{3,5})(?!\d)"),                            # Rust openssl
    _tam(r"(?:RSA\.Create|RSACryptoServiceProvider|RSACng|RSAOpenSsl)\s*\(\s*(\d{3,5})(?!\d)"),   # .NET
    _tam(r"RsaKeyGenerationParameters\s*\([^,]+,[^,]+,\s*(\d{3,5})(?!\d)"),                       # BouncyCastle .NET
    _tam(r"RSA::createKey\s*\(\s*(\d{3,5})(?!\d)"),                           # phpseclib
    _tam(r"crypto[:.]generate_key\s*\(\s*:?rsa\s*,\s*\{\s*(\d{3,5})(?!\d)"),    # Erlang/Elixir
    _tam(r"\{\s*:?rsa\s*,\s*(\d{3,5})\s*,\s*\d+\s*\}"),
    _tam(r"private_key_bits['\"]?\s*(?:=>|=|:)\s*(\d{3,5})(?!\d)"),           # PHP openssl_pkey_new
    _tam(r"PKey::RSA\.(?:new|generate)\s*\(?\s*(\d{3,5})(?!\d)"),             # Ruby
    _tam(r"PKey\.generate_key\(\s*['\"]RSA['\"][^)]*?rsa_keygen_bits['\"]?\s*(?:=>|:)\s*(\d{3,5})"),
    _tam(r"kSecAttrKeySizeInBits[^\d\n]*(\d{3,5})(?!\d)"),                    # Swift
    _tam(r"setKeySize\(\s*(\d{3,5})(?!\d)"),                                  # Kotlin / Android
    _tam(r"RSAKeyGenParameterSpec\.?\s+(\d{3,5})(?!\d)"),                      # Clojure `(RSAKeyGenParameterSpec. 1024 F4)`
    _tam(r"RSAKeyGenerationParameters\s*\([^,()]*(?:\([^()]*\))?[^,()]*,[^,]+,\s*(\d{3,5})(?!\d)"),   # BouncyCastle (Java/Scala/Groovy)
    _tam(r"RSAKeyGenerationParameters\.\s+\S+\s+\S+\s+(\d{3,5})(?!\d)"),    # BouncyCastle desde Clojure
    _tam(r"RSA_generate_key(?:_ex)?\s*\(\s*(?:[^,()]+,\s*)?(\d{3,5})(?!\d)"),  # OpenSSL
    _tam(r"EVP_RSA_gen\s*\(\s*(\d{3,5})(?!\d)"),
    _tam(r"set_rsa_keygen_bits\s*\([^,]+,\s*(\d{3,5})(?!\d)"),
    _tam(r"EVP_PKEY_Q_keygen\s*\([^)]*\"RSA\"\s*,\s*(\d{3,5})(?!\d)"),
    _tam(r"\"RSA\"\s*,\s*(\d{3,5})(?!\d)"),
    _tam(r"Crypt::OpenSSL::RSA\s*->\s*generate_key\s*\(\s*(\d{3,5})(?!\d)"),   # Perl (en bits; Crypt::PK usa bytes)
]
# Cuando la línea nombra el tipo de llave pero el tamaño va en otra cercana.
GATILLO_VENTANA = _r(r"OPENSSL_KEYTYPE_RSA|openssl_pkey_new|EVP_PKEY_RSA\b|EVP_PKEY_CTX_new_id|kSecAttrKeyTypeRSA"
                     r"|PKey\.generate_key|KEY_ALGORITHM_RSA|KeyGenParameterSpec"
                     r"|\bpkey\.new\b|\btype\s*=\s*[\"']RSA[\"']")          # Lua (luaossl)
TAM_VENTANA = [
    _tam(r"private_key_bits['\"]?\s*(?:=>|=|:)\s*(\d{3,5})(?!\d)"),
    _tam(r"set_rsa_keygen_bits\s*\([^,]+,\s*(\d{3,5})(?!\d)"),
    _tam(r"kSecAttrKeySizeInBits[^\d\n]*(\d{3,5})(?!\d)"),
    _tam(r"setKeySize\(\s*(\d{3,5})(?!\d)"),
    _tam(r"rsa_keygen_bits['\"]?\s*(?:=>|:)\s*(\d{3,5})(?!\d)"),
    _tam(r"\bbits\s*=\s*(\d{3,5})(?!\d)"),                                  # Lua (luaossl)
]
VENTANA_ANTES, VENTANA_DESPUES = 5, 8


# ------------------------------------------------------------------ huellas
_HUELLA_EXTRA = _r(
    r"\b(?:md5|sha1)_file\s*\(|\b(?:md5|sha1)\s*\(\s*\$?(?:file|path|filename|contents?|body)\b|\b(?:md5|sha1)\s*\(\s*(?:uniqid|microtime|time|mt_rand|rand|random_bytes)\b"
    r"|Digest::(?:MD5|SHA1)\.(?:file|base64digest)\b|\.(?:file|hexdigest!)\b[^\n]*Digest::(?:MD5|SHA1)"
    r"|\bETag\b|\bContent-MD5\b|\bMD5_Init\b[^\n]*(?:file|chunk|block)"
    r"|\b(?:md5|sha1)(?:sum)?_?(?:file|checksum)\b", re.IGNORECASE)


def huella_extra(linea: str, archivo: str) -> bool:
    return lenguaje_de(archivo) is not None and bool(_HUELLA_EXTRA.search(linea))


# ------------------------------------------------------ comentarios de licencia
_LICENCIA = _r(r"licen[cs]e|copyright|\(c\)|©|all rights reserved|SPDX-License|warranty|permission is hereby granted"
               r"|redistribut|derived from the rsa data security", re.IGNORECASE)
_INICIO_COMENTARIO = _r(r"^\s*(?:/\*|//|#|<\?php\s*(?:/\*|//|#)?|--|\(\*|=begin)")


def lineas_de_licencia(lineas: list[str]) -> set[int]:
    """Índices (0..n-1) de las líneas del comentario de encabezado que habla de licencia o copyright.

    Solo se mira el primer bloque de comentarios del archivo (después de líneas
    en blanco, `<?php`, `#!` o `# -*- coding`). Si ese bloque menciona
    licencia/copyright, todo el bloque se salta: ahí es donde viven frases como
    "RSA Data Security, Inc. MD5 Message-Digest Algorithm" que no son código.
    """
    i = 0
    n = len(lineas)
    while i < n and (not lineas[i].strip() or lineas[i].startswith("#!") or lineas[i].strip() == "<?php"
                     or re.match(r"^\s*#.*coding[:=]", lineas[i])):
        i += 1
    if i >= n or not _INICIO_COMENTARIO.match(lineas[i]):
        return set()
    inicio = i
    en_bloque = lineas[i].lstrip().startswith(("/*", "=begin", "(*"))
    if en_bloque:
        while i < n and not re.search(r"\*/|^=end|\*\)", lineas[i] if i > inicio or not lineas[i].lstrip().startswith("/*")
                                      else lineas[i].lstrip()[2:]):
            i += 1
        fin = min(i, n - 1)
    else:
        prefijo = "//" if lineas[i].lstrip().startswith("//") else "#"
        while i < n and lineas[i].lstrip().startswith(prefijo):
            i += 1
        fin = i - 1
    bloque = range(inicio, fin + 1)
    return set(bloque) if _LICENCIA.search("\n".join(lineas[j] for j in bloque)) else set()


# ------------------------------------------- comentarios de VB, Delphi, Perl y Lua
CON_COMENTARIOS_PROPIOS = ("vbnet", "vb6", "delphi", "perl", "lua", "erlang", "clojure")
_REM = _r(r"^\s*(?:\d+\s+)?rem(?:\s|$)", re.IGNORECASE)
_POD = _r(r"^=[A-Za-z]")
_FIN_PERL = _r(r"^__(?:END|DATA)__\s*$")
_LARGO = _r(r"\[(=*)\[")


def _vb(lineas: list[str]) -> list[str]:
    """VB.NET / VB6: `'` fuera de comillas y `Rem` al inicio. Las comillas se escapan doblándolas (`""`)."""
    salida = []
    for linea in lineas:
        if _REM.match(linea):
            salida.append("")
            continue
        res, en_cadena = [], False
        for c in linea:
            if c == '"':
                en_cadena = not en_cadena
            elif c == "'" and not en_cadena:
                break
            res.append(c)
        salida.append("".join(res))
    return salida


def _delphi(lineas: list[str]) -> list[str]:
    """Delphi / Object Pascal: `//`, `{ ... }` y `(* ... *)` (pueden cruzar líneas); cadenas entre `'`."""
    salida, bloque = [], ""
    for linea in lineas:
        res, en_cadena, i, n = [], False, 0, len(linea)
        while i < n:
            c = linea[i]
            if bloque == "{":
                if c == "}":
                    bloque = ""
                i += 1
                continue
            if bloque == "(*":
                if linea.startswith("*)", i):
                    bloque = ""
                    i += 2
                    continue
                i += 1
                continue
            if en_cadena:
                res.append(c)
                if c == "'":
                    en_cadena = False
                i += 1
                continue
            if c == "'":
                en_cadena = True
            elif linea.startswith("//", i):
                break
            elif c == "{":
                bloque = "{"
                i += 1
                continue
            elif linea.startswith("(*", i):
                bloque = "(*"
                i += 2
                continue
            res.append(c)
            i += 1
        salida.append("".join(res))
    return salida


def _perl(lineas: list[str]) -> list[str]:
    """Perl: POD (`=head1` ... `=cut`), todo lo que va después de `__END__`/`__DATA__` y `#`."""
    from .iac import limpiar_comentarios
    salida, en_pod, fin = [], False, False
    for linea in lineas:
        if fin:
            salida.append("")
            continue
        if _POD.match(linea):
            en_pod = not linea.startswith("=cut")
            salida.append("")
            continue
        if en_pod:
            salida.append("")
            continue
        if _FIN_PERL.match(linea):
            fin = True
            salida.append("")
            continue
        salida.append(linea)
    limpias = limpiar_comentarios("\n".join(salida), "hash")
    return limpias if len(limpias) == len(lineas) else salida


def _erlang(lineas: list[str]) -> list[str]:
    """Erlang: `%` hasta el final de la línea; respeta "cadenas", 'átomos entre comillas' y el carácter `$%`."""
    salida = []
    for linea in lineas:
        res, comilla, i, n = [], "", 0, len(linea)
        while i < n:
            c = linea[i]
            if comilla:
                res.append(c)
                if c == "\\" and i + 1 < n:
                    res.append(linea[i + 1])
                    i += 2
                    continue
                if c == comilla:
                    comilla = ""
                i += 1
                continue
            if c in "\"'":
                comilla = c
            elif c == "$" and i + 1 < n:      # `$%` es el número de un carácter, no un comentario
                res.append(c)
                res.append(linea[i + 1])
                i += 2
                continue
            elif c == "%":
                break
            res.append(c)
            i += 1
        salida.append("".join(res))
    return salida


def _clojure(lineas: list[str]) -> list[str]:
    """Clojure/EDN: `;` hasta el final de la línea y la forma descartada `#_(...)` / `#_"..."` / `#_simbolo`.

    Respeta "cadenas" (con `\\"`) y los caracteres `\\;` y `\\"`. La forma descartada puede cruzar líneas.
    Un `(comment ...)` NO se recorta: es código que alguien dejó para probar en la consola y se revisa igual.
    """
    salida = []
    descarte = 0      # paréntesis/corchetes que faltan por cerrar de una forma `#_` abierta (puede cruzar líneas)
    en_cadena = False
    for linea in lineas:
        res, i, n = [], 0, len(linea)
        while i < n:
            c = linea[i]
            if en_cadena:
                if c == "\\" and i + 1 < n:
                    i += 2
                    if not descarte:
                        res.append(linea[i - 2:i])
                    continue
                if c == '"':
                    en_cadena = False
                    if not descarte:
                        res.append(c)
                    i += 1
                    continue
                if not descarte:
                    res.append(c)
                i += 1
                continue
            if c == "\\" and i + 1 < n:              # carácter literal: \; \" \( ...
                i += 2
                if not descarte:
                    res.append(linea[i - 2:i])
                continue
            if c == ";":
                break
            if c == "#" and linea.startswith("#_", i) and not descarte:
                j = i + 2
                while j < n and linea[j] == " ":
                    j += 1
                if j < n and linea[j] in "([{":
                    descarte = 1
                    i = j + 1
                    continue
                if j < n and linea[j] == '"':
                    descarte = 0
                    k = j + 1
                    while k < n and linea[k] != '"':
                        k += 2 if linea[k] == "\\" else 1
                    i = k + 1
                    continue
                while j < n and linea[j] not in " \t()[]{}":
                    j += 1
                i = j
                continue
            if descarte:
                if c == '"':
                    en_cadena = True
                elif c in "([{":
                    descarte += 1
                elif c in ")]}":
                    descarte -= 1
                i += 1
                continue
            if c == '"':
                en_cadena = True
            res.append(c)
            i += 1
        salida.append("".join(res))
    return salida


def _lua(lineas: list[str]) -> list[str]:
    """Lua: `--` y `--[[ ... ]]` (también `--[==[ ... ]==]`); respeta cadenas `"..."`, `'...'` y `[[...]]`."""
    salida = []
    estado, cierre = "", ""   # estado: "" | "comentario" | "cadena_larga"; cierre: `]]`, `]==]`...
    for linea in lineas:
        res, comilla, i, n = [], "", 0, len(linea)
        while i < n:
            c = linea[i]
            if estado == "comentario":
                if linea.startswith(cierre, i):
                    estado = ""
                    i += len(cierre)
                    continue
                i += 1
                continue
            if estado == "cadena_larga":
                if linea.startswith(cierre, i):
                    res.append(cierre)
                    estado = ""
                    i += len(cierre)
                    continue
                res.append(c)
                i += 1
                continue
            if comilla:
                res.append(c)
                if c == "\\" and i + 1 < n:
                    res.append(linea[i + 1])
                    i += 2
                    continue
                if c == comilla:
                    comilla = ""
                i += 1
                continue
            if linea.startswith("--", i):
                m = _LARGO.match(linea, i + 2)
                if m:
                    estado, cierre = "comentario", "]" + m.group(1) + "]"
                    i = m.end()
                    continue
                break
            m = _LARGO.match(linea, i) if c == "[" else None
            if m:
                estado, cierre = "cadena_larga", "]" + m.group(1) + "]"
                res.append(m.group(0))
                i = m.end()
                continue
            if c in "\"'":
                comilla = c
            res.append(c)
            i += 1
        salida.append("".join(res))
    return salida


def sin_comentarios(texto: str, lenguaje: Optional[str]) -> Optional[list[str]]:
    """Líneas sin comentarios (misma cantidad de líneas) para VB, Delphi, Perl y Lua; None para los demás."""
    lineas = texto.splitlines()
    if lenguaje in ("vbnet", "vb6"):
        return _vb(lineas)
    if lenguaje == "delphi":
        return _delphi(lineas)
    if lenguaje == "perl":
        return _perl(lineas)
    if lenguaje == "lua":
        return _lua(lineas)
    if lenguaje == "erlang":
        return _erlang(lineas)
    if lenguaje == "clojure":
        return _clojure(lineas)
    return None
