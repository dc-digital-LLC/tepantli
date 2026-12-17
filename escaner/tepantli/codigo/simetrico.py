"""Reglas de cifrado simétrico débil (R16.1): DES, 3DES/TripleDES/DESede, RC4/ARC4, RC2, Blowfish y modo ECB;
y, desde R40 (O-072), IDEA, CAST5 (CAST-128) y RC5.

Se aplican en todos los lenguajes que el escáner ya lee (Python, JS/TS, Go, Java/Kotlin/Scala, C#/VB.NET,
C/C++/Objective-C, Delphi, PHP, Ruby, Rust, Swift, Perl, Lua...). Para no marcar palabras sueltas, cada
patrón pide una señal de uso real:
  - el nombre de una API pública y conocida (`DES3.new(`, `TripleDES.Create`, `EVP_rc4`, `kCCAlgorithmDES`...),
  - un nombre de cifrado de OpenSSL/Java ENTRE COMILLAS y completo (`"des-ede3-cbc"`, `"DESede/CBC/PKCS5Padding"`),
  - o un nombre corto entre comillas (`"DES"`, `"rc4"`, `"bf"`) solo dentro de una llamada que recibe el nombre
    del cifrado (`Cipher.getInstance(`, `createCipheriv(`, `openssl_encrypt(`, `OpenSSL::Cipher.new(`...).

Lo que NO se marca aquí, a propósito:
  - listas de cifrados de TLS en la configuración de servidores (`DES-CBC3-SHA`, `RC4`...): ya lo dice
    PQC-IAC-005, y `jdk.tls.disabledAlgorithms` (java.security) lo revisa PQC-SVC-050;
  - bcrypt (contraseñas) y `CRYPT_BLOWFISH` de PHP: usan Blowfish por dentro y están bien;
  - `"RSA/ECB/PKCS1Padding"` de Java: ahí «ECB» es solo un nombre, RSA no cifra por bloques.

Todo este archivo fue escrito desde cero para Tepantli. Nombres de API escritos de memoria y no 100 %
estándar: the pending-items list §26.
"""
from __future__ import annotations

import re

from .reglas import Regla

# Familias internas (una por línea como máximo, igual que el resto del motor). El id de las reglas es
# PQC-SIM-NNN: en los reportes todo sale bajo la familia «SIM» (ver `reportes/textos.py`).
FAMILIA = "SIM"
FAMILIA_ECB = "ECB"

# --------------------------------------------------------------------------- textos (ES, arreglo ES, EN, arreglo EN)
_ARREGLO_ES = ("Cámbialo por AES-256 en modo GCM (con un nonce distinto cada vez) o por ChaCha20-Poly1305, y vuelve a "
               "cifrar los datos que ya estén guardados con el método viejo. AES-256 se considera suficiente también "
               "frente a computadoras cuánticas (el algoritmo de Grover solo le quita la mitad de la fuerza; CNSA 2.0 "
               "de la NSA pide AES de 256 bits).")
_ARREGLO_EN = ("Replace it with AES-256 in GCM mode (with a fresh nonce every time) or ChaCha20-Poly1305, and re-encrypt "
               "any data already stored with the old cipher. AES-256 is considered sufficient against quantum computers "
               "too (Grover's algorithm only halves its strength; the NSA's CNSA 2.0 asks for 256-bit AES).")

T = {
    "DES": (
        "DES usa una llave de 56 bits: hoy se rompe por fuerza bruta con equipo común o rentado. No hace falta una "
        "computadora cuántica.",
        _ARREGLO_ES,
        "DES uses a 56-bit key: today it can be brute-forced with ordinary or rented hardware. No quantum computer "
        "needed.",
        _ARREGLO_EN,
    ),
    "3DES": (
        "3DES (TripleDES / DESede) cifra en bloques de 64 bits: con mucho tráfico bajo la misma llave se puede atacar "
        "(Sweet32, CVE-2016-2183), y NIST ya no lo acepta para cifrar datos nuevos (SP 800-131A rev. 2, por confirmar). La variante "
        "de 2 llaves es todavía más débil.",
        _ARREGLO_ES,
        "3DES (TripleDES / DESede) uses 64-bit blocks: with a lot of traffic under one key it can be attacked "
        "(Sweet32, CVE-2016-2183), and NIST no longer accepts it for encrypting new data (SP 800-131A rev. 2, to be confirmed). The "
        "2-key variant is even weaker.",
        _ARREGLO_EN,
    ),
    "RC4": (
        "RC4 tiene sesgos conocidos que permiten recuperar partes de lo cifrado; está prohibido en TLS desde 2015 "
        "(RFC 7465, por confirmar). Ya está roto hoy, sin computadoras cuánticas.",
        _ARREGLO_ES,
        "RC4 has known biases that let attackers recover parts of the plaintext; it has been banned in TLS since 2015 "
        "(RFC 7465, to be confirmed). It is already broken today, no quantum computer needed.",
        _ARREGLO_EN,
    ),
    "RC2": (
        "RC2 es un cifrado de los años 90 con bloques de 64 bits, ataques conocidos y llaves que muchas veces son "
        "cortas (40 bits en las versiones de exportación). No se recomienda para nada hoy.",
        _ARREGLO_ES,
        "RC2 is a 1990s cipher with 64-bit blocks, known attacks and keys that are often short (40 bits in export "
        "versions). It is not recommended for anything today.",
        _ARREGLO_EN,
    ),
    "IDEA": (
        "IDEA es un cifrado de 1991 con bloques de 64 bits: con mucho tráfico bajo la misma llave se puede atacar "
        "(Sweet32), tiene llaves débiles conocidas y NIST no lo aprueba (por confirmar). Hoy casi nadie lo usa; "
        "queda sobre todo en software y datos muy viejos.",
        _ARREGLO_ES,
        "IDEA is a 1991 cipher with 64-bit blocks: with a lot of traffic under one key it can be attacked (Sweet32), "
        "it has known weak keys and NIST does not approve it (to be confirmed). Almost nobody uses it today; it "
        "survives mostly in very old software and data.",
        _ARREGLO_EN,
    ),
    "CAST5": (
        "CAST5 (también llamado CAST-128) cifra en bloques de 64 bits: con mucho tráfico bajo la misma llave se puede "
        "atacar (Sweet32) y NIST no lo aprueba (por confirmar). Es de los años 90 y aparece sobre todo en OpenPGP "
        "viejo; hoy hay opciones mejores en todas partes.",
        _ARREGLO_ES,
        "CAST5 (also called CAST-128) uses 64-bit blocks: with a lot of traffic under one key it can be attacked "
        "(Sweet32) and NIST does not approve it (to be confirmed). It dates from the 1990s and shows up mostly in "
        "old OpenPGP; there are better options everywhere today.",
        _ARREGLO_EN,
    ),
    "RC5": (
        "RC5 es un cifrado de 1994; en su forma más común cifra en bloques de 64 bits (Sweet32) y con pocas vueltas "
        "se ataca. NIST no lo aprueba (por confirmar) y casi ningún estándar actual lo pide.",
        _ARREGLO_ES,
        "RC5 is a 1994 cipher; in its most common form it uses 64-bit blocks (Sweet32) and with few rounds it can "
        "be attacked. NIST does not approve it (to be confirmed) and almost no current standard asks for it.",
        _ARREGLO_EN,
    ),
    "MD4": (
        "MD2 y MD4 son huellas digitales (hashes) rotas hace años, con ataques conocidos, y el IETF las pasó a «histórico» en 2011. Quien las use para firmar, "
        "guardar contraseñas o comprobar que nada cambió no tiene ninguna protección. Ya están rotas hoy, sin "
        "computadoras cuánticas.",
        "Cámbialo por SHA-256 o SHA-3 (para firmas e integridad) o por Argon2id, scrypt o bcrypt (para contraseñas). "
        "Si es un protocolo que lo exige (por ejemplo NTLM viejo), planea quitar ese protocolo.",
        "MD2 and MD4 are hashes broken years ago, with known attacks, and "
        "the IETF moved them to «historic» in 2011. Whoever uses them for signatures, password "
        "storage or integrity checks has no protection. They are already broken today, no quantum computer needed.",
        "Replace it with SHA-256 or SHA-3 (for signatures and integrity) or with Argon2id, scrypt or bcrypt (for "
        "passwords). If a protocol demands it (for example old NTLM), plan to retire that protocol.",
    ),
    "BLOWFISH": (
        "Blowfish no tiene un ataque práctico a su llave, pero cifra en bloques de 64 bits: después de cifrar mucha "
        "información con la misma llave se puede atacar (Sweet32) y no es un algoritmo aprobado por NIST. Por eso es "
        "amarillo: conviene planear el cambio. (bcrypt, para contraseñas, usa Blowfish por dentro y está bien: no se "
        "marca.)",
        _ARREGLO_ES,
        "Blowfish has no practical key-recovery attack, but it uses 64-bit blocks: after encrypting a lot of data "
        "under one key it can be attacked (Sweet32), and it is not a NIST-approved algorithm. That is why it is "
        "yellow: plan the change. (bcrypt, for passwords, uses Blowfish internally and is fine: it is not flagged.)",
        _ARREGLO_EN,
    ),
    "ECB": (
        "El modo ECB cifra cada bloque por separado: bloques iguales dan resultados iguales, así que se notan los "
        "patrones de los datos (aunque el cifrado sea AES) y nadie se entera si alguien cambia o reordena bloques.",
        "Usa un modo con autenticación: AES-GCM (con un nonce distinto cada vez) o ChaCha20-Poly1305; si tu librería "
        "no los tiene, AES-CBC o AES-CTR con HMAC. En Java escribe el modo completo, "
        "`Cipher.getInstance(\"AES/GCM/NoPadding\")`: `\"AES\"` a secas usa ECB por defecto.",
        "ECB mode encrypts each block on its own: equal blocks give equal output, so data patterns show through (even "
        "with AES) and nobody notices if blocks are changed or reordered.",
        "Use an authenticated mode: AES-GCM (with a fresh nonce every time) or ChaCha20-Poly1305; if your library lacks "
        "them, AES-CBC or AES-CTR plus HMAC. In Java spell out the mode, `Cipher.getInstance(\"AES/GCM/NoPadding\")`: "
        "plain `\"AES\"` uses ECB by default.",
    ),
}

# --------------------------------------------------------------------------- piezas de los patrones
_Q = r"['\"`]"   # comilla de apertura/cierre (Python, JS, Java, C#, PHP, Ruby, Delphi, Lua, Perl...)

# Llamadas que reciben el NOMBRE del cifrado como texto. Solo dentro de ellas cuenta un nombre corto
# entre comillas como `"DES"` o `"rc4"` (fuera de ellas podría ser cualquier etiqueta).
_CTX = (
    r"(?:\bgetInstance\s*\(\s*"                                   # Java/Kotlin: Cipher/KeyGenerator/SecretKeyFactory
    r"|\bSecretKeySpec\s*\([^\n]*?,\s*"                           # Java: new SecretKeySpec(llave, "DESede")
    r"|\b(?:CipherUtilities\.GetCipher|GeneratorUtilities\.GetKeyGenerator)\s*\(\s*"   # BouncyCastle .NET
    r"|\bSymmetricAlgorithm\.Create\s*\(\s*"                      # .NET
    r"|\bcreate(?:De)?[cC]ipher(?:iv)?\s*\(\s*"                   # Node crypto y node-forge
    r"|\bopenssl_(?:en|de)crypt\s*\([^\n]*?,\s*"                  # PHP
    r"|\bopenssl_cipher_iv_length\s*\(\s*"
    r"|\bOpenSSL::Cipher(?:::Cipher)?\.new\s*\(?\s*"              # Ruby
    r"|\bcipher\.new\s*\(?\s*"                                    # Lua (luaossl)
    r"|\brequire\s*\(?\s*['\"]openssl\.cipher['\"]\s*\)?\.new\s*\(?\s*"
    r"|\bEVP\.Cipher\s*\(\s*(?:alg\s*=\s*)?"                      # Python M2Crypto
    r"|\bEVP_(?:CIPHER_fetch\s*\([^,\n]*,\s*|get_cipherbyname\s*\(\s*)"   # OpenSSL C
    r"|-cipher\s*=>\s*"                                          # Perl Crypt::CBC
    r")"
)

_MODO = r"(?:cbc|ecb|cfb(?:1|8|64)?|ofb|pcbc|ctr)"


def _nombre_entre_comillas(generico: str, corto: str) -> str:
    """`"generico"` en cualquier lugar, o `"corto"` dentro de una llamada que recibe el nombre del cifrado."""
    return (r"(?:" + _Q + r"(?i:" + generico + r")" + _Q
            + r"|" + _CTX + _Q + r"(?i:" + corto + r")" + _Q + r")")


def _rx(*partes: str) -> re.Pattern:
    return re.compile("|".join(partes))


# 3DES va antes que DES (los nombres se parecen); por línea sale un solo hallazgo de cifrado simétrico.
_3DES = _rx(
    _nombre_entre_comillas(
        r"des[-_]ede3?(?:[-_]" + _MODO + r")?|3des[-_](?:cbc|ecb)|(?:desede|tripledes)/\w+(?:/\w+)?",
        r"des3|3des|desede|tripledes|des[-_]?ede3?"),
    r"\b(?:Crypto|Cryptodome)\.Cipher\.DES3\b|\bDES3\.new\s*\(",                     # PyCryptodome
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bDES3\b",
    r"\balgorithms\.TripleDES\b|\bTripleDES\s*\(|\bpyDes\.triple_des\b",             # cryptography, pyDes
    r"\bTripleDES(?:CryptoServiceProvider|Cng)\b|\bTripleDES\.Create\b",             # .NET (C#, VB.NET)
    r"\b(?:DESede|DesEde)(?:Engine|KeyGenerator|Parameters)\b",                      # BouncyCastle
    r"\b(?:new\s+)?DESedeKeySpec\s*\(",                                              # Java JCA (R39)
    r"\bPBEWith\w+?And(?:DESede|TripleDES)\b",                                       # Java PBE
    r"\bCryptoJS\.TripleDES\b",                                                      # crypto-js
    r"\bdes\.NewTripleDESCipher\s*\(",                                               # Go
    r"\bEVP_des_ede3?(?:_\w+)?\b|\bDES_ede[23]_\w+|\bDES_ecb3_encrypt\b",            # OpenSSL C / Delphi
    r"\bCALG_3DES(?:_112)?\b|\bBCRYPT_3DES(?:_112)?_ALGORITHM\b",                    # Windows CryptoAPI / CNG
    r"\bkCCAlgorithm3DES\b",                                                         # Apple CommonCrypto
    r"\bMCRYPT_(?:3DES|TRIPLEDES)\b|\bphpseclib3?\\Crypt\\TripleDES\b|\bCrypt_TripleDES\b",   # PHP
    r"\bOpenSSL::Cipher::DES\.new\s*\(\s*:EDE3?\b",                                  # Ruby
    r"\bdes::Tdes(?:Ede|Eee)[23]\b|\bTdes(?:Ede|Eee)[23]\b|\bCipher::des_ede3(?:_\w+)?\s*\(",   # Rust
    r"\bCrypt::(?:Cipher::)?DES_EDE3?\b",                                            # Perl
    r"\bTDCP_3des\b|\bTLb3DES\b",                                                    # Delphi (DCPcrypt, LockBox 2)
    r"(?i:['\"]native\.3DES(?:\.\d)?['\"])",                                           # Delphi (LockBox 3: identificador del cifrado)
)

_DES = _rx(
    _nombre_entre_comillas(r"des[-_]" + _MODO + r"|desx(?:[-_]cbc)?|des/\w+/\w+", r"des|desx"),
    r"\b(?:Crypto|Cryptodome)\.Cipher\.DES\b|\bDES\.new\s*\(",
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bDES\b",
    r"\bpyDes\.des\s*\(",
    r"\bDESCryptoServiceProvider\b|\bDES\.Create\b",
    r"\b(?:new\s+)?DESKeySpec\s*\(",                                                # Java JCA (R39)
    r"\b(?:DES|Des)(?:Engine|KeyGenerator)\b",
    r"\bPBEWith\w+?AndDES\b",
    r"\bCryptoJS\.DES\b",
    r"\bdes\.NewCipher\s*\(|\bimport\s+(?:\w+\s+)?\"crypto/des\"",
    r"\bEVP_desx?_(?!ede)\w+\b|\bDES_(?:set_key\w*|key_sched|ecb_encrypt|ncbc_encrypt|cbc_encrypt|pcbc_encrypt"
    r"|cfb64_encrypt|ofb64_encrypt|random_key|string_to_key)\b",
    r"\bCALG_DESX?\b|\bBCRYPT_DESX?_ALGORITHM\b",
    r"\bkCCAlgorithmDES\b",
    r"\bMCRYPT_DES\b|\bphpseclib3?\\Crypt\\DES\b|\bCrypt_DES\b",
    r"\bOpenSSL::Cipher::DES\b(?!\.new\s*\(\s*:EDE)",
    r"\bdes::Des\b|\bCipher::des_(?!ede)\w+\s*\(",
    r"\bCrypt::(?:Cipher::)?DES\b",
    r"\bTDCP_des\b|\bTLbDES\b|(?i:['\"]native\.DES['\"])",
)

_RC4 = _rx(
    _nombre_entre_comillas(r"rc4[-_](?:40|hmac[-_]md5)", r"rc4|arcfour"),
    r"\b(?:Crypto|Cryptodome)\.Cipher\.ARC4\b|\bARC4\.new\s*\(",
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bARC4\b",
    r"\balgorithms\.ARC4\b",
    r"\bRC4Engine\b",
    r"\bPBEWith\w+?AndRC4_\d+\b",
    r"\bCryptoJS\.RC4(?:Drop)?\b",
    r"\brc4\.NewCipher\s*\(|\bimport\s+(?:\w+\s+)?\"crypto/rc4\"",
    r"\bEVP_rc4(?:_\w+)?\b|\bRC4_set_key\b",
    r"\bCALG_RC4\b|\bBCRYPT_RC4_ALGORITHM\b",
    r"\bkCCAlgorithmRC4\b",
    r"\bMCRYPT_ARCFOUR\b|\bphpseclib3?\\Crypt\\RC4\b|\bCrypt_RC4\b",
    r"\bOpenSSL::Cipher::RC4\b",
    r"\brc4::Rc4\b|\bCipher::rc4\s*\(",
    r"\bCrypt::(?:Stream::)?RC4\b",
    r"\bTDCP_rc4\b",
)

_RC2 = _rx(
    _nombre_entre_comillas(r"rc2[-_](?:cbc|ecb|cfb|ofb|40[-_]cbc|64[-_]cbc)|rc2/\w+/\w+", r"rc2"),
    r"\b(?:Crypto|Cryptodome)\.Cipher\.ARC2\b|\bARC2\.new\s*\(",
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bARC2\b",
    r"\balgorithms\.RC2\b",
    r"\bRC2(?:CryptoServiceProvider|\.Create)\b|\bRC2Engine\b",
    r"\bPBEWith\w+?AndRC2_\d+\b",
    r"\b(?:new\s+)?RC2ParameterSpec\s*\(",                                          # Java JCA (R39)
    r"\bEVP_rc2_\w+\b|\bRC2_set_key\b",
    r"\bCALG_RC2\b|\bBCRYPT_RC2_ALGORITHM\b",
    r"\bkCCAlgorithmRC2\b",
    r"\bMCRYPT_RC2\b|\bphpseclib3?\\Crypt\\RC2\b|\bCrypt_RC2\b",
    r"\bOpenSSL::Cipher::RC2\b",
    r"\brc2::Rc2\b|\bCipher::rc2_\w+\s*\(",
    r"\bCrypt::(?:Cipher::)?RC2\b",
    r"\bTDCP_rc2\b",
)

_BLOWFISH = _rx(
    _nombre_entre_comillas(r"bf[-_](?:cbc|ecb|cfb|ofb)|blowfish/\w+/\w+", r"bf|blowfish"),
    r"\b(?:Crypto|Cryptodome)\.Cipher\.Blowfish\b|\bBlowfish\.new\s*\(",
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bBlowfish\b",
    r"\balgorithms\.Blowfish\b",
    r"\bBlowfishEngine\b",
    r"\bblowfish\.New(?:Salted)?Cipher\s*\(",
    r"\bEVP_bf_\w+\b|\bBF_(?:set_key|ecb_encrypt|cbc_encrypt|cfb64_encrypt|ofb64_encrypt)\b",
    r"\bkCCAlgorithmBlowfish\b",
    r"\bMCRYPT_BLOWFISH\b|\bphpseclib3?\\Crypt\\Blowfish\b|\bCrypt_Blowfish\b",
    r"\bOpenSSL::Cipher::BF\b",
    r"\bblowfish::Blowfish\b|\bCipher::bf_\w+\s*\(",
    r"\bCrypt::(?:Cipher::)?Blowfish\b",
    r"\bTDCP_blowfish\b|\bTLbBlowfish\b|(?i:['\"]native\.Blowfish['\"])",
)

_IDEA = _rx(
    _nombre_entre_comillas(r"idea[-_]" + _MODO + r"|idea/\w+/\w+", r"idea"),
    r"\balgorithms\.IDEA\b|\b(?:Crypto|Cryptodome)\.Cipher\.IDEA\b",
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bIDEA\b",
    r"\b(?:IDEA|Idea)Engine\b|\bIDEAParameterSpec\b",                             # BouncyCastle
    r"\bEVP_idea_\w+\b|\bIDEA_(?:set_encrypt_key|set_decrypt_key|ecb_encrypt|cbc_encrypt|cfb64_encrypt|ofb64_encrypt)\b",   # OpenSSL C
    r"\bOpenSSL::Cipher::IDEA\b|\bCrypt::IDEA\b|\bidea::Idea\b|\bCipher::idea_\w+\s*\(",   # Ruby, Perl, Rust
    r"\bTDCP_idea\b",                                                              # Delphi
)

_CAST5 = _rx(
    _nombre_entre_comillas(r"cast5?[-_]" + _MODO + r"|cast(?:5|[-_]?128)/\w+/\w+", r"cast5?|cast[-_]?128"),
    r"\balgorithms\.CAST5\b|\b(?:Crypto|Cryptodome)\.Cipher\.CAST\b|\bCAST\.new\s*\(",
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Cipher\s+import\s+[^\n#]*\bCAST\b",
    r"\bCast5Engine\b|\bCAST5Engine\b",                                           # BouncyCastle
    r"\bgolang\.org/x/crypto/cast5\b|\bcast5\.NewCipher\s*\(",                  # Go
    r"\bEVP_cast5_\w+\b|\bCAST_(?:set_key|ecb_encrypt|cbc_encrypt|cfb64_encrypt|ofb64_encrypt)\b",   # OpenSSL C
    r"\bMCRYPT_CAST_128\b|\bCrypt::CAST5(?:_PP)?\b|\bcast5::Cast5\b|\bCipher::cast5_\w+\s*\(",
    r"\bTDCP_cast128\b",                                                           # Delphi
)

_RC5 = _rx(
    _nombre_entre_comillas(r"rc5[-_]" + _MODO + r"|rc5/\w+/\w+|rc5[-_]\d+(?:[-_]\w+)*", r"rc5(?:[-_]\d+)?"),
    r"\bRC5(?:32|64)?Engine\b|\bRC5Parameters\b|\bRC5ParameterSpec\b",           # BouncyCastle / Java
    r"\bEVP_rc5_\w+\b|\bRC5_32_(?:set_key|ecb_encrypt|cbc_encrypt|cfb64_encrypt|ofb64_encrypt)\b",   # OpenSSL C
    r"\bOpenSSL::Cipher::RC5\b|\bCrypt::RC5\b|\brc5::RC5\b|\bTDCP_rc5\b",
)

# --- Hashes MD2 y MD4 (R40, O-072): rotos desde hace años; RFC 6149 (MD2) y RFC 6150 (MD4), marzo de 2011, los pasan a «histórico».
# Llamadas que reciben el NOMBRE del hash como texto.
_CTX_HASH = (
    r"(?:\bgetInstance\s*\(\s*"                                  # Java: MessageDigest/Mac/Signature
    r"|\bhashlib\.new\s*\(\s*(?:name\s*=\s*)?"                   # Python
    r"|\bcreateHash\s*\(\s*"                                       # Node
    r"|\bhash(?:_init|_file)?\s*\(\s*"                             # PHP: hash('md4', ...)
    r"|\bOpenSSL::Digest(?:\.new)?\s*\(?\s*"                       # Ruby
    r"|\bEVP_(?:get_digestbyname|MD_fetch)\s*\(\s*(?:[^,\n]*,\s*)?"    # OpenSSL C
    r"|\bHashAlgorithm\.Create\s*\(\s*"                            # .NET
    r")"
)
_MD24 = _rx(
    _Q + r"(?i:md[24]with\w+)" + _Q,                                                   # "MD2withRSA"
    _CTX_HASH + _Q + r"(?i:md[24])" + _Q,
    r"\b(?:Crypto|Cryptodome)\.Hash\.MD[24]\b|\bMD[24]\.new\s*\(",                # PyCryptodome
    r"\bfrom\s+(?:Crypto|Cryptodome)\.Hash\s+import\s+[^\n#]*\bMD[24]\b",
    r"\bgolang\.org/x/crypto/md4\b|\bmd4\.New\s*\(",                              # Go
    r"\b(?:MD2|MD4)(?:Digest)\b|\bMd[24]Digest\b",                                 # BouncyCastle
    r"\bEVP_md[24]\s*\(|\bMD[24]_(?:Init|Update|Final)\b|\bMD[24]\s*\(\s*\w+\s*,",   # OpenSSL C
    r"\bCALG_MD[24]\b|\bBCRYPT_MD[24]_ALGORITHM\b|\bCC_MD[24](?:_Init|_Update|_Final)?\b",   # Windows, Apple
    r"\bOpenSSL::Digest::MD[24]\b|\bDigest::MD[24]\b|\bmd[24]::Md[24]\b|\bDigest::MD[24]\b",   # Ruby, Rust, Perl
    r"\bTDCP_md[24]\b|\bTIdHashMessageDigest[24]\b",                               # Delphi
)

# Cifrados de bloque cuyo nombre puede llevar «-ecb» o «/ECB/». RSA NO va: en Java `"RSA/ECB/PKCS1Padding"`
# el «ECB» no significa nada (RSA no cifra por bloques).
_BLOQUE = r"(?:aes|des|des[-_]ede3?|desede|tripledes|3des|bf|blowfish|rc2|camellia|sm4|cast5?|idea|seed|aria)(?:[-_]?\d+)?"
_ECB = _rx(
    _Q + r"(?i:" + _BLOQUE + r"[-_]ecb|" + _BLOQUE + r"/ecb/\w+)" + _Q,          # "aes-128-ecb", "AES/ECB/PKCS5Padding"
    r"\bCipher\.getInstance\s*\(\s*\"AES\"\s*[,)]",                                # Java: "AES" a secas = ECB
    r"\bMODE_ECB\b|\bmodes\.ECB\s*\(|\bpyDes\.ECB\b",                              # PyCryptodome, cryptography, pyDes
    r"\bCipherMode\.ECB\b|\.(?:En|De)cryptEcb\s*\(",                               # .NET
    r"\bCryptoJS\.mode\.ECB\b",                                                    # crypto-js
    r"\bEVP_\w+_ecb\b|\b(?:AES|DES|BF|RC2|Camellia)_ecb3?_encrypt\b",              # OpenSSL C / Delphi
    r"\bBCRYPT_CHAIN_MODE_ECB\b|\bCRYPT_MODE_ECB\b",                               # Windows CNG / CryptoAPI
    r"\bkCCOptionECBMode\b|\bkCCModeECB\b",                                        # Apple CommonCrypto
    r"\bMCRYPT_MODE_ECB\b|\bnew\s+(?:AES|Rijndael|TripleDES|DES|Blowfish|RC2|Twofish)\s*\(\s*['\"]ecb['\"]",   # PHP
    r"\bOpenSSL::Cipher::AES(?:128|192|256)?\.new\s*\([^)\n]*:ECB\b",              # Ruby
    r"\becb::(?:En|De)cryptor\b|\bCipher::\w+_ecb\s*\(",                           # Rust
    r"\bCrypt::Mode::ECB\b",                                                       # Perl (CryptX)
    r"\baes\.cipher\s*\(\s*\d+\s*,\s*['\"]ecb['\"]",                               # Lua (lua-resty-string)
    r"\.(?:En|De)cryptECB\s*\(",                                                   # Delphi (DCPcrypt)
)


# --------------------------------------------------------------------------- nombres
def _nombrar_3des(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0).lower()
    dos = bool(re.search(r"des[-_]ede(?!3)|ede2|eee2|_112", t))   # des-ede-cbc, DES_ede2_*, TdesEde2, CALG_3DES_112
    return ("3DES (2 llaves)" if dos else "3DES"), FAMILIA, "block-cipher"


def _nombrar_md(m: re.Match) -> tuple[str, str, str]:
    return ("MD2" if re.search(r"(?i)md2", m.group(0)) else "MD4"), "MD4", "hash"


def _textos(clave: str) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es, "arreglo_es": arr_es, "explicacion_en": en, "arreglo_en": arr_en}


def _r(id_: str, nivel: str, familia: str, algoritmo: str, patron: re.Pattern, clave: str, primitiva: str,
       nombrar=None) -> Regla:
    return Regla(id=id_, nivel=nivel, familia=familia, algoritmo=algoritmo, patron=patron, primitiva=primitiva,
                 nombrar=nombrar, **_textos(clave))


# Orden: 3DES antes que DES. Niveles (ver project docs): DES, 3DES, RC4 y RC2 rojo;
# Blowfish y ECB amarillo.
REGLAS: list[Regla] = [
    _r("PQC-SIM-002", "rojo", FAMILIA, "3DES", _3DES, "3DES", "block-cipher", nombrar=_nombrar_3des),
    _r("PQC-SIM-001", "rojo", FAMILIA, "DES", _DES, "DES", "block-cipher"),
    _r("PQC-SIM-003", "rojo", FAMILIA, "RC4", _RC4, "RC4", "stream-cipher"),
    _r("PQC-SIM-004", "rojo", FAMILIA, "RC2", _RC2, "RC2", "block-cipher"),
    _r("PQC-SIM-005", "amarillo", FAMILIA, "Blowfish", _BLOWFISH, "BLOWFISH", "block-cipher"),
    _r("PQC-SIM-006", "amarillo", FAMILIA_ECB, "Modo ECB", _ECB, "ECB", "block-cipher"),
    # R40 (O-072): cifrados viejos que faltaban, todos rojos (el orden no importa: no se parecen entre sí).
    _r("PQC-SIM-007", "rojo", FAMILIA, "IDEA", _IDEA, "IDEA", "block-cipher"),
    _r("PQC-SIM-008", "rojo", FAMILIA, "CAST5", _CAST5, "CAST5", "block-cipher"),
    _r("PQC-SIM-009", "rojo", FAMILIA, "RC5", _RC5, "RC5", "block-cipher"),
]

# Hashes MD2 y MD4 (R40): familia propia «MD4», aparte de los cifrados (no son cifrados).
REGLAS_MD: list[Regla] = [
    _r("PQC-MD4-001", "rojo", "MD4", "MD4", _MD24, "MD4", "hash", nombrar=_nombrar_md),
]
