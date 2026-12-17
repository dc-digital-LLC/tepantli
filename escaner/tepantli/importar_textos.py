"""Reglas PQC-IMP-* de `pqc-scan importar` (R36 / O-065 #14): clasificador de nombres de algoritmo y textos ES/EN.
Sin red ni lectura de archivos: lo usan `red/importar.py` y el catálogo de reglas. Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re

_TROZOS = re.compile(r"[^a-z0-9]+")
_CON = re.compile(r"with|and|encryption")
_PQ = {"mlkem", "mldsa", "slhdsa", "xmss", "xmssmt", "lms", "hss", "frodokem", "hqc", "fndsa"}
_PQ_BORRADOR = {"kyber", "dilithium", "sphincs", "sphincsplus", "falcon", "ntru", "bike", "mceliece"}
_ROTO = {"md2", "md4", "md5", "sha1", "rc2", "rc4", "arcfour", "des", "3des", "tripledes", "desede", "blowfish", "bf", "idea", "cast5"}
_CLASICO = {"rsa", "ecdsa", "ecdh", "ecdhe", "ec", "ecc", "dsa", "dh", "dhe", "ffdh", "diffiehellman", "ed25519", "ed448", "eddsa",
            "x25519", "x448", "curve25519", "curve448", "secp256r1", "secp384r1", "secp521r1", "secp256k1", "prime256v1",
            "p256", "p384", "p521", "nistp256", "nistp384", "nistp521", "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1"}
_SIN_ATAQUE = {"aes", "aes128", "aes192", "aes256", "chacha20", "chacha20poly1305", "poly1305", "gcm", "ccm", "cbc", "ctr", "sha2",
               "sha224", "sha256", "sha384", "sha512", "sha3", "sha3256", "sha3384", "sha3512", "shake128", "shake256", "hmac",
               "hkdf", "pbkdf2", "argon2", "argon2id", "scrypt", "bcrypt", "blake2", "blake2b", "blake2s", "camellia", "aria", "sm3", "sm4",
               "sha", "kmac", "cmac", "gmac", "ofb", "cfb", "xts"}


def _trozos(nombre: str) -> list[str]:
    t = _CON.sub(" ", str(nombre).lower())
    out = []
    for z in _TROZOS.split(t):
        if not z:
            continue
        m = re.match(r"^(rsa|dh|dsa|ecdsa|ecdh|ecdhe|dhe)(\d{2,5})$", z)
        out.extend(m.groups() if m else [z])
    # «sha-1» -> «sha», «1»: se junta; igual «3-des»
    texto = " ".join(out)
    texto = re.sub(r"\bsha 1\b", "sha1", texto)
    texto = re.sub(r"\bsha 256\b", "sha256", texto)
    texto = re.sub(r"\bsha 384\b", "sha384", texto)
    texto = re.sub(r"\bsha 512\b", "sha512", texto)
    texto = re.sub(r"\bsha 224\b", "sha224", texto)
    texto = re.sub(r"\bsha 3\b", "sha3", texto)
    texto = re.sub(r"\b3 des\b", "3des", texto)
    texto = re.sub(r"\bed 25519\b", "ed25519", texto)
    return texto.split()


def clasificar(nombre) -> str:
    """'pq' | 'roto' | 'clasico' | 'sin_ataque' | 'borrador' | 'desconocido'. Se compara token por token, por IGUALDAD."""
    tr = _trozos(nombre)
    s = set(tr) | {a + b for a, b in zip(tr, tr[1:])}      # «ML», «KEM» -> «mlkem»; «SHA», «1» -> «sha1»
    if s & _PQ or any(k in t for t in tr for k in ("mlkem", "mldsa", "slhdsa")):   # incluye híbridos: x25519mlkem768
        return "pq"
    if (s | {re.sub(r"\d+$", "", t) for t in tr}) & _PQ_BORRADOR:
        return "borrador"
    if s & _CLASICO:
        return "clasico"
    if s & _ROTO:
        return "roto"
    if tr and all(t in _SIN_ATAQUE or t.isdigit() or t in ("bits", "bit", "with", "pss", "oaep", "pkcs1", "sha") for t in tr) and (s & _SIN_ATAQUE):
        return "sin_ataque"
    return "desconocido"


T = {
    "ROJO": (
        "El archivo importado de {herramienta} usa `{alg}`, que una computadora cuántica puede romper o que ya está roto hoy.",
        "Planea cambiarlo: para intercambio de llaves usa ML-KEM (de preferencia híbrido, X25519MLKEM768); para firmas, ML-DSA o "
        "SLH-DSA. Si es MD5, SHA-1, RC4 o 3DES, cámbialo ya (están rotos hoy). Confirma con quien te dio el archivo dónde se usa.",
        "The file imported from {herramienta} uses `{alg}`, which a quantum computer can break or which is already broken today.",
        "Plan the change: for key exchange use ML-KEM (preferably hybrid, X25519MLKEM768); for signatures, ML-DSA or SLH-DSA. If it "
        "is MD5, SHA-1, RC4 or 3DES, change it now (broken today). Ask whoever gave you the file where it is used."),
    "VERDE": (
        "El archivo importado de {herramienta} trae `{alg}`: es postcuántico, o es simétrico/hash sin ataque cuántico práctico.",
        "Nada que cambiar. Confirma el tamaño de la llave (AES-256 y SHA-384 o más es lo que pide CNSA 2.0).",
        "The file imported from {herramienta} has `{alg}`: it is post-quantum, or symmetric/hash with no practical quantum attack.",
        "Nothing to change. Confirm the key size (AES-256 and SHA-384 or more is what CNSA 2.0 asks for)."),
    "DESCONOCIDO": (
        "El archivo importado de {herramienta} trae `{alg}` y Tepantli no lo reconoce (o es un nombre de borrador). No se da por bueno: queda «desconocido».",
        "Pregunta a quien hizo el archivo qué algoritmo es en realidad, o revísalo a mano. Un desconocido nunca cuenta como verde.",
        "The file imported from {herramienta} has `{alg}` and Tepantli does not recognise it (or it is a draft name). It is not "
        "assumed to be fine: it stays \"unknown\".",
        "Ask whoever produced the file which algorithm it really is, or check by hand. An unknown never counts as green."),
}
CATALOGO = (
    ("PQC-IMP-001", "rojo", "ROJO", "Importado (CBOM, testssl.sh, sslyze): algoritmo clásico (vulnerable a una computadora cuántica) o roto hoy",
     "Imported (CBOM, testssl.sh, sslyze): classical algorithm (vulnerable to a quantum computer) or broken today"),
    ("PQC-IMP-002", "verde", "VERDE", "Importado (CBOM, testssl.sh, sslyze): algoritmo postcuántico, o simétrico/hash sin ataque cuántico práctico",
     "Imported (CBOM, testssl.sh, sslyze): post-quantum algorithm, or symmetric/hash with no practical quantum attack"),
    ("PQC-IMP-003", "amarillo", "DESCONOCIDO", "Importado: nombre de algoritmo que no se reconoce o de borrador (estado «desconocido»; nunca verde)",
     "Imported: algorithm name that is not recognised or is a draft name (state \"unknown\"; never green)"),
)
_REGLA = {"roto": ("PQC-IMP-001", "rojo", "ROJO"), "clasico": ("PQC-IMP-001", "rojo", "ROJO"),
          "pq": ("PQC-IMP-002", "verde", "VERDE"), "sin_ataque": ("PQC-IMP-002", "verde", "VERDE"),
          "borrador": ("PQC-IMP-003", "amarillo", "DESCONOCIDO"), "desconocido": ("PQC-IMP-003", "amarillo", "DESCONOCIDO")}
_HERR = {"cbom": "CBOM CycloneDX", "testssl": "testssl.sh", "ssh-audit": "ssh-audit", "sslyze": "sslyze"}


