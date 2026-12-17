"""Catálogo de reglas (explicación y arreglo ES/EN) y guías de reemplazo por lenguaje.

Las explicaciones salen de las mismas reglas del escáner (`codigo/reglas.py` y
`codigo/dependencias.py`), así el conector nunca dice algo distinto del reporte.
Las guías por lenguaje son texto: el conector NO edita archivos; la IA del
programador hace el cambio y luego se llama `reverificar`.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import os

from ..codigo import dependencias as D
from ..codigo import reglas as R
from ..migracion.pendientes import SVC_ARREGLABLES


class _Generico(dict):
    """Rellena los huecos de los textos ({nombre}, {bits}...) con algo genérico."""
    DEFECTO = {"nombre": "esta librería", "que": "algoritmos clásicos", "version": "anterior a 1.79",
               "bits": "menos de 2048", "alg": "el algoritmo encontrado"}

    def __missing__(self, clave: str) -> str:
        return self.DEFECTO.get(clave, "…")


def _de_tupla(t: tuple) -> dict:
    es, arr_es, en, arr_en = (x.format_map(_Generico()) for x in t)
    return {"explicacion_es": es, "arreglo_es": arr_es, "explicacion_en": en, "arreglo_en": arr_en}


def catalogo() -> dict[str, dict]:
    """{id_regla: {nivel, familia, algoritmo, explicacion_es, arreglo_es, explicacion_en, arreglo_en}}."""
    cat: dict[str, dict] = {}
    for r in R.TODAS:
        if r.id in cat:
            continue
        cat[r.id] = {"regla": r.id, "nivel": r.nivel, "familia": r.familia, "algoritmo": r.algoritmo,
                     "explicacion_es": r.explicacion_es, "arreglo_es": r.arreglo_es,
                     "explicacion_en": r.explicacion_en, "arreglo_en": r.arreglo_en}
    cat[R.RSA_CORTA_ID] = {"regla": R.RSA_CORTA_ID, "nivel": "rojo", "familia": "RSA",
                           "algoritmo": "RSA (llave corta)", **_de_tupla(R.T["RSA_CORTA"])}
    cat["PQC-DEP-001"] = {"regla": "PQC-DEP-001", "nivel": "amarillo", "familia": "DEP",
                          "algoritmo": "librería clásica", **_de_tupla(D.T_CLASICA)}
    cat["PQC-DEP-002"] = {"regla": "PQC-DEP-002", "nivel": "amarillo", "familia": "DEP",
                          "algoritmo": "BouncyCastle < 1.79", **_de_tupla(D.T_BC)}
    cat["PQC-DEP-003"] = {"regla": "PQC-DEP-003", "nivel": "amarillo", "familia": "DEP",
                          "algoritmo": "OpenSSL < 3.5 (por confirmar)",
                          **_de_tupla(tuple(t.replace("{minima}", "3.5") for t in D.T_OPENSSL))}
    cat["PQC-DEP-010"] = {"regla": "PQC-DEP-010", "nivel": "verde", "familia": "DEP",
                          "algoritmo": "librería postcuántica", **_de_tupla(D.T_PQ)}
    return cat


# --- Lenguaje por extensión ------------------------------------------------------
_LENGUAJE = {
    ".py": "python", ".pyw": "python", ".pyi": "python",
    ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".go": "go",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
}


def lenguaje(archivo: str) -> str:
    nombre = os.path.basename(archivo).lower()
    ext = os.path.splitext(nombre)[1]
    if ext in _LENGUAJE:
        return _LENGUAJE[ext]
    if ext in (".conf", ".cfg", ".tf", ".hcl", ".yaml", ".yml") or nombre.startswith("caddyfile") \
            or nombre in ("nginx.conf", "httpd.conf", "apache2.conf", ".htaccess"):
        return "config"
    if nombre in ("sshd_config", "ssh_config"):
        return "ssh"
    if ext in (".pem", ".crt", ".cer", ".key", ".pub", ".csr") or nombre.startswith("id_"):
        return "llave"
    return "otro"


# Guías concretas por (familia, lenguaje). "*" = cualquier lenguaje.
# Tipo de cambio: KEM (cifrar / acordar llaves) o FIRMA.
_KEM = {
    "python": "Para cifrar o acordar llaves: liboqs-python (`import oqs`; `oqs.KeyEncapsulation(\"ML-KEM-768\")`, "
              "luego `generate_keypair()`, `encap_secret(pk)` y `decap_secret(ct)`), en modo híbrido con X25519 "
              "si puedes. Si la llave RSA solo protege una conexión TLS, mejor deja que TLS haga el intercambio "
              "híbrido X25519MLKEM768 (OpenSSL 3.5+).",
    "java": "Para cifrar o acordar llaves: ML-KEM con BouncyCastle 1.79+ "
            "(`KeyPairGenerator.getInstance(\"ML-KEM\", \"BC\")` con `MLKEMParameterSpec.ml_kem_768`) "
            "o, en JDK 24+, `KeyPairGenerator.getInstance(\"ML-KEM\")` con `KEM.getInstance(\"ML-KEM\")`.",
    "go": "Para cifrar o acordar llaves: paquete estándar `crypto/mlkem` (Go 1.24+): "
          "`mlkem.GenerateKey768()`, `ek.Encapsulate()` y `dk.Decapsulate(ct)`. En `crypto/tls` de Go 1.24+ "
          "el intercambio híbrido X25519MLKEM768 ya viene activado por defecto.",
    "js": "Para cifrar o acordar llaves: `@noble/post-quantum` (MIT) con `ml_kem768.keygen()`, "
          "`ml_kem768.encapsulate(publicKey)` y `ml_kem768.decapsulate(cipherText, secretKey)`, "
          "de preferencia combinado con X25519 (híbrido).",
}
_FIRMA = {
    "python": "Para firmar: liboqs-python (`oqs.Signature(\"ML-DSA-65\")`, `generate_keypair()`, `sign(msg)`, "
              "`verify(msg, firma, pk)`). Para firmas de muy largo plazo considera SLH-DSA.",
    "java": "Para firmar: ML-DSA con BouncyCastle 1.79+ (`KeyPairGenerator.getInstance(\"ML-DSA\", \"BC\")` con "
            "`MLDSAParameterSpec.ml_dsa_65`, `Signature.getInstance(\"ML-DSA\", \"BC\")`) o, en JDK 24+, "
            "`KeyPairGenerator.getInstance(\"ML-DSA\")`.",
    "go": "Para firmar: la librería estándar de Go todavía no trae ML-DSA en todas las versiones; usa una "
          "implementación revisada (p. ej. las de Cloudflare CIRCL, BSD-3) y deja el algoritmo configurable.",
    "js": "Para firmar: `@noble/post-quantum` (MIT) con `ml_dsa65.keygen()`, `ml_dsa65.sign(...)` y "
          "`ml_dsa65.verify(...)` (revisa en su README el orden de argumentos de tu versión).",
}
_COMUN = ("Deja el algoritmo en configuración (no fijo en el código) para poder cambiarlo otra vez "
          "(criptoagilidad). Antes de cambiar, ubica quién más usa esas llaves o firmas (otros servicios, "
          "clientes, bases de datos) para no romper la compatibilidad.")


def guia(familia: str, regla: str, archivo: str) -> dict:
    """Guía de reemplazo para un hallazgo. Devuelve {lenguaje, pasos: [..], herramienta_sugerida?}."""
    leng = lenguaje(archivo)
    pasos: list[str] = []
    herramienta = None
    if regla.startswith("PQC-TLS") or regla.startswith("PQC-CLOUD") or (leng == "config" and familia in ("TLS", "NUBE")):
        pasos.append("Es configuración TLS: pide primero la propuesta automática con la herramienta "
                     "`arreglar_tls` (solo muestra el diff; no cambia nada si no pasas aplicar=true).")
        pasos.append("Objetivo: TLS 1.2 como mínimo (ideal 1.3) y el grupo híbrido X25519MLKEM768 primero "
                     "(requiere OpenSSL 3.5+ en el servidor).")
        herramienta = "arreglar_tls"
    elif regla in SVC_ARREGLABLES:
        pasos.append("Es la configuración de un servicio (PostgreSQL, Redis, Postfix, Dovecot o MariaDB) que permite TLS viejo: "
                     "pide la propuesta con la herramienta `arreglos_servicios` (solo muestra el diff y los avisos a mano; "
                     "nunca escribe). Para aplicarlo, el programador usa `pqc-scan arreglar servicios` en su terminal.")
        herramienta = "arreglos_servicios"
    elif familia == "VPN":
        pasos.append("Es configuración de VPN (strongSwan u OpenVPN): pide la propuesta con la herramienta `plan_arreglo` "
                     "(solo muestra el diff; nunca escribe). Para aplicarlo, el programador usa `pqc-scan arreglar vpn` en su terminal.")
        herramienta = "plan_arreglo"
    elif familia in ("SHA1", "MD5"):
        pasos.append("Cambia el hash por SHA-256 o más fuerte (SHA-384, SHA-3). Ej.: Python `hashlib.sha256`, "
                     "Java `MessageDigest.getInstance(\"SHA-256\")`, Go `crypto/sha256`, Node "
                     "`crypto.createHash(\"sha256\")`.")
        pasos.append("Si es una huella o checksum que no protege nada (caché, ETag), puede quedarse, pero márcalo "
                     "con el comentario `pqc-scan: ignorar` y la razón.")
        pasos.append("Si son contraseñas: no uses un hash simple; usa Argon2id, scrypt o bcrypt.")
    elif regla.startswith("PQC-SSH") or leng == "ssh":
        pasos.append("SSH: en OpenSSH 9.9+ pon primero el intercambio híbrido `mlkem768x25519-sha256` en "
                     "`KexAlgorithms` (o `sntrup761x25519-sha512` en versiones 9.0+).")
        pasos.append("Las llaves de usuario/servidor siguen siendo clásicas hoy en OpenSSH; usa Ed25519 en vez de "
                     "RSA/DSA y planea el cambio cuando haya firmas postcuánticas estables.")
    elif regla.startswith("PQC-JWT"):
        pasos.append("JWT: ML-DSA para JOSE todavía está en borrador en el IETF. Hoy: deja el `alg` configurable, "
                     "valida siempre el algoritmo esperado del lado del servidor y usa tiempos de vida cortos.")
        pasos.append("Cuando tu librería JOSE soporte ML-DSA, cámbialo ahí sin tocar la lógica de negocio.")
    elif leng == "llave" or regla.startswith("PQC-PEM"):
        pasos.append("Es una llave o certificado en archivo. No la subas al repositorio: muévela a un gestor de "
                     "secretos y quítala del historial de git.")
        pasos.append("El reemplazo se hace al renovar: pide un certificado nuevo (CSR) con el algoritmo que tu "
                     "autoridad certificadora soporte, y para TLS activa el intercambio híbrido X25519MLKEM768.")
    elif familia == "DEP" or regla.startswith("PQC-DEP"):
        pasos.append("Es una dependencia. Revisa para qué se usa; si cifra, firma o intercambia llaves, planea el "
                     "cambio a una librería con ML-KEM / ML-DSA (liboqs, BouncyCastle 1.79+, Go 1.24+ "
                     "`crypto/mlkem`, `@noble/post-quantum`).")
    elif regla.startswith("PQC-SIM") or familia in ("SIM", "ECB"):
        pasos.append("Es cifrado simétrico viejo (DES, 3DES, RC4, RC2, Blowfish o modo ECB). Cámbialo por AES-256 en "
                     "modo GCM con un nonce distinto cada vez, o ChaCha20-Poly1305. Ej.: Python `cryptography` "
                     "`AESGCM`, Java `Cipher.getInstance(\"AES/GCM/NoPadding\")`, Node "
                     "`crypto.createCipheriv('aes-256-gcm', llave, iv)`, Go `cipher.NewGCM`, .NET `AesGcm`.")
        pasos.append("Los datos que ya estén guardados con el método viejo hay que descifrarlos y volver a cifrarlos. "
                     "Si otro sistema te obliga a usarlo, aíslalo y anótalo como excepción con fecha.")
    elif familia == "PQ":
        pasos.append("Ya es postcuántico. Nada que cambiar; si es híbrido, mantenlo así mientras haya clientes viejos.")
    else:
        # RSA, ECC, DH, DSA y OpenSSL en código.
        if leng in _KEM:
            pasos.append(_KEM[leng])
            pasos.append(_FIRMA[leng])
        else:
            pasos.append("Para cifrar o acordar llaves usa ML-KEM-768 (FIPS 203), de preferencia híbrido con "
                         "X25519; para firmar usa ML-DSA-65 (FIPS 204) o SLH-DSA (FIPS 205). liboqs (MIT) tiene "
                         "ambos y enlaces para varios lenguajes.")
        if regla == R.RSA_CORTA_ID:
            pasos.insert(0, "Urgente: la llave RSA es menor de 2048 bits. Mientras migras, súbela a 3072 bits o más.")
        pasos.append(_COMUN)
    pasos.append("Después del cambio, llama a `reverificar` para confirmar que el hallazgo desapareció.")
    salida = {"lenguaje": leng, "pasos": pasos}
    if herramienta:
        salida["herramienta_sugerida"] = herramienta
    return salida
