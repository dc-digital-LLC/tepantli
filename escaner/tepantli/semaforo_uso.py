"""Un solo criterio de semáforo para RSA, curvas elípticas (ECC/EdDSA) y Diffie-Hellman (O-074, ronda 40).

Lo usan todos los escáneres que deciden el nivel de una llave clásica: código (`codigo/escaner.py`, con las reglas
de `codigo/reglas.py` y `codigo/lenguajes.py`), KMS (`codigo/kms.py`), PKI (`codigo/pki.py`), JWKS
(`codigo/jwtcfg.py`), CA en la nube (`codigo/certcloud.py`, `codigo/azure_iac.py`) y red (`red/certificados.py`,
`red/ssh.py`, `red/tls.py`). Nadie copia la regla: todos llaman a `nivel()`.

- ROJO: lo que protege secretos (cifrado o intercambio de llaves: RSA-OAEP/PKCS#1 para cifrar, ECDH, DH, KMS con
  uso ENCRYPT_DECRYPT o KEY_AGREEMENT). Lo que se graba hoy se puede abrir después con una computadora cuántica.
- AMARILLO: firmas y certificados (RSA/ECDSA/EdDSA para firmar, KMS SIGN_VERIFY). Una firma falsificada después
  no abre lo de hoy; NIST IR 8547 (final, 27-oct-2026) las pone como «deprecated» después de 2030.
- Si no se sabe para qué se usa: ROJO (se supone lo peor).
- Excepción que no depende del uso: lo que ya es débil hoy (RSA de menos de 2048 bits, DSA, ssh-rsa con SHA-1) es
  ROJO siempre.
- O-076: grupos/curvas sin ML-KEM en la configuración = ROJO (`REGLAS_GRUPOS_SIN_PQ`); KMS de AWS sin uso escrito =
  ENCRYPT_DECRYPT (cifrado, ROJO); y dos clases de rojo (`gravedad`): «critico» (roto hoy) y «alto» (riesgo cuántico).

Función pura, solo biblioteca estándar, sin red.
"""
from __future__ import annotations

import re
from typing import Iterable, Optional

SECRETO = "secreto"          # cifra o intercambia llaves
FIRMA = "firma"              # firma o certificado
DESCONOCIDO = "desconocido"  # no se sabe
USOS = (SECRETO, FIRMA, DESCONOCIDO)
RSA_MINIMO = 2048            # menos de esto ya es débil hoy (sin computadora cuántica)
FAMILIAS = ("RSA", "ECC", "DH")

# Tabla única: uso -> nivel. La prueba tests/test_semaforo_unico_r40.py la vigila.
TABLA = {SECRETO: "rojo", FIRMA: "amarillo", DESCONOCIDO: "rojo"}


def nivel(uso: str, *, bits: Optional[int] = None, debil_hoy: bool = False) -> str:
    """Nivel (rojo/amarillo) de una llave RSA, ECC o DH según su uso. `bits` solo cuenta para RSA."""
    if debil_hoy or (bits is not None and bits < RSA_MINIMO):
        return "rojo"
    return TABLA.get(uso, TABLA[DESCONOCIDO])


def uso_de_primitiva(primitiva: Optional[str]) -> str:
    """Primitiva CycloneDX (la que lleva cada hallazgo) -> uso."""
    p = (primitiva or "").lower()
    if p == "signature":
        return FIRMA
    if p in ("key-agree", "pke", "kem", "ae"):
        return SECRETO
    return DESCONOCIDO


# AWS KMS `KeyUsage` (O-076, confirmado): botocore develop ca0ccb11ae8b, `botocore/data/kms/2014-11-01/service-2.json`
# (shape `KeyUsageType`; `CreateKeyRequest.KeyUsage`: «The default value is ENCRYPT_DECRYPT»), leído el 2026-12-17 en
# https://raw.githubusercontent.com/boto/botocore/ca0ccb11ae8b/botocore/data/kms/2014-11-01/service-2.json ; y la
# documentación de `aws_kms_key` de terraform-provider-aws main 406c6bcb52b9 (`website/docs/r/kms_key.html.markdown`:
# `key_usage` «Defaults to ENCRYPT_DECRYPT»).
AWS_KEY_USAGE = ("SIGN_VERIFY", "ENCRYPT_DECRYPT", "GENERATE_VERIFY_MAC", "KEY_AGREEMENT", "ENCAPSULATE_DECAPSULATE")
AWS_USO_POR_DEFECTO = "ENCRYPT_DECRYPT"


def uso_aws(key_usage: Optional[str]) -> str:
    """`KeyUsage`/`key_usage` de AWS KMS. Si no se escribe, AWS usa ENCRYPT_DECRYPT: es cifrado (O-076), no «no se sabe».

    Un valor escrito que no es de la lista (p. ej. mal escrito) sí es «no se sabe» (rojo igual).
    """
    u = (key_usage or AWS_USO_POR_DEFECTO).strip().upper()
    if u == "SIGN_VERIFY":
        return FIRMA
    if u in ("ENCRYPT_DECRYPT", "KEY_AGREEMENT", "ENCAPSULATE_DECAPSULATE"):
        return SECRETO
    return DESCONOCIDO


def uso_gcp(algoritmo: str) -> str:
    """El algoritmo de Cloud KMS ya dice el uso (`RSA_SIGN_*`, `EC_SIGN_*`, `RSA_DECRYPT_*`)."""
    a = (algoritmo or "").upper()
    if a.startswith(("RSA_SIGN_", "EC_SIGN_")):
        return FIRMA
    if a.startswith("RSA_DECRYPT_"):
        return SECRETO
    return DESCONOCIDO


def uso_operaciones(ops: Iterable[str]) -> str:
    """Operaciones de una llave (Azure `key_opts`/`keyOps`, JWK `key_ops`). Si alguna cifra, gana el secreto."""
    o = {x.strip().lower() for x in ops if isinstance(x, str)}
    if o & {"encrypt", "decrypt", "wrapkey", "unwrapkey", "derivekey", "derivebits"}:
        return SECRETO
    if o & {"sign", "verify"}:
        return FIRMA
    return DESCONOCIDO


# --- O-076: grupos sin ML-KEM y dos clases de rojo ---------------------------------------------------------------
# Reglas de CONFIGURACIÓN que fijan grupos/curvas o el intercambio sin ML-KEM (IaC, servidores, VPN, malla, nube,
# Windows, grupos TLS en el código). Es intercambio de llaves sin parte postcuántica: el mismo caso que TLS sin
# ML-KEM en la red, así que es ROJO (`nivel(SECRETO)`). La prueba tests/test_critico_r40.py vigila que cada una salga
# rojo y que sea rojo «alto», no «crítico».
REGLAS_GRUPOS_SIN_PQ = frozenset({
    "PQC-IAC-002", "PQC-IAC-003", "PQC-IAC-006", "PQC-IAC-016",          # nginx/apache/haproxy/openssl.cnf/Tomcat, sshd, GCP
    "PQC-SVC-005", "PQC-SVC-022", "PQC-SVC-042", "PQC-SVC-060",          # Postfix, PostgreSQL, Redis, Java
    "PQC-VPN-002", "PQC-VPN-003", "PQC-VPN-012",                         # strongSwan, OpenVPN
    "PQC-MALLA-012", "PQC-MALLA-031", "PQC-MALLA-041",                   # Envoy/Istio/Consul, Traefik, Caddy
    "PQC-TLS-GRP-001", "PQC-RS-010",                                     # grupos fijados en el código (Go, Node, Python, Java, rustls)
    "PQC-CLOUD-001", "PQC-CLOUD-006",                                    # política TLS de AWS sin PQ
    "PQC-SCH-004", "PQC-SCH-012",                                        # Windows Schannel
})
# O-077 (DIRECTOR): también rojo «alto». TLS 1.2 como máximo no puede usar X25519MLKEM768 (solo existe en TLS 1.3);
# WireGuard sin PresharedKey no tiene ninguna parte postcuántica; `tlsmlkem=0` de Go apaga el híbrido a propósito.
# O-078: la versión de TLS fija EN EL CÓDIGO se juzga igual en todos los lenguajes (criterio de `nivel_tls12`):
# PQC-TLS-002 (genérica: Java, Go, Python, Node, Rust, PHP, Ruby...) y las propias de C# (CS-005), Delphi (PAS-002) y Lua (LUA-002).
REGLAS_TLS12_CODIGO = frozenset({"PQC-TLS-002", "PQC-CS-005", "PQC-PAS-002", "PQC-LUA-002"})
REGLAS_TLS12_MAX = frozenset({"PQC-VPN-011", "PQC-MALLA-011", "PQC-MALLA-033", "PQC-MALLA-043", "PQC-IAC-014"}
                             ) | REGLAS_TLS12_CODIGO
REGLAS_O077 = REGLAS_TLS12_MAX | {"PQC-VPN-020", "PQC-DEP-031"}
# Rojos de intercambio sin ML-KEM que el reporte del dueño explica con «hoy casi todos los sitios están así».
REGLAS_TLS_SIN_PQ = REGLAS_GRUPOS_SIN_PQ | REGLAS_O077 | {"PQC-TLS-KEX-002", "PQC-TLS-VER-002", "PQC-SSH-KEX-002"}

# TLS 1.2 como MÍNIMO o junto a TLS 1.3 no impide el híbrido (X25519MLKEM768 vive en TLS 1.3): amarillo. Si no, la línea
# lo FIJA o lo topa (`MaxVersion`, `maximum_version`, `SSLContext.getInstance("TLSv1.2")`, `SslProtocols.Tls12` solo...): rojo.
# `CURL_SSLVERSION_TLSv1_2` de cURL significa «1.2 o más» (mínimo); `CURL_SSLVERSION_MAX_TLSv1_2` topa en 1.2 (rojo, aunque
# vaya en OR con el mínimo). En PHP, `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT/SERVER` es EXACTO (solo el bit de 1.2: rojo);
# los `..._ANY_...` y `TLS_CLIENT` incluyen 1.3 y no se marcan. Fuentes y líneas: project docs (O-087).
_CURL_MAX_12 = re.compile(r"CURL_SSLVERSION_MAX_TLSv1_2\b")
_TLS12_MINIMO = re.compile(r"(?i)min(?:imum)?[_ ]?(?:version|tls|ssl|proto(?:col)?)|>="
                           r"|TLSv?[_ ]?1[._]?3|TLS_1_3|VersionTLS13|PROTOCOL_TLS_(?:CLIENT|SERVER)|CURL_SSLVERSION_TLSv1_2")


def tls12_es_minimo(linea: str) -> bool:
    """¿La línea que nombra TLS 1.2 lo usa como mínimo o junto a TLS 1.3? (criterio único, O-077/O-078)."""
    if _CURL_MAX_12.search(linea):
        return False
    return bool(_TLS12_MINIMO.search(linea))


def nivel_tls12(linea: str) -> str:
    """Nivel de una línea de código que nombra TLS 1.2: amarillo si es mínimo o va con 1.3; rojo «alto» si lo fija o topa."""
    return "amarillo" if tls12_es_minimo(linea) else nivel(SECRETO)


CRITICO = "critico"   # roto hoy, sin computadora cuántica (o no es un riesgo cuántico): topa la letra en C
ALTO = "alto"         # rojo SOLO por riesgo cuántico («grabar hoy, abrir después»): suma puntos, no topa la letra
GRAVEDADES = (CRITICO, ALTO)
# Familias de regla que, si salen rojo, ya están rotas hoy. MALUSO (nonce fijo en AEAD, llave escrita en el código)
# se rompe hoy sin computadora cuántica: crítico (decisión O-076).
FAMILIAS_ROTAS_HOY = frozenset({"MD5", "MD4", "SHA1", "DSA", "SIM", "MALUSO"})
# PGP-010 y JWTC-012: llave privada dentro del repositorio = expuesta hoy (no es riesgo cuántico).
REGLAS_ROTAS_HOY = frozenset({"PQC-RSA-002", "PQC-PGP-001", "PQC-SVC-052", "PQC-JWTC-003", "PQC-JWTC-004",
                              "PQC-PGP-010", "PQC-JWTC-012"})
# Familias de regla cuyo rojo es por riesgo cuántico (llave clásica que cifra, intercambia o no se sabe).
FAMILIAS_CUANTICAS = frozenset({"RSA", "ECC", "DH", "JWT", "KMS", "PKI", "CAC", "PGP", "OSSL", "PEM"})
REGLAS_CUANTICAS = frozenset({
    "PQC-CERT-RSA-001", "PQC-AZ-010", "PQC-IAC-010", "PQC-IAC-011", "PQC-IAC-012", "PQC-SCR-001", "PQC-SCR-002",
    "PQC-SSH-001", "PQC-SSH-HOSTKEY-001", "PQC-JWTC-010", "PQC-JWTC-011", "PQC-HIST-001", "PQC-ALERTA-NUEVO",
})
_RE_ROTO_HOY = re.compile(
    r"(?<![\w-])(?:SSL\s?v?[23](?:\.0)?|TLS\s?v?1\.[01]|TLSv1(?![.\d])|TLS\s1(?![.\d])|TLSV1_[01]|VersionTLS1[01]"
    r"|MD[245]|SHA-?1|3?DES|DES-\w+|TripleDES|DESede|RC[245]|ARCFOUR|IDEA|CAST-?(?:5|128)|BF-CBC|Blowfish"
    r"|ssh-dss|ssh-rsa|DSA|EXPORT\w*|EXP-\w+|NULL|aNULL|eNULL|modp(?:768|1024)"
    r"|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)(?![\w])",
    re.I)
_RE_CLASICA = re.compile(
    r"(?<![\w-])(?:RSA|ECDSA|ECDHE?|ECC|EC|EdDSA|Ed25519|Ed448|X25519|X448|Curve25519|P-?256|P-?384|P-?521|secp\w+"
    r"|prime256v1|brainpool\w*|DHE?|FFDHE\w*|Diffie-Hellman|ElGamal|SM2|modp\d+|ecp\d+)(?![\w])", re.I)
_RE_BITS = re.compile(r"(?<![\w])(RSA|DH|DHE|FFDHE)[-_ ]?(\d{3,4})(?!\d)", re.I)
_CLAVES_LISTA = ("cifrados", "algoritmos", "protocolos")


def _campo(h, k):
    return h.get(k) if isinstance(h, dict) else getattr(h, k, None)


def _fam_regla(regla: str) -> str:
    partes = regla.split("-")
    return partes[1] if len(partes) > 1 else ""


def _texto(h) -> str:
    ev = _campo(h, "evidencia") or {}
    textos = [str(_campo(h, "algoritmo") or "")]
    for k in _CLAVES_LISTA:
        v = ev.get(k)
        if isinstance(v, (list, tuple)):
            textos += [str(x) for x in v]
        elif isinstance(v, str):
            textos.append(v)
    return " ".join(textos)


def roto_hoy(h) -> bool:
    """¿El hallazgo (dict o Hallazgo) es algo ya roto hoy? RSA/DH < 2048, SHA-1/MD5, TLS 1.0/1.1, DES, RC4, DSA..."""
    regla = str(_campo(h, "regla") or "")
    ev = _campo(h, "evidencia") or {}
    fam_ev = str(ev.get("familia") or "").upper()
    if regla in REGLAS_ROTAS_HOY or _fam_regla(regla) in FAMILIAS_ROTAS_HOY or fam_ev in FAMILIAS_ROTAS_HOY:
        return True
    texto = _texto(h)
    if _RE_ROTO_HOY.search(texto):
        return True
    if any(int(m.group(2)) < RSA_MINIMO for m in _RE_BITS.finditer(texto)):
        return True
    rsa_o_dh = fam_ev in ("RSA", "DH") or bool(re.search(r"(?<![\w])(RSA|DH)", texto, re.I))
    return rsa_o_dh and any(isinstance(ev.get(k), int) and ev[k] < RSA_MINIMO for k in ("tamano", "bits"))


def es_cuantico(h) -> bool:
    """¿Es rojo por riesgo cuántico? Llave RSA/ECC/DH clásica, intercambio TLS/SSH o grupos sin ML-KEM."""
    regla = str(_campo(h, "regla") or "")
    ev = _campo(h, "evidencia") or {}
    if regla in REGLAS_TLS_SIN_PQ or regla in REGLAS_CUANTICAS or _fam_regla(regla) in FAMILIAS_CUANTICAS:
        return True
    if str(ev.get("familia") or "").upper() in ("RSA", "ECC", "DH"):
        return True
    return bool(_RE_CLASICA.search(_texto(h)))


def gravedad(h) -> Optional[str]:
    """Clase de rojo (O-076). None si no es rojo.

    - «critico»: ya está roto hoy (RSA < 2048, SHA-1/MD5, TLS 1.0/1.1, DES, RC4, DSA, ssh-dss, export...) o es un
      rojo que no es de riesgo cuántico (texto plano, verificación apagada, llave privada en el repositorio...):
      se queda como estaba, topa la letra.
    - «alto»: rojo solo por riesgo cuántico (cifrado o intercambio sin PQ, uso desconocido, grupos sin ML-KEM).
    Mira el nivel de la regla (`nivel_original` si el contexto de pruebas lo bajó). Función pura, sin red.
    """
    nivel = _campo(h, "nivel_original") or _campo(h, "nivel")
    if nivel != "rojo":
        return None
    if roto_hoy(h) or not es_cuantico(h):
        return CRITICO
    return ALTO


# Texto para el reporte del dueño (O-076): cada rojo «alto» de TLS/grupos lo dice.
NOTA_TLS_ALTO = {
    "es": "Hoy casi todos los sitios están así; se arregla activando X25519MLKEM768 (el intercambio combinado nuevo).",
    "en": "Almost every site is like this today; it is fixed by turning on X25519MLKEM768 (the new combined key exchange).",
}
# O-077: arreglo propio de las reglas que no se arreglan solo «activando X25519MLKEM768».
_NOTA_TLS12 = {
    "es": ("Hoy casi todos los sitios están así; se arregla permitiendo TLS 1.3 (subir el máximo) y activando "
           "X25519MLKEM768, que solo existe en TLS 1.3."),
    "en": ("Almost every site is like this today; it is fixed by allowing TLS 1.3 (raising the maximum) and turning on "
           "X25519MLKEM768, which only exists in TLS 1.3."),
}
NOTAS_ALTO = {
    **{r: _NOTA_TLS12 for r in REGLAS_TLS12_MAX},
    "PQC-VPN-020": {
        "es": ("Hoy casi todas las VPN WireGuard están así; WireGuard no tiene todavía una parte postcuántica estándar. "
               "Se arregla agregando una PresharedKey distinta en cada peer (capa extra que protege lo que se graba hoy)."),
        "en": ("Almost every WireGuard VPN is like this today; WireGuard has no standard post-quantum part yet. It is "
               "fixed by adding a different PresharedKey on each peer (an extra layer that protects what is recorded today)."),
    },
    "PQC-DEP-031": {
        "es": ("Alguien apagó a propósito el intercambio combinado de Go (`tlsmlkem=0`); se arregla quitando esa línea "
               "para que Go use X25519MLKEM768, que trae activado desde Go 1.24."),
        "en": ("Someone turned off Go's combined key exchange on purpose (`tlsmlkem=0`); it is fixed by removing that "
               "line so Go uses X25519MLKEM768, which is on by default since Go 1.24."),
    },
}


def nota_alto(regla: str, idioma: str = "es") -> str:
    """Frase para el dueño de un rojo «alto» de TLS/grupos (O-076/O-077), ES o EN."""
    return NOTAS_ALTO.get(regla, NOTA_TLS_ALTO)["en" if idioma == "en" else "es"]


# Texto para REGLAS.md (lo arma reportes/reglas.py). ES y EN en pareja.
TITULO_ES = "Criterio único para RSA, curvas elípticas y Diffie-Hellman"
TITULO_EN = "Single criterion for RSA, elliptic curves and Diffie-Hellman"
CRITERIO_ES = [
    "**Rojo** si la llave protege secretos: cifrado o intercambio de llaves (RSA-OAEP/PKCS#1 para cifrar, ECDH, DH, "
    "TLS o SSH sin ML-KEM, KMS con uso `ENCRYPT_DECRYPT` o `KEY_AGREEMENT`). Lo que se graba hoy se puede abrir "
    "después con una computadora cuántica.",
    "**Amarillo** si solo firma o es un certificado (RSA, ECDSA o EdDSA para firmar, JWT, llaves de host SSH, CA, "
    "KMS con uso `SIGN_VERIFY`). Una firma falsificada después no abre lo de hoy; NIST IR 8547 las pone como "
    "«deprecated» después de 2030.",
    "**Rojo** si no se sabe para qué se usa (por ejemplo, «RSA» suelto en el código o una llave PEM de curva).",
    "Siempre **rojo** lo que ya es débil hoy: RSA de menos de 2048 bits, DSA y ssh-rsa/ssh-dss.",
    "Las configuraciones que fijan grupos o curvas **sin ML-KEM** (IaC, servidores, VPN, malla de servicios, "
    "políticas TLS de la nube, Windows y grupos TLS en el código) también son **rojo**: es intercambio de llaves sin "
    "parte postcuántica, igual que TLS sin ML-KEM en la red (O-076).",
    "También son **rojo** (O-077): TLS 1.2 como versión máxima en la configuración o en el código (X25519MLKEM768 "
    "solo existe en TLS 1.3), WireGuard sin PresharedKey y `tlsmlkem=0` de Go (apaga el híbrido a propósito).",
    "AWS KMS: si no se escribe `KeyUsage`/`key_usage`, AWS usa `ENCRYPT_DECRYPT`; por eso una llave RSA o de curva "
    "sin uso escrito es de cifrado (**rojo**), no «no se sabe». `SYMMETRIC_DEFAULT` (AES-256) y `HMAC_*` no marcan "
    "(verde); `ML_DSA_*` y `ML_KEM_*` son **verde** postcuántico (en CloudFormation, `ML_KEM_*` lleva un "
    "aviso informativo: su esquema todavía no lo acepta; no cuenta en el semáforo ni en la letra).",
    "Dos clases de rojo (campo `gravedad` en el JSON y `pqcGravedad` en SARIF): **crítico** si ya está roto hoy "
    "(RSA de menos de 2048 bits, SHA-1 o MD5, TLS 1.0/1.1, DES, RC4, DSA, ssh-dss…) o no es un riesgo cuántico "
    "(texto plano, verificación apagada, llave privada en el repositorio); **alto** si es rojo solo por riesgo "
    "cuántico (cifrado o intercambio sin ML-KEM, uso desconocido, grupos sin ML-KEM). Solo un crítico topa la letra "
    "A–E en C.",
    "Lo usan igual el código, KMS, PKI, JWKS, las CA en la nube y la red (`tepantli/semaforo_uso.py`); "
    "la prueba `tests/test_semaforo_unico_r40.py` lo vigila.",
]
CRITERIO_EN = [
    "**Red** if the key protects secrets: encryption or key exchange (RSA-OAEP/PKCS#1 for encryption, ECDH, DH, "
    "TLS or SSH without ML-KEM, KMS with `ENCRYPT_DECRYPT` or `KEY_AGREEMENT` usage). What is recorded today can be "
    "opened later with a quantum computer.",
    "**Yellow** if it only signs or is a certificate (RSA, ECDSA or EdDSA for signing, JWT, SSH host keys, CAs, KMS "
    "with `SIGN_VERIFY` usage). A signature forged later does not open today's data; NIST IR 8547 marks them "
    "\"deprecated\" after 2030.",
    "**Red** if the use is unknown (for example, a bare \"RSA\" in code or an elliptic-curve PEM key).",
    "Always **red** for what is already weak today: RSA under 2048 bits, DSA and ssh-rsa/ssh-dss.",
    "Configurations that pin groups or curves **without ML-KEM** (IaC, servers, VPN, service mesh, cloud TLS "
    "policies, Windows and TLS groups in code) are **red** too: it is key exchange with no post-quantum part, the same "
    "as TLS without ML-KEM on the network (O-076).",
    "Also **red** (O-077): TLS 1.2 as the maximum version in configuration or code (X25519MLKEM768 only exists in "
    "TLS 1.3), WireGuard without a PresharedKey and Go's `tlsmlkem=0` (turns the hybrid off on purpose).",
    "AWS KMS: when `KeyUsage`/`key_usage` is not written, AWS uses `ENCRYPT_DECRYPT`; so an RSA or elliptic-curve key "
    "with no usage written is an encryption key (**red**), not \"unknown\". `SYMMETRIC_DEFAULT` (AES-256) and "
    "`HMAC_*` are not flagged (green); `ML_DSA_*` and `ML_KEM_*` are post-quantum **green** (in CloudFormation, `ML_KEM_*` carries "
    "an informational notice: its schema does not accept it yet; it does not count in the traffic light or the grade).",
    "Two kinds of red (`gravedad` field in JSON and `pqcGravedad` in SARIF): **critical** if it is already broken "
    "today (RSA under 2048 bits, SHA-1 or MD5, TLS 1.0/1.1, DES, RC4, DSA, ssh-dss…) or is not a quantum risk "
    "(plaintext, verification turned off, private key in the repository); **high** if it is red only because of "
    "quantum risk (encryption or key exchange without ML-KEM, unknown use, groups without ML-KEM). Only a critical "
    "one caps the A–E grade at C.",
    "Code, KMS, PKI, JWKS, cloud CAs and network scans all use it the same way (`tepantli/semaforo_uso.py`); "
    "the test `tests/test_semaforo_unico_r40.py` checks it.",
]
