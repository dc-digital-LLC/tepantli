"""Reglas del escáner de código.

Cada regla tiene un id estable (p. ej. PQC-RSA-001) que no cambia entre
versiones: lo usan el panel, los reportes, las excepciones y el CBOM.

Cómo se evalúan (ver `escaner.py`):
  1. Primero las reglas VERDES (postcuánticas). Lo que encuentran se "tapa" en
     la línea para que, por ejemplo, el `X25519` dentro de `X25519MLKEM768` no
     salga como rojo.
  2. Después las rojas/amarillas, de la más específica a la más general.
     Por línea sale como máximo un hallazgo por familia (RSA, ECC, DH...).

Para evitar falsos positivos, los nombres se buscan con "bordes" propios: no
se marca `rsa` dentro de `parsearsa`, pero sí `RSA` en `SHA256withRSA` o
`createRSAKey` (estilo camelCase: minúscula seguida de la sigla en mayúsculas).

Todo este archivo fue escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import dataclasses
import re
from typing import Callable, Optional

# Bordes reutilizables -------------------------------------------------------
INI = r"(?<![A-Za-z0-9])"          # no pegado a letra/número por la izquierda
FIN_MIN = r"(?![a-z])"             # no seguido de minúscula (permite camelCase)
FIN_NUM = r"(?![0-9])"


@dataclasses.dataclass(frozen=True)
class Regla:
    id: str
    nivel: str                 # "rojo" | "amarillo" | "verde"
    familia: str               # RSA, ECC, DH, DSA, SHA1, MD5, TLS, PEM, PQ
    algoritmo: str             # nombre por defecto
    patron: re.Pattern
    explicacion_es: str
    arreglo_es: str
    explicacion_en: str
    arreglo_en: str
    primitiva: str = "unknown"  # para el CBOM (CycloneDX 1.6)
    # Si se da, recibe el match y devuelve (algoritmo, familia, primitiva).
    nombrar: Optional[Callable[[re.Match], tuple[str, str, str]]] = None
    # Si el ARCHIVO completo cumple este patrón, la regla no aplica.
    salvo_archivo: Optional[re.Pattern] = None
    # Si se da, la regla solo aplica a esos lenguajes (ver `lenguajes.py`).
    lenguajes: tuple = ()


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


# Textos ---------------------------------------------------------------------
T = {
    "RSA": (
        "RSA se rompe con una computadora cuántica (algoritmo de Shor). Lo que se cifra o firma hoy "
        "con RSA se puede guardar y descifrar o falsificar después (\"guardar ahora, descifrar después\").",
        "Para cifrar o intercambiar llaves usa ML-KEM (FIPS 203), de preferencia en modo híbrido "
        "(X25519MLKEM768). Para firmas usa ML-DSA (FIPS 204) o SLH-DSA (FIPS 205). Mientras migras, "
        "usa RSA de 3072 bits o más y deja el algoritmo configurable (criptoagilidad).",
        "RSA is broken by a quantum computer (Shor's algorithm). Data encrypted or signed with RSA today "
        "can be stored now and decrypted or forged later (\"harvest now, decrypt later\").",
        "For encryption/key exchange use ML-KEM (FIPS 203), preferably hybrid (X25519MLKEM768). For "
        "signatures use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). While migrating, use RSA-3072 or larger "
        "and keep the algorithm configurable (crypto-agility).",
    ),
    "RSA_CORTA": (
        "Llave RSA de {bits} bits: la rompe una computadora cuántica y además ya es débil hoy "
        "(menos de 2048 bits se puede romper con equipo clásico).",
        "Cámbiala ya. Como mínimo usa RSA de 3072 bits y planea pasar a ML-KEM (cifrado, de preferencia "
        "híbrido X25519MLKEM768) o ML-DSA/SLH-DSA (firmas).",
        "{bits}-bit RSA key: broken by a quantum computer and already weak today (under 2048 bits can be "
        "broken with classical hardware).",
        "Replace it now. At minimum use RSA-3072 and plan the move to ML-KEM (encryption, preferably hybrid "
        "X25519MLKEM768) or ML-DSA/SLH-DSA (signatures).",
    ),
    "JWT_RSA": (
        "El token (JWT/JOSE) se firma con RSA (RS256/PS256...). Una computadora cuántica podría "
        "falsificar esas firmas.",
        "Deja el algoritmo del token configurable y prepárate para firmar con ML-DSA cuando tu librería "
        "JWT lo soporte. Mientras, usa llaves de 3072 bits o más y tokens de vida corta.",
        "The token (JWT/JOSE) is signed with RSA (RS256/PS256...). A quantum computer could forge those signatures.",
        "Keep the token algorithm configurable and plan to sign with ML-DSA once your JWT library supports it. "
        "Meanwhile use 3072+ bit keys and short-lived tokens.",
    ),
    "JWT_EC": (
        "El token (JWT/JOSE) se firma con curvas elípticas (ES256/EdDSA...). Una computadora cuántica "
        "podría falsificar esas firmas.",
        "Deja el algoritmo del token configurable y prepárate para firmar con ML-DSA cuando tu librería "
        "JWT lo soporte. Mientras, usa tokens de vida corta.",
        "The token (JWT/JOSE) is signed with elliptic curves (ES256/EdDSA...). A quantum computer could forge "
        "those signatures.",
        "Keep the token algorithm configurable and plan to sign with ML-DSA once your JWT library supports it. "
        "Meanwhile use short-lived tokens.",
    ),
    "ECC": (
        "Las curvas elípticas (ECDSA, ECDH, P-256, secp256k1...) se rompen con una computadora cuántica "
        "(algoritmo de Shor), igual que RSA.",
        "Para intercambio de llaves usa ML-KEM, de preferencia híbrido X25519MLKEM768. Para firmas usa "
        "ML-DSA (FIPS 204) o SLH-DSA (FIPS 205), o un esquema híbrido mientras migras.",
        "Elliptic curves (ECDSA, ECDH, P-256, secp256k1...) are broken by a quantum computer (Shor's "
        "algorithm), just like RSA.",
        "For key exchange use ML-KEM, preferably hybrid X25519MLKEM768. For signatures use ML-DSA (FIPS 204) "
        "or SLH-DSA (FIPS 205), or a hybrid scheme while migrating.",
    ),
    "ED": (
        "Ed25519/X25519 son modernas y seguras hoy, pero no son postcuánticas: una computadora cuántica "
        "las rompe.",
        "Para intercambio de llaves usa el híbrido X25519MLKEM768 (X25519 + ML-KEM-768). Para firmas usa "
        "ML-DSA o un esquema híbrido Ed25519 + ML-DSA.",
        "Ed25519/X25519 are modern and safe today, but they are not post-quantum: a quantum computer breaks them.",
        "For key exchange use the hybrid X25519MLKEM768 (X25519 + ML-KEM-768). For signatures use ML-DSA or a "
        "hybrid Ed25519 + ML-DSA scheme.",
    ),
    "DH": (
        "Diffie-Hellman clásico (DH/DHE) se rompe con una computadora cuántica; quien grabe el tráfico hoy "
        "podrá descifrarlo después.",
        "Usa ML-KEM, de preferencia el híbrido X25519MLKEM768 en TLS 1.3.",
        "Classic Diffie-Hellman (DH/DHE) is broken by a quantum computer; anyone recording traffic today can "
        "decrypt it later.",
        "Use ML-KEM, preferably the hybrid X25519MLKEM768 in TLS 1.3.",
    ),
    "DSA": (
        "DSA es una firma vieja: NIST ya la retiró para firmar (FIPS 186-5, por confirmar) y además la rompe una "
        "computadora cuántica.",
        "Usa ML-DSA (FIPS 204) o SLH-DSA (FIPS 205).",
        "DSA is a legacy signature: NIST withdrew it for signing (FIPS 186-5, to be confirmed) and a quantum computer breaks it.",
        "Use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).",
    ),
    "SHA1": (
        "SHA-1 ya está roto hoy (se pueden fabricar colisiones); no hace falta una computadora cuántica.",
        "Usa SHA-256 o, mejor, SHA-384 / SHA-3. Si solo identifica archivos sin fines de seguridad, "
        "márcalo con el comentario `pqc-scan: ignorar`.",
        "SHA-1 is already broken today (collisions can be crafted); no quantum computer needed.",
        "Use SHA-256 or, better, SHA-384 / SHA-3. If it only identifies files with no security purpose, mark "
        "it with the comment `pqc-scan: ignorar`.",
    ),
    "MD5": (
        "MD5 está roto desde hace años (colisiones en segundos); no sirve para nada de seguridad.",
        "Usa SHA-256 o, mejor, SHA-384 / SHA-3. Para contraseñas usa Argon2id, scrypt o bcrypt. Si solo es "
        "un checksum sin fines de seguridad, márcalo con `pqc-scan: ignorar`.",
        "MD5 has been broken for years (collisions in seconds); it is useless for security.",
        "Use SHA-256 or, better, SHA-384 / SHA-3. For passwords use Argon2id, scrypt or bcrypt. If it is just "
        "a non-security checksum, mark it with `pqc-scan: ignorar`.",
    ),
    "TLS_VIEJO": (
        "{v} es un protocolo viejo con fallas conocidas (POODLE, BEAST...) y no puede usar intercambio "
        "postcuántico.",
        "Permite solo TLS 1.2 y 1.3 (ideal: solo 1.3) y activa el grupo híbrido X25519MLKEM768. "
        "En nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. En Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
        "{v} is a legacy protocol with known attacks (POODLE, BEAST...) and cannot use post-quantum key exchange.",
        "Allow only TLS 1.2 and 1.3 (ideally only 1.3) and enable the hybrid group X25519MLKEM768. "
        "nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
    ),
    "TLS12": (
        "TLS 1.2 no está roto, pero no puede negociar intercambio postcuántico (los grupos híbridos con "
        "ML-KEM son de TLS 1.3) y en este archivo no se ve un grupo híbrido configurado.",
        "Prefiere TLS 1.3 y configura el grupo X25519MLKEM768 (OpenSSL 3.5+; en nginx: "
        "`ssl_ecdh_curve X25519MLKEM768:X25519;`). Deja TLS 1.2 solo para clientes viejos.",
        "TLS 1.2 is not broken, but it cannot negotiate post-quantum key exchange (hybrid ML-KEM groups are "
        "TLS 1.3 only) and no hybrid group is configured in this file.",
        "Prefer TLS 1.3 and configure the X25519MLKEM768 group (OpenSSL 3.5+; nginx: "
        "`ssl_ecdh_curve X25519MLKEM768:X25519;`). Keep TLS 1.2 only for legacy clients.",
    ),
    "VERIFICACION_APAGADA": (
        "El código apaga la verificación del certificado del servidor: cualquiera en la ruta puede hacerse "
        "pasar por él y leer o cambiar lo que viaja, con o sin criptografía postcuántica.",
        "Quita esa opción y deja que se verifique el certificado (si el servidor es interno, confía en tu "
        "propia autoridad en vez de apagar la verificación).",
        "The code turns off server certificate verification: anyone on the path can impersonate the server "
        "and read or change the traffic, with or without post-quantum cryptography.",
        "Remove that option and let the certificate be verified (for an internal server, trust your own "
        "authority instead of turning verification off).",
    ),
    "PEM_LLAVE": (
        "Hay una llave {alg} guardada en formato PEM. {alg} se rompe con una computadora cuántica y, si es "
        "una llave privada, no debería estar en el repositorio.",
        "Si es privada: sácala del repositorio, cámbiala y guárdala en un gestor de secretos. Planea la "
        "nueva llave con ML-KEM (cifrado) o ML-DSA/SLH-DSA (firmas).",
        "A {alg} key is stored in PEM format. {alg} is broken by a quantum computer and, if it is a private "
        "key, it should not be in the repository.",
        "If private: remove it from the repository, rotate it and keep it in a secrets manager. Plan the new "
        "key with ML-KEM (encryption) or ML-DSA/SLH-DSA (signatures).",
    ),
    "KYBER_OBSOLETO": (
        "Se usa Kyber de borrador ({alg}), el predecesor de ML-KEM. Es obsoleto: IANA marca X25519Kyber768Draft00 "
        "y SecP256r1Kyber768Draft00 como OBSOLETE y el estándar es ML-KEM (FIPS 203); no es compatible con él.",
        "Cambia a X25519MLKEM768 (RFC 10024) en TLS o a ML-KEM (FIPS 203) en código, con una librería que ya lo "
        "traiga (liboqs reciente, OpenSSL 3.5+, BouncyCastle 1.79+, Go crypto/mlkem...).",
        "Draft Kyber ({alg}) is used, the predecessor of ML-KEM. It is obsolete: IANA marks X25519Kyber768Draft00 "
        "and SecP256r1Kyber768Draft00 as OBSOLETE and the standard is ML-KEM (FIPS 203); it is not compatible.",
        "Move to X25519MLKEM768 (RFC 10024) in TLS or to ML-KEM (FIPS 203) in code, with a library that already "
        "ships it (recent liboqs, OpenSSL 3.5+, BouncyCastle 1.79+, Go crypto/mlkem...).",
    ),
    "PEM_OTRO": (
        "Hay un certificado o llave en formato PEM; desde el texto no se ve qué algoritmo usa.",
        "Revísalo con `pqc-scan red --archivo-cert ARCHIVO`. Si es una llave privada, no la guardes en el "
        "repositorio.",
        "There is a PEM certificate or key; its algorithm cannot be seen from the text.",
        "Check it with `pqc-scan red --archivo-cert FILE`. If it is a private key, do not keep it in the repository.",
    ),
    "SSH": (
        "Se genera una llave SSH {alg}. {alg} no es postcuántico: una computadora cuántica la rompe.",
        "Hoy OpenSSH aún no tiene firmas postcuánticas: usa ed25519 mientras tanto y activa el intercambio "
        "híbrido `mlkem768x25519-sha256` (OpenSSH 9.9+) o `sntrup761x25519-sha512`. Evita RSA y DSA.",
        "An SSH {alg} key is generated. {alg} is not post-quantum: a quantum computer breaks it.",
        "OpenSSH has no post-quantum signatures yet: use ed25519 meanwhile and enable the hybrid key exchange "
        "`mlkem768x25519-sha256` (OpenSSH 9.9+) or `sntrup761x25519-sha512`. Avoid RSA and DSA.",
    ),
    "NUBE_AMARILLO": (
        "La política TLS del balanceador (AWS ELB/ALB/NLB) no es postcuántica: sin `-PQ-` no negocia "
        "intercambio híbrido con ML-KEM, así que el tráfico grabado hoy podría descifrarse después.",
        "Cambia a una política equivalente con `-PQ-`, p. ej. `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` o "
        "`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (la que AWS recomienda en su documentación de NLB; también "
        "existen `...-Ext1-PQ-...`, `...-Ext2-PQ-...` y las variantes `-FIPS-PQ-`). Ojo: por CLI o CloudFormation "
        "el valor por defecto de un listener TLS de NLB es `ELBSecurityPolicy-2016-08`, que NO es postcuántica. "
        "Prueba primero con un listener de pruebas.",
        "The load balancer TLS policy (AWS ELB/ALB/NLB) is not post-quantum: without `-PQ-` it cannot "
        "negotiate hybrid ML-KEM key exchange, so traffic recorded today could be decrypted later.",
        "Switch to an equivalent policy with `-PQ-`, e.g. `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` or "
        "`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (the one AWS recommends in its NLB documentation; "
        "`...-Ext1-PQ-...`, `...-Ext2-PQ-...` and the `-FIPS-PQ-` variants also exist). Note: via CLI or "
        "CloudFormation the default for an NLB TLS listener is `ELBSecurityPolicy-2016-08`, which is NOT "
        "post-quantum. Test on a staging listener first.",
    ),
    "NUBE_ROJO": (
        "La política TLS del balanceador (AWS ELB/ALB/NLB) todavía permite TLS 1.0/1.1, que tienen fallas "
        "conocidas, y además no es postcuántica (no tiene `-PQ-`).",
        "Cambia a una política con `-PQ-`, p. ej. `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`, que solo "
        "permite TLS 1.2 y 1.3. Revisa antes que tus clientes viejos no dependan de TLS 1.0/1.1.",
        "The load balancer TLS policy (AWS ELB/ALB/NLB) still allows TLS 1.0/1.1, which have known flaws, "
        "and it is not post-quantum (no `-PQ-`).",
        "Switch to a `-PQ-` policy, e.g. `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`, which allows only TLS 1.2 "
        "and 1.3. First check that legacy clients do not depend on TLS 1.0/1.1.",
    ),
    "NUBE_VERDE": (
        "La política TLS del balanceador incluye `-PQ-`: negocia intercambio híbrido con ML-KEM. Bien hecho.",
        "Nada que cambiar.",
        "The load balancer TLS policy includes `-PQ-`: it negotiates hybrid ML-KEM key exchange. Well done.",
        "Nothing to change.",
    ),
    "NUBE_CLOUDFRONT": (
        "CloudFront acepta TLS 1.0/1.1 (o SSLv3) como versión mínima: protocolos viejos con fallas conocidas "
        "que no pueden usar intercambio postcuántico.",
        "Sube la versión mínima a `TLSv1.2_2021` o más nueva. Valores de `MinimumProtocolVersion` confirmados en "
        "la documentación de CloudFormation: `TLSv1.2_2025` y `TLSv1.3_2025` (solo TLS 1.3, la única donde los "
        "grupos híbridos X25519MLKEM768 y SecP256r1MLKEM768 aplican). En CloudFormation/API se escribe tal cual; "
        "en Terraform (`viewer_certificate.minimum_protocol_version`) el proveedor valida contra la lista de "
        "valores del SDK de AWS, que incluye `TLSv1.3_2025`; usa un proveedor de AWS reciente y corre "
        "`terraform validate` antes de aplicar.",
        "CloudFront accepts TLS 1.0/1.1 (or SSLv3) as the minimum version: legacy protocols with known flaws "
        "that cannot use post-quantum key exchange.",
        "Raise the minimum version to `TLSv1.2_2021` or newer. `MinimumProtocolVersion` values confirmed in the "
        "CloudFormation documentation: `TLSv1.2_2025` and `TLSv1.3_2025` (TLS 1.3 only, the one where the hybrid "
        "groups X25519MLKEM768 and SecP256r1MLKEM768 apply). In CloudFormation/API write it as is; in Terraform "
        "(`viewer_certificate.minimum_protocol_version`) the provider validates against the AWS SDK value list, "
        "which includes `TLSv1.3_2025`; use a recent AWS provider and run `terraform validate` before applying.",
    ),
    "APIGW_AMARILLO": (
        "La política de seguridad de API Gateway (`{p}`) no es de las postcuánticas: no negocia intercambio "
        "híbrido con ML-KEM, así que el tráfico grabado hoy podría descifrarse después.",
        "En APIs REST regionales/privadas y sus dominios personalizados, AWS documenta estas políticas "
        "postcuánticas: `SecurityPolicy_TLS13_1_2_PQ_2025_09`, `SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09` y "
        "`SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09` (el SDK de AWS lista además `..._FIPS_PQ_...`, `..._Ext2_PQ_...` y `..._Ext2_FIPS_PQ_...`). Las APIs optimizadas para borde (`..._EDGE`) y las APIs "
        "HTTP/WebSocket (solo `TLS_1_2`) no tienen política PQ en la documentación. Prueba primero en una etapa de pruebas.",
        "The API Gateway security policy (`{p}`) is not one of the post-quantum ones: it does not negotiate "
        "hybrid ML-KEM key exchange, so traffic recorded today could be decrypted later.",
        "For Regional/private REST APIs and their custom domains, AWS documents these post-quantum policies: "
        "`SecurityPolicy_TLS13_1_2_PQ_2025_09`, `SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09` and "
        "`SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09` (the AWS SDK also lists `..._FIPS_PQ_...`, `..._Ext2_PQ_...` and `..._Ext2_FIPS_PQ_...`). Edge-optimized APIs (`..._EDGE`) and HTTP/WebSocket "
        "APIs (`TLS_1_2` only) have no PQ policy in the documentation. Test on a staging stage first.",
    ),
    "APIGW_ROJO": (
        "La política de API Gateway `{p}` permite TLS 1.0, que tiene fallas conocidas, y no es postcuántica.",
        "Cambia a una política `SecurityPolicy_...` (p. ej. `SecurityPolicy_TLS13_1_2_PQ_2025_09` en APIs REST "
        "regionales/privadas) o, como mínimo, a `TLS_1_2`. Revisa antes que tus clientes viejos no dependan de TLS 1.0.",
        "The API Gateway policy `{p}` allows TLS 1.0, which has known flaws, and it is not post-quantum.",
        "Switch to a `SecurityPolicy_...` policy (e.g. `SecurityPolicy_TLS13_1_2_PQ_2025_09` on Regional/private "
        "REST APIs) or, at minimum, to `TLS_1_2`. First check that legacy clients do not depend on TLS 1.0.",
    ),
    "APIGW_VERDE": (
        "La política de API Gateway incluye `_PQ_`: negocia intercambio híbrido con ML-KEM. Bien hecho.",
        "Nada que cambiar.",
        "The API Gateway policy includes `_PQ_`: it negotiates hybrid ML-KEM key exchange. Well done.",
        "Nothing to change.",
    ),
    "HMAC_SHA1": (
        "HMAC-SHA1 no se rompe por las colisiones de SHA-1 (HMAC no depende de ellas), pero NIST ya está retirando "
        "SHA-1 y los estándares nuevos piden SHA-256 o más. Por eso es amarillo, no rojo: no hay prisa, pero conviene "
        "cambiarlo cuando se toque ese código.",
        "Cuando toques este código pasa a HMAC-SHA256 (o SHA-512). Si lo exige un sistema o protocolo viejo que no "
        "controlas, déjalo anotado y pídele a ese proveedor el cambio.",
        "HMAC-SHA1 is not broken by SHA-1 collisions (HMAC does not rely on them), but NIST is already retiring SHA-1 "
        "and newer standards ask for SHA-256 or stronger. That is why it is yellow, not red: no rush, but change it "
        "the next time that code is touched.",
        "When you next touch this code, move to HMAC-SHA256 (or SHA-512). If an old system or protocol you do not "
        "control requires it, note it down and ask that provider for the change.",
    ),
    "HMAC_MD5": (
        "HMAC-MD5 no se rompe por las colisiones de MD5 (HMAC no depende de ellas), pero MD5 ya no se recomienda en "
        "ninguna parte y muchas herramientas de revisión lo rechazan. Por eso es amarillo, no rojo: conviene "
        "cambiarlo cuando se toque ese código.",
        "Cuando toques este código pasa a HMAC-SHA256 (o SHA-512). Si lo exige un sistema o protocolo viejo que no "
        "controlas, déjalo anotado y pídele a ese proveedor el cambio.",
        "HMAC-MD5 is not broken by MD5 collisions (HMAC does not rely on them), but MD5 is no longer recommended "
        "anywhere and many review tools reject it. That is why it is yellow, not red: change it the next time that "
        "code is touched.",
        "When you next touch this code, move to HMAC-SHA256 (or SHA-512). If an old system or protocol you do not "
        "control requires it, note it down and ask that provider for the change.",
    ),
    "HUELLA": (
        "{alg} parece usarse como huella, no para seguridad; confirmar.",
        "Si de verdad solo identifica o compara contenido, déjalo y márcalo con `pqc-scan: ignorar`. Si "
        "protege algo (firmas, contraseñas, integridad ante un atacante), cámbialo a SHA-256 o SHA-3.",
        "{alg} looks like it is used as a fingerprint, not for security; confirm.",
        "If it only identifies or compares content, keep it and mark it `pqc-scan: ignorar`. If it protects "
        "something (signatures, passwords, integrity against an attacker), switch to SHA-256 or SHA-3.",
    ),
    "PQ": (
        "Usa criptografía postcuántica ({alg}). Bien hecho.",
        "Nada que cambiar. Si es un esquema híbrido, mantenlo así mientras lo necesiten los clientes viejos.",
        "Uses post-quantum cryptography ({alg}). Well done.",
        "Nothing to change. If it is a hybrid scheme, keep it while legacy clients need it.",
    ),
}


def _textos(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {
        "explicacion_es": es.format(**fmt),
        "arreglo_es": arr_es.format(**fmt),
        "explicacion_en": en.format(**fmt),
        "arreglo_en": arr_en.format(**fmt),
    }


# R40 (O-074): criterio único por uso (`tepantli/semaforo_uso.py`). Estas reglas dicen «firma» en su primitiva, pero
# la llave podría usarse para otra cosa: el uso no se ve, así que cuentan como «no se sabe» (rojo).
USO_NO_VISIBLE = frozenset({"PQC-PEM-002"})


def uso_codigo(id_regla: str, primitiva: str) -> str:
    """Uso (firma, secreto o no se sabe) de un hallazgo de código RSA/ECC/DH."""
    from .. import semaforo_uso as S
    return S.DESCONOCIDO if id_regla in USO_NO_VISIBLE else S.uso_de_primitiva(primitiva)


def _regla(id_: str, nivel: str, familia: str, algoritmo: str, patron: re.Pattern, textos: str,
           primitiva: str = "unknown", fmt: Optional[dict] = None, **extra) -> Regla:
    return Regla(id=id_, nivel=nivel, familia=familia, algoritmo=algoritmo, patron=patron,
                 primitiva=primitiva, **_textos(textos, **(fmt or {})), **extra)


# Nombres normalizados ---------------------------------------------------------
def _curva(texto: str) -> str:
    t = texto.lower().replace("-", "")
    for bits in ("192", "224", "256", "384", "521"):
        if t in (f"secp{bits}r1", f"p{bits}", f"nistp{bits}") or t == f"prime{bits}v1":
            return f"ECC P-{bits}"
    return f"ECC {texto}"


def _nombrar_curva(m: re.Match) -> tuple[str, str, str]:
    return _curva(m.group(0)), "ECC", "other"


def _nombrar_ed(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0).lower()
    if t.startswith("x") or t.startswith("curve"):
        return ("X448" if "448" in t else "X25519"), "ECC", "key-agree"
    if t == "eddsa":
        return "EdDSA", "ECC", "signature"
    return ("Ed448" if "448" in t else "Ed25519"), "ECC", "signature"


def _nombrar_ec(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0).upper()
    if "ECDSA" in t:
        return "ECDSA", "ECC", "signature"
    if "ECDH" in t:
        return "ECDH", "ECC", "key-agree"
    if "ECIES" in t:
        return "ECIES", "ECC", "pke"
    return "ECC", "ECC", "other"


def _nombrar_tls(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0).upper().replace("_METHOD", "")
    if "SSLV2" in t:
        return "SSLv2", "TLS", "protocol"
    if "SSLV3" in t or "SSL30" in t:
        return "SSLv3", "TLS", "protocol"
    if t.endswith(("1.1", "1_1", "TLS11")):
        return "TLS 1.1", "TLS", "protocol"
    return "TLS 1.0", "TLS", "protocol"


def _nombrar_ssh(m: re.Match) -> tuple[str, str, str]:
    t = m.group(1).lower()
    if t == "rsa":
        return "RSA", "RSA", "signature"
    if t == "dsa":
        return "DSA", "DSA", "signature"
    if t.startswith("ecdsa"):
        return "ECDSA", "ECC", "signature"
    return "Ed25519", "ECC", "signature"


def _nombrar_pq(m: re.Match) -> tuple[str, str, str]:
    t = m.group(0)
    tl = t.lower().replace("_", "-")
    num = re.search(r"(512|768|1024|44|65|87)", tl)
    if "kem" in tl or "kyber" in tl:
        if "x25519" in tl or "secp" in tl or "sntrup" in tl or "sm2" in tl or "x448" in tl:
            return t, "PQ", "kem"
        return (f"ML-KEM-{num.group(1)}" if num and num.group(1) in ("512", "768", "1024") else "ML-KEM"), "PQ", "kem"
    if "sntrup" in tl:
        return t, "PQ", "kem"
    if "slh" in tl or "sphincs" in tl:
        return "SLH-DSA", "PQ", "signature"
    if "fn" in tl:
        return "FN-DSA", "PQ", "signature"
    if "dsa" in tl or "dilithium" in tl:
        return (f"ML-DSA-{num.group(1)}" if num and num.group(1) in ("44", "65", "87") else "ML-DSA"), "PQ", "signature"
    return "liboqs", "PQ", "other"


def _nombrar_kyber(m: re.Match) -> tuple[str, str, str]:
    return m.group(0), "KYBER", "kem"


# Patrones de apoyo ------------------------------------------------------------
HIBRIDO = (
    INI + r"(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|SecP256r1MLKEM512|MLKEM512X25519|MLKEM1024X448|curveSM2MLKEM768"
    r"|X25519_?ML_?KEM_?768|mlkem768x25519(?:-sha256)?|sntrup761x25519(?:-sha512)?(?:@openssh\.com)?)"
    r"(?![A-Za-z0-9])"
)
_HIBRIDO_RE = _r(HIBRIDO, re.IGNORECASE)

# Reglas -----------------------------------------------------------------------
VERDES: list[Regla] = [
    # R39 (O-071): ML-DSA / ML-KEM compuestos de .NET (`CompositeMLDsa`, `CompositeMLKem` y sus `*Algorithm`), con el algoritmo en
    # una variable o en un miembro del enum (`MLDsa65WithRSA3072Pss`). Va primero para taparlos enteros: su RSA o curva
    # interna no es una llave clásica suelta (el híbrido sigue siendo postcuántico).
    _regla("PQC-PQ-011", "verde", "PQ", "ML-DSA",
           _r(r"\bCompositeML(?:Dsa|Kem)(?:Algorithm|Cng|OpenSsl)?\b(?:\.\w+)?"),
           "PQ", fmt={"alg": "ML-KEM / ML-DSA"}, primitiva="kem", nombrar=_nombrar_pq),
    _regla("PQC-PQ-001", "verde", "PQ", "X25519MLKEM768", _HIBRIDO_RE, "PQ",
           fmt={"alg": "intercambio híbrido clásico + ML-KEM"}, primitiva="kem", nombrar=_nombrar_pq),
    _regla("PQC-PQ-002", "verde", "PQ", "ML-KEM",
           _r(INI + r"(?:ML[-_]?KEM(?:[-_]?(?:512|768|1024))?)"
              r"(?!(?-i:[a-z]))", re.IGNORECASE),
           "PQ", fmt={"alg": "ML-KEM / Kyber"}, primitiva="kem", nombrar=_nombrar_pq),
    _regla("PQC-PQ-003", "verde", "PQ", "ML-DSA",
           _r(INI + r"(?:ML[-_]?DSA(?:[-_]?(?:44|65|87))?|SLH[-_]?DSA|Dilithium[2-5]?|SPHINCS\+?"
              r"|crystals[-_]dilithium|FN[-_]?DSA)(?!(?-i:[a-z]))", re.IGNORECASE),
           "PQ", fmt={"alg": "ML-DSA / SLH-DSA"}, primitiva="signature", nombrar=_nombrar_pq),
    _regla("PQC-PQ-004", "verde", "PQ", "liboqs",
           _r(INI + r"(?:liboqs(?:[-_](?:python|go|java|rust))?|oqs[-_]?provider|oqsprovider|oqs)"
              r"(?![A-Za-z0-9])"),
           "PQ", fmt={"alg": "liboqs / Open Quantum Safe"}, primitiva="other", nombrar=_nombrar_pq),
]

# HMAC (R40): la palabra «hmac» (en cualquier forma: createHmac, hash_hmac, HMAC, Hmac<Sha1>) y, a poca distancia en el
# mismo renglón, el nombre del hash como palabra suelta o entre comillas. `HMACSHA1`, `HmacSHA1` y `hmac-sha1` van aparte.
_HMAC_PRE = r"(?i:hmac)(?=[\s(.<:\[]|[A-Za-z0-9_]{0,12}\()[^\n]{0,80}?"
_SHA1_TOK = r"(?<![A-Za-z0-9])(?i:sha-?1)(?![0-9A-Za-z])|(?<![A-Za-z0-9])Sha1(?![0-9a-z])"
_MD5_TOK = r"(?<![A-Za-z0-9])(?i:md5)(?![0-9A-Za-z])|(?<![A-Za-z0-9])Md5(?![0-9a-z])"

CLASICAS: list[Regla] = [
    # --- PEM: llaves y certificados guardados en archivos ---
    _regla("PQC-PQ-005", "amarillo", "PQ", "Kyber de borrador (obsoleto)",
           _r(r"(?:X25519|SecP256r1)Kyber768(?:Draft00)?(?![A-Za-z0-9])"
              r"|(?<![A-Za-z])kyber(?:[-_ ]?(?:512|768|1024))?(?![A-Za-z])", re.IGNORECASE),
           "KYBER_OBSOLETO", fmt={"alg": "Kyber / X25519Kyber768Draft00"}, primitiva="kem", nombrar=_nombrar_kyber),
    _regla("PQC-PEM-001", "rojo", "RSA", "RSA",
           _r(r"-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----"), "PEM_LLAVE", fmt={"alg": "RSA"}, primitiva="pke"),
    _regla("PQC-PEM-002", "rojo", "ECC", "ECC",
           _r(r"-----BEGIN EC (?:PRIVATE KEY|PARAMETERS)-----"), "PEM_LLAVE", fmt={"alg": "EC"}, primitiva="signature"),
    _regla("PQC-PEM-003", "rojo", "DSA", "DSA",
           _r(r"-----BEGIN DSA PRIVATE KEY-----"), "PEM_LLAVE", fmt={"alg": "DSA"}, primitiva="signature"),
    _regla("PQC-PEM-004", "amarillo", "PEM", "PEM (algoritmo no visible)",
           _r(r"-----BEGIN (?:CERTIFICATE|PUBLIC KEY|PRIVATE KEY|ENCRYPTED PRIVATE KEY|OPENSSH PRIVATE KEY"
              r"|CERTIFICATE REQUEST)-----"), "PEM_OTRO", primitiva="other"),
    # --- Herramientas de línea de comandos (scripts, Dockerfile, docs de despliegue) ---
    _regla("PQC-SSH-001", "rojo", "RSA", "RSA",
           _r(r"ssh-keygen\b[^\n]*?-t\s*['\"]?(rsa|dsa|ecdsa(?:-sk)?|ed25519(?:-sk)?)\b"),
           "SSH", fmt={"alg": "clásica"}, primitiva="signature", nombrar=_nombrar_ssh),
    _regla("PQC-OSSL-001", "rojo", "RSA", "RSA",
           _r(r"openssl\s+(?:genrsa\b|req\b[^\n]*-newkey\s+rsa|genpkey\b[^\n]*(?:-algorithm\s+RSA|rsa_keygen_bits))",
              re.IGNORECASE), "RSA", primitiva="pke"),
    _regla("PQC-OSSL-002", "rojo", "ECC", "ECC",
           _r(r"openssl\s+(?:ecparam\b|genpkey\b[^\n]*-algorithm\s+(?:EC|ED25519|X25519|ED448|X448)\b"
              r"|req\b[^\n]*-newkey\s+(?:ec|ed25519)\b)", re.IGNORECASE), "ECC", primitiva="other"),
    _regla("PQC-OSSL-003", "rojo", "DSA", "DSA",
           _r(INI + r"(?:gendsa|dsaparam|ssh-dss)(?![A-Za-z0-9])"), "DSA", primitiva="signature"),
    # --- JWT / JOSE ---
    _regla("PQC-JWT-001", "rojo", "RSA", "RSA (JWT)",
           _r(INI + r"(?:RS|PS)(?:256|384|512)" + FIN_NUM + r"(?![A-Za-z])"), "JWT_RSA", primitiva="signature",
           nombrar=lambda m: (f"RSA ({m.group(0)})", "RSA", "signature")),
    _regla("PQC-JWT-002", "rojo", "ECC", "ECDSA (JWT)",
           _r(INI + r"(?:ES(?:256K?|384|512))" + FIN_NUM + r"(?![A-Za-z])"), "JWT_EC", primitiva="signature",
           nombrar=lambda m: (f"ECDSA ({m.group(0)})", "ECC", "signature")),
    # --- TLS viejo ---
    _regla("PQC-TLS-001", "rojo", "TLS", "TLS 1.0",
           _r(r"(?<![A-Za-z0-9_!\-])(?:SSLv[23](?:_method)?(?![A-Za-z0-9])|TLSv1(?:[._][01])?(?![._]?\d)(?:_method)?"
              r"|PROTOCOL_(?:TLSv1(?:_1)?|SSLv[23])(?![_\d])|VersionTLS1[01](?!\d)|VersionSSL30)"),
           "TLS_VIEJO", fmt={"v": "TLS 1.0/1.1 o SSL"}, primitiva="protocol", nombrar=_nombrar_tls),
    _regla("PQC-TLS-002", _uso.nivel(_uso.SECRETO), "TLS", "TLS 1.2",
           _r(r"(?<![A-Za-z0-9_!\-])(?:TLSv1[._]2(?!\d)(?:_method)?|PROTOCOL_TLSv1_2|VersionTLS12(?!\d)|TLS1_2_VERSION"
              r"|TLS_?1_2(?!\d)|TLS12(?!\d)|Tlsv12(?!\d)|STREAM_CRYPTO_METHOD_TLSv1_2(?:_CLIENT|_SERVER)?"
              r"|CURL_SSLVERSION_(?:MAX_)?TLSv1_2)"),   # O-078: Ruby :TLS1_2, Rust TLS_1_2/TLS12/Tlsv12, PHP, cURL
           "TLS12", primitiva="protocol", salvo_archivo=_HIBRIDO_RE),
    # --- Curvas elípticas ---
    _regla("PQC-ECC-001", "rojo", "ECC", "ECC",
           _r(INI + r"(?:secp(?:192|224|256|384|521)[rk]1|SECP(?:192|224|256|384|521)[RK]1|prime(?:192|256)v1"
              r"|brainpoolP\d{3}[rt]1|nistp(?:256|384|521)|P-?(?:192|224|256|384|521))" + FIN_NUM),
           "ECC", primitiva="other", nombrar=_nombrar_curva),
    _regla("PQC-ECC-002", "rojo", "ECC", "Ed25519",
           _r(INI + r"(?:[Ee][Dd]25519|[Xx]25519|[Ee][Dd]448|[Xx]448|[Cc]urve25519|EdDSA|eddsa)" + FIN_NUM),
           "ED", primitiva="signature", nombrar=_nombrar_ed),
    _regla("PQC-ECC-003", "rojo", "ECC", "ECC",
           _r(r"(?:" + INI + r"(?i:ecdsa|ecdhe?|ecies)|(?<=[a-z])(?:ECDSA|ECDHE?|ECIES))" + FIN_MIN + r"(?!_curve)"
              + r"|\bec\.(?:generate_private_key|derive_private_key|EllipticCurve\w*|ECDH|ECDSA)\b"
              r"|\bEllipticCurve(?:Private|Public)Numbers\b"
              r"|generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]|getInstance\(\s*\"EC\"|crypto/elliptic|"
              + INI + r"elliptic(?=['\"]|\.)"),
           "ECC", primitiva="other", nombrar=_nombrar_ec),
    # --- RSA (genérica: va después de las específicas) ---
    _regla("PQC-RSA-001", "rojo", "RSA", "RSA",
           _r(r"(?:" + INI + r"(?i:rsa)|(?<=[a-z])RSA)" + FIN_MIN), "RSA", primitiva="pke"),
    # R39 (O-071): RSA que no dice «RSA» en la línea: relleno de pyca (`padding.OAEP(`, `MGF1(`), `crypto.publicEncrypt(` /
    # `privateDecrypt(` de Node, `forge.pki.privateKeyFromPem` (node-forge solo maneja RSA) y `x509.ParsePKCS1PrivateKey` de Go.
    _regla("PQC-RSA-003", "rojo", "RSA", "RSA",
           _r(r"\bpadding\.(?:OAEP|PSS|PKCS1v15)\s*\(|\bMGF1\s*\("
              r"|(?<!function )(?<!def )(?<!func )\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\s*\("
              r"|\bforge\.pki\.(?:privateKeyFromPem|publicKeyFromPem)\b"
              r"|\bx509\.(?:Parse|Marshal)PKCS1(?:Private|Public)Key\b"), "RSA", primitiva="pke",
           # R40 (O-074): `padding.PSS(` solo firma (amarillo); lo demás cifra o no se sabe (rojo).
           nombrar=lambda m: ("RSA", "RSA", "signature" if m.group(0).startswith("padding.PSS") else "pke")),
    # --- Diffie-Hellman ---
    _regla("PQC-DH-001", "rojo", "DH", "DH",
           _r(INI + r"(?:DiffieHellman(?:Group)?|[Dd]iffie[-_ ]?[Hh]ellman|dhparam|ffdhe\d+|DHE?)(?![A-Za-z0-9])"
              r"|(?<=[a-z])DiffieHellman|\bimport\s+dh\b|\bdh\.(?:generate_parameters|DHParameterNumbers)\b"
              r"|\bDH(?:Parameter|Private|Public)Numbers\b"),
           "DH", primitiva="key-agree", nombrar=lambda m: ("DH", "DH", "key-agree")),
    # --- DSA ---
    _regla("PQC-DSA-001", "rojo", "DSA", "DSA",
           # `DsaDigestSigner`, `StandardDSAEncoding`, `HMacDSAKCalculator`: piezas genéricas que también usa ECDSA (R34);
           # `ec_key.dsa_verify_asn1(...)` es el método de Ruby para ECDSA (R38).
           _r(r"(?:(?<![A-Za-z0-9_\-])(?:DSA|dsa|Dsa)|(?<=[a-z])(?<!Ed)DSA)(?!Digest_?Signer|Encoding|KCalculator|_(?:verify|sign)_asn1)"
              + FIN_MIN), "DSA", primitiva="signature"),
    # --- HMAC con SHA-1 o MD5 (R40, O-072): amarillo, van ANTES de SHA-1/MD5 y usan su misma familia, así la línea
    # no sale también en rojo. HMAC no depende de las colisiones, pero NIST retira SHA-1 y MD5 ya no se recomienda. ---
    _regla("PQC-HMAC-001", "amarillo", "SHA1", "HMAC-SHA1",
           _r(_HMAC_PRE + r"(?:" + _SHA1_TOK + r")"
              r"|(?:HMAC|Hmac)[-_ ]?(?i:sha-?1)(?![0-9])|(?i:hmac[-_ ]sha-?1|[\"'`]hmacsha1[\"'`])(?![0-9])|(?i:sha-?1)[-_ ]?hmac"), "HMAC_SHA1", primitiva="mac"),
    _regla("PQC-HMAC-002", "amarillo", "MD5", "HMAC-MD5",
           _r(_HMAC_PRE + r"(?:" + _MD5_TOK + r")"
              r"|(?:HMAC|Hmac)[-_ ]?(?i:md5)(?![0-9])|(?i:hmac[-_ ]md5|[\"'`]hmacmd5[\"'`])(?![0-9])|(?i:md5)[-_ ]?hmac"), "HMAC_MD5", primitiva="mac"),
    # --- Hashes rotos ---
    _regla("PQC-SHA1-001", "rojo", "SHA1", "SHA-1",
           _r(r"(?:" + INI + r"(?i:sha[-_]?1)|(?<=[a-z])(?:SHA-?1|Sha1)|(?<=HMAC)SHA-?1)" + FIN_NUM), "SHA1", primitiva="hash"),
    _regla("PQC-MD5-001", "rojo", "MD5", "MD5",
           _r(r"(?:" + INI + r"(?i:md5)|(?<=[a-z])(?:MD5|Md5)|(?<=HMAC)MD5)" + FIN_NUM), "MD5", primitiva="hash"),
]

# --- Nube: políticas TLS (Terraform, CloudFormation, YAML/JSON) -----------------
_CLAVE_POLITICA = r"(?i:ssl_?policy)[\"']?\s*[=:]\s*[\"']?"
_NOMBRE_POL = r"[A-Za-z0-9_.\-]+"
_CLAVE_API = r"(?i:security_?policy)[\"']?\s*[=:]\s*[\"']?"   # API Gateway: security_policy / SecurityPolicy


def _nombrar_nube(nombre: str) -> Callable[[re.Match], tuple[str, str, str]]:
    return lambda m: (nombre, "NUBE", "protocol")


NUBE: list[Regla] = [
    _regla("PQC-CLOUD-003", "verde", "NUBE", "Política TLS con -PQ- (AWS)",
           _r(_CLAVE_POLITICA + r"ELB\w*Policy-" + _NOMBRE_POL + r"-PQ-" + _NOMBRE_POL),
           "NUBE_VERDE", primitiva="protocol", nombrar=_nombrar_nube("Política TLS con -PQ- (AWS)")),
    _regla("PQC-CLOUD-002", "rojo", "NUBE", "Política TLS vieja (AWS)",
           _r(_CLAVE_POLITICA + r"(?=ELB(?:Security|Sample)?[A-Za-z]*-?(?:\d{4}-\d{2}|TLS-1-[01]-|FS-\d{4}|FS-1-1-"
              r"|TLS13-1-[01]-|Sample|[A-Za-z]*CipherPolicy))(?!" + _NOMBRE_POL + r"-PQ-)" + _NOMBRE_POL),
           "NUBE_ROJO", primitiva="protocol", nombrar=_nombrar_nube("Política TLS vieja (AWS)")),
    _regla("PQC-CLOUD-001", _uso.nivel(_uso.SECRETO), "NUBE", "Política TLS sin -PQ- (AWS)",
           _r(_CLAVE_POLITICA + r"(?=ELB)(?!" + _NOMBRE_POL + r"-PQ-)" + _NOMBRE_POL),
           "NUBE_AMARILLO", primitiva="protocol", nombrar=_nombrar_nube("Política TLS sin -PQ- (AWS)")),
    _regla("PQC-CLOUD-005", "verde", "NUBE", "Política PQ (API Gateway)",
           _r(_CLAVE_API + r"SecurityPolicy_[A-Za-z0-9_]*_PQ_[A-Za-z0-9_]*"),
           "APIGW_VERDE", primitiva="protocol", nombrar=_nombrar_nube("Política PQ (API Gateway)")),
    _regla("PQC-CLOUD-007", "rojo", "NUBE", "TLS 1.0 (API Gateway)",
           _r(_CLAVE_API + r"TLS_1_0(?![A-Za-z0-9_])"),
           "APIGW_ROJO", primitiva="protocol", fmt={"p": "TLS_1_0"}, nombrar=_nombrar_nube("TLS 1.0 (API Gateway)")),
    _regla("PQC-CLOUD-006", _uso.nivel(_uso.SECRETO), "NUBE", "Política sin PQ (API Gateway)",
           _r(_CLAVE_API + r"(?:TLS_1_2(?![A-Za-z0-9_])|SecurityPolicy_(?![A-Za-z0-9_]*_PQ_)[A-Za-z0-9_]+)"),
           "APIGW_AMARILLO", primitiva="protocol", fmt={"p": "esta política"},
           nombrar=_nombrar_nube("Política sin PQ (API Gateway)")),
    _regla("PQC-CLOUD-004", "rojo", "NUBE", "TLS mínimo viejo (CloudFront)",
           _r(r"(?i:minimum_?protocol_?version)[\"']?\s*[=:]\s*[\"']?(?:SSLv3|TLSv1(?:\.1)?_2016|TLSv1)(?![\w.])"),
           "NUBE_CLOUDFRONT", primitiva="protocol", nombrar=_nombrar_nube("TLS mínimo viejo (CloudFront)")),
]

# --- Hashes usados como huella (no seguridad) -----------------------------------
CONTEXTO_HUELLA = _r(
    r"fingerprint|huella|check_?sum|(?<![A-Za-z])etag|cache[_\- ]?key|dedup(?:e|licate|lication)?(?![a-z])",
    re.IGNORECASE)
SQL_PALABRAS = _r(r"\b(?:select|from|where|insert|update|join|order\s+by|group\s+by|create\s+index)\b",
                  re.IGNORECASE)
SQL_MD5 = _r(r"(?<![.\w])md5\s*\(", re.IGNORECASE)


def parece_huella(linea: str, archivo: str) -> bool:
    from .lenguajes import huella_extra
    if huella_extra(linea, archivo):
        return True
    if CONTEXTO_HUELLA.search(linea):
        return True
    if archivo.rsplit("/", 1)[-1] in ("mvnw", "mvnw.cmd"):
        return True    # Maven Wrapper: MD5 de la URL solo para nombrar la carpeta de la distribución (R34)
    if SQL_MD5.search(linea) and (archivo.lower().endswith(".sql") or SQL_PALABRAS.search(linea)):
        return True
    return False


def textos_huella(alg: str) -> dict:
    return _textos("HUELLA", alg=alg)


# Líneas de importación: solo cuentan si son el único indicio de su familia en el archivo.
LINEA_IMPORT = _r(r"^\s*(?:import\s|from\s+\S+\s+import\s|#\s*include\b|using\s|use\s|require(?:_once)?\b"
                  r"|(?:const|let|var)\s+[\w{}\s,]+=\s*require\()")

# Regla especial: RSA con llave corta (la usa el motor cuando ve el tamaño).
RSA_CORTA_ID = "PQC-RSA-002"


def textos_rsa_corta(bits: int) -> dict:
    return _textos("RSA_CORTA", bits=bits)


def textos_ssh(alg: str) -> dict:
    return _textos("SSH", alg=alg)


def textos_pq(alg: str) -> dict:
    return _textos("PQ", alg=alg)


# Tamaño de llave RSA ------------------------------------------------------------
_TAM_LINEA = [
    # `RSA_256` / `RSA256` / `SIGNED_RSA_512` nombran el hash (SHA-256), no el tamaño de la llave (R34).
    _r(r"(?i:rsa)(?:(?:[-: ]|_(?!256|384|512))(\d{3,5})|(?!256|384|512)(\d{3,5}))(?!\d)"),
    _r(r"(?i:key_?size|keysize|modulus_?length|bits)\s*[=:]\s*(\d{3,5})(?!\d)", re.IGNORECASE),
    _r(r"GenerateKey\([^()]*?,\s*(\d{3,5})\s*\)"),
    _r(r"initialize(?:\(\s*|\s+(?:[A-Za-z_][\w.$-]*\s+)?)(\d{3,5})(?!\d)"),   # Java `initialize(2048)`, Groovy `initialize 2048`, Clojure `(.initialize g 2048)`
    _r(r"newkeys\(\s*(\d{3,5})(?!\d)"),
    _r(r"RSAKeyGenParameterSpec\(\s*(\d{3,5})(?!\d)"),
    _r(r"\{\s*b\s*:\s*(\d{3,5})(?!\d)"),
    _r(r"genrsa\b[^\n]*?\s(\d{3,5})(?![\d.])"),
    _r(r"(?<![A-Za-z0-9])-b\s*(\d{3,5})(?!\d)"),
]
# En las líneas siguientes (Java `initialize(2048)`, Python `key_size=2048` en otra línea).
_TAM_CERCA = [
    _r(r"initialize(?:\(\s*|\s+(?:[A-Za-z_][\w.$-]*\s+)?)(\d{3,5})(?!\d)"),   # Java `initialize(2048)`, Groovy `initialize 2048`, Clojure `(.initialize g 2048)`
    _r(r"(?:key_?size|keysize|modulusLength|modulus_length)\s*[=:]\s*(\d{3,5})(?!\d)", re.IGNORECASE),
]
LINEAS_CERCA = 6


def tamano_rsa(linea: str, siguientes: list[str], anteriores: Optional[list[str]] = None) -> Optional[int]:
    """Busca el tamaño de una llave RSA en la línea o, si no está, en las cercanas."""
    from . import lenguajes as L
    for p in _TAM_LINEA + L.TAM_LINEA:
        m = p.search(linea)
        if m:
            n = int(next(g for g in m.groups() if g))
            if p is _TAM_LINEA[0] and m.group(2) and n % 8:
                continue    # `ssh-rsa1234` pegado sin separador y sin tamaño de llave real (R34)
            if 256 <= n <= 16384:
                return n
    # Se mira abajo si la línea crea la llave y la llamada sigue abierta
    # (paréntesis sin cerrar) o es un `getInstance("RSA")` de Java.
    if linea.count("(") > linea.count(")") or "getInstance" in linea:
        for sig in siguientes[:LINEAS_CERCA]:
            for p in _TAM_CERCA:
                m = p.search(sig)
                if m:
                    n = int(m.group(1))
                    if 256 <= n <= 16384:
                        return n
    # PHP / C / Swift / Android: el tipo de llave y su tamaño van en renglones vecinos.
    if L.GATILLO_VENTANA.search(linea):
        ventana = list((anteriores or [])[-L.VENTANA_ANTES:]) + siguientes[:L.VENTANA_DESPUES]
        for texto in ventana:
            for p in L.TAM_VENTANA:
                m = p.search(texto)
                if m:
                    n = int(m.group(1))
                    if 256 <= n <= 16384:
                        return n
    return None


# Supresión ----------------------------------------------------------------------
IGNORAR = _r(r"pqc-scan:\s*(?:ignorar|ignore)\b", re.IGNORECASE)

# Nivel cuántico NIST para el CBOM (0 = no resiste una computadora cuántica).
NIVEL_NIST = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "X25519MLKEM768": 3, "SecP256r1MLKEM768": 3, "SecP384r1MLKEM1024": 5, "mlkem768x25519-sha256": 3,
}

TODAS = VERDES + NUBE + CLASICAS
