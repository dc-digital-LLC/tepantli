"""Reglas de infraestructura como código (IaC) y configuración de servidores.

Revisa, sin usar la red y solo leyendo texto:
  - nginx, Apache, HAProxy (protocolos TLS, grupos/curvas, cifrados)
  - sshd_config / ssh_config (intercambio de llaves, firmas del host)
  - Kubernetes Ingress (anotaciones de ingress-nginx) y cert-manager
  - Terraform / CloudFormation (certificados ACM, tls_private_key, Azure, GCP)

Los ids son PQC-IAC-NNN y no cambian entre versiones. Las políticas de AWS ALB
(`ssl_policy`) las cubren las reglas PQC-CLOUD-* de `reglas.py`.

Lo que se verificó en la documentación oficial (2026-12-11):
  - AWS ALB: política `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` (ver project docs).
  - CloudFront: el intercambio híbrido con ML-KEM viene activo en todas las
    políticas de seguridad existentes; no hay nada que configurar.
  - Google Cloud: viene activo por defecto; solo se apaga con el campo
    `post-quantum-key-exchange = DEFERRED` de la política SSL.
  - Azure: el intercambio de llaves postcuántico se configura aparte de la
    política TLS y no se confirmaron nombres de valores: "verificar con el proveedor".

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import functools
import re
from typing import Optional

from ..modelo import Hallazgo
from .reglas import _HIBRIDO_RE

# ML-KEM puro en TLS (draft-ietf-tls-mlkem): MLKEM512/768/1024. También cuenta como postcuántico (verde).
_PURO_RE = re.compile(r"(?<![A-Za-z0-9])MLKEM(?:512|768|1024)(?![A-Za-z0-9])", re.I)
_CANON = {n.lower(): n for n in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
                                 "MLKEM512", "MLKEM768", "MLKEM1024", "SecP256r1MLKEM512", "MLKEM512X25519",
                                 "MLKEM1024X448", "curveSM2MLKEM768")}


def _grupo_pq(texto: str) -> Optional[str]:
    """Nombre del primer grupo postcuántico (híbrido o puro) que aparece en `texto`, o None."""
    for rx in (_HIBRIDO_RE, _PURO_RE):
        m = rx.search(texto)
        if m:
            return _CANON.get(m.group(0).lower(), m.group(0))
    return None

# --------------------------------------------------------------------------- textos
# clave -> (explicación ES, arreglo ES, explicación EN, arreglo EN)
T: dict[str, tuple[str, str, str, str]] = {
    "PROTO_VIEJO": (
        "{d} permite {v}: protocolos viejos con fallas conocidas que además no pueden usar intercambio "
        "postcuántico.",
        "Permite solo TLS 1.2 y 1.3 (ideal: solo 1.3). nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. "
        "Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`. HAProxy: `ssl-min-ver TLSv1.2`. openssl.cnf: `MinProtocol = TLSv1.2`.",
        "{d} allows {v}: legacy protocols with known flaws that also cannot use post-quantum key exchange.",
        "Allow only TLS 1.2 and 1.3 (ideally 1.3 only). nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. "
        "Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`. HAProxy: `ssl-min-ver TLSv1.2`. openssl.cnf: `MinProtocol = TLSv1.2`.",
    ),
    "GRUPOS_SIN_PQ": (
        "{d} fija los grupos/curvas de TLS sin ningún grupo ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 o MLKEM512/768/1024 puro): el tráfico grabado hoy podría "
        "descifrarse después con una computadora cuántica.",
        "Agrega el híbrido al inicio de la lista y deja el respaldo clásico para clientes viejos "
        "(requiere OpenSSL 3.5+). nginx: `ssl_ecdh_curve X25519MLKEM768:X25519;`. "
        "Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`. HAProxy: `ssl-default-bind-curves X25519MLKEM768:X25519`. openssl.cnf: `Groups = X25519MLKEM768:X25519`.",
        "{d} sets the TLS groups/curves without any ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 or pure MLKEM512/768/1024): traffic recorded today could be "
        "decrypted later by a quantum computer.",
        "Put the hybrid first and keep the classical fallback for old clients (needs OpenSSL 3.5+). "
        "nginx: `ssl_ecdh_curve X25519MLKEM768:X25519;`. Apache: `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`. "
        "HAProxy: `ssl-default-bind-curves X25519MLKEM768:X25519`. openssl.cnf: `Groups = X25519MLKEM768:X25519`.",
    ),
    "SIN_GRUPO": (
        "Hay configuración TLS pero no se ve ningún grupo ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768...). Con OpenSSL 3.5+ puede "
        "venir activo por defecto; con versiones anteriores no existe.",
        "Confirma la versión de OpenSSL del servidor y, si hace falta, fija el grupo híbrido: "
        "nginx `ssl_ecdh_curve X25519MLKEM768:X25519;`, Apache `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`, "
        "HAProxy `ssl-default-bind-curves X25519MLKEM768:X25519`. Verifica con `pqc-scan red`.",
        "There is TLS configuration but no ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768...) is visible. With OpenSSL 3.5+ it may "
        "be on by default; older versions do not have it.",
        "Check the server's OpenSSL version and, if needed, set the hybrid group: nginx "
        "`ssl_ecdh_curve X25519MLKEM768:X25519;`, Apache `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`, "
        "HAProxy `ssl-default-bind-curves X25519MLKEM768:X25519`. Verify with `pqc-scan red`.",
    ),
    "GRUPO_PQ": (
        "{d} ofrece un grupo TLS con ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 o MLKEM puro). Bien hecho.",
        "Nada que cambiar. Mantén el respaldo clásico mientras lo necesiten los clientes viejos.",
        "{d} offers a TLS group with ML-KEM (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 or pure MLKEM). Well done.",
        "Nothing to change. Keep the classical fallback while legacy clients need it.",
    ),
    "CIFRADO_DEBIL": (
        "{d} acepta cifrados rotos o muy viejos ({c}) que no deberían estar en ningún servidor hoy.",
        "Usa una lista moderna solo con AEAD y secreto perfecto, p. ej. "
        "`ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305` "
        "y TLS 1.3 (sus cifrados ya son buenos).",
        "{d} accepts broken or very old ciphers ({c}) that should not be on any server today.",
        "Use a modern list with AEAD and forward secrecy only, e.g. "
        "`ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305` "
        "and TLS 1.3 (its ciphers are already good).",
    ),
    "SSH_KEX_SIN_PQ": (
        "`KexAlgorithms` fija el intercambio de llaves de SSH sin un algoritmo híbrido postcuántico: lo "
        "grabado hoy podría descifrarse después.",
        "Pon primero `mlkem768x25519-sha256` (OpenSSH 9.9+) o `sntrup761x25519-sha512` y deja el resto como "
        "respaldo: `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`.",
        "`KexAlgorithms` sets the SSH key exchange without a post-quantum hybrid algorithm: data recorded "
        "today could be decrypted later.",
        "Put `mlkem768x25519-sha256` (OpenSSH 9.9+) or `sntrup761x25519-sha512` first and keep the rest as "
        "fallback: `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`.",
    ),
    "SSH_KEX_DEBIL": (
        "`KexAlgorithms` incluye {a}: intercambio con SHA-1 o grupos Diffie-Hellman débiles, roto o "
        "en retirada hoy y además no postcuántico.",
        "Quítalo y usa `mlkem768x25519-sha256`, `sntrup761x25519-sha512` o `curve25519-sha256`.",
        "`KexAlgorithms` includes {a}: SHA-1 or weak Diffie-Hellman groups, broken or being retired today "
        "and not post-quantum.",
        "Remove it and use `mlkem768x25519-sha256`, `sntrup761x25519-sha512` or `curve25519-sha256`.",
    ),
    "SSH_KEX_PQ": (
        "SSH ofrece intercambio híbrido postcuántico ({a}). Bien hecho.",
        "Nada que cambiar.",
        "SSH offers a post-quantum hybrid key exchange ({a}). Well done.",
        "Nothing to change.",
    ),
    "SSH_FIRMA": (
        "`{d}` acepta {a}: firma vieja (SHA-1 o DSA) que OpenSSH ya desactivó por defecto y que una "
        "computadora cuántica rompe.",
        "Quita {a}. Usa `ssh-ed25519` (o `rsa-sha2-512` si no hay opción) y vigila el soporte de firmas "
        "postcuánticas en OpenSSH.",
        "`{d}` accepts {a}: a legacy signature (SHA-1 or DSA) that OpenSSH already disabled by default and "
        "that a quantum computer breaks.",
        "Remove {a}. Use `ssh-ed25519` (or `rsa-sha2-512` if there is no choice) and watch for post-quantum "
        "signature support in OpenSSH.",
    ),
    "SSH_HOSTKEY_PQ": (
        "{d} incluye {a}: llave de host con firma híbrida postcuántica (ML-DSA + curva clásica). `ssh-mldsa44-ed25519` "
        "está confirmada en OpenSSH 10.6; `mldsa87-p384` por confirmar. Bien hecho.",
        "Mantén también una llave clásica para los clientes que aún no la entienden y avisa del cambio de "
        "huella (known_hosts).",
        "{d} includes {a}: a hybrid post-quantum host key signature (ML-DSA + classical curve). `ssh-mldsa44-ed25519` "
        "is confirmed in OpenSSH 10.6; `mldsa87-p384` is to be confirmed. Well done.",
        "Keep a classical host key too for clients that do not understand it yet, and announce the "
        "fingerprint change (known_hosts).",
    ),
    "SSH_HOSTKEY_CLASICO": (
        "{d} solo tiene firmas de host clásicas ({a}). Si el intercambio de llaves es híbrido, lo que se "
        "envía queda protegido, pero la autenticación del servidor no: una computadora cuántica podría "
        "falsificarlo.",
        "Cuando todos tus clientes tengan OpenSSH 10.6 o más nuevo, agrega una llave `mldsa44-ed25519` "
        "(la generas tú: `ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N \"\"`) y "
        "déjala junto a la clásica. `pqc-scan arreglar ssh` solo da la guía; nunca la genera.",
        "{d} only has classical host signatures ({a}). If the key exchange is hybrid, the traffic is "
        "protected, but server authentication is not: a quantum computer could impersonate the server.",
        "Once all your clients run OpenSSH 10.6 or newer, add an `mldsa44-ed25519` host key (you generate "
        "it: `ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N \"\"`) next to the "
        "classical one. `pqc-scan arreglar ssh` only gives guidance; it never generates it.",
    ),
    "CERT_CLASICO": (
        "{d}: la llave del certificado es {a}. Hoy las autoridades públicas no emiten certificados "
        "postcuánticos, así que es lo normal, pero hay que tenerlo en el inventario.",
        "Deja el algoritmo configurable (criptoagilidad), renueva con frecuencia y revisa cuándo tu "
        "autoridad ofrezca ML-DSA. Mientras, usa RSA de 3072+ o ECDSA P-256/P-384.",
        "{d}: the certificate key is {a}. Public CAs do not issue post-quantum certificates yet, so this is "
        "normal today, but it belongs in the inventory.",
        "Keep the algorithm configurable (crypto-agility), renew often and check when your CA offers ML-DSA. "
        "Meanwhile use RSA-3072+ or ECDSA P-256/P-384.",
    ),
    "CERT_CORTO": (
        "{d}: llave RSA de {bits} bits. La rompe una computadora cuántica y además ya es débil hoy.",
        "Cámbiala ya a RSA de 3072 bits o más (o ECDSA P-256) y planea pasar a ML-DSA.",
        "{d}: {bits}-bit RSA key. A quantum computer breaks it and it is already weak today.",
        "Replace it now with RSA-3072 or larger (or ECDSA P-256) and plan the move to ML-DSA.",
    ),
    "TLS_MIN_VIEJO": (
        "{d} acepta {v} como versión mínima de TLS: protocolo viejo con fallas conocidas que no puede usar "
        "intercambio postcuántico.",
        "Sube la versión mínima a TLS 1.2 (ideal: 1.3). {p}",
        "{d} accepts {v} as the minimum TLS version: a legacy protocol with known flaws that cannot use "
        "post-quantum key exchange.",
        "Raise the minimum version to TLS 1.2 (ideally 1.3). {p_en}",
    ),
    "AZURE_12": (
        "{d} deja TLS 1.2 como mínimo. No está roto, pero el intercambio híbrido postcuántico necesita "
        "TLS 1.3 y en Azure se configura aparte de la política TLS.",
        "Según la documentación de Azure: en Front Door Standard/Premium el intercambio de llaves se elige en la "
        "\"política de intercambio de llaves TLS\" del dominio personalizado (Standard, Enhanced o Custom; Standard ya "
        "incluye los grupos híbridos X25519MLKEM768 y SecP256r1MLKEM768, solo con TLS 1.3). En App Service y Azure "
        "Functions es automático, sin ajuste que activar. Para otros servicios (p. ej. Application Gateway) "
        "verificar con el proveedor.",
        "{d} sets TLS 1.2 as the minimum. It is not broken, but the hybrid post-quantum exchange needs TLS 1.3 "
        "and on Azure it is configured separately from the TLS policy.",
        "Per Azure documentation: on Front Door Standard/Premium the key exchange is chosen in the custom domain's "
        "\"TLS key exchange policy\" (Standard, Enhanced or Custom; Standard already includes the hybrid groups "
        "X25519MLKEM768 and SecP256r1MLKEM768, TLS 1.3 only). On App Service and Azure Functions it is automatic, "
        "with no setting to enable. For other services (e.g. Application Gateway) verify with the provider.",
    ),
    "GCP_PERFIL": (
        "El perfil `COMPATIBLE` de la política SSL de Google Cloud acepta cifrados viejos para clientes "
        "antiguos.",
        "Usa el perfil `MODERN` o `RESTRICTED`. El intercambio híbrido ML-KEM ya viene activo por defecto "
        "en los balanceadores de Google Cloud con clientes TLS 1.3.",
        "The `COMPATIBLE` profile of the Google Cloud SSL policy accepts old ciphers for legacy clients.",
        "Use the `MODERN` or `RESTRICTED` profile. The hybrid ML-KEM exchange is already on by default on "
        "Google Cloud load balancers for TLS 1.3 clients.",
    ),
    "GCP_DEFERRED": (
        "La política SSL de Google Cloud apaga el intercambio postcuántico (`DEFERRED`). Según Google, "
        "solo difiere hasta octubre de 2027 (desde octubre de 2026 viene activo por defecto); después siempre queda activo.",
        "Quita el valor `DEFERRED` para activarlo ya (viene activo por defecto) y prueba con tus clientes.",
        "The Google Cloud SSL policy turns post-quantum key exchange off (`DEFERRED`). According to Google it "
        "only defers until October 2027 (it is on by default since October 2026); after that it is always on.",
        "Remove `DEFERRED` to enable it now (it is on by default) and test with your clients.",
    ),
}

_PISTA_VERIFICAR_ES = {
    "azure": "Verificar con el proveedor: Azure ofrece varias políticas TLS según el servicio; confirma en su "
             "documentación cuál admite intercambio postcuántico.",
    "gcp": "En Google Cloud usa `TLS_1_2` como mínimo; el intercambio híbrido ML-KEM ya viene activo por defecto.",
}
_PISTA_VERIFICAR_EN = {
    "azure": "Verify with the provider: Azure offers several TLS policies depending on the service; confirm in its "
             "documentation which one supports post-quantum key exchange.",
    "gcp": "On Google Cloud use `TLS_1_2` as the minimum; the hybrid ML-KEM exchange is already on by default.",
}


def _textos(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {
        "explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
        "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt),
    }


# --------------------------------------------------------------------------- limpieza
_ESPECIALES = re.compile(r"[#/]")
_INTERESANTE = re.compile(r"[\"'#/]")
_COMILLAS = re.compile(r"[\"']")
# Primer inicio de comentario de una línea sin comillas, por estilo (mismas condiciones que el recorrido general).
_INICIO_COMENTARIO = {
    "hash": re.compile(r"(?<!\S)#"),
    "tf": re.compile(r"(?<!\S)#|(?<!:)//|/\*"),
    "php": re.compile(r"(?<!\S)#(?!\[)|(?<!:)//|/\*"),
    "c": re.compile(r"(?<!:)//|/\*"),
}
_FIN_COMILLA_D = re.compile(r"[\"\\\\]")
_FIN_COMILLA_S = re.compile(r"['\\\\]")


def limpiar_comentarios(texto: str, estilo: str = "hash") -> list[str]:
    """Líneas sin comentarios (ver `_limpiar_comentarios`). Devuelve una lista nueva que se puede modificar.

    El resultado se guarda en memoria para el último texto: el escáner de código y el de
    infraestructura piden lo mismo para el mismo archivo.
    """
    return list(_limpiar_comentarios(texto, estilo))


@functools.lru_cache(maxsize=16)
def _limpiar_comentarios(texto: str, estilo: str) -> tuple[str, ...]:
    """Devuelve las líneas sin comentarios (`#`, y `//` y `/* */` en Terraform).

    Respeta las comillas: un `#` dentro de "..." no es comentario. Las líneas
    conservan su número (un comentario completo queda vacío).
    """
    salida: list[str] = []
    en_bloque = False
    en_ruby = False
    for linea in texto.splitlines():
        if estilo == "hash":  # bloques `=begin` ... `=end` de Ruby
            if linea.startswith("=begin"):
                en_ruby = True
            if en_ruby:
                if linea.startswith("=end"):
                    en_ruby = False
                salida.append("")
                continue
        if not en_bloque and not _ESPECIALES.search(linea):
            salida.append(linea)  # sin `#` ni `/` no hay comentario que quitar (las comillas solo protegen a esos dos)
            continue
        if not en_bloque and estilo in _INICIO_COMENTARIO and not _COMILLAS.search(linea):
            # O-089: sin comillas solo importa dónde empieza el primer comentario (una sola búsqueda por línea)
            m = _INICIO_COMENTARIO[estilo].search(linea)
            if m is None:
                salida.append(linea)
                continue
            if m.group()[:2] != "/*":
                salida.append(linea[:m.start()])
                continue
            # `/*` abre un bloque: sigue por el camino general
        res: list[str] = []
        comilla = ""
        ultimo = ""      # último carácter que quedó en `res`
        i = 0
        n = len(linea)
        while i < n:
            if en_bloque:
                k = linea.find("*/", i)
                if k < 0:
                    break
                en_bloque = False
                i = k + 2
                continue
            if comilla:
                m = (_FIN_COMILLA_D if comilla == '"' else _FIN_COMILLA_S).search(linea, i)
                if m is None:
                    res.append(linea[i:])
                    break
                k = m.start()
                c = linea[k]
                if c == "\\" and k + 1 < n:
                    res.append(linea[i:k + 2])
                    ultimo = linea[k + 1]
                    i = k + 2
                    continue
                res.append(linea[i:k + 1])
                ultimo = c
                if c == comilla:
                    comilla = ""
                i = k + 1
                continue
            m = _INTERESANTE.search(linea, i)
            if m is None:
                res.append(linea[i:])
                break
            k = m.start()
            if k > i:
                res.append(linea[i:k])
                ultimo = linea[k - 1]
            i = k
            c = linea[i]
            if c in "\"'" and (c == '"' or not ultimo or not ultimo.isalnum()):
                comilla = c
            elif (c == "#" and estilo != "c" and (i == 0 or linea[i - 1].isspace())
                  and not (estilo == "php" and linea.startswith("#[", i))):
                break
            elif estilo in ("tf", "php", "c") and linea.startswith("//", i) and (i == 0 or linea[i - 1] != ":"):
                break
            elif estilo in ("tf", "php", "c") and linea.startswith("/*", i):
                en_bloque = True
                i += 2
                continue
            res.append(c)
            ultimo = c
            i += 1
        salida.append("".join(res))
    return tuple(salida)


# --------------------------------------------------------------------------- utilidades
PROTOS_VIEJOS = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0",
                 "tlsv1.1": "TLS 1.1"}
_TODOS_PROTOS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_ALL_APACHE = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]  # `all` en Apache 2.4
_NOMBRE_VIEJO = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1"}

_CIFRADOS_MALOS = {"RC4", "3DES", "DES", "RC2", "IDEA", "EXP", "EXPORT", "NULL", "ANULL", "ENULL", "ADH",
                   "AECDH", "MD5", "LOW", "SEED"}


def _cifrados_debiles(valor: str) -> list[str]:
    """Cifrados rotos que la lista ACEPTA (se ignoran los que se prohíben con `!`/`-`)."""
    malos: list[str] = []
    for tok in re.split(r"[:\s,]+", valor.strip().strip("\"'")):
        if not tok or tok[0] in "!-+@":
            continue
        partes = {p.upper() for p in re.split(r"[-_]", tok)}
        if partes & _CIFRADOS_MALOS:
            malos.append(tok)
    return malos


def _apache_protocolos(valor: str) -> set[str]:
    conj: set[str] = set()
    for tok in valor.split():
        signo = ""
        if tok[0] in "+-":
            signo, tok = tok[0], tok[1:]
        nombres = _ALL_APACHE if tok.lower() == "all" else [tok]
        for n in nombres:
            canon = next((p for p in _TODOS_PROTOS if p.lower() == n.lower()), None)
            if canon is None:
                continue
            if signo == "-":
                conj.discard(canon)
            else:
                conj.add(canon)
    return conj


def _viejos_en(tokens: list[str]) -> list[str]:
    vistos: list[str] = []
    for t in tokens:
        n = _NOMBRE_VIEJO.get(t.strip().lower())
        if n and n not in vistos:
            vistos.append(n)
    return vistos


class _Salida:
    def __init__(self, rel: str, crudas: list[str]):
        self.rel, self.crudas = rel, crudas
        self.hallazgos: list[Hallazgo] = []
        self.lineas_cifrado: set[int] = set()   # directivas de cifrados (ECDHE-RSA-... no es RSA suelto) y llaves ya explicadas
        self.lineas_protocolo: set[int] = set()  # directivas de protocolos TLS ya entendidas

    def add(self, num: int, regla: str, nivel: str, algoritmo: str, familia: str, primitiva: str,
            textos: dict, formato: str, **extra) -> None:
        # Un `pqc-scan: ignorar` en la línea la salta.
        self.hallazgos.append(Hallazgo(
            regla=regla, nivel=nivel, categoria="codigo", algoritmo=algoritmo, archivo=self.rel, linea=num,
            fragmento=self.crudas[num - 1].strip()[:200],
            evidencia={"familia": familia, "primitiva": primitiva, "formato": formato, **extra},
            **textos))


# --------------------------------------------------------------------------- servidores TLS
_RE_NGINX = re.compile(r"^\s*(ssl_protocols|ssl_ecdh_curve|ssl_ciphers)\s+([^;]+?)\s*;?\s*$", re.I)
_RE_APACHE = re.compile(r"^\s*(SSLProtocol|SSLProxyProtocol|SSLCipherSuite|SSLProxyCipherSuite|SSLOpenSSLConfCmd)"
                        r"\s+(.+?)\s*$", re.I)
_RE_HAPROXY = re.compile(
    r"^\s*(ssl-default-bind-options|ssl-default-server-options|ssl-default-bind-ciphers|"
    r"ssl-default-server-ciphers|ssl-default-bind-curves|ssl-default-server-curves)\s+(.+?)\s*$", re.I)
_RE_HAPROXY_BIND = re.compile(r"^\s*(?:bind|server)\s+.*\bssl\b.*$", re.I)
_RE_K8S_NGINX = re.compile(
    r"^\s*(?:-\s*)?[\"']?(?:nginx\.ingress\.kubernetes\.io/)?(ssl-protocols|ssl-ciphers|ssl-ecdh-curve)[\"']?"
    r"\s*:\s*[\"']?([^\"'\n]*?)[\"']?\s*$", re.I)


def _revisar_servidor_tls(lineas: list[str], s: _Salida) -> None:
    anclas: list[tuple[int, str]] = []   # (línea, formato) de directivas de protocolo
    hay_grupo = False
    hay_pq = False
    for i, linea in enumerate(lineas):
        if not linea.strip():
            continue
        num = i + 1
        formato = directiva = valor = None
        m = _RE_NGINX.match(linea)
        if m:
            formato, directiva, valor = "nginx", m.group(1).lower(), m.group(2)
            tipo = {"ssl_protocols": "proto", "ssl_ecdh_curve": "grupo", "ssl_ciphers": "cifrado"}[directiva]
        else:
            m = _RE_K8S_NGINX.match(linea)
            if m:
                formato, directiva, valor = "kubernetes", m.group(1).lower(), m.group(2)
                tipo = {"ssl-protocols": "proto", "ssl-ecdh-curve": "grupo", "ssl-ciphers": "cifrado"}[directiva]
                valor = valor.replace(",", " ")
        if formato is None:
            m = _RE_APACHE.match(linea)
            if m:
                formato, directiva, valor = "apache", m.group(1), m.group(2)
                d = directiva.lower()
                if d.endswith("protocol"):
                    tipo = "proto"
                elif d.endswith("ciphersuite"):
                    tipo = "cifrado"
                else:
                    sub = valor.split(None, 1)
                    if sub and sub[0].lower() in ("groups", "curves") and len(sub) > 1:
                        tipo, valor = "grupo", sub[1]
                    elif sub and sub[0].lower() == "ciphersuites":
                        continue
                    elif sub and sub[0].lower() == "ciphers" and len(sub) > 1:
                        tipo, valor = "cifrado", sub[1]
                    elif sub and sub[0].lower() in ("minprotocol", "protocol"):
                        tipo = "proto_hap"
                        valor = " ".join(sub[1:])
                    else:
                        continue
        if formato is None:
            m = _RE_HAPROXY.match(linea)
            if m:
                formato, directiva, valor = "haproxy", m.group(1).lower(), m.group(2)
                tipo = ("grupo" if directiva.endswith("curves")
                        else "cifrado" if directiva.endswith("ciphers") else "opciones")
            elif _RE_HAPROXY_BIND.match(linea):
                formato, directiva, valor, tipo = "haproxy", "bind", linea.strip(), "bind"
        if formato is None:
            continue
        nombre = directiva if directiva != "bind" else "bind ... ssl"
        d = f"`{nombre}`"

        if tipo == "cifrado":
            s.lineas_cifrado.add(num)
        if tipo == "proto":
            s.lineas_protocolo.add(num)
            toks = valor.replace(",", " ").split()
            if formato == "apache":
                viejos = _viejos_en(sorted(_apache_protocolos(valor)))
            else:
                viejos = _viejos_en(toks)
            if viejos:
                s.add(num, "PQC-IAC-001", "rojo", viejos[0], "TLS", "protocol",
                      _textos("PROTO_VIEJO", d=d, v=", ".join(viejos)), formato, directiva=nombre,
                      protocolos=viejos)
            anclas.append((num, formato))
        elif tipo in ("opciones", "bind"):
            viejos = []
            low = valor.lower()
            for patron, nombre_v in ((r"force-sslv3|ssl-min-ver\s+sslv3", "SSLv3"),
                                     (r"force-tlsv10|ssl-min-ver\s+tlsv1\.0", "TLS 1.0"),
                                     (r"force-tlsv11|ssl-min-ver\s+tlsv1\.1", "TLS 1.1")):
                if re.search(patron, low):
                    viejos.append(nombre_v)
            if tipo == "bind":
                # `curves` y `ciphers` dentro de la línea bind
                mc = re.search(r"\bcurves\s+(\S+)", valor)
                if mc:
                    gpq = _grupo_pq(mc.group(1))
                    if gpq:
                        s.add(num, "PQC-IAC-004", "verde", gpq, "PQ", "kem",
                              _textos("GRUPO_PQ", d=d), formato, directiva=nombre)
                        hay_pq = True
                    else:
                        s.add(num, "PQC-IAC-002", _uso.nivel(_uso.SECRETO), "Grupos TLS sin híbrido", "TLS", "protocol",
                              _textos("GRUPOS_SIN_PQ", d=d), formato, directiva=nombre)
                    hay_grupo = True
                mz = re.search(r"\bciphers\s+(\S+)", valor)
                if mz:
                    malos = _cifrados_debiles(mz.group(1))
                    if malos:
                        s.add(num, "PQC-IAC-005", "rojo", "Cifrados débiles", "TLS", "protocol",
                              _textos("CIFRADO_DEBIL", d=d, c=", ".join(malos[:4])), formato,
                              directiva=nombre, cifrados=malos)
            if viejos:
                s.add(num, "PQC-IAC-001", "rojo", viejos[0], "TLS", "protocol",
                      _textos("PROTO_VIEJO", d=d, v=", ".join(viejos)), formato, directiva=nombre,
                      protocolos=viejos)
            if tipo == "opciones" and "ssl-default-bind" in directiva:
                anclas.append((num, formato))
        elif tipo == "grupo":
            hay_grupo = True
            gpq = _grupo_pq(valor)
            if gpq:
                hay_pq = True
                s.add(num, "PQC-IAC-004", "verde", gpq, "PQ", "kem",
                      _textos("GRUPO_PQ", d=d), formato, directiva=nombre)
            else:
                s.add(num, "PQC-IAC-002", _uso.nivel(_uso.SECRETO), "Grupos TLS sin híbrido", "TLS", "protocol",
                      _textos("GRUPOS_SIN_PQ", d=d), formato, directiva=nombre)
        elif tipo == "cifrado":
            malos = _cifrados_debiles(valor)
            if malos:
                s.add(num, "PQC-IAC-005", "rojo", "Cifrados débiles", "TLS", "protocol",
                      _textos("CIFRADO_DEBIL", d=d, c=", ".join(malos[:4])), formato, directiva=nombre,
                      cifrados=malos)
    if anclas and not hay_grupo and not hay_pq:
        num, formato = anclas[0]
        s.add(num, "PQC-IAC-003", _uso.nivel(_uso.SECRETO), "Sin grupo híbrido visible", "TLS", "protocol",
              _textos("SIN_GRUPO"), formato)


# --------------------------------------------------------------------------- Tomcat (server.xml)
_RE_TC_TAG = re.compile(r"<SSLHostConfig\b[^>]*>", re.S)
_RE_TC_PROTO = re.compile(r"\bprotocols\s*=\s*([\"'])(.*?)\1", re.S)


def _revisar_tomcat(texto: str, s: _Salida) -> None:
    """`<SSLHostConfig protocols="...">` de Tomcat. Los comentarios XML se ignoran. Reusa PQC-IAC-001 y 003."""
    if "<SSLHostConfig" not in texto:
        return
    sin_com = re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), texto, flags=re.S)
    primero = None
    for m in _RE_TC_TAG.finditer(sin_com):
        tag = m.group(0)
        num = sin_com.count("\n", 0, m.start()) + 1
        primero = primero or num
        if _grupo_pq(tag):
            primero = -1
        mp = _RE_TC_PROTO.search(tag)
        if not mp:
            continue
        linea = num + tag.count("\n", 0, mp.start())
        toks = [t for t in re.split(r"[+,\s]+", mp.group(2)) if t]
        viejos = _viejos_en(toks)
        if any(t.lower() == "all" for t in toks) and "TLS 1.0" not in viejos:
            viejos.append("TLS 1.0")
        if viejos:
            s.lineas_protocolo.add(linea)
            s.add(linea, "PQC-IAC-001", "rojo", viejos[0], "TLS", "protocol",
                  _textos("PROTO_VIEJO", d="SSLHostConfig protocols", v=", ".join(viejos)), "tomcat",
                  directiva="protocols", protocolos=viejos)
    if primero and primero > 0:
        s.add(primero, "PQC-IAC-003", _uso.nivel(_uso.SECRETO), "Sin grupo híbrido visible", "TLS", "protocol",
              _textos("SIN_GRUPO"), "tomcat")


# --------------------------------------------------------------------------- SSH
_RE_SSH = re.compile(r"^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|"
                     r"HostbasedAcceptedAlgorithms|HostbasedAcceptedKeyTypes|CASignatureAlgorithms)"
                     r"(?:\s*=\s*|\s+)(.+?)\s*$", re.I)
_KEX_DEBIL = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
_KEX_PQ = re.compile(r"^(?:mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?)$", re.I)
_FIRMA_VIEJA = re.compile(r"^(ssh-rsa|ssh-dss)(?:-cert-v01@openssh\.com)?$", re.I)
# Nombres confirmados en openssh-portable V_10_6_P1 (myproposal.h, sshd_config.5): ssh-mldsa44-ed25519 y su -cert;
# archivo por defecto ssh_host_mldsa44_ed25519_key. `mldsa87-p384` está en master (no confirmado en 10.6).
_FIRMA_PQ = re.compile(r"^(?:ssh-)?mldsa(?:44-ed25519|87-p384)(?:-cert(?:-v01@openssh\.com)?)?$", re.I)
_HOSTKEY_CLASICA = re.compile(r"(?:^|[/\\_])(?:ssh_host_)?(?:rsa|ecdsa|ed25519|dsa)(?:_key)?(?:\.pub)?$", re.I)
_RE_HOSTKEY = re.compile(r"^\s*HostKey(?:\s*=\s*|\s+)(\S+)\s*$", re.I)


def _kex_hibrido_en_archivo(lineas: list[str]) -> bool:
    for linea in lineas:
        m = _RE_SSH.match(linea)
        if m and m.group(1).lower() == "kexalgorithms":
            valor = m.group(2).strip().strip("\"'")
            if not valor.startswith("-") and any(_KEX_PQ.match(x.strip()) for x in valor.lstrip("+^").split(",")):
                return True
    return False


def _revisar_hostkey(lineas: list[str], s: _Salida, kex_pq: bool) -> None:
    """`HostKey` (sshd_config): archivos de llave de host. Verde si hay una híbrida ML-DSA; amarillo si solo
    clásicas Y el mismo archivo ya activa el intercambio híbrido (si no, la regla del intercambio es la que importa)."""
    pq, clasicas = [], []
    for i, linea in enumerate(lineas):
        m = _RE_HOSTKEY.match(linea)
        if not m:
            continue
        ruta = m.group(1).strip("\"'")
        base = ruta.replace("\\", "/").rsplit("/", 1)[-1]
        if re.search(r"mldsa", base, re.I):
            pq.append((i + 1, ruta))
        elif _HOSTKEY_CLASICA.search(base):
            clasicas.append((i + 1, ruta))
    if pq:
        s.add(pq[0][0], "PQC-IAC-017", "verde", "ssh-mldsa44-ed25519", "PQ", "signature",
              _textos("SSH_HOSTKEY_PQ", d="HostKey", a=pq[0][1]), "ssh", directiva="HostKey")
    elif clasicas and kex_pq:
        s.add(clasicas[0][0], "PQC-IAC-018", "amarillo", "Llave de host solo clásica", "ECC", "signature",
              _textos("SSH_HOSTKEY_CLASICO", d="HostKey", a=", ".join(f"`{r}`" for _, r in clasicas)), "ssh",
              directiva="HostKey")


def _revisar_ssh(lineas: list[str], s: _Salida) -> None:
    kex_pq = _kex_hibrido_en_archivo(lineas)
    _revisar_hostkey(lineas, s, kex_pq)
    for i, linea in enumerate(lineas):
        m = _RE_SSH.match(linea)
        if not m:
            continue
        num, directiva, valor = i + 1, m.group(1), m.group(2).strip().strip("\"'")
        prefijo = valor[0] if valor and valor[0] in "+-^" else ""
        items = [x.strip() for x in valor.lstrip("+-^").split(",") if x.strip()]
        if directiva.lower() == "kexalgorithms":
            if prefijo != "-":
                debiles = [x for x in items if x.lower() in _KEX_DEBIL]
                if debiles:
                    s.add(num, "PQC-IAC-007", "rojo", "Intercambio SSH débil", "DH", "key-agree",
                          _textos("SSH_KEX_DEBIL", a=", ".join(debiles)), "ssh", directiva=directiva,
                          algoritmos=debiles)
            pq = [x for x in items if _KEX_PQ.match(x)]
            if pq and prefijo != "-":
                s.add(num, "PQC-IAC-008", "verde", pq[0], "PQ", "kem",
                      _textos("SSH_KEX_PQ", a=", ".join(pq)), "ssh", directiva=directiva)
            elif not pq and prefijo == "":
                s.add(num, "PQC-IAC-006", _uso.nivel(_uso.SECRETO), "Intercambio SSH sin híbrido", "ECC", "key-agree",
                      _textos("SSH_KEX_SIN_PQ"), "ssh", directiva=directiva)
        else:
            if prefijo == "-":
                continue
            viejas = [x for x in items if _FIRMA_VIEJA.match(x)]
            if directiva.lower() == "hostkeyalgorithms":
                pqf = [x for x in items if _FIRMA_PQ.match(x)]
                if pqf:
                    s.add(num, "PQC-IAC-017", "verde", pqf[0], "PQ", "signature",
                          _textos("SSH_HOSTKEY_PQ", d=directiva, a=", ".join(pqf)), "ssh", directiva=directiva)
                elif prefijo == "" and items and not viejas and kex_pq:
                    s.add(num, "PQC-IAC-018", "amarillo", "Llave de host solo clásica", "ECC", "signature",
                          _textos("SSH_HOSTKEY_CLASICO", d=directiva, a=", ".join(f"`{x}`" for x in items)), "ssh",
                          directiva=directiva, algoritmos=items)
            if viejas:
                dsa = any("dss" in x.lower() for x in viejas)
                s.add(num, "PQC-IAC-009", "rojo", "DSA (ssh-dss)" if dsa else "RSA (ssh-rsa)",
                      "DSA" if dsa else "RSA", "signature",
                      _textos("SSH_FIRMA", d=directiva, a=", ".join(f"`{x}`" for x in viejas)), "ssh",
                      directiva=directiva, algoritmos=viejas)


# --------------------------------------------------------------------------- certificados
def _indent(linea: str) -> int:
    return len(linea) - len(linea.lstrip(" \t-"))


def _revisar_cert_manager(lineas: list[str], s: _Salida, texto: str) -> None:
    if "cert-manager.io" not in texto:
        return
    n = len(lineas)
    for i, linea in enumerate(lineas):
        if not re.match(r"^\s*privateKey\s*:\s*$", linea):
            continue
        base = _indent(linea)
        alg = tam = None
        alg_num = i + 1
        for j in range(i + 1, n):
            l2 = lineas[j]
            if not l2.strip():
                continue
            if _indent(l2) <= base:
                break
            ma = re.match(r"^\s*algorithm\s*:\s*[\"']?(RSA|ECDSA|Ed25519)[\"']?\s*$", l2, re.I)
            if ma:
                alg, alg_num = ma.group(1), j + 1
            mt = re.match(r"^\s*size\s*:\s*[\"']?(\d+)[\"']?\s*$", l2)
            if mt:
                tam = int(mt.group(1))
        if alg is None:
            continue
        _emitir_cert(s, alg_num, "PQC-IAC-010", alg, tam, "cert-manager Certificate", "cert-manager")


def _emitir_cert(s: _Salida, num: int, regla: str, alg: str, tam: Optional[int], d: str, formato: str) -> None:
    a = alg.upper()
    if a == "RSA":
        nombre = f"RSA-{tam}" if tam else "RSA"
        if tam and tam < 2048:
            s.add(num, regla, "rojo", nombre, "RSA", "pke", _textos("CERT_CORTO", d=d, bits=tam), formato,
                  tamano=tam)
            return
        s.add(num, regla, "amarillo", nombre, "RSA", "pke", _textos("CERT_CLASICO", d=d, a=nombre), formato,
              **({"tamano": tam} if tam else {}))
    else:
        nombre = {"ECDSA": "ECDSA", "ED25519": "Ed25519"}.get(a, alg)
        s.add(num, regla, "amarillo", nombre, "ECC", "signature", _textos("CERT_CLASICO", d=d, a=nombre),
              formato)


_RE_ACM = re.compile(r"[\"']?key_?algorithm[\"']?\s*[=:]\s*[\"']?(RSA_\d+|EC_\w+)[\"']?", re.I)
_RE_TLS_KEY_RES = re.compile(r"^\s*resource\s+[\"']tls_private_key[\"']")
_RE_ALG = re.compile(r"^\s*algorithm\s*=\s*[\"'](RSA|ECDSA|ED25519)[\"']", re.I)
_RE_BITS = re.compile(r"^\s*rsa_bits\s*=\s*(\d+)")


def _revisar_certificados_tf(lineas: list[str], s: _Salida) -> None:
    en_bloque = False
    prof = 0
    alg_num = 0
    alg = None
    bits = None
    bits_num = 0
    for i, linea in enumerate(lineas):
        m = _RE_ACM.search(linea)
        if m:
            v = m.group(1).upper()
            if v.startswith("RSA_"):
                _emitir_cert(s, i + 1, "PQC-IAC-011", "RSA", int(v[4:]), "El certificado de ACM", "acm")
            else:
                _emitir_cert(s, i + 1, "PQC-IAC-011", "ECDSA", None, "El certificado de ACM", "acm")
        if _RE_TLS_KEY_RES.match(linea):
            en_bloque, prof, alg, bits, bits_num = True, 0, None, None, 0
        if en_bloque:
            ma = _RE_ALG.match(linea)
            if ma:
                alg, alg_num = ma.group(1), i + 1
            mb = _RE_BITS.match(linea)
            if mb:
                bits = int(mb.group(1))
                bits_num = i + 1
            prof += linea.count("{") - linea.count("}")
            if prof <= 0 and "{" in "".join(lineas[max(0, i - 50):i + 1]) and "}" in linea:
                if alg:
                    # RSA sin rsa_bits usa 2048 por defecto en el proveedor tls.
                    _emitir_cert(s, alg_num, "PQC-IAC-012", alg, bits if alg.upper() == "RSA" else None,
                                 "`tls_private_key`", "terraform")
                    # La regla genérica no repite `algorithm = "RSA"` ni `rsa_bits = 4096` (R34, O-047).
                    s.lineas_cifrado.update({alg_num} | ({bits_num} if bits_num else set()))
                en_bloque = False


# --------------------------------------------------------------------------- Azure / GCP
_RE_MINTLS = re.compile(
    r"[\"']?(min_tls_version|minimum_tls_version|min_protocol_version|minTlsVersion|minimumTlsVersion|"
    r"minimalTlsVersion)[\"']?\s*[=:]\s*[\"']?([A-Za-z_.\d]+)[\"']?", re.I)
_RE_VERSION = re.compile(r"^(?:TLS_?v?|VersionTLS)?_?1[._]?([0-3])$", re.I)
_RE_PERFIL = re.compile(r"^\s*[\"']?profile[\"']?\s*[=:]\s*[\"']?COMPATIBLE[\"']?\s*,?\s*$", re.I)
_RE_PQ_DEFER = re.compile(r"[\"']?post[-_]?quantum[-_]?key[-_]?exchange[\"']?\s*[=:]\s*[\"']?DEFERRED", re.I)


def _revisar_azure_gcp(lineas: list[str], s: _Salida, texto: str) -> None:
    es_gcp_ctx = bool(re.search(r"google_compute_ssl_policy|compute\.googleapis|SslPolicy\b", texto))
    for i, linea in enumerate(lineas):
        num = i + 1
        m = _RE_MINTLS.search(linea)
        if m:
            clave, valor = m.group(1), m.group(2)
            mv = _RE_VERSION.match(valor)
            if mv:
                ver = int(mv.group(1))
                gcp = valor.upper().startswith("TLS_") or (es_gcp_ctx and clave.lower() == "min_tls_version")
                prov = "gcp" if gcp else "azure"
                d = f"`{clave}`"
                if ver in (0, 1):
                    nombre_v = "TLS 1.0" if ver == 0 else "TLS 1.1"
                    s.add(num, "PQC-IAC-013", "rojo", nombre_v, "TLS", "protocol",
                          _textos("TLS_MIN_VIEJO", d=d, v=nombre_v, p=_PISTA_VERIFICAR_ES[prov],
                                  p_en=_PISTA_VERIFICAR_EN[prov]), "gcp" if gcp else "azure",
                          directiva=clave, proveedor=prov)
                elif ver == 2 and not gcp:
                    s.add(num, "PQC-IAC-014", _uso.nivel(_uso.SECRETO), "TLS 1.2", "TLS", "protocol",
                          _textos("AZURE_12", d=d), "azure", directiva=clave, proveedor="azure")
        if es_gcp_ctx and _RE_PERFIL.match(linea):
            s.add(num, "PQC-IAC-015", "amarillo", "Perfil COMPATIBLE (GCP)", "TLS", "protocol",
                  _textos("GCP_PERFIL"), "gcp", proveedor="gcp")
        if _RE_PQ_DEFER.search(linea):
            s.add(num, "PQC-IAC-016", _uso.nivel(_uso.SECRETO), "Intercambio postcuántico diferido (GCP)", "TLS", "protocol",
                  _textos("GCP_DEFERRED"), "gcp", proveedor="gcp")


# --------------------------------------------------------------------------- entrada
NOMBRES_IAC = {"sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "apache2.conf", "haproxy.cfg",
               "ssl.conf", "options-ssl-nginx.conf"}


# Carpetas donde viven archivos de servidor sin extensión (sites-available/default, conf.d/app...).
CARPETAS_SERVIDOR = {"sites-available", "sites-enabled", "conf.d", "conf-available", "conf-enabled", "snippets",
                     "nginx", "apache2", "httpd", "haproxy", "sshd_config.d", "ssh_config.d", "mods-available",
                     "mods-enabled", "vhost.d", "extra"}


def es_config_servidor(rel: str) -> bool:
    """¿Es un archivo de configuración de servidor por su carpeta (aunque no tenga extensión)?"""
    partes = rel.lower().split("/")
    if len(partes) < 2:
        return False
    nombre = partes[-1]
    if "." in nombre and not nombre.endswith(".conf"):
        return False
    return any(p in CARPETAS_SERVIDOR for p in partes[:-1])


def es_plantilla_cloudformation(texto: str) -> bool:
    return "AWSTemplateFormatVersion" in texto or re.search(r"[\"']?Type[\"']?\s*:\s*[\"']?AWS::", texto) is not None


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int], set[int], set[int]]:
    """Aplica las reglas IaC. Devuelve (hallazgos, líneas_solo_comentario).

    Las líneas de solo comentario sirven al motor para no marcar con las reglas
    genéricas lo que está comentado en archivos de configuración.
    """
    nombre = rel.rsplit("/", 1)[-1].lower()
    estilo = "tf" if nombre.endswith((".tf", ".hcl", ".tfvars")) else (
        "json" if nombre.endswith(".json") else "hash")
    crudas = texto.splitlines()
    lineas = crudas if estilo == "json" else limpiar_comentarios(texto, estilo)
    s = _Salida(rel, crudas)
    _revisar_servidor_tls(lineas, s)
    _revisar_ssh(lineas, s)
    if nombre.endswith(".xml"):
        _revisar_tomcat(texto, s)
    _revisar_cert_manager(lineas, s, texto)
    _revisar_certificados_tf(lineas, s)
    _revisar_azure_gcp(lineas, s, texto)
    # Quita lo que la persona marcó como ignorar.
    from .reglas import IGNORAR
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    es_iac = bool(hs) or nombre in NOMBRES_IAC or estilo == "tf"
    solo_comentario: set[int] = set()
    if es_iac and estilo != "json":
        solo_comentario = {i + 1 for i, (c, o) in enumerate(zip(lineas, crudas)) if o.strip() and not c.strip()}
    return hs, solo_comentario, s.lineas_cifrado, s.lineas_protocolo
