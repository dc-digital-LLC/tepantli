"""Reglas de configuración de servicios (PQC-SVC-*): correo, bases de datos, Redis y Java.

Solo lee texto, sin red. Archivos que revisa (por nombre): Postfix `main.cf`/`master.cf`, Dovecot
(`dovecot.conf` y `conf.d/NN-*.conf`), `postgresql.conf`, `my.cnf`/`mysqld.cnf`/`mariadb.cnf`,
`redis.conf` y `java.security`; `jdk.tls.namedGroups` se busca en cualquier archivo de texto.

Los nombres de opciones se confirmaron en R14.3 con documentación y repos oficiales (project docs, entrada R14.3;
POR-CONFIRMAR §16). `jdk.tls.namedGroups` es propiedad de sistema (no de java.security); MariaDB no tiene
`require_secure_transport`; Postfix 3.10+ acepta KEMs en `tls_eecdh_auto_curves`; PostgreSQL `ssl_groups` y Redis
`tls-groups` (versión que los introdujo: por confirmar).

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import re
from typing import Optional

from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import _HIBRIDO_RE, IGNORAR

T: dict[str, tuple[str, str, str, str]] = {
    "SIN_TLS": (
        "{d} está en `{v}`: este servicio no cifra sus conexiones, así que lo que viaja por la red se puede leer o cambiar.",
        "Activa TLS (certificado y llave del servidor) y exige cifrado. Si solo escucha en la misma máquina, confirma que no sale a la red.",
        "{d} is `{v}`: this service does not encrypt its connections, so what travels over the network can be read or changed.",
        "Turn TLS on (server certificate and key) and require encryption. If it only listens on the same machine, confirm it is not exposed to the network.",
    ),
    "TLS_OPORTUNISTA": (
        "{d} está en `{v}`: el cifrado es oportunista, solo si la otra parte lo pide; un atacante en la ruta puede forzar conexiones sin cifrar.",
        "Para conexiones que tú controlas (clientes, tus propios servidores) exige cifrado (`encrypt` o `verify`). Para correo de internet abierto, `may` es lo habitual.",
        "{d} is `{v}`: encryption is opportunistic, only if the other side asks for it; an attacker on the path can force unencrypted connections.",
        "For connections you control (clients, your own servers) require encryption (`encrypt` or `verify`). For open internet mail, `may` is the usual choice.",
    ),
    "PROTO_VIEJO": (
        "{d} permite {v}: protocolo viejo con fallas conocidas que además no puede usar intercambio postcuántico.",
        "Permite solo TLS 1.2 y 1.3 (ideal: solo 1.3) en esa opción.",
        "{d} allows {v}: a legacy protocol with known flaws that also cannot use post-quantum key exchange.",
        "Allow only TLS 1.2 and 1.3 (ideally 1.3 only) in that option.",
    ),
    "PROTO_NO_QUITA": (
        "{d} solo excluye SSL, pero no quita TLS 1.0 ni 1.1: según la versión del programa pueden seguir permitidos.",
        "Excluye también TLS 1.0 y 1.1 (o fija un mínimo de TLS 1.2). Verifica el valor por defecto de tu versión en su documentación.",
        "{d} only excludes SSL, but does not remove TLS 1.0 or 1.1: depending on the program version they may still be allowed.",
        "Exclude TLS 1.0 and 1.1 too (or set a TLS 1.2 minimum). Check the default value for your version in its documentation.",
    ),
    "GRUPOS_SIN_PQ": (
        "{d} fija las curvas de TLS sin el híbrido X25519MLKEM768: el tráfico grabado hoy podría descifrarse después con una computadora cuántica.",
        "Agrega un grupo híbrido con ML-KEM al inicio de la lista y deja el respaldo clásico para clientes viejos (requiere una biblioteca TLS que lo soporte).",
        "{d} sets the TLS curves without the X25519MLKEM768 hybrid: traffic recorded today could be decrypted later by a quantum computer.",
        "Put a hybrid ML-KEM group first in the list and keep the classical fallback for old clients (needs a TLS library that supports it).",
    ),
    "GRUPO_PQ": (
        "{d} incluye un grupo híbrido con ML-KEM. Bien hecho.",
        "Nada que cambiar. Mantén el respaldo clásico mientras lo necesiten los clientes viejos.",
        "{d} includes a hybrid ML-KEM group. Well done.",
        "Nothing to change. Keep the classical fallback while legacy clients need it.",
    ),
    "SIN_VERIFICAR_TLS": (
        "{d} está en `{v}`: el servidor acepta conexiones sin cifrar aunque tenga TLS configurado.",
        "Pon el valor que obligue a usar conexiones seguras y prueba tus clientes antes de aplicarlo.",
        "{d} is `{v}`: the server accepts unencrypted connections even if TLS is configured.",
        "Set the value that forces secure connections and test your clients before applying it.",
    ),
    "REDIS_SIN_TLS": (
        "Redis escucha en el puerto normal (`port {v}`) y no se ve `tls-port`: sus conexiones viajan sin cifrar.",
        "Configura `tls-port` con certificado y llave y pon `port 0` para apagar el puerto sin cifrar, o confirma que solo escucha en la misma máquina (`bind 127.0.0.1`).",
        "Redis listens on the normal port (`port {v}`) and no `tls-port` is visible: its connections travel unencrypted.",
        "Set `tls-port` with a certificate and key and use `port 0` to turn off the unencrypted port, or confirm it only listens on the same machine (`bind 127.0.0.1`).",
    ),
    "GRUPOS_SIN_PQ_POSTFIX": (
        "{d} fija las curvas de TLS sin el híbrido X25519MLKEM768: el tráfico grabado hoy podría descifrarse después con una computadora cuántica.",
        "Con Postfix 3.10 o más nuevo compilado con OpenSSL 3.0+, los nombres de esa lista pueden ser KEMs (p. ej. `X25519MLKEM768`); deja `x25519` y `prime256v1` en la lista como respaldo. Si tu Postfix es más viejo, actualiza antes.",
        "{d} sets the TLS curves without the X25519MLKEM768 hybrid: traffic recorded today could be decrypted later by a quantum computer.",
        "With Postfix 3.10 or newer built with OpenSSL 3.0+, the names in that list can be KEMs (e.g. `X25519MLKEM768`); keep `x25519` and `prime256v1` in the list as fallback. If your Postfix is older, upgrade first.",
    ),
    "GRUPO_PQ_POSTFIX": (
        "{d} incluye un grupo híbrido con ML-KEM. Bien hecho (Postfix 3.10 o más nuevo con OpenSSL 3.0+ acepta KEMs en esa lista).",
        "Nada que cambiar. Confirma que tu Postfix es 3.10 o más nuevo y que su OpenSSL conoce el grupo; Postfix salta en silencio los nombres que no conoce.",
        "{d} includes a hybrid ML-KEM group. Well done (Postfix 3.10 or newer with OpenSSL 3.0+ accepts KEMs in that list).",
        "Nothing to change. Confirm your Postfix is 3.10 or newer and its OpenSSL knows the group; Postfix silently skips names it does not know.",
    ),
    "GRUPOS_SIN_PQ_PG": (
        "{d} fija el grupo de intercambio de TLS sin el híbrido X25519MLKEM768 (el valor por defecto de PostgreSQL es `X25519:prime256v1`): el tráfico grabado hoy podría descifrarse después con una computadora cuántica.",
        "Pon el híbrido primero y deja el respaldo clásico, separados por dos puntos: `X25519MLKEM768:X25519:prime256v1`. Requiere OpenSSL 3.5+ y una versión de PostgreSQL que tenga `ssl_groups` (desde qué versión: por confirmar).",
        "{d} sets the TLS key-exchange group without the X25519MLKEM768 hybrid (PostgreSQL's default is `X25519:prime256v1`): traffic recorded today could be decrypted later by a quantum computer.",
        "Put the hybrid first and keep the classical fallback, separated by colons: `X25519MLKEM768:X25519:prime256v1`. Needs OpenSSL 3.5+ and a PostgreSQL version that has `ssl_groups` (since which version: to be confirmed).",
    ),
    "GRUPOS_SIN_PQ_REDIS": (
        "{d} fija los grupos de TLS sin el híbrido X25519MLKEM768: el tráfico grabado hoy podría descifrarse después con una computadora cuántica.",
        "Agrega el híbrido primero y deja el respaldo clásico (la sintaxis es la de `SSL_CTX_set1_groups_list`, por ejemplo `X25519MLKEM768:X25519:prime256v1`). Requiere OpenSSL 3.5+ y una versión de Redis que tenga `tls-groups` (desde cuál: por confirmar).",
        "{d} sets the TLS groups without the X25519MLKEM768 hybrid: traffic recorded today could be decrypted later by a quantum computer.",
        "Put the hybrid first and keep the classical fallback (syntax of `SSL_CTX_set1_groups_list`, e.g. `X25519MLKEM768:X25519:prime256v1`). Needs OpenSSL 3.5+ and a Redis version that has `tls-groups` (since which: to be confirmed).",
    ),
    "MARIADB_SIN_RST": (
        "{d} no existe en MariaDB (solo en MySQL): MariaDB ignora o rechaza esa opción, así que NO obliga a usar TLS aunque parezca que sí.",
        "En MariaDB exige TLS por usuario (`REQUIRE SSL` en `CREATE USER`/`ALTER USER`) y fija `tls_version`; `require_secure_transport` solo aplica a MySQL.",
        "{d} does not exist in MariaDB (MySQL only): MariaDB ignores or rejects it, so it does NOT force TLS even if it looks like it does.",
        "In MariaDB require TLS per user (`REQUIRE SSL` in `CREATE USER`/`ALTER USER`) and set `tls_version`; `require_secure_transport` applies to MySQL only.",
    ),
    "JAVA_GRUPOS_SECURITY": (
        "`jdk.tls.namedGroups` está en un archivo `java.security`, pero es una propiedad de SISTEMA de Java, no una propiedad de seguridad: ahí no tiene efecto y los grupos de TLS siguen siendo los de fábrica.",
        "Pásala como propiedad de sistema (`-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1` en `JAVA_OPTS`/la línea de arranque). X25519MLKEM768 en JSSE existe desde JDK 27.",
        "`jdk.tls.namedGroups` is in a `java.security` file, but it is a Java SYSTEM property, not a security property: there it has no effect and the TLS groups stay at the defaults.",
        "Pass it as a system property (`-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1` in `JAVA_OPTS`/the start command). X25519MLKEM768 in JSSE exists since JDK 27.",
    ),
    "JAVA_PROTO": (
        "`jdk.tls.disabledAlgorithms` no deshabilita {v}: la máquina virtual de Java aún puede negociar protocolos viejos con fallas conocidas.",
        "Agrega {v} a la lista (junto con `SSLv3`, `RC4`, `DES`, `3DES_EDE_CBC`...) y prueba tus clientes y servidores.",
        "`jdk.tls.disabledAlgorithms` does not disable {v}: the Java virtual machine can still negotiate legacy protocols with known flaws.",
        "Add {v} to the list (together with `SSLv3`, `RC4`, `DES`, `3DES_EDE_CBC`...) and test your clients and servers.",
    ),
    "JAVA_SHA1": (
        "`jdk.tls.disabledAlgorithms` no menciona SHA-1: las firmas SHA-1 siguen aceptándose en TLS; SHA-1 ya está roto hoy.",
        "Agrega una entrada de SHA-1 (p. ej. `SHA1 usage SignedJAR & denyAfter ...` o `SHA1 jdkCA & usage TLSServer`) según la documentación de tu versión de Java.",
        "`jdk.tls.disabledAlgorithms` does not mention SHA-1: SHA-1 signatures are still accepted in TLS; SHA-1 is already broken today.",
        "Add a SHA-1 entry (e.g. `SHA1 usage SignedJAR & denyAfter ...` or `SHA1 jdkCA & usage TLSServer`) following the documentation of your Java version.",
    ),
    "JAVA_RSA": (
        "`jdk.tls.disabledAlgorithms` acepta llaves RSA de {v}: llave corta, débil hoy y rota por una computadora cuántica.",
        "Pon `RSA keySize < 2048` en la lista y planea pasar a ML-KEM/ML-DSA cuando tu Java lo ofrezca.",
        "`jdk.tls.disabledAlgorithms` accepts RSA keys of {v}: a short key, weak today and broken by a quantum computer.",
        "Set `RSA keySize < 2048` in the list and plan the move to ML-KEM/ML-DSA when your Java offers it.",
    ),
    "JAVA_RSA_SIN": (
        "`jdk.tls.disabledAlgorithms` no limita el tamaño de las llaves RSA: se aceptan llaves cortas, débiles hoy y rotas por una computadora cuántica.",
        "Agrega `RSA keySize < 2048` a la lista y planea pasar a ML-KEM/ML-DSA cuando tu Java lo ofrezca.",
        "`jdk.tls.disabledAlgorithms` does not limit RSA key sizes: short keys are accepted, weak today and broken by a quantum computer.",
        "Add `RSA keySize < 2048` to the list and plan the move to ML-KEM/ML-DSA when your Java offers it.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- utilidades
def _logicas(lineas: list[str], modo: str) -> list[tuple[int, str, list[int]]]:
    """Une líneas de continuación: `postfix` (empiezan con espacio) o `java` (terminan en `\\`).
    Devuelve (línea_inicial, texto, líneas_que_ocupa)."""
    salida: list[tuple[int, str, list[int]]] = []
    i, n = 0, len(lineas)
    while i < n:
        l = lineas[i]
        if not l.strip():
            i += 1
            continue
        num, partes, ocupa = i + 1, [l.rstrip()], [i + 1]
        if modo == "java":
            while partes[-1].endswith("\\") and i + 1 < n:
                partes[-1] = partes[-1][:-1]
                i += 1
                partes.append(lineas[i].strip())
                ocupa.append(i + 1)
        else:
            while i + 1 < n and lineas[i + 1][:1] in (" ", "\t") and lineas[i + 1].strip():
                i += 1
                partes.append(lineas[i].strip())
                ocupa.append(i + 1)
        salida.append((num, " ".join(p.strip() for p in partes), ocupa))
        i += 1
    return salida


def _limpiar(texto: str) -> list[str]:
    """Quita comentarios `#` y las líneas que empiezan con `;`."""
    return [("" if l.lstrip().startswith(";") else c) for c, l in zip(limpiar_comentarios(texto, "hash"), texto.splitlines())]


_VIEJOS = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLS 1.0", "tlsv1.0": "TLS 1.0", "tlsv1.1": "TLS 1.1",
           "tls1": "TLS 1.0", "tls1.0": "TLS 1.0", "tls1.1": "TLS 1.1", "tlsv1_0": "TLS 1.0", "tlsv1_1": "TLS 1.1"}


def _viejos(tokens: list[str]) -> list[str]:
    vistos: list[str] = []
    for t in tokens:
        n = _VIEJOS.get(t.strip().strip("'\"").lower())
        if n and n not in vistos:
            vistos.append(n)
    return vistos


def _lista(valor: str) -> list[str]:
    return [x for x in re.split(r"[\s,:;]+", valor.strip().strip("'\"")) if x]


# --------------------------------------------------------------------------- Postfix
_POSTFIX = re.compile(r"^\s*(?:-o\s+)?([a-z_]+)\s*=\s*(.*?)\s*$", re.I)
_P_NIVEL = {"smtpd_tls_security_level", "smtp_tls_security_level", "lmtp_tls_security_level"}
_P_PROTO = {"smtpd_tls_protocols", "smtpd_tls_mandatory_protocols", "smtp_tls_protocols",
            "smtp_tls_mandatory_protocols", "lmtp_tls_protocols", "lmtp_tls_mandatory_protocols"}


def _postfix(lineas: list[str], s: _Salida, cubiertas: set[int], master: bool = False) -> None:
    logicas = ([(i + 1, l.strip(), [i + 1]) for i, l in enumerate(lineas) if l.strip()] if master
               else _logicas(lineas, "postfix"))
    for num, texto, ocupa in logicas:
        if not _POSTFIX.match(texto):
            m = re.search(r"-o\s+([a-z_]+)\s*=\s*(\S.*?)\s*$", texto, re.I)
            if not m:
                continue
            clave, valor = m.group(1).lower(), m.group(2)
        else:
            m = _POSTFIX.match(texto)
            clave, valor = m.group(1).lower(), m.group(2)
        d = f"`{clave}`"
        if clave in _P_NIVEL:
            v = valor.strip().lower()
            if v == "none":
                _s(s, num, "PQC-SVC-001", "rojo", "Sin TLS (Postfix)", "TLS", _t("SIN_TLS", d=d, v="none"), "postfix", clave, ocupa, cubiertas)
            elif v == "may":
                _s(s, num, "PQC-SVC-002", "amarillo", "TLS oportunista (Postfix)", "TLS",
                   _t("TLS_OPORTUNISTA", d=d, v="may"), "postfix", clave, ocupa, cubiertas)
        elif clave in _P_PROTO:
            toks = _lista(valor)
            incluidos = [t for t in toks if not t.startswith("!")]
            viejos = _viejos([t.lstrip(">=") for t in incluidos])
            if viejos:
                _s(s, num, "PQC-SVC-003", "rojo", viejos[0], "TLS", _t("PROTO_VIEJO", d=d, v=", ".join(viejos)),
                   "postfix", clave, ocupa, cubiertas)
            else:
                excl = {t[1:].lower() for t in toks if t.startswith("!")}
                if toks and not any(t.startswith(">=") for t in toks) and "tlsv1" not in excl and "tlsv1.1" not in excl \
                        and excl & {"sslv2", "sslv3"} and not incluidos:
                    _s(s, num, "PQC-SVC-004", "amarillo", "TLS 1.0/1.1 sin excluir", "TLS",
                       _t("PROTO_NO_QUITA", d=d), "postfix", clave, ocupa, cubiertas)
        elif clave in ("tls_eecdh_auto_curves", "tls_eecdh_strong_curve", "tls_eecdh_ultra_curve"):
            if _HIBRIDO_RE.search(valor):
                _s(s, num, "PQC-SVC-006", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ_POSTFIX", d=d), "postfix", clave, ocupa, cubiertas)
            else:
                _s(s, num, "PQC-SVC-005", _uso.nivel(_uso.SECRETO), "Curvas sin híbrido (Postfix)", "TLS",
                   _t("GRUPOS_SIN_PQ_POSTFIX", d=d), "postfix", clave, ocupa, cubiertas)


def _s(s: _Salida, num: int, regla: str, nivel: str, alg: str, fam: str, textos: dict, formato: str,
       clave: str, ocupa: list[int], cubiertas: set[int]) -> None:
    prim = "kem" if fam == "PQ" else "protocol"
    s.add(num, regla, nivel, alg, fam, prim, textos, formato, directiva=clave)
    cubiertas.update(ocupa)


# --------------------------------------------------------------------------- Dovecot
def _dovecot(lineas: list[str], s: _Salida, cubiertas: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = re.match(r"^\s*(ssl|ssl_min_protocol)\s*=\s*(\S+)\s*$", l, re.I)
        if not m:
            continue
        clave, v = m.group(1).lower(), m.group(2).strip("'\"")
        d = f"`{clave}`"
        if clave == "ssl" and v.lower() in ("no", "false", "0"):
            _s(s, i + 1, "PQC-SVC-010", "rojo", "Sin TLS (Dovecot)", "TLS", _t("SIN_TLS", d=d, v="no"), "dovecot", clave, [i + 1], cubiertas)
        elif clave == "ssl_min_protocol":
            viejos = _viejos([v])
            if viejos:
                _s(s, i + 1, "PQC-SVC-011", "rojo", viejos[0], "TLS", _t("PROTO_VIEJO", d=d, v=viejos[0]), "dovecot", clave, [i + 1], cubiertas)


# --------------------------------------------------------------------------- PostgreSQL
def _postgres(lineas: list[str], s: _Salida, cubiertas: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = re.match(r"^\s*(ssl|ssl_min_protocol_version|ssl_groups)\s*(?:=\s*|\s+)(\S+)", l, re.I)
        if not m:
            continue
        clave, v = m.group(1).lower(), m.group(2).strip("'\"")
        d = f"`{clave}`"
        if clave == "ssl" and v.lower() in ("off", "false", "no", "0"):
            _s(s, i + 1, "PQC-SVC-020", "rojo", "Sin TLS (PostgreSQL)", "TLS", _t("SIN_TLS", d=d, v="off"), "postgresql", clave, [i + 1], cubiertas)
        elif clave == "ssl_groups":
            if _HIBRIDO_RE.search(v):
                _s(s, i + 1, "PQC-SVC-023", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d=d), "postgresql", clave, [i + 1], cubiertas)
            else:
                _s(s, i + 1, "PQC-SVC-022", _uso.nivel(_uso.SECRETO), "Grupos de PostgreSQL sin híbrido", "TLS", _t("GRUPOS_SIN_PQ_PG", d=d),
                   "postgresql", clave, [i + 1], cubiertas)
        elif clave == "ssl_min_protocol_version":
            viejos = _viejos([v])
            if viejos:
                _s(s, i + 1, "PQC-SVC-021", "rojo", viejos[0], "TLS", _t("PROTO_VIEJO", d=d, v=viejos[0]), "postgresql", clave, [i + 1], cubiertas)


# --------------------------------------------------------------------------- MySQL / MariaDB
def _mysql(lineas: list[str], s: _Salida, cubiertas: set[int], mariadb: bool = False) -> None:
    for i, l in enumerate(lineas):
        m = re.match(r"^\s*(tls[_-]version|require[_-]secure[_-]transport)\s*=\s*(.*?)\s*$", l, re.I)
        if not m:
            continue
        clave, v = m.group(1).lower().replace("-", "_"), m.group(2).strip("'\"")
        d = f"`{clave}`"
        if clave == "tls_version":
            viejos = _viejos(_lista(v))
            if viejos:
                _s(s, i + 1, "PQC-SVC-030", "rojo", viejos[0], "TLS", _t("PROTO_VIEJO", d=d, v=", ".join(viejos)),
                   "mysql", clave, [i + 1], cubiertas)
        elif mariadb:
            _s(s, i + 1, "PQC-SVC-032", "amarillo", "require_secure_transport en MariaDB (no existe)", "TLS",
               _t("MARIADB_SIN_RST", d=d), "mysql", clave, [i + 1], cubiertas)
        elif v.lower() in ("off", "0", "false"):
            _s(s, i + 1, "PQC-SVC-031", "amarillo", "Acepta conexiones sin TLS (MySQL)", "TLS",
               _t("SIN_VERIFICAR_TLS", d=d, v="OFF"), "mysql", clave, [i + 1], cubiertas)


# --------------------------------------------------------------------------- Redis
def _redis(lineas: list[str], s: _Salida, cubiertas: set[int]) -> None:
    port: Optional[tuple[int, str]] = None
    hay_tls_port = False
    binds: list[str] = []
    for i, l in enumerate(lineas):
        m = re.match(r"^\s*(port|tls-port|bind|tls-protocols|tls-groups)\s+(.*?)\s*$", l, re.I)
        if not m:
            continue
        clave, v = m.group(1).lower(), m.group(2)
        if clave == "port":
            port = (i + 1, v.strip())
        elif clave == "tls-port" and v.strip() not in ("0", ""):
            hay_tls_port = True
        elif clave == "bind":
            binds += v.split()
        elif clave == "tls-groups":
            g = v.strip("'\"")
            if _HIBRIDO_RE.search(g):
                _s(s, i + 1, "PQC-SVC-043", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d="`tls-groups`"), "redis", clave, [i + 1], cubiertas)
            else:
                _s(s, i + 1, "PQC-SVC-042", _uso.nivel(_uso.SECRETO), "Grupos de Redis sin híbrido", "TLS", _t("GRUPOS_SIN_PQ_REDIS", d="`tls-groups`"),
                   "redis", clave, [i + 1], cubiertas)
        elif clave == "tls-protocols":
            viejos = _viejos(_lista(v))
            if viejos:
                _s(s, i + 1, "PQC-SVC-041", "rojo", viejos[0], "TLS", _t("PROTO_VIEJO", d="`tls-protocols`", v=", ".join(viejos)),
                   "redis", clave, [i + 1], cubiertas)
    if port and port[1] != "0" and not hay_tls_port:
        solo_local = bool(binds) and all(b.lstrip("-") in ("127.0.0.1", "::1", "localhost") for b in binds)
        if not solo_local:
            _s(s, port[0], "PQC-SVC-040", "amarillo", "Redis sin TLS", "TLS", _t("REDIS_SIN_TLS", v=port[1]),
               "redis", "port", [port[0]], cubiertas)


# --------------------------------------------------------------------------- Java
def _java_security(lineas: list[str], s: _Salida, cubiertas: set[int]) -> None:
    # R17.6: SHA-1 y el tamaño de RSA también pueden estar en `jdk.certpath.disabledAlgorithms` (ahí los pone `arreglar java`)
    certpath: list[str] = []
    for _n, texto, _o in _logicas(lineas, "java"):
        mc = re.match(r"^\s*jdk\.certpath\.disabledAlgorithms\s*[=:]\s*(.*)$", texto)
        if mc:
            certpath = [e.strip() for e in mc.group(1).split(",") if e.strip()]
    for num, texto, ocupa in _logicas(lineas, "java"):
        m = re.match(r"^\s*jdk\.tls\.disabledAlgorithms\s*[=:]\s*(.*)$", texto)
        if not m:
            continue
        cubiertas.update(ocupa)
        entradas = [e.strip() for e in m.group(1).split(",") if e.strip()]
        entradas_tls = entradas
        entradas = entradas + [e for e in certpath if not e.lower().startswith("sha1 usage signedjar")]
        nombres = {e.lower() for e in entradas}
        faltan = [n for n, k in (("TLSv1", "tlsv1"), ("TLSv1.1", "tlsv1.1")) if k not in {e.lower() for e in entradas_tls}]
        if faltan:
            _s(s, num, "PQC-SVC-050", "rojo", " y ".join(faltan) + " sin deshabilitar", "TLS",
               _t("JAVA_PROTO", v=" y ".join(f"`{f}`" for f in faltan)), "java", "jdk.tls.disabledAlgorithms", ocupa, cubiertas)
        if not any(e.lower().startswith("sha1") for e in entradas):
            _s(s, num, "PQC-SVC-051", "amarillo", "SHA-1 sin deshabilitar", "SHA1",
               _t("JAVA_SHA1"), "java", "jdk.tls.disabledAlgorithms", ocupa, cubiertas)
        tam = [int(x) for e in entradas for x in re.findall(r"RSA\s+keySize\s*<\s*(\d+)", e, re.I)]
        if not tam:
            _s(s, num, "PQC-SVC-052", "amarillo", "RSA sin límite de tamaño", "RSA", _t("JAVA_RSA_SIN"),
               "java", "jdk.tls.disabledAlgorithms", ocupa, cubiertas)
        elif min(tam) < 2048:
            _s(s, num, "PQC-SVC-052", "rojo" if min(tam) < 1024 else "amarillo", f"RSA < {min(tam)} bits", "RSA",
               _t("JAVA_RSA", v=f"{min(tam)} bits"), "java", "jdk.tls.disabledAlgorithms", ocupa, cubiertas)


def _java_grupos(lineas: list[str], s: _Salida, cubiertas: set[int], en_security: bool = False) -> None:
    for i, l in enumerate(lineas):
        m = re.search(r"jdk\.tls\.namedGroups\s*[=:]\s*[\"']?([^\"'\n]*)", l)
        if not m:
            continue
        d = "`jdk.tls.namedGroups`"
        if en_security and not re.search(r"-D\s*jdk\.tls\.namedGroups", l):
            _s(s, i + 1, "PQC-SVC-062", "amarillo", "jdk.tls.namedGroups en java.security (sin efecto)", "TLS",
               _t("JAVA_GRUPOS_SECURITY"), "java", "jdk.tls.namedGroups", [i + 1], cubiertas)
        elif _HIBRIDO_RE.search(m.group(1)):
            _s(s, i + 1, "PQC-SVC-061", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d=d), "java", "jdk.tls.namedGroups", [i + 1], cubiertas)
        else:
            _s(s, i + 1, "PQC-SVC-060", _uso.nivel(_uso.SECRETO), "Grupos de Java sin híbrido", "TLS", _t("GRUPOS_SIN_PQ", d=d),
               "java", "jdk.tls.namedGroups", [i + 1], cubiertas)


# --------------------------------------------------------------------------- entrada
def tipo_servicio(rel: str) -> Optional[str]:
    """Qué formato de servicio es el archivo según su nombre, o None."""
    partes = rel.lower().split("/")
    n = partes[-1]
    ruta = "/".join(partes)
    if n in ("main.cf", "master.cf"):
        return "postfix"
    if n == "dovecot.conf" or n.startswith("dovecot-") or ("dovecot" in partes[:-1] and n.endswith((".conf", ".ext"))) \
            or (len(partes) > 1 and partes[-2] == "conf.d" and re.match(r"^\d\d-[\w\-]+\.conf(\.ext)?$", n)
                and "nginx" not in ruta and "apache" not in ruta):
        return "dovecot"
    if n in ("postgresql.conf", "postgresql.auto.conf"):
        return "postgresql"
    if n in ("my.cnf", "mysqld.cnf", "mariadb.cnf", "my.ini") or (n.endswith(".cnf") and any(
            p in ("mysql", "mariadb", "my.cnf.d") or p.startswith("mysql") or p.startswith("mariadb") for p in partes[:-1])):
        return "mysql"
    if n in ("redis.conf", "sentinel.conf") or (n.startswith("redis") and n.endswith(".conf")):
        return "redis"
    if n == "java.security":
        return "java.security"
    return None


def _es_mariadb(rel: str, texto: str) -> bool:
    """MariaDB por nombre de archivo/carpeta o por una sección `[mariadb...]` (los `[mysqld]` solos se tratan como MySQL)."""
    r = rel.lower()
    return "mariadb" in r or re.search(r"^\s*\[mariadb[\w\-]*\]", texto, re.I | re.M) is not None


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-SVC-*, líneas que cubren las reglas: el motor no les aplica las genéricas)."""
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cubiertas: set[int] = set()
    tipo = tipo_servicio(rel)
    lineas = _limpiar(texto) if (tipo or "jdk.tls.namedGroups" in texto) else []
    if tipo == "postfix":
        _postfix(lineas, s, cubiertas, master=rel.lower().endswith("master.cf"))
    elif tipo == "dovecot":
        _dovecot(lineas, s, cubiertas)
    elif tipo == "postgresql":
        _postgres(lineas, s, cubiertas)
    elif tipo == "mysql":
        _mysql(lineas, s, cubiertas, mariadb=_es_mariadb(rel, texto))
    elif tipo == "redis":
        _redis(lineas, s, cubiertas)
    elif tipo == "java.security":
        _java_security(lineas, s, cubiertas)
    if lineas and "jdk.tls.namedGroups" in texto:
        _java_grupos(lineas, s, cubiertas, en_security=(tipo == "java.security"))
    if tipo:  # líneas solo de comentario: el motor no les aplica las reglas genéricas
        cubiertas |= {i + 1 for i, (c, o) in enumerate(zip(lineas, crudas)) if o.strip() and not c.strip()}
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cubiertas
