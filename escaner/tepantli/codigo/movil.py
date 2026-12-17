"""Reglas de móvil y contenedores (PQC-MOV-*): Android, iOS, Dockerfile, docker-compose y Helm.

Solo lee texto, sin red. No afirma versiones de sistemas ni nombres de imágenes: lo que no
está respaldado en project docs no se escribe aquí (la versión de OpenSSL de una imagen base
NO se adivina; el OpenSSL fijado en un Dockerfile lo cubre PQC-DEP-003).

  Android: `network_security_config.xml` y `AndroidManifest.xml`.
  iOS: `Info.plist` (App Transport Security).
  Contenedores: Dockerfile, docker-compose, `values.yaml` de Helm y `.env`.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re
from typing import Optional

from ..modelo import Hallazgo
from .iac import _revisar_cert_manager, _Salida, limpiar_comentarios

T: dict[str, tuple[str, str, str, str]] = {
    "AND_CLEAR": (
        "La configuración de seguridad de red de Android permite tráfico sin cifrar (`cleartextTrafficPermitted=\"true\"`): "
        "las conexiones a esos dominios viajan sin TLS y cualquiera en la red puede leerlas o cambiarlas.",
        "Quita el atributo o ponlo en `false` y usa HTTPS. Si es solo para pruebas locales, déjalo dentro de `<debug-overrides>`.",
        "The Android network security configuration allows cleartext traffic (`cleartextTrafficPermitted=\"true\"`): "
        "connections to those domains travel without TLS and anyone on the network can read or change them.",
        "Remove the attribute or set it to `false` and use HTTPS. If it is only for local testing, keep it inside `<debug-overrides>`.",
    ),
    "AND_MANIFEST": (
        "`android:usesCleartextTraffic=\"true\"` en el manifiesto deja que la app use HTTP sin cifrar.",
        "Quítalo o ponlo en `false`, y usa HTTPS en todos los servidores.",
        "`android:usesCleartextTraffic=\"true\"` in the manifest lets the app use unencrypted HTTP.",
        "Remove it or set it to `false`, and use HTTPS on every server.",
    ),
    "AND_USER": (
        "La app confía en certificados instalados por el usuario (`<certificates src=\"user\"/>`): quien instale una "
        "autoridad propia en el teléfono puede leer y cambiar el tráfico de la app.",
        "Quita esa línea de `trust-anchors` y deja solo `system`. Para pruebas usa `<debug-overrides>`.",
        "The app trusts user-installed certificates (`<certificates src=\"user\"/>`): anyone who installs their own "
        "authority on the phone can read and change the app's traffic.",
        "Remove that line from `trust-anchors` and keep only `system`. For testing use `<debug-overrides>`.",
    ),
    "AND_PIN": (
        "El `pin-set` usa SHA-1 (`digest=\"SHA-1\"`): SHA-1 ya está roto hoy, y además Android solo acepta SHA-256 en los pines (la configuración falla al cargarse); no hace falta una computadora cuántica.",
        "Cambia la huella de la llave pública a SHA-256 (`digest=\"SHA-256\"`) y genera de nuevo los pines.",
        "The `pin-set` uses SHA-1 (`digest=\"SHA-1\"`): SHA-1 is already broken today, and Android only accepts SHA-256 in pins (the configuration fails to load); no quantum computer needed.",
        "Change the public key fingerprint to SHA-256 (`digest=\"SHA-256\"`) and generate the pins again.",
    ),
    "IOS_ARBITRARIO": (
        "`NSAllowsArbitraryLoads` en verdadero apaga la protección de transporte de iOS (ATS) para toda la app: "
        "permite HTTP sin cifrar y TLS viejo.",
        "Quítalo (o ponlo en `false`) y usa HTTPS. Si un servidor concreto lo necesita, usa una excepción solo para ese dominio.",
        "`NSAllowsArbitraryLoads` set to true turns off iOS transport protection (ATS) for the whole app: it allows "
        "unencrypted HTTP and old TLS.",
        "Remove it (or set it to `false`) and use HTTPS. If one server needs it, use an exception for that domain only.",
    ),
    "IOS_EXCEPCION": (
        "`{k}` en verdadero abre una excepción de ATS: esa parte de la app puede usar conexiones sin la protección normal.",
        "Revisa si la excepción sigue haciendo falta; si el servidor ya usa HTTPS moderno, quítala.",
        "`{k}` set to true opens an ATS exception: that part of the app can use connections without the normal protection.",
        "Check whether the exception is still needed; if the server already uses modern HTTPS, remove it.",
    ),
    "IOS_TLS_MIN": (
        "`NSExceptionMinimumTLSVersion` permite {v}: protocolo viejo con fallas conocidas que no puede usar intercambio postcuántico.",
        "Sube el mínimo a `TLSv1.2` (ideal: `TLSv1.3`) o quita la excepción.",
        "`NSExceptionMinimumTLSVersion` allows {v}: a legacy protocol with known flaws that cannot use post-quantum key exchange.",
        "Raise the minimum to `TLSv1.2` (ideally `TLSv1.3`) or remove the exception.",
    ),
    "IOS_FS": (
        "`NSExceptionRequiresForwardSecrecy` en falso permite cifrados sin secreto perfecto: si algún día se roba la llave "
        "del servidor, se puede leer lo grabado antes.",
        "Quita la excepción o ponla en verdadero.",
        "`NSExceptionRequiresForwardSecrecy` set to false allows ciphers without forward secrecy: if the server key is "
        "ever stolen, previously recorded traffic can be read.",
        "Remove the exception or set it to true.",
    ),
    "OSSL_VIEJO": (
        "El Dockerfile cambia la configuración de OpenSSL para aceptar {v}: protocolo viejo con fallas conocidas.",
        "Quita ese cambio (`MinProtocol`/`SECLEVEL`) y permite solo TLS 1.2 y 1.3. Si un servicio viejo lo exige, aíslalo y planea actualizarlo.",
        "The Dockerfile changes the OpenSSL configuration to accept {v}: a legacy protocol with known flaws.",
        "Remove that change (`MinProtocol`/`SECLEVEL`) and allow only TLS 1.2 and 1.3. If an old service demands it, isolate it and plan to update it.",
    ),
    "NODE_TLS_VIEJO": (
        "La configuración activa {v} en Node (`{k}`): protocolo viejo con fallas conocidas.",
        "Quita la opción o usa `--tls-min-v1.2`.",
        "The configuration enables {v} in Node (`{k}`): a legacy protocol with known flaws.",
        "Remove the option or use `--tls-min-v1.2`.",
    ),
    "SIN_VERIFICAR": (
        "`{k}` apaga la verificación de certificados: cualquiera en la ruta puede hacerse pasar por el servidor.",
        "Quítalo y confía en la autoridad correcta (agrega su certificado al contenedor en vez de apagar la verificación).",
        "`{k}` turns certificate verification off: anyone on the path can impersonate the server.",
        "Remove it and trust the right authority (add its certificate to the container instead of turning verification off).",
    ),
    "HELM_TLS_MIN": (
        "`{k}` permite {v}: protocolo viejo con fallas conocidas que no puede usar intercambio postcuántico.",
        "Sube el mínimo a TLS 1.2 (ideal: 1.3).",
        "`{k}` allows {v}: a legacy protocol with known flaws that cannot use post-quantum key exchange.",
        "Raise the minimum to TLS 1.2 (ideally 1.3).",
    ),
    "TLS_APAGADO": (
        "`{k}` está en falso: el servicio queda sin TLS, así que su tráfico viaja sin cifrar.",
        "Activa TLS (`true`) y configura el certificado, o confirma que el cifrado lo hace otro componente (p. ej. el balanceador).",
        "`{k}` is false: the service has no TLS, so its traffic travels unencrypted.",
        "Turn TLS on (`true`) and configure the certificate, or confirm that another component (e.g. the load balancer) does the encryption.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


def _quitar_xml_comentarios(texto: str) -> str:
    return re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group(0)), texto, flags=re.S)


def _linea(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _add(s: _Salida, num: int, regla: str, nivel: str, alg: str, fam: str, prim: str, textos: dict, formato: str, **ev) -> None:
    s.add(num, regla, nivel, alg, fam, prim, textos, formato, **ev)


# --------------------------------------------------------------------------- Android
def _android(texto: str, s: _Salida) -> None:
    t = _quitar_xml_comentarios(texto)
    debug = [m.span() for m in re.finditer(r"<debug-overrides\b.*?</debug-overrides\s*>", t, flags=re.S)]
    en_debug = lambda p: any(a <= p < b for a, b in debug)  # noqa: E731
    for m in re.finditer(r"cleartextTrafficPermitted\s*=\s*[\"']true[\"']", t):
        if not en_debug(m.start()):
            _add(s, _linea(t, m.start()), "PQC-MOV-001", "rojo", "Tráfico sin cifrar (Android)", "TLS", "protocol",
                 _t("AND_CLEAR"), "android")
    for m in re.finditer(r"android:usesCleartextTraffic\s*=\s*[\"']true[\"']", t):
        _add(s, _linea(t, m.start()), "PQC-MOV-002", "rojo", "Tráfico sin cifrar (Android)", "TLS", "protocol",
             _t("AND_MANIFEST"), "android")
    for m in re.finditer(r"<certificates\b[^>]*\bsrc\s*=\s*[\"']user[\"']", t):
        if not en_debug(m.start()):
            _add(s, _linea(t, m.start()), "PQC-MOV-003", "amarillo", "Confía en certificados de usuario (Android)",
                 "TLS", "protocol", _t("AND_USER"), "android")
    for m in re.finditer(r"<pin\b[^>]*\bdigest\s*=\s*[\"']SHA-?1[\"']", t, flags=re.I):
        _add(s, _linea(t, m.start()), "PQC-MOV-004", "rojo", "SHA-1", "SHA1", "hash", _t("AND_PIN"), "android")


# --------------------------------------------------------------------------- iOS
def _ios(texto: str, s: _Salida) -> None:
    t = _quitar_xml_comentarios(texto)
    for m in re.finditer(r"<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>", t):
        _add(s, _linea(t, m.start()), "PQC-MOV-010", "rojo", "ATS apagado (iOS)", "TLS", "protocol",
             _t("IOS_ARBITRARIO"), "ios")
    for m in re.finditer(r"<key>\s*(NSAllowsArbitraryLoadsInWebContent|NSAllowsArbitraryLoadsForMedia|"
                         r"NSAllowsLocalNetworking|NSExceptionAllowsInsecureHTTPLoads|"
                         r"NSThirdPartyExceptionAllowsInsecureHTTPLoads)\s*</key>\s*<true\s*/>", t):
        _add(s, _linea(t, m.start()), "PQC-MOV-011", "amarillo", "Excepción de ATS (iOS)", "TLS", "protocol",
             _t("IOS_EXCEPCION", k=m.group(1)), "ios", clave=m.group(1))
    for m in re.finditer(r"<key>\s*(?:NSExceptionMinimumTLSVersion|NSThirdPartyExceptionMinimumTLSVersion)\s*</key>"
                         r"\s*<string>\s*(TLSv1\.0|TLSv1\.1)\s*</string>", t):
        v = "TLS 1.0" if m.group(1).endswith("0") else "TLS 1.1"
        _add(s, _linea(t, m.start()), "PQC-MOV-012", "rojo", v, "TLS", "protocol", _t("IOS_TLS_MIN", v=v), "ios")
    for m in re.finditer(r"<key>\s*(?:NSExceptionRequiresForwardSecrecy|NSThirdPartyExceptionRequiresForwardSecrecy)"
                         r"\s*</key>\s*<false\s*/>", t):
        _add(s, _linea(t, m.start()), "PQC-MOV-013", "amarillo", "Sin secreto perfecto (iOS)", "TLS", "protocol",
             _t("IOS_FS"), "ios")


# --------------------------------------------------------------------------- contenedores
_RE_OPENSSL_CONF = re.compile(r"MinProtocol\s*=\s*(SSLv3|TLSv1(?:\.[01])?)(?![\d.])|(SECLEVEL\s*=\s*0)(?!\d)")
_RE_NODE = re.compile(r"(--tls-min-v1\.[01])(?![\d])")
_RE_SIN_VERIFICAR = re.compile(
    r"(NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0[\"']?(?![\d])|GIT_SSL_NO_VERIFY\s*[=:]\s*[\"']?(?:true|1)[\"']?"
    r"(?![\w])|PYTHONHTTPSVERIFY\s*[=:]\s*[\"']?0[\"']?(?![\d])|\binsecureSkipVerify\s*:\s*[\"']?true[\"']?(?![\w]))",
    re.I)
_RE_MIN_VER = re.compile(
    r"^\s*(?:-\s*)?[\"']?(tlsMinVersion|minTlsVersion|minTLSVersion|min_tls_version|tls_min_version|minVersion|"
    r"tlsVersion|sslMinVersion|ssl-min-version)[\"']?\s*:\s*[\"']?(TLSv?1(?:\.|_)?[01]|VersionTLS1[01]|1\.[01]|SSLv3)[\"']?\s*$",
    re.I)
_RE_TLS_FALSO = re.compile(
    r"^\s*[\"']?(tlsEnabled|tls_enabled|sslEnabled|ssl_enabled|enableTLS|enableTls|enableSsl|useTLS|useTls|tls\.enabled)"
    r"[\"']?\s*:\s*[\"']?false[\"']?\s*$", re.I)


def _tls_version(v: str) -> str:
    d = re.sub(r"[^\d]", "", v)
    if v.lower().startswith("ssl"):
        return "SSLv3"
    return "TLS 1.1" if d.endswith("11") or v.endswith("1.1") else "TLS 1.0"


def _contenedores(lineas: list[str], s: _Salida, es_values: bool, texto: str) -> None:
    for i, linea in enumerate(lineas):
        if not linea.strip():
            continue
        num = i + 1
        m = _RE_OPENSSL_CONF.search(linea)
        if m:
            v = "SSLv3" if (m.group(1) or "").startswith("SSL") else ("TLS 1.0/1.1" if m.group(1) else "SECLEVEL=0")
            if m.group(1) == "TLSv1.0" or m.group(1) == "TLSv1":
                v = "TLS 1.0"
            elif m.group(1) == "TLSv1.1":
                v = "TLS 1.1"
            _add(s, num, "PQC-MOV-020", "rojo", v if m.group(1) else "Seguridad de OpenSSL en nivel 0", "TLS", "protocol",
                 _t("OSSL_VIEJO", v=v if m.group(1) else "cifrados y firmas sin ninguna restricción (`SECLEVEL=0`)"),
                 "contenedor")
        m = _RE_NODE.search(linea)
        if m:
            v = "TLS 1.0" if m.group(1).endswith("0") else "TLS 1.1"
            _add(s, num, "PQC-MOV-021", "rojo", v, "TLS", "protocol", _t("NODE_TLS_VIEJO", v=v, k=m.group(1)), "contenedor")
        m = _RE_SIN_VERIFICAR.search(linea)
        if m:
            k = re.split(r"\s*[=:]", m.group(1))[0]
            _add(s, num, "PQC-MOV-022", "rojo", "Verificación de certificados apagada", "TLS", "protocol",
                 _t("SIN_VERIFICAR", k=k), "contenedor", clave=k)
        if es_values:
            m = _RE_MIN_VER.match(linea)
            if m:
                v = _tls_version(m.group(2))
                _add(s, num, "PQC-MOV-030", "rojo", v, "TLS", "protocol", _t("HELM_TLS_MIN", k=m.group(1), v=v), "helm")
            m = _RE_TLS_FALSO.match(linea)
            if m:
                _add(s, num, "PQC-MOV-031", "amarillo", "TLS desactivado", "TLS", "protocol", _t("TLS_APAGADO", k=m.group(1)), "helm")
    if es_values:
        # bloque `tls:` con `enabled: false` debajo
        for i, linea in enumerate(lineas):
            if re.match(r"^\s*(tls|ssl)\s*:\s*$", linea, re.I):
                base = len(linea) - len(linea.lstrip())
                for j in range(i + 1, min(i + 12, len(lineas))):
                    l2 = lineas[j]
                    if l2.strip() and (len(l2) - len(l2.lstrip())) <= base:
                        break
                    if re.match(r"^\s*enabled\s*:\s*[\"']?false[\"']?\s*$", l2, re.I):
                        _add(s, j + 1, "PQC-MOV-031", "amarillo", "TLS desactivado", "TLS", "protocol",
                             _t("TLS_APAGADO", k=linea.strip().rstrip(":") + ".enabled"), "helm")
                        break
        # certificados RSA/ECDSA en `privateKey:` de plantillas de cert-manager copiadas a values.yaml
        _revisar_cert_manager(lineas, s, "cert-manager.io")


# --------------------------------------------------------------------------- entrada
def _es_contenedor(nombre: str) -> tuple[bool, bool]:
    """(es de contenedor, es values.yaml de Helm)."""
    n = nombre.lower()
    if n == "dockerfile" or n.startswith("dockerfile.") or n.endswith(".dockerfile") or n == "containerfile":
        return True, False
    if re.match(r"^(docker-)?compose[\w.\-]*\.ya?ml$", n):
        return True, False
    if re.match(r"^values[\w.\-]*\.ya?ml$", n):
        return True, True
    if n == ".env" or n.endswith(".env"):
        return True, False
    return False, False


def revisar(texto: str, rel: str) -> list[Hallazgo]:
    """Hallazgos PQC-MOV-* de un archivo (lista vacía si no es de móvil ni de contenedores)."""
    nombre = rel.rsplit("/", 1)[-1]
    n = nombre.lower()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    if n == "androidmanifest.xml" or (n.endswith(".xml") and "<network-security-config" in texto):
        _android(texto, s)
    elif n.endswith(".plist") or (n.endswith(".xml") and "NSAppTransportSecurity" in texto):
        _ios(texto, s)
    else:
        cont, values = _es_contenedor(nombre)
        if cont:
            _contenedores(limpiar_comentarios(texto, "hash"), s, values, texto)
    from .reglas import IGNORAR
    return [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
