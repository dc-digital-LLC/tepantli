"""Almacenes de llaves y certificados guardados en disco (sin red).

Detecta y revisa: PKCS#12 (.p12/.pfx), JKS/JCEKS, PEM con varios certificados,
llaves privadas PEM sueltas y secretos de Kubernetes (tls.crt / tls.key).

Reglas de seguridad de este módulo:
- NUNCA se exporta, imprime, guarda ni se pone en un hallazgo una llave privada:
  solo su tipo y tamaño (p. ej. "RSA-2048").
- La contraseña de un .p12 solo llega por una variable de entorno que el usuario
  nombra (`--contrasena-p12-env`); no se guarda ni se escribe en ningún resultado.
- Solo se leen archivos locales; no se usa la red.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import re
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7

from ..modelo import Hallazgo
from ..red import certificados
from . import oids_pq

EXT_P12 = {".p12", ".pfx"}
EXT_JAVA = {".jks", ".jceks", ".keystore", ".truststore", ".ks"}
EXT_CERT_BINARIO = {".der", ".cer", ".crt"}
EXT_PKCS7 = {".p7b", ".p7c", ".p7s", ".p7m", ".spc"}   # S/MIME y cadenas PKCS#7: los certificados van adentro
MAGIC_JKS = 0xFEEDFEED
MAGIC_JCEKS = 0xCECECECE
MAX_CERTS = 100          # tope de certificados que se detallan por archivo
DIAS_AMARILLO = 30

RE_BLOQUE_CERT = re.compile(
    r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
RE_LLAVE_PRIV = re.compile(r"^[ \t]*-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY-----", re.M)
RE_BLOQUE_PKCS8 = re.compile(
    r"-----BEGIN (PUBLIC|PRIVATE) KEY-----([A-Za-z0-9+/=\s]+?)-----END \1 KEY-----")


def es_almacen_binario(nombre: str) -> bool:
    return Path(nombre.lower()).suffix in EXT_P12 | EXT_JAVA | EXT_CERT_BINARIO | EXT_PKCS7


# ---------- textos ----------

def _h(regla, nivel, categoria, algoritmo, es, arreglo_es, en, arreglo_en, rel, linea=None, ev=None):
    return Hallazgo(regla=regla, nivel=nivel, categoria=categoria, algoritmo=algoritmo,
                    explicacion_es=es, arreglo_es=arreglo_es, explicacion_en=en, arreglo_en=arreglo_en,
                    archivo=rel, linea=linea, evidencia=ev or {})


def _llave_privada(rel: str, linea: int | None, tipo: str = "") -> Hallazgo:
    return _h("PQC-ALM-KEY-001", "rojo", "codigo", "llave privada en el repositorio",
              "Hay una llave privada dentro del código (no se muestra su contenido).",
              "Sácala del repositorio, considérala comprometida, genera una nueva y guárdala en un gestor de secretos.",
              "A private key is stored inside the code (its content is not shown).",
              "Remove it from the repository, treat it as compromised, create a new one and keep it in a secrets manager.",
              rel, linea, {"tipo_llave": tipo} if tipo else {})


def _descripcion_llave(k) -> str:
    """Solo tipo y tamaño. Nunca bytes de la llave."""
    if isinstance(k, rsa.RSAPrivateKey):
        return f"RSA-{k.key_size}"
    if isinstance(k, ec.EllipticCurvePrivateKey):
        return f"ECDSA {k.curve.name}"
    if isinstance(k, ed25519.Ed25519PrivateKey):
        return "Ed25519"
    if isinstance(k, ed448.Ed448PrivateKey):
        return "Ed448"
    if isinstance(k, dsa.DSAPrivateKey):
        return f"DSA-{k.key_size}"
    return type(k).__name__


def _llave_pq_publica(a: "oids_pq.AlgoritmoPQ", rel: str, linea: int | None, formato: str) -> Hallazgo:
    """Llave pública postcuántica reconocida por su OID (verde). Solo nombre y tamaño; nunca los bytes."""
    uso_es = "intercambio de llaves (ML-KEM, FIPS 203)" if a.tipo == "kem" else "firma digital"
    uso_en = "key establishment (ML-KEM, FIPS 203)" if a.tipo == "kem" else "digital signatures"
    return _h("PQC-CERT-PQ-004", "verde", "certificado", a.nombre,
              f"Llave pública {a.nombre}: algoritmo postcuántico de NIST para {uso_es}.",
              "Nada que hacer. Verifica que tus clientes y tu autoridad certificadora lo soporten.",
              f"Public key {a.nombre}: a NIST post-quantum algorithm for {uso_en}.",
              "Nothing to do. Check that your clients and CA support it.",
              rel, linea, {"oid_llave": a.oid, "familia_llave": a.familia, "formato": formato,
                           "bytes_llave_publica": a.llave_publica})


def _vencimiento(cert: x509.Certificate, rel: str, linea: int | None, ahora: _dt.datetime) -> list[Hallazgo]:
    vence = cert.not_valid_after_utc
    d = (vence - ahora).days if vence > ahora else -((ahora - vence).days + 1)
    suj = certificados.nombre_de(cert, "subject")
    if d < 0:
        return [_h("PQC-ALM-VENC-001", "rojo", "alerta", "vencimiento",
                   f"El certificado '{suj}' venció hace {-d} día(s).", "Renuévalo o quítalo si ya no se usa.",
                   f"The certificate '{suj}' expired {-d} day(s) ago.", "Renew it, or remove it if unused.",
                   rel, linea, {"dias_restantes": d, "vence": vence.isoformat()})]
    if d < DIAS_AMARILLO:
        return [_h("PQC-ALM-VENC-002", "amarillo", "alerta", "vencimiento",
                   f"El certificado '{suj}' vence en {d} día(s).", "Renuévalo antes de la fecha.",
                   f"The certificate '{suj}' expires in {d} day(s).", "Renew it before the deadline.",
                   rel, linea, {"dias_restantes": d, "vence": vence.isoformat()})]
    return []


def _cert(cert: x509.Certificate, rel: str, linea: int | None, ahora, extra: dict | None = None,
          posicion: str = "archivo") -> list[Hallazgo]:
    hs = certificados.analizar_certificado(cert, objetivo=None, posicion=posicion, ahora=ahora)
    for h in hs:
        h.archivo, h.linea = rel, linea
        if extra:
            h.evidencia.update(extra)
    return hs + _vencimiento(cert, rel, linea, ahora)


def _certs(lista: list[tuple[x509.Certificate, dict]], rel: str, linea: int | None, ahora) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for i, (c, extra) in enumerate(lista[:MAX_CERTS]):
        out += _cert(c, rel, linea, ahora, extra, posicion="archivo" if i == 0 else f"cadena[{i}]")
    if len(lista) > MAX_CERTS:
        out.append(_h("PQC-ALM-INFO-001", "amarillo", "certificado", "almacén grande",
                      f"El archivo trae {len(lista)} certificados; se detallaron solo los primeros {MAX_CERTS}.",
                      "Revisa el resto con `pqc-scan red --archivo-cert`.",
                      f"The file has {len(lista)} certificates; only the first {MAX_CERTS} were detailed.",
                      "Check the rest with `pqc-scan red --archivo-cert`.", rel, linea))
    return out


# ---------- PKCS#12 ----------

def _p12_protegido(rel: str, motivo_es: str, motivo_en: str) -> Hallazgo:
    return _h("PQC-ALM-P12-002", "amarillo", "certificado", "PKCS#12 protegido",
              f"Almacén PKCS#12 protegido: no se pudo revisar ({motivo_es}).",
              "Para revisarlo, exporta la contraseña en una variable de entorno y usa `--contrasena-p12-env NOMBRE`. "
              "Si contiene una llave privada, no debería estar en el repositorio.",
              f"Protected PKCS#12 store: it could not be checked ({motivo_en}).",
              "To check it, put the password in an environment variable and use `--contrasena-p12-env NAME`. "
              "A private key should not be in the repository.", rel)


def escanear_p12(datos: bytes, rel: str, contrasena: bytes | None, ahora) -> list[Hallazgo]:
    intentos = [None, b""] if contrasena is None else [contrasena, None, b""]
    res = None
    for pw in intentos:
        try:
            res = pkcs12.load_key_and_certificates(datos, pw)
            break
        except ValueError:
            continue
        except Exception:  # noqa: BLE001 - formato raro
            break
    if res is None:
        if contrasena is None:
            return [_p12_protegido(rel, "pide contraseña o no es un PKCS#12 válido",
                                   "it needs a password or is not a valid PKCS#12")]
        return [_p12_protegido(rel, "la contraseña de la variable no sirve o el archivo no es válido",
                               "the password in the variable does not work or the file is invalid")]
    llave, cert, extras = res
    out: list[Hallazgo] = []
    lista = ([(cert, {"almacen": "pkcs12"})] if cert else []) + [(c, {"almacen": "pkcs12"}) for c in extras or []]
    out += _certs(lista, rel, None, ahora)
    if llave is not None:
        desc = _descripcion_llave(llave)
        del llave  # nunca se usa más
        out.append(_h("PQC-ALM-P12-001", "rojo", "codigo", f"llave privada {desc} en PKCS#12",
                      f"El almacén PKCS#12 trae una llave privada {desc} dentro del repositorio "
                      "(no se muestra ni se guarda).",
                      "Sácalo del repositorio, considera la llave comprometida y guárdala en un gestor de secretos.",
                      f"The PKCS#12 store holds a {desc} private key inside the repository "
                      "(it is not shown or stored).",
                      "Remove it from the repository, treat the key as compromised and keep it in a secrets manager.",
                      rel, None, {"tipo_llave": desc}))
    if not lista and not out:
        out.append(_h("PQC-ALM-P12-003", "amarillo", "certificado", "PKCS#12 vacío",
                      "El PKCS#12 no trae certificados.", "Revísalo a mano con openssl pkcs12 -info.",
                      "The PKCS#12 holds no certificates.", "Check it manually with openssl pkcs12 -info.", rel))
    return out


# ---------- JKS / JCEKS ----------

def _utf(b: bytes, p: int) -> tuple[str, int]:
    n = struct.unpack_from(">H", b, p)[0]
    return b[p + 2:p + 2 + n].decode("utf-8", "replace"), p + 2 + n


def _java_certs(datos: bytes, jceks: bool) -> tuple[list[tuple[x509.Certificate, dict]], int, bool]:
    """(certificados públicos, número de entradas, ¿se leyó completo?). Nunca lee llaves."""
    certs: list[tuple[x509.Certificate, dict]] = []
    magic, version, n = struct.unpack_from(">III", datos, 0)
    p, completo = 12, True

    def leer_cert(p):
        _tipo, p = _utf(datos, p)
        largo = struct.unpack_from(">I", datos, p)[0]
        raw = datos[p + 4:p + 4 + largo]
        return x509.load_der_x509_certificate(raw), p + 4 + largo

    for _ in range(min(n, 5000)):
        try:
            tag = struct.unpack_from(">I", datos, p)[0]
            alias, p = _utf(datos, p + 4)
            p += 8  # fecha
            if tag == 2:  # trustedCertEntry
                c, p = leer_cert(p)
                certs.append((c, {"almacen": "jceks" if jceks else "jks", "alias": alias}))
            elif tag == 1 and not jceks:  # llave protegida: se salta sin leerla
                largo = struct.unpack_from(">I", datos, p)[0]
                p += 4 + largo
                cuenta = struct.unpack_from(">I", datos, p)[0]
                p += 4
                for _c in range(cuenta):
                    c, p = leer_cert(p)
                    certs.append((c, {"almacen": "jks", "alias": alias}))
            else:  # JCEKS con llave/secreto (objeto Java serializado) u otro: no se sigue
                completo = False
                break
        except (struct.error, ValueError):
            completo = False
            break
    return certs, n, completo


def escanear_java(datos: bytes, rel: str, ahora) -> list[Hallazgo]:
    if len(datos) < 12:
        return []
    magic = struct.unpack_from(">I", datos, 0)[0]
    if magic not in (MAGIC_JKS, MAGIC_JCEKS):
        return []
    jceks = magic == MAGIC_JCEKS
    nombre = "JCEKS" if jceks else "JKS"
    certs, n, completo = _java_certs(datos, jceks)
    out = [_h("PQC-ALM-JKS-001", "amarillo", "certificado", f"almacén Java {nombre}",
              f"Almacén Java {nombre} encontrado ({n} entrada(s)); revísalo con keytool -list -v. "
              + ("" if completo else "No se pudieron leer todas las entradas sin contraseña. ")
              + "Las llaves privadas del almacén no se leen.",
              f"Revísalo con `keytool -list -v -keystore {rel}`; si trae llaves privadas, no debería estar en el repositorio.",
              f"Java {nombre} keystore found ({n} entries); inspect it with keytool -list -v. "
              + ("" if completo else "Not every entry could be read without the password. ")
              + "Private keys in the store are never read.",
              f"Run `keytool -list -v -keystore {rel}`; a store with private keys should not be in the repository.",
              rel, None, {"entradas": n, "certificados_leidos": len(certs), "lectura_completa": completo})]
    out += _certs(certs, rel, None, ahora)
    return out


# ---------- PEM ----------

def _pq_de_base64(cuerpo: str, lector):
    try:
        return lector(base64.b64decode("".join(cuerpo.split()), validate=True))
    except (binascii.Error, ValueError):
        return None


def escanear_pem(texto: str, rel: str, ahora, con_certs: bool = True) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    if "PRIVATE KEY-----" in texto:
        for m in RE_LLAVE_PRIV.finditer(texto):
            linea = texto.count("\n", 0, m.start()) + 1
            out.append(_llave_privada(rel, linea))
        for m in RE_BLOQUE_PKCS8.finditer(texto):   # PKCS#8 postcuántica: se nombra el algoritmo (nunca la llave)
            if m.group(1) == "PRIVATE":
                a = _pq_de_base64(m.group(2), oids_pq.describir_llave_privada)
                if a is not None:
                    linea = texto.count("\n", 0, m.start()) + 1
                    for h in out:
                        if h.regla == "PQC-ALM-KEY-001" and h.linea == linea:
                            h.evidencia["tipo_llave"] = a.nombre
    if "PUBLIC KEY-----" in texto:
        for m in RE_BLOQUE_PKCS8.finditer(texto):
            if m.group(1) == "PUBLIC":
                a = _pq_de_base64(m.group(2), oids_pq.describir_llave_publica)
                if a is not None:
                    out.append(_llave_pq_publica(a, rel, texto.count("\n", 0, m.start()) + 1, "pem"))
    if con_certs and "BEGIN CERTIFICATE" in texto:
        lista = []
        lineas = []
        for m in RE_BLOQUE_CERT.finditer(texto):
            try:
                lista.append((x509.load_pem_x509_certificate(m.group(0).encode()), {"almacen": "pem"}))
                lineas.append(texto.count("\n", 0, m.start()) + 1)
            except ValueError:
                out.append(_h("PQC-CERT-000", "amarillo", "certificado", "ilegible",
                              "No se pudo leer un certificado PEM de este archivo.",
                              "Revísalo con openssl x509 -text -noout.", "A PEM certificate could not be parsed.",
                              "Inspect it with openssl x509 -text -noout.", rel,
                              texto.count("\n", 0, m.start()) + 1))
        for i, (c, extra) in enumerate(lista[:MAX_CERTS]):
            out += _cert(c, rel, lineas[i], ahora, extra, posicion="archivo" if i == 0 else f"cadena[{i}]")
    return out


def escanear_der(datos: bytes, rel: str, ahora) -> list[Hallazgo]:
    try:
        c = x509.load_der_x509_certificate(datos)
    except ValueError:
        # No es certificado: puede ser una llave pública o privada postcuántica en DER (por su OID).
        a = oids_pq.describir_llave_publica(datos)
        if a is not None:
            return [_llave_pq_publica(a, rel, None, "der")]
        a = oids_pq.describir_llave_privada(datos)
        return [_llave_privada(rel, None, a.nombre)] if a is not None else []
    return _cert(c, rel, None, ahora, {"almacen": "der"})


def escanear_pkcs7(datos: bytes, rel: str, ahora) -> list[Hallazgo]:
    """S/MIME y cadenas PKCS#7 (`.p7b`, `.p7c`, `.p7s`, `.p7m`): saca los certificados y los revisa con el mismo
    escáner de certificados que usa todo lo demás (algoritmo, tamaño, vencimiento). Basura o sin certificados: nada."""
    try:
        if datos.lstrip().startswith(b"-----BEGIN"):
            certs = pkcs7.load_pem_pkcs7_certificates(datos)
        else:
            certs = pkcs7.load_der_pkcs7_certificates(datos)
    except (ValueError, TypeError, IndexError):
        return []
    return _certs([(c, {"almacen": "pkcs7"}) for c in certs], rel, None, ahora)


# ---------- Kubernetes ----------

RE_CLAVE_K8S = re.compile(r"^[ \t]+(tls\.crt|tls\.key)[ \t]*:[ \t]*(.*)$", re.M)


def escanear_k8s(texto: str, rel: str, ahora) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    offset = 0
    for doc in re.split(r"^---[ \t]*$", texto, flags=re.M):
        base = texto.count("\n", 0, offset) if offset else 0
        offset += len(doc) + 5
        if not re.search(r"^kind:[ \t]*Secret\b", doc, re.M):
            continue
        for m in RE_CLAVE_K8S.finditer(doc):
            clave, valor = m.group(1), m.group(2).strip().strip("'\"")
            linea = base + doc.count("\n", 0, m.start()) + 1
            if clave == "tls.key":
                out.append(_llave_privada(rel, linea, "secreto de Kubernetes"))
            else:
                try:
                    raw = base64.b64decode(valor, validate=True)
                    c = x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw \
                        else [x509.load_der_x509_certificate(raw)]
                except (binascii.Error, ValueError):
                    continue
                for i, cert in enumerate(c[:MAX_CERTS]):
                    out += _cert(cert, rel, linea, ahora, {"almacen": "kubernetes"},
                                 posicion="archivo" if i == 0 else f"cadena[{i}]")
    return out


# ---------- punto de entrada ----------

def escanear_texto_almacenes(texto: str, rel: str, tipo: str | None, nombre: str,
                             ahora: _dt.datetime | None = None) -> list[Hallazgo]:
    """PEM (varios certificados, llaves privadas) y secretos de Kubernetes en archivos de texto."""
    ahora = ahora or _dt.datetime.now(_dt.timezone.utc)
    out: list[Hallazgo] = []
    if "-----BEGIN" in texto:
        out += escanear_pem(texto, rel, ahora, con_certs=tipo in ("pem", "config"))
    if nombre.lower().endswith((".yaml", ".yml")) and ("tls.crt" in texto or "tls.key" in texto):
        out += escanear_k8s(texto, rel, ahora)
    return out



MAX_BYTES_ALMACEN = 8 * 1024 * 1024  # tope de seguridad si se llama directo; el del escaneo es --max-kb


def escanear_binario(ruta: Path, rel: str, contrasena_p12: bytes | None = None,
                     ahora: _dt.datetime | None = None) -> list[Hallazgo] | None:
    """Archivos binarios de almacenes. None si no es de los que maneja este módulo."""
    ahora = ahora or _dt.datetime.now(_dt.timezone.utc)
    ext = ruta.suffix.lower()
    if ext not in EXT_P12 | EXT_JAVA | EXT_CERT_BINARIO | EXT_PKCS7:
        return None
    try:
        if ruta.stat().st_size > MAX_BYTES_ALMACEN:
            return None  # el tope normal (--max-kb) lo aplica escanear_archivo con aviso
        datos = ruta.read_bytes()
    except OSError:
        return None
    if ext in EXT_P12:
        return escanear_p12(datos, rel, contrasena_p12, ahora)
    if ext in EXT_PKCS7:
        return escanear_pkcs7(datos, rel, ahora)
    if len(datos) >= 4 and struct.unpack_from(">I", datos, 0)[0] in (MAGIC_JKS, MAGIC_JCEKS):
        return escanear_java(datos, rel, ahora)   # también con extensión .jks, .keystore, .p12 viejo...
    if ext in EXT_JAVA:
        return None
    if b"\x00" in datos[:8192] or not datos.lstrip().startswith(b"-----BEGIN"):
        return escanear_der(datos, rel, ahora)
    return None  # PEM de texto: lo ve escanear_texto_almacenes
