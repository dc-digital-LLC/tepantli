"""Análisis de certificados X.509 (archivo PEM/DER o el que entrega un servidor).

Solo lee el certificado; no lo valida contra ninguna autoridad ni cambia nada.
Reglas:
  RSA / EC / Ed25519 / Ed448 / DSA  -> rojo (no son postcuánticos)
  RSA < 2048 bits o firma SHA-1/MD5 -> además "ya es débil hoy"
  ML-DSA / SLH-DSA (por OID)        -> verde
"""
from __future__ import annotations

import datetime as _dt
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from ..codigo.oids_pq import TABLA as _TABLA_PQ
from .. import semaforo_uso as _S
from ..modelo import Hallazgo

# OIDs de NIST: ML-DSA (FIPS 204) y SLH-DSA (FIPS 205). Tabla única en codigo/oids_pq.py (portada de cbomkit-theia).
OID_PQ = {o: a.nombre for o, a in _TABLA_PQ.items() if a.tipo == "firma"}
# Firmas "pre-hash" (HashML-DSA / HashSLH-DSA): OID confirmados en el registro de OpenSSL (objects.txt, sigAlgs 32 a 46).
OID_PQ_PREHASH = {
    "2.16.840.1.101.3.4.3.32": "HashML-DSA-44-SHA512",
    "2.16.840.1.101.3.4.3.33": "HashML-DSA-65-SHA512",
    "2.16.840.1.101.3.4.3.34": "HashML-DSA-87-SHA512",
    "2.16.840.1.101.3.4.3.35": "HashSLH-DSA-SHA2-128s-SHA256",
    "2.16.840.1.101.3.4.3.36": "HashSLH-DSA-SHA2-128f-SHA256",
    "2.16.840.1.101.3.4.3.37": "HashSLH-DSA-SHA2-192s-SHA512",
    "2.16.840.1.101.3.4.3.38": "HashSLH-DSA-SHA2-192f-SHA512",
    "2.16.840.1.101.3.4.3.39": "HashSLH-DSA-SHA2-256s-SHA512",
    "2.16.840.1.101.3.4.3.40": "HashSLH-DSA-SHA2-256f-SHA512",
    "2.16.840.1.101.3.4.3.41": "HashSLH-DSA-SHAKE-128s-SHAKE128",
    "2.16.840.1.101.3.4.3.42": "HashSLH-DSA-SHAKE-128f-SHAKE128",
    "2.16.840.1.101.3.4.3.43": "HashSLH-DSA-SHAKE-192s-SHAKE256",
    "2.16.840.1.101.3.4.3.44": "HashSLH-DSA-SHAKE-192f-SHAKE256",
    "2.16.840.1.101.3.4.3.45": "HashSLH-DSA-SHAKE-256s-SHAKE256",
    "2.16.840.1.101.3.4.3.46": "HashSLH-DSA-SHAKE-256f-SHAKE256",
}
OID_PQ.update(OID_PQ_PREHASH)
# Llave pública ML-KEM (FIPS 203), nistKems = 2.16.840.1.101.3.4.4.x (OpenSSL objects.txt; pyca/cryptography oid.rs
# solo trae 768 y 1024). Es una llave de intercambio, no de firma.
OID_KEM = {o: a.nombre for o, a in _TABLA_PQ.items() if a.tipo == "kem"}
# Certificados compuestos / híbridos (borrador IETF LAMPS): NO hay OID confirmado en una fuente oficial leída
# (ni OpenSSL ni pyca/cryptography los traen). Un OID desconocido sale amarillo "por confirmar", nunca verde.
CURVAS = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
          "secp256k1": "secp256k1"}


def cargar(datos: bytes) -> x509.Certificate:
    """Carga un certificado en PEM o DER."""
    if b"-----BEGIN" in datos:
        return x509.load_pem_x509_certificate(datos)
    return x509.load_der_x509_certificate(datos)


def cargar_varios_pem(datos: bytes) -> list[x509.Certificate]:
    """Todos los certificados de un PEM (cadena); si es DER, uno solo."""
    if b"-----BEGIN" not in datos:
        return [x509.load_der_x509_certificate(datos)]
    return x509.load_pem_x509_certificates(datos)


def _algoritmo_llave(cert: x509.Certificate) -> tuple[str, str, int | None]:
    """Devuelve (familia, nombre legible, bits). familia: rsa|ec|ed|dsa|pq|desconocido."""
    oid = cert.signature_algorithm_oid.dotted_string
    try:
        oid_llave = cert.public_key_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        oid_llave = ""
    if oid_llave in OID_KEM:
        return "kem", OID_KEM[oid_llave], None
    if oid_llave in OID_PQ:
        return "pq", OID_PQ[oid_llave], None
    try:
        k = cert.public_key()
    except Exception:  # noqa: BLE001 - llave de un tipo que la librería no conoce: se queda el OID
        if oid in OID_PQ and not oid_llave:
            return "pq", OID_PQ[oid], None
        return "desconocido", f"OID {oid_llave or '?'}", None
    if isinstance(k, rsa.RSAPublicKey):
        return "rsa", f"RSA-{k.key_size}", k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return "ec", f"ECDSA {CURVAS.get(k.curve.name, k.curve.name)}", k.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "ed", "Ed25519", 256
    if isinstance(k, ed448.Ed448PublicKey):
        return "ed", "Ed448", 456
    if isinstance(k, dsa.DSAPublicKey):
        return "dsa", f"DSA-{k.key_size}", k.key_size
    return "desconocido", type(k).__name__, None


def _hash_firma(cert: x509.Certificate) -> str | None:
    try:
        h = cert.signature_hash_algorithm
    except Exception:  # noqa: BLE001
        return None
    return h.name.upper().replace("SHA", "SHA-").replace("SHA--", "SHA-") if h else None


def _nombre(n: x509.Name) -> str:
    try:
        return n.rfc4514_string()
    except Exception:  # noqa: BLE001
        return str(n)


def nombre_de(cert: x509.Certificate, campo: str = "subject") -> str:
    """R41 (F41-05): `cryptography` lee el sujeto y el emisor solo al pedirlos; si vienen rotos lanza ValueError al
    tocar `cert.subject`. Un certificado así dentro de un repo tumbaba el escaneo completo."""
    try:
        return _nombre(getattr(cert, campo))
    except ValueError:
        return "(ilegible / unreadable)"


_POSICION = {"es": {"raiz": "raíz", "intermedio": "intermedio", "archivo": "archivo", "hoja": "hoja"},
             "en": {"raiz": "root", "intermedio": "intermediate", "archivo": "file", "hoja": "leaf"}}


def _donde(posicion: str) -> tuple[str, str]:
    """R39 (O-070, R35.7): « (raíz)» / « (root)» para el texto; antes salía la clave interna «(raiz)» en los dos idiomas.
    'cadena[i]' -> «cadena[i]» / «chain[i]». La clave interna sigue igual en evidencia['posicion']."""
    if posicion == "hoja":
        return "", ""
    m = re.fullmatch(r"cadena\[(\d+)\]", str(posicion))
    if m:
        return f" (cadena[{m.group(1)}])", f" (chain[{m.group(1)}])"
    return (f" ({_POSICION['es'].get(posicion, posicion)})", f" ({_POSICION['en'].get(posicion, posicion)})")


def analizar_certificado(cert: x509.Certificate, objetivo: str | None = None,
                         posicion: str = "hoja", ahora: _dt.datetime | None = None) -> list[Hallazgo]:
    """Hallazgos de un certificado. `posicion`: hoja / intermedio / raiz / archivo."""
    ahora = ahora or _dt.datetime.now(_dt.timezone.utc)
    vence = cert.not_valid_after_utc
    dias = (vence - ahora).days if vence > ahora else -((ahora - vence).days + 1)
    familia, nombre, bits = _algoritmo_llave(cert)
    hash_f = _hash_firma(cert)
    sig_oid = cert.signature_algorithm_oid
    sig_nombre = getattr(sig_oid, "_name", None) or sig_oid.dotted_string
    if sig_oid.dotted_string in OID_PQ:
        sig_nombre = OID_PQ[sig_oid.dotted_string]
    try:
        oid_llave = cert.public_key_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        oid_llave = ""
    firma_pq = sig_oid.dotted_string in OID_PQ
    evid = {
        "posicion": posicion,
        "oid_llave": oid_llave,
        "oid_firma": sig_oid.dotted_string,
        "familia_llave": familia,
        "firma_postcuantica": firma_pq,
        "sujeto": nombre_de(cert, "subject"),
        "emisor": nombre_de(cert, "issuer"),
        "algoritmo_firma": sig_nombre,
        "vence": vence.isoformat(),
        "dias_restantes": dias,
    }
    donde, donde_en = _donde(posicion)
    out: list[Hallazgo] = []

    debil = []
    if familia == "rsa" and bits is not None and bits < 2048:
        debil.append(f"la llave RSA de {bits} bits ya es débil hoy (se puede romper con computadoras normales)")
    if familia == "dsa":
        debil.append("DSA está en desuso")

    if familia == "pq":
        out.append(Hallazgo(
            regla="PQC-CERT-PQ-001", nivel="verde", categoria="certificado", algoritmo=nombre,
            explicacion_es=f"El certificado{donde} usa {nombre}, una firma postcuántica de NIST.",
            arreglo_es="Nada que hacer. Verifica que tus clientes y tu autoridad certificadora lo soporten.",
            explicacion_en=f"The certificate{donde_en} uses {nombre}, a NIST post-quantum signature.",
            arreglo_en="Nothing to do. Check that your clients and CA support it.",
            objetivo=objetivo, evidencia=evid))
    elif familia == "kem":
        out.append(Hallazgo(
            regla="PQC-CERT-PQ-002", nivel="verde", categoria="certificado", algoritmo=nombre,
            explicacion_es=f"El certificado{donde} lleva una llave pública {nombre} (ML-KEM, FIPS 203): intercambio postcuántico.",
            arreglo_es="Nada que hacer. Verifica que tus clientes y tu autoridad certificadora lo soporten.",
            explicacion_en=f"The certificate{donde_en} carries a {nombre} public key (ML-KEM, FIPS 203): post-quantum key establishment.",
            arreglo_en="Nothing to do. Check that your clients and CA support it.",
            objetivo=objetivo, evidencia=evid))
    elif familia == "desconocido":
        oid_txt = oid_llave or "?"
        out.append(Hallazgo(
            regla="PQC-CERT-000", nivel="amarillo", categoria="certificado", algoritmo=nombre,
            explicacion_es=(f"No se pudo identificar el algoritmo de la llave del certificado{donde} (OID {oid_txt}). "
                            "Podría ser un certificado compuesto o híbrido (borrador IETF LAMPS): su OID no está "
                            "confirmado en una fuente oficial, así que queda por confirmar y no se marca verde."),
            arreglo_es="Revísalo a mano con `openssl x509 -text -noout` y confirma el OID con quien emitió el certificado.",
            explicacion_en=(f"Could not identify the public key algorithm of the certificate{donde_en} (OID {oid_txt}). "
                            "It could be a composite or hybrid certificate (IETF LAMPS draft): its OID is not "
                            "confirmed in an official source, so it is left 'to be confirmed' and not marked green."),
            arreglo_en="Inspect it manually with `openssl x509 -text -noout` and confirm the OID with the issuer.",
            objetivo=objetivo, evidencia=evid))
    else:
        regla = {"rsa": "PQC-CERT-RSA-001", "ec": "PQC-CERT-EC-001",
                 "ed": "PQC-CERT-ED-001", "dsa": "PQC-CERT-DSA-001"}[familia]
        extra_es = (" Además, " + "; ".join(debil) + ".") if debil else ""
        extra_en = " It is also already weak today." if debil else ""
        out.append(Hallazgo(
            # Criterio único (O-074): la llave de un certificado firma -> amarillo; lo débil hoy (RSA < 2048, DSA) rojo.
            regla=regla, nivel=_S.nivel(_S.FIRMA, debil_hoy=bool(debil)), categoria="certificado", algoritmo=nombre,
            explicacion_es=(f"La llave del certificado{donde} es {nombre}: una computadora cuántica "
                            f"podría falsificar esta identidad (no es postcuántica).{extra_es}"),
            arreglo_es=("Cuando tu autoridad certificadora emita certificados ML-DSA o SLH-DSA, cámbialos. "
                        "Mientras tanto renueva con una llave de buen tamaño (RSA 3072+ o ECDSA P-256) "
                        "y planea el cambio."),
            explicacion_en=(f"The certificate{donde_en} key is {nombre}: a quantum computer could forge this "
                            f"identity (not post-quantum).{extra_en}"),
            arreglo_en=("Switch to ML-DSA or SLH-DSA certificates once your CA issues them. Meanwhile renew "
                        "with a strong key (RSA 3072+ or ECDSA P-256) and plan the migration."),
            objetivo=objetivo, evidencia=evid))

    if familia in ("pq", "kem") and not firma_pq:
        out.append(Hallazgo(
            regla="PQC-CERT-PQ-003", nivel="amarillo", categoria="certificado", algoritmo=f"firma {sig_nombre}",
            explicacion_es=(f"El certificado{donde} tiene llave {nombre}, pero lo firmó su emisor con {sig_nombre} "
                            "(clásico): quien controle esa firma clásica podría falsificarlo."),
            arreglo_es="Pide a tu autoridad certificadora que firme con ML-DSA o SLH-DSA, o usa una raíz postcuántica.",
            explicacion_en=(f"The certificate{donde_en} has a {nombre} key but its issuer signed it with the classical "
                            f"{sig_nombre}: whoever controls that classical signature could forge it."),
            arreglo_en="Ask your CA to sign with ML-DSA or SLH-DSA, or use a post-quantum root.",
            objetivo=objetivo, evidencia=evid))
    if hash_f in ("SHA-1", "MD5"):
        out.append(Hallazgo(
            regla="PQC-CERT-HASH-001", nivel="rojo", categoria="certificado", algoritmo=f"{hash_f} en firma",
            explicacion_es=f"El certificado{donde} está firmado con {hash_f}, que ya es débil hoy.",
            arreglo_es="Renueva el certificado con firma SHA-256 o mejor.",
            explicacion_en=f"The certificate{donde_en} is signed with {hash_f}, which is already weak today.",
            arreglo_en="Reissue the certificate with a SHA-256 (or better) signature.",
            objetivo=objetivo, evidencia=evid))
    return out


# ------------------------------------------------------------------ lectura de OID sin la librería
def _tlv(b: bytes, i: int) -> tuple[int, int, int]:
    """(etiqueta, inicio del contenido, fin del contenido) del elemento DER en `i`."""
    t = b[i]
    n = b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise ValueError("longitud DER no válida")
        n = int.from_bytes(b[j:j + k], "big")
        j += k
    if j + n > len(b):
        raise ValueError("DER cortado")
    return t, j, j + n


def _oid_texto(b: bytes) -> str:
    if not b:
        raise ValueError("OID vacío")
    partes = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            partes.append(v)
            v = 0
    return ".".join(str(p) for p in partes)


def oids_der(der: bytes) -> tuple[str, str]:
    """(OID de la llave pública, OID de la firma) leídos a mano del DER, sin `cryptography`. Lanza ValueError si no es X.509."""
    try:
        _, c0, _ = _tlv(der, 0)                      # Certificate
        t, i, fin_tbs = _tlv(der, c0)                # TBSCertificate
        j = i
        t, a, b = _tlv(der, j)
        if t == 0xA0:                                # versión
            j = b
        elems = []
        while j < fin_tbs:
            t, a, b = _tlv(der, j)
            elems.append((t, a, b))
            j = b
        # serial, firma, emisor, validez, sujeto, SPKI
        t, a, b = elems[1]
        _, oa, ob = _tlv(der, a)
        oid_firma = _oid_texto(der[oa:ob])
        t, a, b = elems[5]
        _, sa, _s = _tlv(der, a)
        _, oa, ob = _tlv(der, sa)
        return _oid_texto(der[oa:ob]), oid_firma
    except (IndexError, ValueError) as e:
        raise ValueError(f"no es un certificado X.509 legible: {e}") from None


def analizar_der_crudo(der: bytes, objetivo: str | None, posicion: str = "hoja") -> list[Hallazgo]:
    """Plan B cuando `cryptography` no carga el certificado: se lee el OID a mano y se clasifica (PQ = verde, lo demás
    amarillo por confirmar). No lee fechas ni nombres."""
    oid_llave, oid_firma = oids_der(der)
    evid = {"posicion": posicion, "oid_llave": oid_llave, "oid_firma": oid_firma, "lectura": "OID leído a mano"}
    donde, donde_en = _donde(posicion)
    if oid_llave in OID_PQ or oid_llave in OID_KEM:
        nombre = OID_PQ.get(oid_llave) or OID_KEM[oid_llave]
        evid["familia_llave"] = "kem" if oid_llave in OID_KEM else "pq"
        regla = "PQC-CERT-PQ-002" if oid_llave in OID_KEM else "PQC-CERT-PQ-001"
        return [Hallazgo(
            regla=regla, nivel="verde", categoria="certificado", algoritmo=nombre,
            explicacion_es=f"El certificado{donde} usa {nombre}, un algoritmo postcuántico de NIST (leído por su OID).",
            arreglo_es="Nada que hacer. Verifica que tus clientes y tu autoridad certificadora lo soporten.",
            explicacion_en=f"The certificate{donde_en} uses {nombre}, a NIST post-quantum algorithm (read from its OID).",
            arreglo_en="Nothing to do. Check that your clients and CA support it.",
            objetivo=objetivo, evidencia=evid)]
    return [Hallazgo(
        regla="PQC-CERT-000", nivel="amarillo", categoria="certificado", algoritmo=f"OID {oid_llave}",
        explicacion_es=(f"La librería no pudo leer este certificado{donde}; su llave tiene el OID {oid_llave}, que no está "
                        "en la lista confirmada. Si es un certificado compuesto o híbrido, queda por confirmar."),
        arreglo_es="Revísalo a mano con `openssl x509 -text -noout` y confirma el OID con quien lo emitió.",
        explicacion_en=(f"The library could not read this certificate{donde_en}; its key has OID {oid_llave}, which is not "
                        "in the confirmed list. If it is a composite or hybrid certificate, it is left to be confirmed."),
        arreglo_en="Inspect it manually with `openssl x509 -text -noout` and confirm the OID with the issuer.",
        objetivo=objetivo, evidencia=evid)]


def _bloques_pem(datos: bytes) -> list[bytes]:
    import base64
    import re
    return [base64.b64decode(re.sub(rb"\s+", b"", m.group(1)), validate=False)
            for m in re.finditer(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", datos, re.S)]


def _nivel_eslabon(h: list[Hallazgo]) -> str:
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    return min((x.nivel for x in h), key=lambda n: orden.get(n, 1)) if h else "amarillo"


def _clase_cadena(h: list[Hallazgo]) -> str | None:
    for x in h:
        f = x.evidencia.get("familia_llave")
        if f in ("pq", "kem"):
            return "pq"
        if f in ("rsa", "ec", "ed", "dsa"):
            return "clasico"
    return None


def revisar_cadena(eslabones: list[tuple[str, list[Hallazgo]]], objetivo: str | None) -> list[Hallazgo]:
    """Avisos de mezcla en una cadena (hoja primero): hoja postcuántica con raíz clásica, o al revés.
    `eslabones` = [(posicion, hallazgos_del_eslabon)]. Un solo eslabón no genera aviso."""
    if len(eslabones) < 2:
        return []
    niveles = [{"posicion": p, "nivel": _nivel_eslabon(h), "algoritmo": h[0].algoritmo if h else "?"} for p, h in eslabones]
    hoja, tope = _clase_cadena(eslabones[0][1]), _clase_cadena(eslabones[-1][1])
    pos_tope = eslabones[-1][0]
    nombre_tope = "raíz" if pos_tope == "raiz" else "último eslabón recibido"
    nombre_tope_en = "root" if pos_tope == "raiz" else "last link received"
    if hoja == "pq" and tope == "clasico":
        return [Hallazgo(
            regla="PQC-CERT-CADENA-001", nivel="amarillo", categoria="certificado", algoritmo="hoja PQC, raíz clásica",
            explicacion_es=(f"La hoja es postcuántica pero la {nombre_tope} es clásica: quien rompa esa llave clásica podría "
                            "emitir certificados falsos que los clientes aceptarían. La cadena es tan fuerte como su eslabón más débil."),
            arreglo_es="Pide a tu autoridad una jerarquía completa ML-DSA/SLH-DSA, o mantén la clásica solo mientras migras.",
            explicacion_en=(f"The leaf is post-quantum but the {nombre_tope_en} is classical: whoever breaks that classical key "
                            "could issue forged certificates that clients would accept. The chain is as strong as its weakest link."),
            arreglo_en="Ask your CA for a full ML-DSA/SLH-DSA hierarchy, or keep the classical one only while you migrate.",
            objetivo=objetivo, evidencia={"eslabones": niveles})]
    if hoja == "clasico" and tope == "pq":
        return [Hallazgo(
            regla="PQC-CERT-CADENA-002", nivel="amarillo", categoria="certificado", algoritmo="hoja clásica, raíz PQC",
            explicacion_es=(f"La {nombre_tope} es postcuántica pero la hoja sigue siendo clásica: una computadora cuántica "
                            "podría falsificar la identidad del servidor aunque la raíz sea fuerte."),
            arreglo_es="Renueva la hoja con una llave ML-DSA o SLH-DSA cuando tu autoridad la emita.",
            explicacion_en=(f"The {nombre_tope_en} is post-quantum but the leaf is still classical: a quantum computer could "
                            "forge the server identity even though the root is strong."),
            arreglo_en="Renew the leaf with an ML-DSA or SLH-DSA key once your CA issues it.",
            objetivo=objetivo, evidencia={"eslabones": niveles})]
    return []


def analizar_archivo(ruta: str) -> list[Hallazgo]:
    """Analiza todos los certificados de un archivo PEM/DER (y avisa si la cadena mezcla clásico con postcuántico)."""
    with open(ruta, "rb") as f:
        datos = f.read()
    out: list[Hallazgo] = []
    eslabones: list[tuple[str, list[Hallazgo]]] = []
    try:
        certs = cargar_varios_pem(datos)
        for i, c in enumerate(certs):
            pos = "archivo" if i == 0 else f"cadena[{i}]"
            h = analizar_certificado(c, objetivo=ruta, posicion=pos)
            eslabones.append((pos, h))
    except Exception:  # noqa: BLE001 - la librería no entiende el certificado: se lee el OID a mano
        eslabones = []
        ders = _bloques_pem(datos) if b"-----BEGIN" in datos else [datos]
        for i, d in enumerate(ders):
            pos = "archivo" if i == 0 else f"cadena[{i}]"
            eslabones.append((pos, analizar_der_crudo(d, ruta, pos)))
    for _, h in eslabones:
        for x in h:
            x.archivo = ruta
        out += h
    return out + revisar_cadena(eslabones, ruta)


def analizar_cadena_der(cadena_der: list[bytes], objetivo: str) -> list[Hallazgo]:
    """Analiza la cadena que entregó un servidor (hoja primero): nivel por eslabón y aviso de mezcla clásico/PQC."""
    out: list[Hallazgo] = []
    eslabones: list[tuple[str, list[Hallazgo]]] = []
    for i, der in enumerate(cadena_der):
        pos = "hoja" if i == 0 else "intermedio"
        try:
            c = x509.load_der_x509_certificate(der)
            if c.subject == c.issuer and i > 0:
                pos = "raiz"
            h = analizar_certificado(c, objetivo=objetivo, posicion=pos)
        except Exception:  # noqa: BLE001 - la librería no lo entiende: OID a mano
            h = analizar_der_crudo(der, objetivo, pos)
        for x in h:
            x.evidencia["eslabon"] = i
        eslabones.append((pos, h))
        out += h
    return out + revisar_cadena(eslabones, objetivo)
