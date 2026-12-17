"""`pqc-scan arreglar certificado ARCHIVO.pem`: SOLO guía.

No genera llaves, no ejecuta openssl, no toca el archivo ni usa red.
Lee el certificado con `tepantli.red.certificados` (solo lectura de un archivo local),
explica qué tiene y cuándo vence, qué pedirle a la autoridad certificadora (CA) y
escribe un comando `openssl` COMO TEXTO para que el usuario lo corra él.
"""
from __future__ import annotations

import shlex
from pathlib import Path

from cryptography import x509

from ..red import certificados as _cert


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    return list(ext.value.get_values_for_type(x509.DNSName))


def _cn(cert: x509.Certificate) -> str | None:
    for a in cert.subject:
        if a.oid == x509.oid.NameOID.COMMON_NAME:
            return str(a.value)
    return None


def comando_csr(cn: str | None, sans: list[str], tipo: str) -> str:
    """Texto del comando openssl para un CSR nuevo (NO se ejecuta). tipo: 'rsa3072' | 'p256'."""
    nombres = list(dict.fromkeys(([cn] if cn else []) + sans))
    base = (cn or (nombres[0] if nombres else "tu-dominio.example")).replace("/", "")
    if tipo == "p256":
        llave = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1"
    else:
        llave = "-newkey rsa:3072"
    partes = ["openssl req -new", llave, "-nodes", f"-keyout {shlex.quote(base + '.nueva.key')}",
              f"-out {shlex.quote(base + '.nueva.csr')}", f"-subj {shlex.quote('/CN=' + base)}"]
    if nombres:
        partes.append("-addext " + shlex.quote("subjectAltName=" + ",".join("DNS:" + n for n in nombres)))
    return " ".join(partes)


def guia(ruta: str | Path) -> dict:
    """Analiza el archivo y devuelve la guía como datos (para pruebas y para imprimir)."""
    datos = Path(ruta).read_bytes()
    certs = _cert.cargar_varios_pem(datos)
    hoja = certs[0]
    familia, nombre, bits = _cert._algoritmo_llave(hoja)
    vence = hoja.not_valid_after_utc
    import datetime as _dt
    dias = (vence - _dt.datetime.now(_dt.timezone.utc)).days
    cn, sans = _cn(hoja), _sans(hoja)
    rsa_corta = familia == "rsa" and bits is not None and bits < 3072
    hallazgos = _cert.analizar_archivo(str(ruta))
    return {
        "archivo": str(ruta), "sujeto": _cert._nombre(hoja.subject), "emisor": _cert._nombre(hoja.issuer),
        "autofirmado": hoja.subject == hoja.issuer,
        "algoritmo": nombre, "familia": familia, "bits": bits, "vence": vence.isoformat(),
        "dias_restantes": dias, "nombres": sans, "cn": cn, "rsa_corta": rsa_corta,
        "postcuantico": familia == "pq", "tiene_llave_privada": b"PRIVATE KEY" in datos,
        "hallazgos": [h.a_dict() for h in hallazgos],
        "csr_rsa3072": comando_csr(cn, sans, "rsa3072"), "csr_p256": comando_csr(cn, sans, "p256"),
    }


def imprimir(g: dict, idioma: str = "es") -> None:
    en = idioma == "en"

    def t(es: str, e: str) -> str:
        return e if en else es

    print(t(f"Certificado: {g['archivo']}", f"Certificate: {g['archivo']}"))
    print(t(f"  Sujeto: {g['sujeto']}", f"  Subject: {g['sujeto']}"))
    print(t(f"  Emitido por: {g['emisor']}", f"  Issued by: {g['emisor']}") + (t("  (autofirmado)", "  (self-signed)") if g["autofirmado"] else ""))
    print(t(f"  Llave: {g['algoritmo']}", f"  Key: {g['algoritmo']}"))
    if g["nombres"]:
        print(t(f"  Nombres: {', '.join(g['nombres'])}", f"  Names: {', '.join(g['nombres'])}"))
    if g["dias_restantes"] < 0:
        print(t(f"  Vence: {g['vence']}  (YA VENCIÓ hace {-g['dias_restantes']} días)",
                f"  Expires: {g['vence']}  (IT ALREADY EXPIRED {-g['dias_restantes']} days ago)"))
    else:
        print(t(f"  Vence: {g['vence']}  (en {g['dias_restantes']} días)",
                f"  Expires: {g['vence']}  (in {g['dias_restantes']} days)"))
    if g["tiene_llave_privada"]:
        print(t("  AVISO: este archivo también contiene una llave privada. No la compartas con nadie, "
                "ni con la CA; a la CA solo se le manda el CSR.",
                "  WARNING: this file also contains a private key. Do not share it with anyone, "
                "not even the CA; only the CSR is sent to the CA."))
    print()
    print(t("Qué significa:", "What it means:"))
    for h in g["hallazgos"]:
        print(f"  - [{h['nivel']}] {(h.get('explicacion_en') or h['explicacion_es']) if en else h['explicacion_es']}")
    print()
    if g["postcuantico"]:
        print(t("Ya es postcuántico. Nada que renovar; confirma que tus clientes lo soportan.",
                "It is already post-quantum. Nothing to renew; confirm that your clients support it."))
        return
    print(t("Qué hacer (esto es solo una guía: no generé ni toqué ninguna llave):",
            "What to do (this is only a guide: I did not generate or touch any key):"))
    if g["rsa_corta"]:
        print(t(f"  1. Tu llave RSA de {g['bits']} bits es corta. Renueva con RSA 3072 o más, o con ECDSA P-256,",
                f"  1. Your {g['bits']}-bit RSA key is short. Renew with RSA 3072 or more, or with ECDSA P-256,"))
        print(t("     mientras llegan los certificados ML-DSA (FIPS 204) de las autoridades certificadoras.",
                "     while the ML-DSA (FIPS 204) certificates from the certificate authorities arrive."))
    else:
        print(t("  1. Cuando vaya a vencer, renueva igual (o con ECDSA P-256 / RSA 3072+) y pregunta por ML-DSA.",
                "  1. When it is about to expire, renew the same way (or with ECDSA P-256 / RSA 3072+) and ask about ML-DSA."))
    print(t("  2. Genera la llave y el CSR en TU servidor (copia y corre tú este comando; la llave nunca sale de ahí):",
            "  2. Generate the key and the CSR on YOUR server (copy and run this command yourself; the key never leaves there):"))
    print(f"       {g['csr_rsa3072']}")
    print(t("     o, con curva elíptica:", "     or, with an elliptic curve:"))
    print(f"       {g['csr_p256']}")
    print(t("  3. Manda a tu autoridad certificadora SOLO el archivo .csr (nunca el .key).",
            "  3. Send your certificate authority ONLY the .csr file (never the .key)."))
    print(t("  4. Pregúntale a tu CA:", "  4. Ask your CA:"))
    print(t("     - ¿Cuándo emite certificados ML-DSA o SLH-DSA (o híbridos/compuestos) y desde qué fecha?",
            "     - When does it issue ML-DSA or SLH-DSA (or hybrid/composite) certificates, and from what date?"))
    print(t("     - ¿Puedo renovar ahora con RSA 3072+ o ECDSA P-256 y cambiar después sin costo extra?",
            "     - Can I renew now with RSA 3072+ or ECDSA P-256 and change later at no extra cost?"))
    print(t("     - ¿Qué vigencia máxima ofrecen? (más corta = cambio más fácil después)",
            "     - What maximum validity do they offer? (shorter = easier change later)"))
    print(t("  5. Instala el certificado nuevo, recarga el servidor y revisa: pqc-scan red DOMINIO",
            "  5. Install the new certificate, reload the server and check: pqc-scan red DOMAIN"))
