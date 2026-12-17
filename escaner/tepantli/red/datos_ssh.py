"""Base de algoritmos SSH (MASTER_DB de ssh-audit) y guías de endurecimiento por distro.

Parte de este archivo (las tablas `_KEX` y `_CLAVES`, los textos de FAIL/WARN/INFO y las guías de endurecimiento)
está portada de ssh-audit, que es MIT. Se conserva el aviso del autor:

   The MIT License (MIT)

   Copyright (C) 2017-2026 Joe Testa
   Copyright (C) 2017 Andris Raugulis

   Permission is hereby granted, free of charge, to any person obtaining a copy
   of this software and associated documentation files (the "Software"), to deal
   in the Software without restriction, including without limitation the rights
   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in
   all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
   THE SOFTWARE.

Fuentes (leídas el 2026-12-17; LICENSE confirmada como MIT en la misma fecha):
  https://github.com/jtesta/ssh-audit  (LICENSE)
  https://raw.githubusercontent.com/jtesta/ssh-audit/master/src/ssh_audit/ssh2_kexdb.py   (MASTER_DB, 'kex' y 'key')
  https://raw.githubusercontent.com/jtesta/ssh-audit/master/src/ssh_audit/hardening_guides.py (guías por distro)

Alcance de la portada (R35 O-060 #7; completada en R39 O-069): las tablas COMPLETAS de intercambio de llaves ('kex', 114
renglones) y de llaves de host ('key', 100), tal como están en ssh-audit (commit c5ed3036, 2026-12-12); las de cifrados y MAC
no se han portado todavía. Las guías de endurecimiento son las de servidor de Ubuntu 24.04 (v3) y 26.04 (v1), Debian 12 (v3) y
13 (v1), Rocky 9 (v2) y 10 (v1) y AWS Linux 2023 (v3); hardening_guides.py trae además el aviso Copyright (C) 2025-2026
Joe Testa (la licencia es la misma MIT de arriba). El formato de cada renglón es el de ssh-audit:
  [versiones, fallas, avisos, info]
  versiones: lista; el primer texto es 'OpenSSH,dDROPBEAR,lLIBSSH' desde que existe (p. ej. '9.9,d2025.87'); el 2.º es la
             última versión del SERVIDOR que lo trae (desactivado o retirado) y el 3.º la última del CLIENTE (ver `desde()`).
  fallas / avisos / info: nombres de las constantes FAIL_*, WARN_*, INFO_* de ssh-audit.
Los textos en español son nuestros; los textos en inglés de FAIL/WARN son los de ssh-audit.

Todo aquí es local: no abre conexiones ni escribe nada fuera de la carpeta que se le pase.
"""
from __future__ import annotations

import os
import re

# --- textos (inglés: de ssh-audit; español: nuestro) -------------------------------------------------------------
FAIL = {
    "FAIL_1024BIT_MODULUS": ("using small 1024-bit modulus", "usa un módulo pequeño de 1024 bits"),
    "FAIL_LOGJAM_ATTACK": ("vulnerable to the Logjam attack: https://en.wikipedia.org/wiki/Logjam_(computer_security)",
                           "vulnerable al ataque Logjam"),
    "FAIL_SHA1": ("using broken SHA-1 hash algorithm", "usa SHA-1, que ya está roto"),
    "FAIL_PLAINTEXT": ("no encryption/integrity", "no cifra ni protege la integridad"),
    "FAIL_SMALL_ECC_MODULUS": ("using small ECC modulus", "usa una curva elíptica pequeña"),
    "FAIL_UNKNOWN": ("using unknown algorithm", "usa un algoritmo desconocido"),
    "FAIL_UNTRUSTED": ("using untrusted algorithm developed in secret by a government entity",
                       "usa un algoritmo desarrollado en secreto por una entidad de gobierno, en el que no se puede confiar"),
    "FAIL_UNPROVEN": ("using unproven algorithm", "usa un algoritmo sin respaldo suficiente"),
}
WARN = {
    "WARN_2048BIT_MODULUS": ("2048-bit modulus only provides 112-bits of symmetric strength",
                             "un módulo de 2048 bits solo da 112 bits de fuerza"),
    "WARN_EXPERIMENTAL": ("using experimental algorithm", "es un algoritmo experimental"),
    "WARN_NOT_PQ_SAFE": ("does not provide protection against post-quantum attacks",
                         "no protege contra ataques postcuánticos"),
    "WARN_RNDSIG_KEY": ("using weak random number generator could reveal the key",
                        "un generador de números aleatorios débil podría revelar la llave"),
    "WARN_PQ_NOT_HYBRID": ("uses a PQ algorithm on its own without combining with classical cryptography",
                           "usa un algoritmo postcuántico solo, sin combinarlo con uno clásico"),
}

_F = ("FAIL_1024BIT_MODULUS", "FAIL_LOGJAM_ATTACK", "FAIL_SHA1", "FAIL_SMALL_ECC_MODULUS", "FAIL_UNPROVEN")
NP = "WARN_NOT_PQ_SAFE"
M2048 = "WARN_2048BIT_MODULUS"
NH = "WARN_PQ_NOT_HYBRID"


def _r(ver=(), fallas=(), avisos=(), info=()):
    return (tuple(ver), tuple(fallas), tuple(avisos), tuple(info))


def _ecdh(*fallas):
    return _r((), fallas, (NP,))


# Intercambio de llaves (MASTER_DB['kex'])
_KEX: dict[str, tuple] = {
    "Curve25519SHA256": _r((), (), (NP,), ()),
    "curve25519-sha256": _r(("7.4,d2018.76",), (), (NP,), ("INFO_DEFAULT_OPENSSH_KEX_74_TO_89",)),
    "curve25519-sha256@libssh.org": _r(("6.4,d2013.62,l10.6.0",), (), (NP,), ("INFO_DEFAULT_OPENSSH_KEX_65_TO_73",)),
    "curve448-sha512": _r((), (), (NP,), ()),
    "curve448-sha512@libssh.org": _r((), (), (NP,), ()),
    "diffie-hellman-group14-sha1": _r(("3.9,d0.53,l10.6.0",), ("FAIL_SHA1",), (M2048, NP), ()),
    "diffie-hellman-group14-sha224@ssh.com": _r((), (), (M2048, NP), ()),
    "diffie-hellman-group14-sha256": _r(("7.3,d2016.73",), (), (M2048, NP), ()),
    "diffie-hellman-group14-sha256@ssh.com": _r((), (), (M2048, NP), ()),
    "diffie-hellman-group15-sha256": _r((), (), (NP,), ()),
    "diffie-hellman-group15-sha256@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group15-sha384@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group15-sha512": _r((), (), (NP,), ()),
    "diffie-hellman-group16-sha256": _r((), (), (NP,), ()),
    "diffie-hellman-group16-sha384@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group16-sha512": _r(("7.3,d2016.73",), (), (NP,), ()),
    "diffie-hellman-group16-sha512@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group17-sha512": _r((), (), (NP,), ()),
    "diffie-hellman_group17-sha512": _r((), (), (NP,), ()),
    "diffie-hellman-group18-sha512": _r(("7.3",), (), (NP,), ()),
    "diffie-hellman-group18-sha512@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group1-sha1": _r(("2.3.0,d0.28,l10.2", "6.6", "6.9"), ("FAIL_1024BIT_MODULUS", "FAIL_LOGJAM_ATTACK", "FAIL_SHA1"), (NP,), ("INFO_REMOVED_IN_OPENSSH69",)),
    "diffie-hellman-group1-sha256": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "diffie-hellman-group-exchange-sha1": _r(("2.3.0", "6.6", None), ("FAIL_SHA1",), (NP,), ()),
    "diffie-hellman-group-exchange-sha224@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group-exchange-sha256": _r(("4.4",), (), (NP,), ()),
    "diffie-hellman-group-exchange-sha256@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group-exchange-sha384@ssh.com": _r((), (), (NP,), ()),
    "diffie-hellman-group-exchange-sha512@ssh.com": _r((), (), (NP,), ()),
    "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org": _r((), (), (), ()),
    "ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org": _r((), (), (), ()),
    "ecdh-nistp521-kyber-1024r3-sha512-d00@openquantumsafe.org": _r((), (), (), ()),
    "ecdh-sha2-1.2.840.10045.3.1.1": _r((), ("FAIL_SMALL_ECC_MODULUS",), (NP,), ()),   # NIST P-192 / secp192r1
    "ecdh-sha2-1.2.840.10045.3.1.7": _r((), (), (NP,), ()),   # NIST P-256 / secp256r1
    "ecdh-sha2-1.3.132.0.10": _r((), (), (NP,), ()),   # ECDH over secp256k1 (i.e.: the Bitcoin curve)
    "ecdh-sha2-1.3.132.0.16": _r((), ("FAIL_UNPROVEN",), (NP,), ()),   # sect283k1
    "ecdh-sha2-1.3.132.0.1": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),   # sect163k1
    "ecdh-sha2-1.3.132.0.26": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),   # sect233k1
    "ecdh-sha2-1.3.132.0.27": _r((), ("FAIL_SMALL_ECC_MODULUS",), (NP,), ()),   # sect233r1
    "ecdh-sha2-1.3.132.0.33": _r((), ("FAIL_SMALL_ECC_MODULUS",), (NP,), ()),   # NIST P-224 / secp224r1
    "ecdh-sha2-1.3.132.0.34": _r((), (), (NP,), ()),   # NIST P-384 / secp384r1
    "ecdh-sha2-1.3.132.0.35": _r((), (), (NP,), ()),   # NIST P-521 / secp521r1
    "ecdh-sha2-1.3.132.0.36": _r((), ("FAIL_UNPROVEN",), (NP,), ()),   # sect409k1
    "ecdh-sha2-1.3.132.0.37": _r((), (), (NP,), ()),   # sect409r1
    "ecdh-sha2-1.3.132.0.38": _r((), ("FAIL_UNPROVEN",), (NP,), ()),   # sect571k1
    "ecdh-sha2-4MHB+NBt3AlaSRQ7MnB4cg==": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),   # sect163k1
    "ecdh-sha2-5pPrSUQtIaTjUSt5VZNBjg==": _r((), ("FAIL_SMALL_ECC_MODULUS",), (NP,), ()),   # NIST P-192 / secp192r1
    "ecdh-sha2-9UzNcgwTlEnSCECZa7V1mw==": _r((), (), (NP,), ()),   # NIST P-256 / secp256r1
    "ecdh-sha2-brainpoolp256r1@genua.de": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-brainpoolp384r1@genua.de": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-brainpoolp521r1@genua.de": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-curve25519": _r((), (), (NP,), ()),
    "ecdh-sha2-D3FefCjYoJ/kfXgAyLddYA==": _r((), (), (NP,), ()),   # sect409r1
    "ecdh-sha2-h/SsxnLCtRBh7I9ATyeB3A==": _r((), (), (NP,), ()),   # NIST P-521 / secp521r1
    "ecdh-sha2-m/FtSAmrV4j/Wy6RVUaK7A==": _r((), ("FAIL_UNPROVEN",), (NP,), ()),   # sect409k1
    "ecdh-sha2-mNVwCXAoS1HGmHpLvBC94w==": _r((), ("FAIL_UNPROVEN",), (NP,), ()),   # sect571k1
    "ecdh-sha2-nistb233": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),
    "ecdh-sha2-nistb409": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-nistk163": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),
    "ecdh-sha2-nistk233": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),
    "ecdh-sha2-nistk283": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-nistk409": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-nistp192": _r((), (), (NP,), ()),
    "ecdh-sha2-nistp224": _r((), (), (NP,), ()),
    "ecdh-sha2-nistp256": _r(("5.7,d2013.62,l10.6.0",), (), (NP,), ()),
    "ecdh-sha2-nistp384": _r(("5.7,d2013.62",), (), (NP,), ()),
    "ecdh-sha2-nistp521": _r(("5.7,d2013.62",), (), (NP,), ()),
    "ecdh-sha2-nistt571": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdh-sha2-qCbG5Cn/jjsZ7nBeR7EnOA==": _r((), ("FAIL_SMALL_ECC_MODULUS",), (NP,), ()),   # sect233r1
    "ecdh-sha2-qcFQaMAMGhTziMT0z+Tuzw==": _r((), (), (NP,), ()),   # NIST P-384 / secp384r1
    "ecdh-sha2-VqBg4QRPjxx1EXZdV0GdWQ==": _r((), ("FAIL_SMALL_ECC_MODULUS",), (NP,), ()),   # NIST P-224 / secp224r1
    "ecdh-sha2-wiRIU8TKjMZ418sMqlqtvQ==": _r((), ("FAIL_UNPROVEN",), (NP,), ()),   # sect283k1
    "ecdh-sha2-zD/b3hu/71952ArpUG4OjQ==": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), (NP,), ()),   # sect233k1
    "ecmqv-sha2": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "kexAlgoCurve25519SHA256": _r((), (), (NP,), ()),
    "kexAlgoDH14SHA1": _r((), ("FAIL_SHA1",), (M2048, NP), ()),
    "kexAlgoDH1SHA1": _r((), ("FAIL_1024BIT_MODULUS", "FAIL_LOGJAM_ATTACK", "FAIL_SHA1"), (NP,), ()),
    "kexAlgoECDH256": _r((), (), (NP,), ()),
    "kexAlgoECDH384": _r((), (), (NP,), ()),
    "kexAlgoECDH521": _r((), (), (NP,), ()),
    "m383-sha384@libassh.org": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "m511-sha512@libassh.org": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "rsa1024-sha1": _r((), ("FAIL_1024BIT_MODULUS", "FAIL_SHA1"), (NP,), ()),
    "rsa2048-sha256": _r((), (), (M2048, NP), ()),
    "sm2kep-sha2-nistp256": _r((), ("FAIL_UNTRUSTED",), (NP,), ()),
    "x25519-kyber-512r3-sha256-d00@amazon.com": _r((), (), ("WARN_EXPERIMENTAL",), ()),
    "x25519-kyber512-sha512@aws.amazon.com": _r((), (), ("WARN_EXPERIMENTAL",), ()),
    "ext-info-c": _r(("7.2",), (), (), ("INFO_EXTENSION_NEGOTIATION",)),   # Extension negotiation (RFC 8308)
    "ext-info-s": _r(("9.6",), (), (), ("INFO_EXTENSION_NEGOTIATION",)),   # Extension negotiation (RFC 8308)
    "kex-strict-c-v00@openssh.com": _r((), (), (), ("INFO_STRICT_KEX",)),   # Strict KEX marker (countermeasure for CVE-2023-48795).
    "kex-strict-s-v00@openssh.com": _r((), (), (), ("INFO_STRICT_KEX",)),   # Strict KEX marker (countermeasure for CVE-2023-48795).
    "kexguess2@matt.ucc.asn.au": _r(("d2013.57",), (), (), ("INFO_KEXGUESS2",)),
    "gss-13.3.132.0.10-sha256-*": _r((), ("FAIL_UNKNOWN",), (NP,), ()),
    "gss-curve25519-sha256-*": _r((), (), (NP,), ()),
    "gss-curve448-sha512-*": _r((), (), (NP,), ()),
    "gss-gex-sha1-*": _r((), ("FAIL_SHA1",), (NP,), ()),
    "gss-gex-sha256-*": _r((), (), (NP,), ()),
    "gss-group14-sha1-*": _r((), ("FAIL_SHA1",), (M2048, NP), ()),
    "gss-group14-sha256-*": _r((), (), (M2048, NP), ()),
    "gss-group15-sha512-*": _r((), (), (NP,), ()),
    "gss-group16-sha512-*": _r((), (), (NP,), ()),
    "gss-group17-sha512-*": _r((), (), (NP,), ()),
    "gss-group18-sha512-*": _r((), (), (NP,), ()),
    "gss-group1-sha1-*": _r((), ("FAIL_1024BIT_MODULUS", "FAIL_LOGJAM_ATTACK", "FAIL_SHA1"), (NP,), ()),
    "gss-nistp256-sha256-*": _r((), (), (NP,), ()),
    "gss-nistp384-sha256-*": _r((), (), (NP,), ()),
    "gss-nistp384-sha384-*": _r((), (), (NP,), ()),
    "gss-nistp521-sha512-*": _r((), (), (NP,), ()),
    "mlkem768x25519-sha256": _r(("9.9,d2025.87",), (), (), ("INFO_DEFAULT_OPENSSH_KEX_100", "INFO_HYBRID_PQ_X25519_KEX", "INFO_NIST_PQC_LEVEL_3")),
    "mlkem768nistp256-sha256": _r(("10.5",), (), (), ("INFO_HYBRID_PQ_NISTP_KEX", "INFO_NIST_PQC_LEVEL_3")),   # Not documented in OpenSSH 10.5 release notes, but see: https://github.com/openssh/openssh-portable/blob/V_10_5/kex.h#L61
    "mlkem1024nistp384-sha384": _r((), (), (), ("INFO_HYBRID_PQ_NISTP_KEX", "INFO_NIST_PQC_LEVEL_5")),
    "sntrup4591761x25519-sha512@tinyssh.org": _r(("8.0", "8.4"), (), ("WARN_EXPERIMENTAL",), ("INFO_WITHDRAWN_PQ_ALG",)),
    "sntrup761x25519-sha512": _r(("9.9,d2025.87",), (), (), ("INFO_DEFAULT_OPENSSH_KEX_99", "INFO_HYBRID_PQ_X25519_KEX")),
    "sntrup761x25519-sha512@openssh.com": _r(("8.5,d2025.87",), (), (), ("INFO_DEFAULT_OPENSSH_KEX_90_TO_98", "INFO_HYBRID_PQ_X25519_KEX")),
}

# Llaves de host (MASTER_DB['key'])
_CLAVES: dict[str, tuple] = {
    "dsa2048-sha224@libassh.org": _r((), ("FAIL_UNPROVEN",), (M2048, NP), ()),
    "dsa2048-sha256@libassh.org": _r((), ("FAIL_UNPROVEN",), (M2048, NP), ()),
    "dsa3072-sha256@libassh.org": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "ecdsa-sha2-1.3.132.0.10-cert-v01@openssh.com": _r((), ("FAIL_UNKNOWN",), (NP,), ()),
    "ecdsa-sha2-1.3.132.0.10": _r((), (), ("WARN_RNDSIG_KEY", NP), ()),   # ECDSA over secp256k1 (i.e.: the Bitcoin curve)
    "ecdsa-sha2-curve25519": _r((), (), ("WARN_RNDSIG_KEY", NP), ()),   # ECDSA with Curve25519?  Bizarre...
    "ecdsa-sha2-nistb233": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistb409": _r((), ("FAIL_UNPROVEN",), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistk163": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistk233": _r((), ("FAIL_UNPROVEN", "FAIL_SMALL_ECC_MODULUS"), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistk283": _r((), ("FAIL_UNPROVEN",), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistk409": _r((), ("FAIL_UNPROVEN",), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp224": _r((), ("FAIL_SMALL_ECC_MODULUS",), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp192": _r((), ("FAIL_SMALL_ECC_MODULUS",), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp256": _r(("5.7,d2013.62,l10.6.4",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp256-cert-v01@openssh.com": _r(("5.7",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp384": _r(("5.7,d2013.62,l10.6.4",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp384-cert-v01@openssh.com": _r(("5.7",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp521": _r(("5.7,d2013.62,l10.6.4",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistp521-cert-v01@openssh.com": _r(("5.7",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "ecdsa-sha2-nistt571": _r((), ("FAIL_UNPROVEN",), ("WARN_RNDSIG_KEY", NP), ()),
    "eddsa-e382-shake256@libassh.org": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "eddsa-e521-shake256@libassh.org": _r((), ("FAIL_UNPROVEN",), (NP,), ()),
    "null": _r((), ("FAIL_PLAINTEXT",), (), ()),
    "pgp-sign-dss": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "pgp-sign-rsa": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "rsa-sha2-256": _r(("7.2,d2020.79",), (), (NP,), ()),
    "rsa-sha2-256-cert-v01@openssh.com": _r(("7.8",), (), (NP,), ()),
    "rsa-sha2-512": _r(("7.2",), (), (NP,), ()),
    "rsa-sha2-512-cert-v01@openssh.com": _r(("7.8",), (), (NP,), ()),
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": _r(("8.2",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "sk-ecdsa-sha2-nistp256@openssh.com": _r(("8.2",), (), ("WARN_RNDSIG_KEY", NP), ()),
    "sk-ssh-ed25519-cert-v01@openssh.com": _r(("8.2",), (), (NP,), ()),
    "sk-ssh-ed25519@openssh.com": _r(("8.2",), (), (NP,), ()),
    "spi-sign-rsa": _r((), (), (NP,), ()),
    "spki-sign-dss": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "spki-sign-rsa": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "ssh-dsa": _r((), ("FAIL_1024BIT_MODULUS",), ("WARN_RNDSIG_KEY", NP), ()),
    "ssh-dss": _r(("2.1.0,d0.28,l10.2", "6.9"), ("FAIL_1024BIT_MODULUS",), ("WARN_RNDSIG_KEY", NP), ("INFO_DISABLED_IN_OPENSSH70",)),
    "ssh-dss-cert-v00@openssh.com": _r(("5.4", "6.9"), ("FAIL_1024BIT_MODULUS",), ("WARN_RNDSIG_KEY", NP), ("INFO_DISABLED_IN_OPENSSH70",)),
    "ssh-dss-cert-v01@openssh.com": _r(("5.6", "6.9"), ("FAIL_1024BIT_MODULUS",), ("WARN_RNDSIG_KEY", NP), ()),
    "ssh-dss-sha224@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "ssh-dss-sha256@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "ssh-dss-sha384@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "ssh-dss-sha512@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "ssh-ed25519": _r(("6.5,d2020.79,l10.7.0",), (), (NP,), ()),
    "ssh-ed25519-cert-v01@openssh.com": _r(("6.5",), (), (NP,), ()),
    "ssh-ed448": _r((), (), (NP,), ()),
    "ssh-ed448-cert-v01@openssh.com": _r((), (), (NP,), ("INFO_NEVER_IMPLEMENTED_IN_OPENSSH",)),
    "ssh-gost2001": _r((), ("FAIL_UNTRUSTED",), (NP,), ()),
    "ssh-gost2012-256": _r((), ("FAIL_UNTRUSTED",), (NP,), ()),
    "ssh-gost2012-512": _r((), ("FAIL_UNTRUSTED",), (NP,), ()),
    "ssh-rsa1": _r((), ("FAIL_SHA1",), (NP,), ()),
    "ssh-rsa": _r(("2.5.0,d0.28,l10.2",), ("FAIL_SHA1",), (NP,), ("INFO_DEPRECATED_IN_OPENSSH88",)),
    "ssh-rsa-cert-v00@openssh.com": _r(("5.4", "6.9"), ("FAIL_SHA1",), (NP,), ("INFO_REMOVED_IN_OPENSSH70",)),
    "ssh-rsa-cert-v01@openssh.com": _r(("5.6",), ("FAIL_SHA1",), (NP,), ("INFO_DEPRECATED_IN_OPENSSH88",)),
    "ssh-rsa-sha224@ssh.com": _r((), (), (NP,), ()),
    "ssh-rsa-sha2-256": _r((), (), (NP,), ()),
    "ssh-rsa-sha2-512": _r((), (), (NP,), ()),
    "ssh-rsa-sha256@ssh.com": _r((), (), (NP,), ()),
    "ssh-rsa-sha384@ssh.com": _r((), (), (NP,), ()),
    "ssh-rsa-sha512@ssh.com": _r((), (), (NP,), ()),
    "webauthn-sk-ecdsa-sha2-nistp256@openssh.com": _r(("8.3",), (), (NP,), ()),
    "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": _r(("10.3",), (), (NP,), ()),
    "x509v3-ecdsa-sha2-1.3.132.0.10": _r((), ("FAIL_UNKNOWN",), (), ()),
    "x509v3-ecdsa-sha2-nistp256": _r((), (), (NP,), ()),
    "x509v3-ecdsa-sha2-nistp384": _r((), (), (NP,), ()),
    "x509v3-ecdsa-sha2-nistp521": _r((), (), (NP,), ()),
    "x509v3-rsa2048-sha256": _r((), (), (NP,), ()),
    "x509v3-sign-dss": _r((), ("FAIL_1024BIT_MODULUS",), ("WARN_RNDSIG_KEY", NP), ()),
    "x509v3-sign-dss-sha1": _r((), ("FAIL_1024BIT_MODULUS", "FAIL_SHA1"), (NP,), ()),
    "x509v3-sign-dss-sha224@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "x509v3-sign-dss-sha256@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "x509v3-sign-dss-sha384@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "x509v3-sign-dss-sha512@ssh.com": _r((), ("FAIL_1024BIT_MODULUS",), (NP,), ()),
    "x509v3-sign-rsa": _r((), ("FAIL_SHA1",), (NP,), ()),
    "x509v3-sign-rsa-sha1": _r((), ("FAIL_SHA1",), (NP,), ()),
    "x509v3-sign-rsa-sha224@ssh.com": _r((), (), (NP,), ()),
    "x509v3-sign-rsa-sha256": _r((), (), (NP,), ()),
    "x509v3-sign-rsa-sha256@ssh.com": _r((), (), (NP,), ()),
    "x509v3-sign-rsa-sha384@ssh.com": _r((), (), (NP,), ()),
    "x509v3-sign-rsa-sha512@ssh.com": _r((), (), (NP,), ()),
    "x509v3-ssh-dss": _r((), ("FAIL_1024BIT_MODULUS",), ("WARN_RNDSIG_KEY", NP), ()),
    "x509v3-ssh-rsa": _r((), ("FAIL_SHA1",), (NP,), ("INFO_DEPRECATED_IN_OPENSSH88",)),
    "mldsa-44": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_2",)),
    "mldsa-65": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_3",)),
    "mldsa-87": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_5",)),
    "ssh-mldsa-44": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_2",)),
    "ssh-mldsa-65": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_3",)),
    "ssh-mldsa-87": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_5",)),
    "ssh-mldsa44": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_2",)),
    "ssh-mldsa44-ed25519@openssh.com": _r(("10.4", "10.6"), (), (), ("INFO_NIST_PQC_LEVEL_2", "INFO_REMOVED_IN_OPENSSH106", "INFO_HYBRID_PQ_KEY")),
    "ssh-mldsa44-ed25519": _r(("10.6",), (), (), ("INFO_NIST_PQC_LEVEL_2", "INFO_HYBRID_PQ_KEY")),
    "ssh-mldsa44-ed25519-cert": _r(("10.6",), (), (), ("INFO_NIST_PQC_LEVEL_2", "INFO_HYBRID_PQ_KEY")),
    "ssh-mldsa65": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_3",)),
    "ssh-mldsa87": _r((), (), (NH,), ("INFO_NIST_PQC_LEVEL_5",)),
    # ssh-audit anota que OpenSSH 10.7 aún no sale; los desarrolladores confirmaron que ya se fusionó.
    "ssh-mldsa87-p384": _r(("10.7",), (), (), ("INFO_NIST_PQC_LEVEL_5", "INFO_HYBRID_PQ_KEY")),   # OpenSSH v10.7 is not yet released as of this writing, but developers confirmed this algorithm has been merged.
    "ssh-mldsa87-p384-cert": _r(("10.7",), (), (), ("INFO_NIST_PQC_LEVEL_5", "INFO_HYBRID_PQ_KEY")),   # OpenSSH v10.7 is not yet released as of this writing, but developers confirmed this algorithm has been merged.
    "ssh-xmss-cert-v01@openssh.com": _r(("7.7",), ("WARN_EXPERIMENTAL", "WARN_PQ_NOT_HYBRID"), (), ()),
    "ssh-xmss@openssh.com": _r(("7.7",), ("WARN_EXPERIMENTAL", "WARN_PQ_NOT_HYBRID"), (), ()),
}

MASTER_DB = {"kex": _KEX, "key": _CLAVES}


def _buscar(tipo: str, nombre: str) -> tuple | None:
    tabla = MASTER_DB[tipo]
    if nombre in tabla:
        return tabla[nombre]
    for k, v in tabla.items():   # comodines de ssh-audit: 'gss-group14-sha256-*'
        if k.endswith("*") and nombre.startswith(k[:-1]):
            return v
    return None


def desde(nombre: str, tipo: str = "kex") -> dict | None:
    """Versiones en que apareció el algoritmo: {"openssh": "9.9", "dropbear": "2025.87", "libssh": None, "otras": [...]}.
    El 1.er texto de ssh-audit es 'OPENSSH,dDROPBEAR,lLIBSSH' (desde cuándo existe). Los demás se devuelven tal cual en
    `otras`; según `timeframe.py` de ssh-audit (Timeframe.update y get_till; versión leída el 2026-12-17), el 2.º texto es la
    última versión del servidor que lo trae (desactivado o retirado) y el 3.º la última del cliente; si solo hay dos textos,
    el 2.º vale para los dos. Un None en esa lista significa «sin límite». None si no se conoce."""
    r = _buscar(tipo, nombre)
    if r is None:
        return None
    ver = r[0]
    out: dict = {"openssh": None, "dropbear": None, "libssh": None, "otras": list(ver[1:])}
    if ver:
        for parte in ver[0].split(","):
            if parte.startswith("d"):
                out["dropbear"] = parte[1:]
            elif parte.startswith("l"):
                out["libssh"] = parte[1:]
            elif parte:
                out["openssh"] = parte
    return out


def clasificar(tipo: str, nombre: str) -> dict:
    """Clasifica un algoritmo SSH. `tipo` es "kex" o "key". Devuelve:
    conocido (bool), pq ("hibrido" | "solo_pq" | "no_pq" | "experimental" | "retirado" | None si es desconocido),
    nist (1-5 o None), fallas_es/en, avisos_es/en, info (nombres INFO_* de ssh-audit), desde (ver `desde`)."""
    r = _buscar(tipo, nombre)
    if r is None:
        return {"conocido": False, "pq": None, "nist": None, "fallas_es": [], "fallas_en": [],
                "avisos_es": [], "avisos_en": [], "info": [], "desde": None}
    ver, fallas, avisos, info = r
    # ssh-audit trae dos renglones (ssh-xmss*) con WARN_* en la lista de fallas (así están en su ssh2_kexdb.py, líneas 322-323);
    # se respetan tal cual en la base, y aquí se pasan a los avisos para que no se pierdan.
    avisos = tuple(avisos) + tuple(f for f in fallas if f in WARN)
    fallas = tuple(f for f in fallas if f not in WARN)
    nist = next((int(i.rsplit("_", 1)[1]) for i in info if i.startswith("INFO_NIST_PQC_LEVEL_")), None)
    hibrido = any(i.startswith("INFO_HYBRID_PQ") for i in info)
    if "INFO_WITHDRAWN_PQ_ALG" in info:
        pq = "retirado"
    elif "WARN_EXPERIMENTAL" in avisos and NH in avisos:
        pq = "experimental"        # p. ej. ssh-xmss@openssh.com: PQ solo y experimental, no cuenta como PQ final
    elif nist is not None or hibrido or "kyber" in nombre:
        if "kyber" in nombre:
            pq = "experimental"        # Kyber de openquantumsafe (borrador de antes de ML-KEM): no cuenta como PQ final
        elif hibrido and NH not in avisos:
            pq = "hibrido"
        else:
            pq = "solo_pq"             # PQ sin parte clásica (ssh-audit avisa WARN_PQ_NOT_HYBRID)
    else:
        pq = "no_pq"
    return {"conocido": True, "pq": pq, "nist": nist,
            "fallas_es": [FAIL[f][1] for f in fallas if f in FAIL], "fallas_en": [FAIL[f][0] for f in fallas if f in FAIL],
            "avisos_es": [WARN[w][1] for w in avisos if w in WARN], "avisos_en": [WARN[w][0] for w in avisos if w in WARN],
            "info": list(info), "desde": desde(nombre, tipo)}


def clasificar_lista(tipo: str, nombres: list[str]) -> dict[str, dict]:
    """{nombre: resumen corto} para la evidencia de un hallazgo (sin repetir los textos largos)."""
    out = {}
    for n in nombres:
        c = clasificar(tipo, n)
        out[n] = {"pq": c["pq"] if c["conocido"] else "desconocido",
                  **({"nist": c["nist"]} if c["nist"] else {}),
                  **({"fallas": c["fallas_en"]} if c["fallas_en"] else {})}
    return out


def desconocidos(tipo: str, nombres: list[str]) -> list[str]:
    return [n for n in nombres if not clasificar(tipo, n)["conocido"]]


def es_postcuantico_kex(nombre: str) -> bool:
    """Intercambio híbrido (o ML-KEM/sntrup final) según la base; los borradores Kyber no cuentan."""
    return clasificar("kex", nombre)["pq"] in ("hibrido", "solo_pq")


# --- endurecimiento por distro (en copia, nunca aplicado) --------------------------------------------------------
# Los nombres GSS van SIN asterisco, como en las guías de ssh-audit (en la base MASTER_DB sí llevan `*`: ahí es comodín).
_GSS_KEX = "gss-curve25519-sha256-,gss-group16-sha512-"
_HOSTKEYS = ("sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,"
             "rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256")
# Otro orden (el de Debian 12, Rocky 9 y 10 y AWS Linux 2023 en HostbasedAcceptedAlgorithms; el de Debian 12 también en
# PubkeyAcceptedAlgorithms): primero todos los de Ed25519, luego los de RSA. Son los mismos algoritmos en otro orden.
_HOSTKEYS_ED_PRIMERO = ("sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,"
                        "ssh-ed25519,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-256")
_CIFRADOS = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-gcm@openssh.com,aes128-ctr"
_CA = "sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
_MACS_512 = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
_MACS_256 = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com"
_KEX_SOLO_PQ = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
# KexAlgorithms de Rocky 9 y de la guía de SERVIDOR de AWS Linux 2023 (v3); la guía de cliente de AL2023 trae otro orden
_KEX_ROCKY9 = ("sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,gss-curve25519-sha256-,"
               "diffie-hellman-group16-sha512,gss-group16-sha512-,diffie-hellman-group18-sha512,"
               "diffie-hellman-group-exchange-sha256")

# id (de /etc/os-release), versión mayor -> parámetros de la guía de servidor de ssh-audit (hardening_guides.py).
# Claves opcionales: "moduli" (False: la guía no toca /etc/ssh/moduli), "archivo" (nombre propio dentro de sshd_config.d),
# "solo_pq" (la guía solo trae intercambios postcuánticos), "hostbased" / "pubkey" (orden propio), "hostkey_lineas" y
# "quitar_politica" (Rocky 10).
_GUIAS = {
    ("ubuntu", "24.04"): {
        "nombre": "Ubuntu 24.04", "guia": "Ubuntu 24.04 server, v3 (2025-09-01)", "via": "sshd_config.d",
        "kex": ("sntrup761x25519-sha512@openssh.com,gss-curve25519-sha256-,curve25519-sha256,curve25519-sha256@libssh.org,"
                "diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256,gss-group16-sha512-,"
                "diffie-hellman-group16-sha512"),
        "macs": _MACS_512, "rsa3072": True, "reinicio": "service ssh restart"},
    ("ubuntu", "26.04"): {
        "nombre": "Ubuntu 26.04", "guia": "Ubuntu 26.04 server, v1 (2026-06-14)", "via": "sshd_config.d",
        "kex": _KEX_SOLO_PQ, "solo_pq": True, "moduli": False, "macs": _MACS_512, "rsa3072": True,
        "reinicio": "service ssh restart"},
    ("debian", "12"): {
        "nombre": "Debian 12", "guia": "Debian 12 server, v3 (2025-04-18)", "via": "sshd_config.d",
        "kex": ("sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,"
                "gss-curve25519-sha256-,diffie-hellman-group16-sha512,gss-group16-sha512-,diffie-hellman-group18-sha512,"
                "diffie-hellman-group-exchange-sha256"),
        "macs": _MACS_256, "rsa3072": True, "reinicio": "service ssh restart",
        "hostbased": _HOSTKEYS_ED_PRIMERO, "pubkey": _HOSTKEYS_ED_PRIMERO},
    ("debian", "13"): {
        "nombre": "Debian 13", "guia": "Debian 13 server, v1 (2025-09-01)", "via": "sshd_config.d",
        "archivo": "debian13-tepantli-endurecimiento.conf",
        "kex": _KEX_SOLO_PQ, "solo_pq": True, "moduli": False, "macs": _MACS_512, "rsa3072": True,
        "reinicio": "service ssh restart"},
    ("rocky", "9"): {
        "nombre": "Rocky Linux 9", "guia": "Rocky Linux 9 server, v2 (2024-10-01)", "via": "crypto-policies",
        "kex": _KEX_ROCKY9, "macs": _MACS_256, "rsa3072": True, "reinicio": "systemctl restart sshd",
        "hostbased": _HOSTKEYS_ED_PRIMERO},
    ("rocky", "10"): {
        "nombre": "Rocky Linux 10", "guia": "Rocky Linux 10 server, v1 (2026-06-17)", "via": "sshd_config.d",
        "archivo": "rocky10-tepantli-endurecimiento.conf",
        "kex": _KEX_SOLO_PQ, "solo_pq": True, "moduli": False, "macs": _MACS_256, "rsa3072": True,
        "reinicio": "systemctl restart sshd", "hostbased": _HOSTKEYS_ED_PRIMERO,
        "hostkey_lineas": True, "quitar_politica": "/etc/ssh/sshd_config.d/40-redhat-crypto-policies.conf"},
    ("amzn", "2023"): {
        "nombre": "AWS Linux 2023", "guia": "AWS Linux 2023 server, v3 (2024-10-01)", "via": "crypto-policies",
        "kex": _KEX_ROCKY9, "macs": _MACS_256, "rsa3072": False, "reinicio": "systemctl restart sshd",   # sin RequiredRSASize
        "hostbased": _HOSTKEYS_ED_PRIMERO},
}
_ALIAS_ID = {"linuxmint": "ubuntu", "pop": "ubuntu", "raspbian": "debian", "rhel": "rocky", "almalinux": "rocky",
             "centos": "rocky", "ol": "rocky"}    # familias cercanas: se avisa que la guía es de la distro de referencia

DESTINO_COPIA = {"sshd_config.d": "sshd_config.d/tepantli-endurecimiento.conf",
                 "crypto-policies": "crypto-policies/back-ends/opensshserver.config"}


def leer_os_release(texto: str) -> dict:
    """Lee el texto de /etc/os-release (KEY=valor, con o sin comillas). No lee ningún archivo."""
    d = {}
    for linea in texto.splitlines():
        m = re.match(r'^\s*([A-Z_]+)=(.*?)\s*$', linea)
        if m:
            d[m.group(1)] = m.group(2).strip('"\'')
    return d


def elegir_guia(os_release: dict) -> tuple[dict | None, str | None]:
    """(guía, distro_equivalente) o (None, None). Solo las distros y versiones que ssh-audit trae; para otras no se inventa."""
    id_ = os_release.get("ID", "").lower()
    equiv = None
    if id_ in _ALIAS_ID:
        equiv, id_ = id_, _ALIAS_ID[id_]
    ver = os_release.get("VERSION_ID", "")
    clave_ver = ver if (id_, ver) in _GUIAS else ver.split(".")[0]
    g = _GUIAS.get((id_, clave_ver))
    return g, (equiv if g else None)


def proponer_endurecimiento(os_release_texto: str, idioma: str = "es") -> dict:
    """Propuesta de endurecimiento SSH para el servidor, según la distro (guías de ssh-audit, MIT).
    NO escribe ni ejecuta nada: devuelve {"distro", "archivo", "contenido", "pasos", "avisos"} para guardarlo en una COPIA.
    Si la distro no tiene guía devuelve {"distro": ..., "sin_guia": True}."""
    osr = leer_os_release(os_release_texto)
    g, equiv = elegir_guia(osr)
    nombre = osr.get("PRETTY_NAME") or osr.get("NAME") or "desconocida"
    if g is None:
        return {"distro": nombre, "sin_guia": True,
                "aviso": ("No hay guía de ssh-audit para esta distro o versión; no se inventa una. Distros con guía: "
                          + ", ".join(sorted(v["nombre"] for v in _GUIAS.values())) + "."
                          if idioma != "en" else
                          "ssh-audit has no guide for this distro or version; none is made up. Distros with a guide: "
                          + ", ".join(sorted(v["nombre"] for v in _GUIAS.values())) + ".")}
    lineas = [
        "# PROPUESTA de Tepantli (no aplicada): endurecimiento de SSH, basada en las guías de ssh-audit (MIT,",
        "# Copyright (C) 2017-2026 Joe Testa; 2017 Andris Raugulis). Revisa con `sshd -t` antes de recargar sshd.",
        f"# Guía de referencia: {g['guia']}.",
        "# PROPOSAL by Tepantli (not applied): SSH hardening based on the ssh-audit guides (MIT). Check with `sshd -t`.",
    ]
    if g.get("hostkey_lineas"):     # Rocky 10: la guía pone las líneas HostKey en su propio archivo
        lineas += ["HostKey /etc/ssh/ssh_host_ed25519_key", "HostKey /etc/ssh/ssh_host_rsa_key", ""]
    lineas += [
        f"KexAlgorithms {g['kex']}",
        "",
        f"Ciphers {_CIFRADOS}",
        "",
        f"MACs {g['macs']}",
        "",
        f"HostKeyAlgorithms {_HOSTKEYS}",
        "",
    ]
    if g["rsa3072"]:
        lineas += ["RequiredRSASize 3072", ""]
    lineas += [f"CASignatureAlgorithms {_CA}", "", f"GSSAPIKexAlgorithms {_GSS_KEX}", "",
               f"HostbasedAcceptedAlgorithms {g.get('hostbased', _HOSTKEYS)}", "",
               f"PubkeyAcceptedAlgorithms {g.get('pubkey', _HOSTKEYS)}", ""]
    destino = DESTINO_COPIA[g["via"]]
    if g.get("archivo"):
        destino = "sshd_config.d/" + g["archivo"]
    es = idioma != "en"
    ruta_sis = "/etc/ssh/" + destino if g["via"] == "sshd_config.d" else "/etc/" + destino
    pasos = [
        (f"Copia el archivo propuesto a {ruta_sis}" if es else f"Copy the proposed file to {ruta_sis}"),
    ]
    if g.get("quitar_politica"):
        pasos.insert(0, (f"La guía de Rocky 10 quita primero la política de cifrado de Red Hat (`rm -f {g['quitar_politica']}`); "
                         "hazlo tú, con respaldo del archivo, si quieres que la propuesta mande." if es else
                         f"The Rocky 10 guide first removes the Red Hat crypto policy (`rm -f {g['quitar_politica']}`); "
                         "do it yourself, backing the file up, if you want the proposal to take effect."))
    if g.get("moduli", True):
        pasos.append(
            "Quita los módulos Diffie-Hellman chicos (menos de 3072 bits): "
            "`awk '$5 >= 3071' /etc/ssh/moduli > /etc/ssh/moduli.safe && mv /etc/ssh/moduli.safe /etc/ssh/moduli`"
            if es else
            "Remove the small Diffie-Hellman moduli (under 3072 bits): "
            "`awk '$5 >= 3071' /etc/ssh/moduli > /etc/ssh/moduli.safe && mv /etc/ssh/moduli.safe /etc/ssh/moduli`")
    pasos.append(
        "Revisa la configuración con `sshd -t`; si no marca error, reinicia con "
        f"`{g['reinicio']}`. Mantén abierta otra sesión SSH mientras pruebas."
        if es else
        f"Check the configuration with `sshd -t`; if it reports no error, restart with `{g['reinicio']}`. "
        "Keep another SSH session open while you test.")
    if not g.get("solo_pq"):
        pasos.append(
            "Si tu OpenSSH es 9.9 o más nuevo, pon `mlkem768x25519-sha256` primero en KexAlgorithms (es el postcuántico "
            "híbrido estándar); con versiones anteriores déjalo como está." if es else
            "If your OpenSSH is 9.9 or newer, put `mlkem768x25519-sha256` first in KexAlgorithms (the standard hybrid "
            "post-quantum exchange); on older versions leave it as is.")
    avisos = []
    if equiv:
        avisos.append((f"Tu distro ({nombre}) se parece a {g['nombre']}; se usó esa guía. Confírmalo." if es else
                       f"Your distro ({nombre}) is close to {g['nombre']}; that guide was used. Please confirm."))
    if g.get("solo_pq"):
        avisos.append("Esta guía deja SOLO intercambios de llaves postcuánticos: un cliente sin ninguno (según ssh-audit, "
                      "OpenSSH anterior a 8.5) dejará de poder entrar. Pruébalo con otra sesión abierta."
                      if es else
                      "This guide leaves ONLY post-quantum key exchanges: a client with none of them (per ssh-audit, OpenSSH "
                      "older than 8.5) will no longer be able to log in. Test it with another session open.")
    if not g["rsa3072"]:
        avisos.append("La guía de ssh-audit para esta distro no trae RequiredRSASize." if es else
                      "The ssh-audit guide for this distro has no RequiredRSASize.")
    avisos.append("La guía de ssh-audit trae además pasos que Tepantli no propone: regenerar las llaves de host, agregar las líneas "
                  "HostKey (en las guías que las piden fuera de este archivo) y limitar las conexiones nuevas contra DHEat. "
                  "Revísalos en la guía original." if es else
                  "The ssh-audit guide also has steps that Tepantli does not propose: regenerating the host keys, adding the "
                  "HostKey lines (in the guides that ask for them outside this file) and rate-limiting new connections against "
                  "DHEat. Check them in the original guide.")
    avisos.append("Los nombres de algoritmos de la guía se tomaron de ssh-audit (commit c5ed303, 2026-12-12; leído el 2026-12-17); "
                  "contrástalos con la versión vigente antes de aplicar." if es else
                  "Algorithm names come from ssh-audit (commit c5ed303, 2026-12-12; read on 2026-12-17); compare with the "
                  "current version before applying.")
    return {"distro": nombre, "guia": g["guia"], "via": g["via"], "archivo": destino,
            "contenido": "\n".join(lineas), "pasos": pasos, "avisos": avisos, "sin_guia": False}


def escribir_propuesta(prop: dict, carpeta: str) -> str:
    """Guarda la propuesta DENTRO de `carpeta` (una copia: nunca en /etc). Devuelve la ruta del archivo."""
    if prop.get("sin_guia"):
        raise ValueError(prop["aviso"])
    base = os.path.realpath(carpeta)
    ruta = os.path.realpath(os.path.join(base, prop["archivo"]))
    if os.path.commonpath([base, ruta]) != base:
        raise ValueError("la ruta de la propuesta se sale de la carpeta de copia")
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8", newline="\n") as f:
        f.write(prop["contenido"])
    return ruta
