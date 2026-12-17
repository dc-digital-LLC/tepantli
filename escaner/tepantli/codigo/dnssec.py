"""Reglas de DNSSEC en archivos (PQC-DNSSEC-*): zonas, salida de `dnssec-keygen` y `named.conf` de BIND.

Solo lee texto, sin red. Qué mira:
- Archivos de zona (`*.zone`, `db.*`, `db.*.signed`) y llaves públicas de `dnssec-keygen` (`Knombre.+013+12345.key`):
  registros DNSKEY, CDNSKEY, DS, CDS y RRSIG por número (o nombre) de algoritmo, y TLSA (DANE, solo informativo).
- `named.conf` (y `named.conf.*`): `dnssec-policy` (el algoritmo de sus `keys`) y `auto-dnssec`.
No se guarda ni se repite el material de la llave: del DNSKEY solo queda el principio de la línea.

Fuentes (clones de solo lectura, R19.36; ver project docs y the pending-items list §37):
- BIND 9 (isc-projects/bind9, `e140ded`): `lib/dns/include/dns/keyvalues.h` (números de algoritmo, MLDSA44 = 18),
  `lib/dns/rcode.c` (nombres), `doc/arm/reference.rst` (dnssec-policy: la política `default` usa ECDSAP256SHA256;
  `algorithm` acepta nombre o número) y `doc/changelog/changelog-history.rst` (`auto-dnssec` desaprobado y luego quitado),
  `bin/dnssec/dnssec-keygen.rst` (nombre de los `.key`).
- NLnetLabs/ldns (`dane.h`): significado de uso, selector y tipo de coincidencia de TLSA (RFC 6698).
- Las categorías MUST NOT / NOT RECOMMENDED vienen de RFC 8624 tal como las dejó la ronda R4.13 en `red/dns.py`;
  el RFC y el registro IANA no se pudieron abrir en esta ronda (por confirmar).

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re
from typing import Optional

from .. import dnssec_algoritmos as _TABLA
from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

NO_HAY_PQC = ("Todavía no hay un algoritmo DNSSEC postcuántico estándar (BIND 9 trae `MLDSA44`, número 18, como "
              "experimental). ")
NO_HAY_PQC_EN = ("There is still no standard post-quantum DNSSEC algorithm (BIND 9 ships `MLDSA44`, number 18, as "
                 "experimental). ")

T: dict[str, tuple[str, str, str, str]] = {
    "ALG_VIEJO": (
        "{d}: el algoritmo DNSSEC {v} es obsoleto o usa SHA-1/MD5 (RFC 8624, reemplazado por RFC 9904: no se debe usar para firmar) y además no es postcuántico.",
        "Cambia las llaves a ECDSAP256SHA256 (13) o ED25519 (15) con tu proveedor de DNS o con `dnssec-policy`, y haz el cambio de algoritmo con doble firma para no romper la validación. " + NO_HAY_PQC,
        "{d}: the DNSSEC algorithm {v} is obsolete or uses SHA-1/MD5 (RFC 8624, replaced by RFC 9904: must not be used to sign) and is not post-quantum.",
        "Move the keys to ECDSAP256SHA256 (13) or ED25519 (15) with your DNS provider or `dnssec-policy`, and do the algorithm rollover with double signing so validation does not break. " + NO_HAY_PQC_EN,
    ),
    "ALG_RSA": (
        "{d}: usa {v} (RSA con SHA-2). Es el DNSSEC clásico más común: una computadora cuántica podría falsificar tus firmas. " + NO_HAY_PQC,
        "No hay nada postcuántico estándar a donde cambiar hoy. Si puedes, pasa a ECDSAP256SHA256 (13) o ED25519 (15), que dan respuestas más pequeñas, y vigila el estándar del IETF.",
        "{d}: uses {v} (RSA with SHA-2). It is the most common classical DNSSEC: a quantum computer could forge your signatures. " + NO_HAY_PQC_EN,
        "There is nothing standard and post-quantum to move to today. If you can, move to ECDSAP256SHA256 (13) or ED25519 (15), which give smaller answers, and watch the IETF standard.",
    ),
    "ALG_ECDSA": (
        "{d}: usa {v} (ECDSA). Una computadora cuántica podría falsificar estas firmas. " + NO_HAY_PQC,
        "Nada que cambiar hoy: ECDSAP256SHA256 (13) es la recomendación actual. Vigila el estándar postcuántico del IETF y planea el cambio de algoritmo (doble firma).",
        "{d}: uses {v} (ECDSA). A quantum computer could forge these signatures. " + NO_HAY_PQC_EN,
        "Nothing to change today: ECDSAP256SHA256 (13) is the current recommendation. Watch the IETF post-quantum standard and plan the algorithm rollover (double signing).",
    ),
    "ALG_EDDSA": (
        "{d}: usa {v} (EdDSA). Una computadora cuántica podría falsificar estas firmas. " + NO_HAY_PQC,
        "Nada que cambiar hoy: ED25519 (15) es una buena elección clásica. Vigila el estándar postcuántico del IETF y planea el cambio de algoritmo (doble firma).",
        "{d}: uses {v} (EdDSA). A quantum computer could forge these signatures. " + NO_HAY_PQC_EN,
        "Nothing to change today: ED25519 (15) is a good classical choice. Watch the IETF post-quantum standard and plan the algorithm rollover (double signing).",
    ),
    "ALG_PQ": (
        "{d}: usa {v}, firma postcuántica ML-DSA-44 (número 18 en BIND 9). Todavía no es un estándar del IETF y pocos resolvedores la validan.",
        "Nada que cambiar; confirma que tus resolvedores y tu proveedor de DNS la validan antes de depender de ella, y conserva una firma clásica mientras tanto.",
        "{d}: uses {v}, the ML-DSA-44 post-quantum signature (number 18 in BIND 9). It is not an IETF standard yet and few resolvers validate it.",
        "Nothing to change; confirm your resolvers and DNS provider validate it before relying on it, and keep a classical signature meanwhile.",
    ),
    "ALG_DESCONOCIDO": (
        "{d}: el número de algoritmo DNSSEC {v} no está en la lista confirmada de esta herramienta, así que no se puede evaluar. Queda por confirmar.",
        "Búscalo en el registro de algoritmos DNSSEC de IANA. Si no es postcuántico, trátalo como clásico.",
        "{d}: the DNSSEC algorithm number {v} is not in this tool's confirmed list, so it cannot be assessed. It is left to be confirmed.",
        "Look it up in the IANA DNSSEC algorithm registry. If it is not post-quantum, treat it as classical.",
    ),
    "DS_SHA1": (
        "El registro DS usa el digest 1 (SHA-1): es débil hoy (RFC 8624 no lo recomienda; por confirmar).",
        "Publica el DS con SHA-256 (digest 2) o SHA-384 (digest 4) en tu registrador.",
        "The DS record uses digest type 1 (SHA-1): it is weak today (RFC 8624 does not recommend it; to be confirmed).",
        "Publish the DS with SHA-256 (digest type 2) or SHA-384 (digest type 4) at your registrar.",
    ),
    "TLSA": (
        "Registro TLSA (DANE): uso {v}. Es informativo: lo que protege depende de la llave del certificado al que apunta (hoy clásica) y de DNSSEC.",
        "Nada que hacer ahora. Cuando cambies el certificado a uno postcuántico, actualiza el TLSA (con selector 1 y SHA-256 el cambio de certificado con la misma llave no lo rompe).",
        "TLSA record (DANE): {v}. Informational: what it protects depends on the key of the certificate it points to (classical today) and on DNSSEC.",
        "Nothing to do now. When you move the certificate to a post-quantum one, update the TLSA (with selector 1 and SHA-256, renewing the certificate with the same key does not break it).",
    ),
    "POL_VIEJO": (
        "{d} fija el algoritmo {v}: obsoleto, con SHA-1 o con una llave RSA menor de 2048 bits, y no postcuántico.",
        "Usa `algorithm ecdsap256sha256;` (o `ed25519`) y haz el cambio con el procedimiento de cambio de algoritmo de BIND. " + NO_HAY_PQC,
        "{d} sets the algorithm {v}: obsolete, with SHA-1 or with an RSA key under 2048 bits, and not post-quantum.",
        "Use `algorithm ecdsap256sha256;` (or `ed25519`) and change it with BIND's algorithm rollover procedure. " + NO_HAY_PQC_EN,
    ),
    "POL_CLASICO": (
        "{d} fija el algoritmo {v}: clásico, una computadora cuántica podría falsificar las firmas. " + NO_HAY_PQC,
        "Nada que cambiar hoy; planea el cambio de algoritmo cuando exista el estándar postcuántico del IETF y tus resolvedores lo validen.",
        "{d} sets the algorithm {v}: classical, a quantum computer could forge the signatures. " + NO_HAY_PQC_EN,
        "Nothing to change today; plan the algorithm rollover when the IETF post-quantum standard exists and your resolvers validate it.",
    ),
    "POL_PQ": (
        "{d} fija el algoritmo {v}: firma postcuántica ML-DSA-44, todavía experimental en BIND 9 y sin estándar del IETF.",
        "Nada que cambiar; confirma que tus resolvedores la validan y conserva un respaldo clásico mientras tanto.",
        "{d} sets the algorithm {v}: the ML-DSA-44 post-quantum signature, still experimental in BIND 9 and with no IETF standard.",
        "Nothing to change; confirm your resolvers validate it and keep a classical fallback meanwhile.",
    ),
    "POL_DEFAULT": (
        "`dnssec-policy default`: según la documentación de BIND 9 firma con una sola llave CSK ECDSAP256SHA256 (13): clásico. " + NO_HAY_PQC,
        "Nada que cambiar hoy. Si quieres controlar el algoritmo, define tu propia `dnssec-policy` con una llave `csk lifetime unlimited algorithm ecdsap256sha256;` en su bloque `keys` (la política `default` puede cambiar entre versiones).",
        "`dnssec-policy default`: per the BIND 9 documentation it signs with a single ECDSAP256SHA256 (13) CSK: classical. " + NO_HAY_PQC_EN,
        "Nothing to change today. To control the algorithm, define your own `dnssec-policy` with a `csk lifetime unlimited algorithm ecdsap256sha256;` key in its `keys` block (the `default` policy may change between versions).",
    ),
    "AUTO_DNSSEC": (
        "`auto-dnssec {v}` es la forma vieja de firmar con BIND: está desaprobada y las versiones nuevas ya la quitaron. El algoritmo depende de las llaves que generaste a mano con `dnssec-keygen`.",
        "Migra a `dnssec-policy` (BIND 9.16 o más nuevo): ahí el algoritmo queda escrito en la política y se puede cambiar. Revisa con `dnssec-keygen -a` qué algoritmo tienen hoy tus llaves.",
        "`auto-dnssec {v}` is the old way of signing with BIND: it is deprecated and newer versions removed it. The algorithm depends on the keys you generated by hand with `dnssec-keygen`.",
        "Migrate to `dnssec-policy` (BIND 9.16 or newer): there the algorithm is written in the policy and can be changed. Check with `dnssec-keygen -a` which algorithm your keys use today.",
    ),
}

# Tabla única compartida con `red/dns.py`: `tepantli/dnssec_algoritmos.py` (R19.43). Clases de aquí = su `familia`.
ALG = {n: (a.nombre, a.familia) for n, a in _TABLA.ALGORITMOS.items() if a.familia != "por_confirmar"}
POR_NOMBRE = _TABLA.POR_NOMBRE
REGLA_ALG = {"viejo": ("PQC-DNSSEC-001", "rojo", "ALG_VIEJO"), "rsa": ("PQC-DNSSEC-002", "amarillo", "ALG_RSA"),
             "ecdsa": ("PQC-DNSSEC-003", "amarillo", "ALG_ECDSA"), "eddsa": ("PQC-DNSSEC-004", "amarillo", "ALG_EDDSA"),
             "pq": ("PQC-DNSSEC-005", "verde", "ALG_PQ")}
REGLA_POL = {"viejo": ("PQC-DNSSEC-020", "rojo", "POL_VIEJO"), "rsa": ("PQC-DNSSEC-021", "amarillo", "POL_CLASICO"),
             "ecdsa": ("PQC-DNSSEC-021", "amarillo", "POL_CLASICO"), "eddsa": ("PQC-DNSSEC-021", "amarillo", "POL_CLASICO"),
             "pq": ("PQC-DNSSEC-022", "verde", "POL_PQ")}
TLSA_USO = {0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}
TLSA_SEL = {0: "certificado completo", 1: "SubjectPublicKeyInfo"}
TLSA_COIN = {0: "contenido completo", 1: "SHA-256", 2: "SHA-512"}

_RE_NOMBRE_KEY = re.compile(r"^K.+\.\+(\d{3})\+\d{5}\.key$", re.I)
_RE_DNSKEY = re.compile(r"\b(C?DNSKEY)\s+(\d+)\s+(\d+)\s+([A-Za-z0-9_-]+)(?=\s|$|\()", re.I)
_RE_DS = re.compile(r"\b(C?DS)\s+(\d+)\s+([A-Za-z0-9_-]+)\s+(\d+)(?=\s|$|\()", re.I)
_RE_RRSIG = re.compile(r"\bRRSIG\s+[A-Za-z0-9]+\s+([A-Za-z0-9_-]+)\s+\d+\s", re.I)
_RE_TLSA = re.compile(r"\bTLSA\s+(\d+)\s+(\d+)\s+(\d+)\s+\S", re.I)
_RE_POLITICA = re.compile(r"^\s*dnssec-policy\s+\"?([A-Za-z0-9_.-]+)\"?\s*\{", re.I)
_RE_POL_USO = re.compile(r"(?:^|[\s{;])dnssec-policy\s+\"?([A-Za-z0-9_.-]+)\"?\s*;", re.I)
_RE_ALG_POL = re.compile(r"\balgorithm\s+\"?([A-Za-z0-9_-]+)\"?(?:\s+(\d+))?\s*;", re.I)
_RE_AUTO = re.compile(r"(?:^|[\s{;])auto-dnssec\s+(maintain|allow)\s*;", re.I)


def es_archivo_dnssec(nombre: str) -> bool:
    """¿Por su nombre es una zona, una llave de dnssec-keygen o el named.conf de BIND?"""
    n = nombre.lower()
    return n.startswith(("named.conf", "db.")) or n.endswith((".zone", ".zone.signed")) or bool(_RE_NOMBRE_KEY.match(nombre))


def _numero(tok: str) -> Optional[int]:
    t = tok.strip().lower()
    if t.isdigit():
        return int(t)
    return POR_NOMBRE.get(t)


def _recortar(linea: str) -> str:
    """Quita el material de la llave: DNSKEY queda como `... DNSKEY 257 3 13 (llave omitida)`."""
    m = re.search(r"\b(C?DNSKEY\s+\d+\s+\d+\s+\S+)", linea, re.I)
    return (linea[:m.end()].strip() + " (llave omitida)")[:200] if m else linea.strip()[:200]


def _alg_texto(num: Optional[int], tok: str) -> tuple[str, str, Optional[int]]:
    """(texto para el aviso, clase, número)."""
    if num in ALG:
        return f"{ALG[num][0]} ({num})", ALG[num][1], num
    return f"{tok}", "desconocido", num


def _zona(lineas: list[str], s: _Salida, cub: set[int], rel: str) -> None:
    nombre_key = _RE_NOMBRE_KEY.match(rel.rsplit("/", 1)[-1])
    vistos: dict[tuple, int] = {}
    for i, l in enumerate(lineas):
        if not l.strip():
            continue
        num = i + 1
        origen = alg_tok = None
        m = _RE_DNSKEY.search(l)
        if m:
            origen, alg_tok = m.group(1).upper(), m.group(4)
        else:
            m = _RE_DS.search(l)
            if m:
                origen, alg_tok = m.group(1).upper(), m.group(3)
                if m.group(4) == "1":
                    s.add(num, "PQC-DNSSEC-007", "amarillo", "DS con SHA-1", "SHA1", "hash", _t("DS_SHA1"), "dnssec", registro=origen)
                    cub.add(num)
            else:
                m = _RE_RRSIG.search(l)
                if m:
                    origen, alg_tok = "RRSIG", m.group(1)
        if origen:
            cub.add(num)
            n = _numero(alg_tok)
            if n is None and nombre_key and origen.endswith("DNSKEY"):
                n = int(nombre_key.group(1))
            etiqueta, clase, n = _alg_texto(n, alg_tok)
            clave = (origen, n if n is not None else alg_tok)
            if clave in vistos:                         # un RRSIG por conjunto de registros: se avisa una vez por algoritmo
                s.hallazgos[vistos[clave]].evidencia["apariciones"] = s.hallazgos[vistos[clave]].evidencia.get("apariciones", 1) + 1
                continue
            d = f"Registro {origen}"
            if clase == "desconocido":
                s.add(num, "PQC-DNSSEC-006", "amarillo", f"algoritmo {alg_tok}", "DNSSEC", "signature",
                      _t("ALG_DESCONOCIDO", d=d, v=alg_tok), "dnssec", registro=origen, algoritmo_numero=n)
            else:
                regla, nivel, clave_t = REGLA_ALG[clase]
                s.add(num, regla, nivel, etiqueta, "DNSSEC" if clase != "pq" else "PQ", "signature",
                      _t(clave_t, d=d, v=etiqueta), "dnssec", registro=origen, algoritmo_numero=n,
                      nota_rfc8624="NOT RECOMMENDED para firmar" if n == 10 else None)
            vistos[clave] = len(s.hallazgos) - 1
            if origen.endswith("DNSKEY"):
                s.hallazgos[-1].fragmento = _recortar(l)
            continue
        t = _RE_TLSA.search(l)
        if t:
            u, se, co = (int(t.group(k)) for k in (1, 2, 3))
            desc = (f"{u} ({TLSA_USO.get(u, 'uso desconocido')}), selector {se} ({TLSA_SEL.get(se, 'desconocido')}), "
                    f"coincidencia {co} ({TLSA_COIN.get(co, 'desconocida')})")
            s.add(num, "PQC-DNSSEC-010", "verde", f"TLSA {u} {se} {co}", "DANE", "hash", _t("TLSA", v=desc), "dnssec",
                  uso=u, selector=se, coincidencia=co)
            cub.add(num)


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


def _bind(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    dentro, prof = None, 0
    definidas = set()
    for l in lineas:
        m = _RE_POLITICA.match(l)
        if m:
            definidas.add(m.group(1).lower())
    for i, l in enumerate(lineas):
        num = i + 1
        if dentro is None:
            m = _RE_POLITICA.match(l)
            if m:
                dentro, prof = m.group(1), 0
            else:
                a = _RE_AUTO.search(l)
                if a:
                    s.add(num, "PQC-DNSSEC-030", "amarillo", f"auto-dnssec {a.group(1)}", "DNSSEC", "signature",
                          _t("AUTO_DNSSEC", v=a.group(1).lower()), "bind", directiva="auto-dnssec")
                    cub.add(num)
                    continue
                u = _RE_POL_USO.search(l)
                if u and u.group(1).lower() == "default" and "default" not in definidas:
                    s.add(num, "PQC-DNSSEC-023", "amarillo", "ECDSAP256SHA256 (13) por defecto", "DNSSEC", "signature",
                          _t("POL_DEFAULT"), "bind", directiva="dnssec-policy", politica="default", algoritmo_numero=13)
                    cub.add(num)
                continue
        if dentro is not None:
            for a in _RE_ALG_POL.finditer(l):
                n = _numero(a.group(1))
                bits = int(a.group(2)) if a.group(2) else None
                etiqueta, clase, n = _alg_texto(n, a.group(1))
                d = f"`dnssec-policy {dentro}`"
                if clase == "desconocido":
                    s.add(num, "PQC-DNSSEC-006", "amarillo", f"algoritmo {a.group(1)}", "DNSSEC", "signature",
                          _t("ALG_DESCONOCIDO", d=d, v=a.group(1)), "bind", directiva="dnssec-policy", politica=dentro)
                else:
                    if clase == "rsa" and bits is not None and bits < 2048:
                        clase, etiqueta = "viejo", f"{etiqueta}, {bits} bits"
                    regla, nivel, clave_t = REGLA_POL[clase]
                    s.add(num, regla, nivel, etiqueta, "DNSSEC" if clase != "pq" else "PQ", "signature",
                          _t(clave_t, d=d, v=etiqueta), "bind", directiva="dnssec-policy", politica=dentro,
                          algoritmo_numero=n)
                cub.add(num)
            prof += l.count("{") - l.count("}")
            if prof < 0 or (prof == 0 and "}" in l):
                dentro = None


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-DNSSEC-*, líneas que cubren las reglas: el motor no les aplica las genéricas)."""
    nombre = rel.rsplit("/", 1)[-1]
    if not es_archivo_dnssec(nombre):
        return [], set()
    crudas = texto.splitlines()
    lineas = limpiar_comentarios(texto, "tf") if nombre.lower().startswith("named.conf") else [
        l.split(";", 1)[0] for l in crudas]
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    if nombre.lower().startswith("named.conf"):
        _bind(lineas, s, cub)
    else:
        _zona(lineas, s, cub, rel)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub
