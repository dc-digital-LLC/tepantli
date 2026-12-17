"""`pqc-scan importar ARCHIVO`: convierte en hallazgos de Tepantli lo que otra herramienta YA midió (R36 / O-065, punto #14).

Formatos (se detectan solos o con --formato):
  - cbom      CBOM de CycloneDX 1.6 o 1.7 (`pqc-scan`, CBOMkit, sonar-cryptography, un proveedor, tu PAC...).
  - testssl   JSON de testssl.sh (`--jsonfile` plano o `--jsonfile-pretty`).
  - ssh-audit JSON de ssh-audit (`-j` / `-jj`).
  - sslyze    JSON de sslyze (`--json_out`).

NUNCA corre esas herramientas ni se conecta a nada: solo lee el archivo. Lector PROPIO, escrito desde cero: testssl.sh (GPL-2.0)
y sslyze (AGPL-3.0) NO se copian ni se importan; de ellos solo se lee su formato de salida público, documentado:
  testssl.sh  https://raw.githubusercontent.com/testssl/testssl.sh/3.2/doc/testssl.1.md  (leído el 2026-12-17): cada entrada trae
              `id`, `ip`, `port`, `severity`, `finding`; ids como SSLv2, SSLv3, TLS1, TLS1_1, TLS1_2, TLS1_3,
              cert_signatureAlgorithm, cert_keySize. El JSON «pretty» agrupa las entradas por sección.
  sslyze      https://raw.githubusercontent.com/nabla-c0d3/sslyze/release/sslyze/json/json_output.py y
              .../sslyze/plugins/supported_groups_plugin.py (leídos el 2026-12-17): `server_scan_results[].server_location`,
              `scan_result.<ssl_2_0|ssl_3_0|tls_1_0|tls_1_1|tls_1_2|tls_1_3>_cipher_suites.result`, `scan_result.supported_groups.result`
              (`supported_post_quantum_groups`, `supports_post_quantum_key_exchange`).
  ssh-audit   https://raw.githubusercontent.com/jtesta/ssh-audit/master/src/ssh_audit/ssh_audit.py (MIT; leído el 2026-12-17):
              `banner.raw`, `target`, y las listas `kex` y `key` con `algorithm` y `notes`.
  CycloneDX   esquema 1.7.2 guardado en tests/datos/cyclonedx/: `components[].cryptoProperties.assetType == "algorithm"`.
Los nombres exactos de campo que no se pudieron confirmar de primera mano (p. ej. `cipher_suite.name` de sslyze y el texto de
`finding` de testssl.sh) se leen con tolerancia y quedan en project docs.

Lector seguro: sin enlaces simbólicos, tamaño máximo, JSON con profundidad limitada; formato desconocido = error claro ES/EN.
Cada hallazgo lleva `evidencia.origen = "importado"` con la herramienta y el archivo (nada de código ni llaves). Lo que no se
puede clasificar queda con `evidencia.estado = "desconocido"` (nunca verde).
"""
from __future__ import annotations

import argparse
import json
import os
import re

from ..modelo import Hallazgo, Resultado
from ..seguro import JsonDemasiado, cargar_json_tope, limpio
from . import ssh as _ssh, tls as _tls
from ..importar_textos import _HERR, _REGLA, T, clasificar  # noqa: F401

MAX_BYTES = 16 * 1024 * 1024   # S38-09: 50 MB de `[[],[],…]` pedían 1.3 GB de memoria; un testssl/CBOM real pesa mucho menos
MAX_ENTRADAS = 200000
FORMATOS = ("cbom", "testssl", "ssh-audit", "sslyze")


class ImportarInvalido(ValueError):
    pass


def _err(es: str, en: str) -> ImportarInvalido:
    return ImportarInvalido(f"{es} / {en}")


# --------------------------------------------------------------------------- lectura segura
def leer_json(ruta: str):
    if os.path.islink(ruta):
        raise _err(f"{os.path.basename(ruta)} es un enlace simbólico; no se sigue", f"{os.path.basename(ruta)} is a symbolic link; it is not followed")
    try:
        tam = os.path.getsize(ruta)
    except OSError as e:
        raise _err(f"no pude abrir el archivo: {e.strerror or e}", f"could not open the file: {e.strerror or e}") from None
    if not os.path.isfile(ruta):
        raise _err("la ruta no es un archivo", "the path is not a file")
    if tam > MAX_BYTES:
        raise _err(f"el archivo pesa más de {MAX_BYTES // (1024 * 1024)} MB; no se lee", f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB; it is not read")
    with open(ruta, "rb") as f:
        crudo = f.read(MAX_BYTES + 1)
    try:
        return cargar_json_tope(crudo, MAX_BYTES, nombre=os.path.basename(ruta), errores="replace")
    except JsonDemasiado as e:   # R42 (O-088)
        raise _err(e.es, e.en) from None
    except (ValueError, RecursionError):
        raise _err("el archivo no es un JSON válido", "the file is not valid JSON") from None


def _entradas_testssl(nodo, out: list, prof: int = 0) -> None:
    """Junta, a cualquier profundidad (plano o «pretty»), los diccionarios con `id` y `finding`."""
    if prof > 8 or len(out) > MAX_ENTRADAS:
        return
    if isinstance(nodo, dict):
        if isinstance(nodo.get("id"), str) and "finding" in nodo:
            out.append(nodo)
            return
        for v in nodo.values():
            _entradas_testssl(v, out, prof + 1)
    elif isinstance(nodo, list):
        for v in nodo:
            _entradas_testssl(v, out, prof + 1)


def detectar(datos) -> str | None:
    if isinstance(datos, dict):
        if datos.get("bomFormat") == "CycloneDX":
            return "cbom"
        if isinstance(datos.get("server_scan_results"), list):
            return "sslyze"
        if isinstance(datos.get("kex"), list) and isinstance(datos.get("key"), list):
            return "ssh-audit"
    ent: list = []
    _entradas_testssl(datos, ent)
    if ent and any(e["id"] in ("service", "scanTime", "engine_problem") or e["id"].startswith(("TLS", "SSL", "cert", "cipher")) for e in ent):
        return "testssl"
    return None




def _l(valor, tope: int = 80) -> str:
    """S38-09 (3), R40: nombre/objetivo que viene de un archivo ajeno: sin controles ni invisibles (`limpio`) y con tope."""
    return limpio(str(valor).strip(), tope)


def _origen(formato: str, archivo: str, **extra) -> dict:
    return {"origen": "importado", "herramienta": _HERR[formato], "archivo_importado": archivo, **extra}


def _hallazgo_algoritmo(nombre: str, formato: str, archivo: str, categoria: str, objetivo: str | None, extra: dict) -> Hallazgo:
    clase = clasificar(nombre)
    regla, nivel, clave = _REGLA[clase]
    ee, ea, ne, na = T[clave]
    nombre = _l(nombre, 80)
    objetivo = _l(objetivo, 200) if objetivo else objetivo
    ev = _origen(formato, archivo, clase=clase, **extra)
    if clave == "DESCONOCIDO":
        ev["estado"] = "desconocido"
    return Hallazgo(regla=regla, nivel=nivel, categoria=categoria, algoritmo=nombre, objetivo=objetivo or archivo, evidencia=ev,
                    explicacion_es=ee.format(herramienta=_HERR[formato], alg=nombre), arreglo_es=ea,
                    explicacion_en=ne.format(herramienta=_HERR[formato], alg=nombre), arreglo_en=na)


def _marcar(hs: list[Hallazgo], formato: str, archivo: str, extra: dict | None = None) -> list[Hallazgo]:
    """A los hallazgos que vienen de las reglas de red existentes se les anota de dónde vinieron."""
    for h in hs:
        h.evidencia.update(_origen(formato, archivo, **(extra or {})))
    return hs


# --------------------------------------------------------------------------- CBOM
def desde_cbom(doc: dict, archivo: str) -> list[Hallazgo]:
    ver = str(doc.get("specVersion", ""))
    if ver not in ("1.6", "1.7"):
        raise _err(f"CBOM con specVersion «{ver or '?'}»: solo se lee 1.6 y 1.7 (los CBOM traen criptografía desde 1.6)",
                   f"CBOM with specVersion \"{ver or '?'}\": only 1.6 and 1.7 are read (CBOMs carry cryptography since 1.6)")
    comps = doc.get("components")
    if not isinstance(comps, list):
        raise _err("el CBOM no trae `components`", "the CBOM has no `components`")
    out: list[Hallazgo] = []
    vistos: set[tuple] = set()
    for c in comps[:MAX_ENTRADAS]:
        if not isinstance(c, dict):
            continue
        cp = c.get("cryptoProperties")
        if not isinstance(cp, dict) or cp.get("assetType") != "algorithm":
            continue
        nombre = c.get("name")
        if not nombre:
            continue
        ap = cp.get("algorithmProperties") if isinstance(cp.get("algorithmProperties"), dict) else {}
        ps = ap.get("parameterSetIdentifier")
        completo = f"{nombre}-{ps}" if ps and str(ps) not in str(nombre) else str(nombre)
        llave = (str(completo).lower(), ap.get("primitive"))
        if llave in vistos:
            continue
        vistos.add(llave)
        out.append(_hallazgo_algoritmo(completo, "cbom", archivo, "importado", None,
                                       {"primitiva": ap.get("primitive") or "unknown", "bom_ref": str(c.get("bom-ref", ""))[:80]}))
    return out


# --------------------------------------------------------------------------- testssl.sh
_VERSIONES = {"SSLv2": "SSLv2", "SSLv3": "SSLv3", "TLS1": "TLSv1", "TLS1_1": "TLSv1.1", "TLS1_2": "TLSv1.2", "TLS1_3": "TLSv1.3"}
_ORDEN = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_VIEJAS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _ofrecido(finding) -> bool:
    f = str(finding).strip().lower()
    return f.startswith("offered") and "not offered" not in f


def _por_version(objetivo: str, versiones: set, sonda: dict, formato: str, archivo: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for v in _ORDEN:
        if v in versiones and v in _VIEJAS:
            out += _tls.analizar_tls(objetivo, {"version": v, "cifrado": None, "bits_cifrado": None}, sonda)
    altas = [v for v in ("TLSv1.3", "TLSv1.2") if v in versiones]
    if altas:
        out += _tls.analizar_tls(objetivo, {"version": altas[0], "cifrado": None, "bits_cifrado": None}, sonda)
    return _marcar(out, formato, archivo, {"versiones_ofrecidas": [v for v in _ORDEN if v in versiones]})


def desde_testssl(datos, archivo: str) -> list[Hallazgo]:
    ent: list = []
    _entradas_testssl(datos, ent)
    por_host: dict[str, list[dict]] = {}
    for e in ent:
        host = _l(f"{e.get('ip', '')}:{e.get('port', '')}".strip(":") or archivo, 200)
        por_host.setdefault(host, []).append(e)
    out: list[Hallazgo] = []
    for host, es in por_host.items():
        versiones = {_VERSIONES[e["id"]] for e in es if e["id"] in _VERSIONES and _ofrecido(e.get("finding"))}
        sonda = {"resultado": "?", "grupo": None,
                 "motivo": "el JSON de testssl.sh no dice qué grupo de intercambio negoció el servidor; confírmalo con `pqc-scan red`"}
        out += _por_version(host, versiones, sonda, "testssl", archivo)
        for e in es:
            i = e["id"]
            if i.startswith(("cert_signatureAlgorithm", "cert_keySize")):
                out.append(_hallazgo_algoritmo(str(e.get("finding", "")), "testssl", archivo, "certificado", host,
                                               {"campo": i.split(" ")[0]}))
    return out


# --------------------------------------------------------------------------- ssh-audit
def desde_ssh_audit(doc: dict, archivo: str) -> list[Hallazgo]:
    def nombres(clave):
        return [_l(e["algorithm"], 80) for e in doc.get(clave, []) if isinstance(e, dict) and e.get("algorithm")]
    kex, hk = nombres("kex"), nombres("key")
    if not kex and not hk:
        raise _err("el JSON de ssh-audit no trae algoritmos (`kex`, `key`)", "the ssh-audit JSON has no algorithms (`kex`, `key`)")
    banner = doc.get("banner", {}).get("raw", "") if isinstance(doc.get("banner"), dict) else ""
    objetivo = _l(doc.get("target") or archivo, 200)
    return _marcar(_ssh.analizar({"kex": kex, "host_key": hk, "banner": str(banner)[:120]}, objetivo), "ssh-audit", archivo)


# --------------------------------------------------------------------------- sslyze
_SSLYZE_VERSIONES = (("ssl_2_0_cipher_suites", "SSLv2"), ("ssl_3_0_cipher_suites", "SSLv3"), ("tls_1_0_cipher_suites", "TLSv1"),
                     ("tls_1_1_cipher_suites", "TLSv1.1"), ("tls_1_2_cipher_suites", "TLSv1.2"), ("tls_1_3_cipher_suites", "TLSv1.3"))


def _res(scan: dict, clave: str) -> dict:
    nodo = scan.get(clave)
    r = nodo.get("result") if isinstance(nodo, dict) else None
    return r if isinstance(r, dict) else {}


def desde_sslyze(doc: dict, archivo: str) -> list[Hallazgo]:
    out: list[Hallazgo] = []
    for sr in doc["server_scan_results"][:MAX_ENTRADAS]:
        if not isinstance(sr, dict):
            continue
        loc = sr.get("server_location") if isinstance(sr.get("server_location"), dict) else {}
        host = _l(f"{loc.get('hostname') or loc.get('ip_address') or archivo}:{loc.get('port', 443)}", 200)
        scan = sr.get("scan_result")
        if not isinstance(scan, dict):
            out.append(_marcar([Hallazgo(
                regla="PQC-RED-CONN-001", nivel="amarillo", categoria="tls", algoritmo="sin conexión", objetivo=host,
                explicacion_es="El archivo de sslyze no trae resultados de este servidor (no se pudo conectar). No se pudo confirmar.",
                arreglo_es="Vuelve a correr sslyze o usa `pqc-scan red`.",
                explicacion_en="The sslyze file has no results for this server (it could not connect). Could not confirm.",
                arreglo_en="Run sslyze again or use `pqc-scan red`.")], "sslyze", archivo)[0])
            continue
        versiones = {v for clave, v in _SSLYZE_VERSIONES if _res(scan, clave).get("accepted_cipher_suites")}
        grupos = _res(scan, "supported_groups")
        pq = [_l(g, 80) for g in (grupos.get("supported_post_quantum_groups") or [])]
        sonda = {"resultado": "?", "grupo": None, "motivo": "el archivo de sslyze no trae el campo `supported_groups`"}
        if "supports_post_quantum_key_exchange" in grupos:
            por_nombre = {_tls.GRUPOS_PQ[g][0].lower(): g for g in _tls.GRUPOS_PQ}
            conocido = next((por_nombre[p.lower().replace("-", "").replace("_", "")] for p in pq
                             if p.lower().replace("-", "").replace("_", "") in por_nombre), None)
            if conocido is not None:
                sonda = {"resultado": "si", "grupo": conocido, "motivo": "grupo leído del archivo de sslyze"}
            elif grupos["supports_post_quantum_key_exchange"] is False:
                sonda = {"resultado": "no", "grupo": None, "motivo": "sslyze no encontró grupos postcuánticos"}
            else:
                sonda["motivo"] = "sslyze reporta grupos postcuánticos con un nombre que Tepantli no reconoce"
        out += _por_version(host, versiones, sonda, "sslyze", archivo)
    return out


# --------------------------------------------------------------------------- comando
def importar(ruta: str, formato: str = "auto") -> tuple[str, list[Hallazgo]]:
    datos = leer_json(ruta)
    f = detectar(datos) if formato == "auto" else formato
    if f is None:
        raise _err("no reconozco el formato del archivo; pruebo CBOM CycloneDX 1.6/1.7, JSON de testssl.sh, ssh-audit y sslyze",
                   "I do not recognise the file format; I try CycloneDX CBOM 1.6/1.7 and the JSON of testssl.sh, ssh-audit and sslyze")
    nombre = os.path.basename(ruta)
    if f == "cbom" and not (isinstance(datos, dict) and datos.get("bomFormat") == "CycloneDX"):
        raise _err("el archivo no es un CBOM de CycloneDX (falta bomFormat)", "the file is not a CycloneDX CBOM (bomFormat is missing)")
    if f == "sslyze" and not (isinstance(datos, dict) and isinstance(datos.get("server_scan_results"), list)):
        raise _err("el archivo no es un JSON de sslyze (falta server_scan_results)", "the file is not an sslyze JSON (server_scan_results is missing)")
    if f == "ssh-audit" and not (isinstance(datos, dict) and "kex" in datos):
        raise _err("el archivo no es un JSON de ssh-audit (falta kex)", "the file is not an ssh-audit JSON (kex is missing)")
    if f == "testssl":
        ent: list = []
        _entradas_testssl(datos, ent)
        if not ent:
            raise _err("el archivo no es un JSON de testssl.sh (no hay entradas con id y finding)",
                       "the file is not a testssl.sh JSON (no entries with id and finding)")
    try:
        hs = {"cbom": lambda: desde_cbom(datos, nombre), "testssl": lambda: desde_testssl(datos, nombre),
              "ssh-audit": lambda: desde_ssh_audit(datos, nombre), "sslyze": lambda: desde_sslyze(datos, nombre)}[f]()
    except (TypeError, AttributeError, KeyError, IndexError, ValueError) as e:
        if isinstance(e, ImportarInvalido):
            raise
        # S38-09: tipos raros (p. ej. "kex": 5) = error claro, no «'int' object is not iterable»
        raise _err(f"el archivo no tiene la forma de un JSON de {f} (un campo trae un tipo inesperado)",
                   f"the file does not have the shape of a {f} JSON (a field has an unexpected type)") from None
    return f, hs


DESCRIPCION = ("Lee el resultado que OTRA herramienta ya produjo y lo convierte en hallazgos de Tepantli, con su regla y nivel: "
               "CBOM de CycloneDX 1.6/1.7, JSON de testssl.sh, ssh-audit o sslyze. No corre esas herramientas ni se conecta a nada; "
               "solo lee el archivo. Cada hallazgo lleva su origen (la herramienta y el archivo). Lo que no reconoce queda como "
               "«desconocido» (nunca verde).")


def registrar(sub) -> None:
    p = sub.add_parser("importar", help="Convierte un CBOM o el JSON de testssl.sh, ssh-audit o sslyze en hallazgos (solo lee el archivo).",
                       description=DESCRIPCION)
    p.add_argument("archivo", metavar="ARCHIVO.json", help="CBOM CycloneDX 1.6/1.7, o JSON de testssl.sh, ssh-audit o sslyze")
    p.add_argument("--formato", choices=("auto",) + FORMATOS, default="auto", help="formato del archivo (por defecto se detecta solo)")
    p.add_argument("--json", metavar="SALIDA", help="guarda el resultado en JSON")
    p.add_argument("--falla-en", choices=("rojo", "amarillo"), default="rojo")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> Resultado:
    formato, hs = importar(args.archivo, args.formato)
    r = Resultado(tipo="importar", objetivo=os.path.basename(args.archivo), hallazgos=hs)
    r.etiquetas = {"formato_importado": formato}
    return r
