"""CBOM (CycloneDX 1.7 por defecto, 1.6 opcional) del inventario de red: servicios, protocolos, grupos de
intercambio, llaves de certificado y llaves de host SSH.

Solo describe algoritmos, tamaños y fechas públicas. Nunca lleva llaves privadas
ni contraseñas (el escáner no las lee). Se escribe en tu computadora.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid

from ..cbom_campos import a_1_7
from ..cbom_version import validar_version
from ..modelo import VERSION, Hallazgo, Resultado
from . import ssh
from .inventario import SERVICIOS, Objetivo

REGLAS_CERT = ("PQC-CERT-RSA-001", "PQC-CERT-EC-001", "PQC-CERT-ED-001", "PQC-CERT-DSA-001", "PQC-CERT-PQ-001")



def _vr():
    from ..reportes import version_reglas
    return version_reglas

def _ref(t: str) -> str:
    return re.sub(r"[^a-z0-9.\-]+", "-", t.lower()).strip("-")


def _tamano(alg: str) -> int | None:
    m = re.search(r"(?:RSA|DSA)-(\d+)", alg) or re.search(r"P-(\d+)", alg)
    if m:
        return int(m.group(1))
    return 256 if "25519" in alg else 456 if "448" in alg else None


def _es_pq(nombre: str) -> bool:
    n = nombre.lower()
    return n in ssh.KEX_PQ or "mlkem" in n or "mldsa" in n or "ml-kem" in n or "ml-dsa" in n \
        or "slh" in n or "sntrup" in n or n.startswith(ssh.HOSTKEY_PQ_PREFIJOS)


class _Armador:
    def __init__(self) -> None:
        self.comp: dict[str, dict] = {}

    def algoritmo(self, nombre: str, primitiva: str, endpoint: str, param: str | None = None,
                  pq: bool | None = None) -> str:
        ref = f"crypto/algorithm/{_ref(nombre)}"
        c = self.comp.get(ref)
        if c is None:
            alg: dict = {"primitive": primitiva}
            if param:
                alg["parameterSetIdentifier"] = param
            if not (pq if pq is not None else _es_pq(nombre)):
                alg["nistQuantumSecurityLevel"] = 0
            c = {"type": "cryptographic-asset", "bom-ref": ref, "name": nombre,
                 "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg},
                 "evidence": {"occurrences": []}}
            self.comp[ref] = c
        self._ocurre(c, endpoint)
        return ref

    @staticmethod
    def _ocurre(c: dict, endpoint: str) -> None:
        oc = c["evidence"]["occurrences"]
        if {"location": endpoint} not in oc:
            oc.append({"location": endpoint})

    def protocolo(self, tipo: str, version: str, endpoint: str, refs: list[str]) -> None:
        ref = f"crypto/protocol/{tipo}-{_ref(version)}"
        c = self.comp.setdefault(ref, {
            "type": "cryptographic-asset", "bom-ref": ref, "name": f"{tipo.upper()} {version}",
            "cryptoProperties": {"assetType": "protocol",
                                 "protocolProperties": {"type": tipo, "version": version, "cryptoRefArray": []}},
            "evidence": {"occurrences": []}})
        arr = c["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]
        for r in refs:
            if r not in arr:
                arr.append(r)
        self._ocurre(c, endpoint)

    def certificado(self, h: Hallazgo, endpoint: str) -> None:
        ev = h.evidencia
        sujeto, vence = ev.get("sujeto", ""), ev.get("vence", "")
        sello = hashlib.sha256(f"{endpoint}|{ev.get('posicion')}|{sujeto}|{vence}".encode()).hexdigest()[:10]
        ref_alg = self.algoritmo(h.algoritmo, "signature", endpoint, str(_tamano(h.algoritmo) or "") or None)
        ref_llave = f"crypto/key/{sello}"
        material = {"type": "public-key", "algorithmRef": ref_alg}
        if _tamano(h.algoritmo):
            material["size"] = _tamano(h.algoritmo)
        self.comp[ref_llave] = {"type": "cryptographic-asset", "bom-ref": ref_llave,
                                "name": f"llave pública de {sujeto or endpoint}",
                                "cryptoProperties": {"assetType": "related-crypto-material",
                                                     "relatedCryptoMaterialProperties": material},
                                "evidence": {"occurrences": [{"location": endpoint}]}}
        props: dict = {"subjectName": sujeto, "issuerName": ev.get("emisor", ""), "subjectPublicKeyRef": ref_llave}
        if vence:
            props["notValidAfter"] = vence
        if ev.get("algoritmo_firma"):
            props["signatureAlgorithmRef"] = self.algoritmo(str(ev["algoritmo_firma"]), "signature", endpoint,
                                                            pq=_es_pq(str(ev["algoritmo_firma"])) or h.regla == "PQC-CERT-PQ-001")
        ref = f"crypto/certificate/{sello}"
        self.comp[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": sujeto or endpoint,
                          "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
                          "properties": [{"name": "pqc-scan:nivel", "value": h.nivel},
                                         {"name": "pqc-scan:posicion", "value": str(ev.get("posicion", ""))}],
                          "evidence": {"occurrences": [{"location": endpoint}]}}


def cbom_red(res: Resultado, por_objetivo: list[tuple[Objetivo, list[Hallazgo]]], version_cbom: str | None = None) -> dict:
    a = _Armador()
    servicios = []
    for o, hs in por_objetivo:
        ep = o.endpoint
        sem = Resultado("red", o.etiqueta, hs).resumen()["semaforo"]
        servicios.append({"bom-ref": f"service/{_ref(o.etiqueta)}", "name": o.etiqueta, "endpoints": [ep],
                          "properties": [{"name": "pqc-scan:tipo", "value": o.tipo},
                                         {"name": "pqc-scan:semaforo", "value": sem}]
                          + ([{"name": "pqc-scan:servicio", "value": SERVICIOS[o.tipo]}] if o.tipo in SERVICIOS else [])
                          + ([{"name": "pqc-scan:alpn", "value": next(x.evidencia["alpn"] for x in hs if x.evidencia.get("alpn"))}]
                             if any(x.evidencia.get("alpn") for x in hs) else [])})
        if o.tipo == "ssh":
            h = next((x for x in hs if x.categoria == "ssh" and x.evidencia.get("kex")), None)
            ev = next((x.evidencia for x in hs if x.categoria == "ssh" and x.evidencia.get("kex")), {})
            refs = [a.algoritmo(k, "key-agree", ep) for k in ev.get("kex", [])]
            ev_hk = next((x.evidencia for x in hs if x.evidencia.get("host_key")), ev)
            refs += [a.algoritmo(k, "signature", ep) for k in ev_hk.get("host_key", [])]
            if h is not None or refs:
                a.protocolo("ssh", "2.0", ep, refs)
            continue
        version = next((x.evidencia["version"] for x in hs if x.categoria == "tls" and x.evidencia.get("version")), None)
        refs = []
        for x in hs:
            if x.regla == "PQC-TLS-KEX-001":
                refs.append(a.algoritmo(x.algoritmo, "kem" if x.evidencia.get("grupo_tipo") == "puro" else "key-agree",
                                        ep, pq=True))
        if version:
            a.protocolo("tls", version.replace("TLSv", "").replace("SSLv", "ssl"), ep, refs)
        for x in hs:
            if x.categoria == "certificado" and x.regla in REGLAS_CERT and x.evidencia.get("sujeto"):
                a.certificado(x, ep)
    semilla = hashlib.sha256(f"{res.objetivo}|{res.fecha}".encode()).hexdigest()
    doc = {
        "bomFormat": "CycloneDX", "specVersion": validar_version(version_cbom),
        "serialNumber": f"urn:uuid:{uuid.UUID(semilla[:32])}", "version": 1,
        "metadata": {"timestamp": res.fecha,
                     "tools": {"components": [{"type": "application", "name": "pqc-scan", "version": VERSION}]},
                     "component": {"type": "application", "bom-ref": "inventario-de-red", "name": "inventario de red"},
                     "properties": [{"name": "pqc-scan:semaforo", "value": res.resumen()["semaforo"]},
                                    _vr().propiedad()]},
        "services": servicios,
        "components": list(a.comp.values()),
    }
    return a_1_7(doc) if doc["specVersion"] == "1.7" else doc


def escribir(cbom: dict, salida: str) -> None:
    with open(salida, "w", encoding="utf-8") as f:
        json.dump(cbom, f, ensure_ascii=False, indent=2)
