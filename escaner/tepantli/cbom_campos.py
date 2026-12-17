"""Campos nuevos de CycloneDX 1.7 en el CBOM (R19.31) y vuelta a los de 1.6.

Fuente: esquema 1.7.2 guardado en `tests/datos/cyclonedx/` (`bom-1.7.schema.json` y `cryptography-defs.schema.json`).
- `algorithmFamily` y `ellipticCurve` solo con valores de `cryptography-defs` (la prueba lo comprueba); si no hay
  una familia segura para el algoritmo, no se pone nada (nunca se adivina).
- `relatedCryptographicAssets` reemplaza a `cryptoRefArray`, `algorithmRef`, `signatureAlgorithmRef` y
  `subjectPublicKeyRef` (obsoletos en 1.7). Una referencia que no apunta a un componente del mismo CBOM no se
  puede enlazar: se guarda como propiedad `pqc-scan:...` en vez de una referencia rota.
- `cipherSuites[].tlsGroups` lleva los grupos de intercambio de llaves negociados en TLS (por ejemplo X25519MLKEM768).
No guarda código; solo nombres de algoritmos y referencias. Todo local.
"""
from __future__ import annotations

import copy
import re

# (patrón sobre el nombre en minúsculas sin separadores, primitivas que exige o None, familia de cryptography-defs)
_FAMILIAS: list[tuple[str, tuple[str, ...] | None, str]] = [
    (r"mlkem|kyber", None, "ML-KEM"),
    (r"mldsa|dilithium", None, "ML-DSA"),
    (r"slhdsa|sphincs", None, "SLH-DSA"),
    (r"^lms|hss", None, "LMS"),
    (r"xmss", None, "XMSS"),
    (r"rsapss|rsassapss", None, "RSASSA-PSS"),
    (r"rsaoaep|rsaesoaep|oaep", None, "RSAES-OAEP"),
    (r"rsa", ("signature",), "RSASSA-PKCS1"),
    (r"rsa", ("pke",), "RSAES-PKCS1"),
    (r"ecdsa", None, "ECDSA"),
    (r"ed25519|ed448|eddsa", None, "EdDSA"),
    (r"ecdh|x25519|x448|curve25519|curve448|secp\d+r1|nistp\d+|^p\d{3}$", ("key-agree", "kem", "unknown"), "ECDH"),
    (r"ffdh|dhe|modp|^dh\d*|diffiehellman", None, "FFDH"),
    (r"^dsa", None, "DSA"),
    (r"3des|tripledes|desede", None, "3DES"),
    (r"^des(?!ede)", None, "DES"),
    (r"^aes|aes\d{3}", None, "AES"),
    (r"chacha20", None, "ChaCha20"),
    (r"camellia", None, "CAMELLIA"),
    (r"blowfish", None, "Blowfish"),
    (r"rc4|arcfour", None, "RC4"),
    (r"^rc2", None, "RC2"),
    (r"^md5|md5", None, "MD5"),
    (r"^md4", None, "MD4"),
    (r"sha1(?!\d)|sha-?1\b", None, "SHA-1"),
    (r"sha(224|256|384|512)", None, "SHA-2"),
    (r"sha3", None, "SHA-3"),
    (r"hmac", None, "HMAC"),
]

_CURVAS: list[tuple[str, str]] = [
    (r"p256|secp256r1|prime256v1|nistp256", "nist/P-256"),
    (r"p384|secp384r1|nistp384", "nist/P-384"),
    (r"p521|secp521r1|nistp521", "nist/P-521"),
    (r"p224|secp224r1|nistp224", "nist/P-224"),
    (r"secp256k1", "secg/secp256k1"),
    (r"x25519|curve25519", "other/Curve25519"),
    (r"ed25519", "other/Ed25519"),
    (r"x448|curve448", "other/Curve448"),
    (r"ed448", "other/Ed448"),
]

_PRIM_GRUPO = {"kem", "key-agree"}
_SUITE_GRUPOS = "grupos de intercambio de llaves negociados"


_CORTES = re.compile(r"[\s_\-/.,:+]+")
_HIBRIDO = re.compile(r"(?<=[a-z0-9])(?=mlkem|mldsa|slhdsa)")


def _norm(nombre: str) -> str:
    return re.sub(r"[\s_\-/.]+", "", str(nombre).lower())


def _candidatos(nombre: str) -> list[str]:
    """Trozos del nombre para comparar por IGUALDAD (R35.5; antes se buscaba por subcadena): cada palabra, cada par de
    palabras pegadas («ML» + «KEM» = «mlkem», «SHA» + «1» = «sha1») y los híbridos separados (X25519MLKEM768 = x25519 + mlkem768)."""
    palabras = []
    for t in _CORTES.split(str(nombre).lower()):
        for u in re.split(r"with", t):
            palabras += [x for x in _HIBRIDO.split(u) if x]
    return palabras + [a + b for a, b in zip(palabras, palabras[1:])] + [_norm(nombre)]


def _igual(patron: str, cand: list[str]) -> bool:
    # el patrón debe ser IGUAL a un trozo (con un tamaño opcional al final: rsa2048, mlkem768)
    rx = re.compile(r"(?:" + patron.replace("^", "").replace("$", "") + r")(?:\d{3,5})?")
    return any(rx.fullmatch(c) for c in cand)


def familia_de(nombre: str, primitiva: str | None = None) -> str | None:
    cand = _candidatos(nombre)
    # Los híbridos (X25519MLKEM768) son ML-KEM; "rsa" sin primitiva clara no se adivina.
    if _igual("rsa", cand) and not _igual(r"rsapss|rsassapss|rsaoaep|rsaesoaep|pss|oaep", cand) \
            and primitiva not in ("signature", "pke"):
        return None
    for patron, prims, fam in _FAMILIAS:
        if _igual(patron, cand) and (prims is None or (primitiva or "unknown") in prims):
            return fam
    return None


def curva_de(nombre: str) -> str | None:
    cand = _candidatos(nombre)
    if _igual(r"mlkem|kyber", cand):    # un híbrido no es una curva sola
        return None
    for patron, curva in _CURVAS:
        if _igual(patron, cand):
            return curva
    return None


def _rel(tipo: str, ref: str) -> dict:
    return {"type": tipo, "ref": ref}


def _sumar(destino: dict, tipo: str, ref: str) -> None:
    lista = destino.setdefault("relatedCryptographicAssets", [])
    if _rel(tipo, ref) not in lista:
        lista.append(_rel(tipo, ref))


def a_1_7(doc: dict) -> dict:
    """Devuelve una copia del CBOM con los campos de 1.7 y sin los obsoletos. Idempotente."""
    doc = copy.deepcopy(doc)
    doc["specVersion"] = "1.7"
    por_ref = {c.get("bom-ref"): c for c in doc.get("components", []) if c.get("bom-ref")}
    for c in doc.get("components", []):
        cp = c.get("cryptoProperties")
        if not cp:
            continue
        extras: list[dict] = []
        alg = cp.get("algorithmProperties")
        if alg is not None:
            curva_vieja = alg.pop("curve", None)
            fam = alg.get("algorithmFamily") or familia_de(c.get("name", ""), alg.get("primitive"))
            if fam:
                alg["algorithmFamily"] = fam
            cur = alg.get("ellipticCurve") or curva_de(curva_vieja or c.get("name", ""))
            if cur:
                alg["ellipticCurve"] = cur
        mat = cp.get("relatedCryptoMaterialProperties")
        if mat is not None and "algorithmRef" in mat:
            ref = mat.pop("algorithmRef")
            if ref in por_ref:
                _sumar(mat, "algorithm", ref)
            else:
                extras.append({"name": "pqc-scan:algoritmo", "value": str(ref)})
        cert = cp.get("certificateProperties")
        if cert is not None:
            for campo, tipo, prop in (("signatureAlgorithmRef", "algorithm", "pqc-scan:algoritmo-de-firma"),
                                      ("subjectPublicKeyRef", "publicKey", "pqc-scan:llave-publica")):
                if campo in cert:
                    ref = cert.pop(campo)
                    if ref in por_ref:
                        _sumar(cert, tipo, ref)
                    else:
                        extras.append({"name": prop, "value": str(ref)})
            if "certificateExtension" in cert:
                cert["certificateFileExtension"] = cert.pop("certificateExtension")
        proto = cp.get("protocolProperties")
        if proto is not None:
            for ref in proto.pop("cryptoRefArray", []) or []:
                if ref in por_ref:
                    _sumar(proto, "algorithm", ref)
                else:
                    extras.append({"name": "pqc-scan:referencia-del-protocolo", "value": str(ref)})
            if proto.get("type") == "tls":
                if proto.get("cipherSuites"):
                    proto["cipherSuites"] = [cs for cs in proto["cipherSuites"] if cs.get("name") != _SUITE_GRUPOS]
                    if not proto["cipherSuites"]:
                        del proto["cipherSuites"]
                grupos = []
                for r in proto.get("relatedCryptographicAssets", []):
                    a = (por_ref.get(r["ref"], {}).get("cryptoProperties") or {}).get("algorithmProperties") or {}
                    if a.get("primitive") in _PRIM_GRUPO:
                        g = por_ref[r["ref"]]["name"]
                        if g not in grupos:
                            grupos.append(g)
                if grupos:
                    proto.setdefault("cipherSuites", []).append({"name": _SUITE_GRUPOS, "tlsGroups": grupos})
        if extras:
            vistos = {(p.get("name"), p.get("value")) for p in c.setdefault("properties", [])}
            c["properties"] += [p for p in extras if (p["name"], p["value"]) not in vistos]
    return doc


def a_1_6(doc: dict) -> dict:
    """Vuelta a 1.6 (para quien pide `--version-cbom 1.6` con entradas ya en 1.7). Quita lo que 1.6 no conoce."""
    doc = copy.deepcopy(doc)
    doc["specVersion"] = "1.6"
    for c in doc.get("components", []):
        cp = c.get("cryptoProperties")
        if not cp:
            continue
        alg = cp.get("algorithmProperties")
        if alg is not None:
            alg.pop("algorithmFamily", None)
            cur = alg.pop("ellipticCurve", None)
            if cur:
                alg["curve"] = cur.split("/", 1)[-1]
            if alg.get("primitive") == "key-wrap":
                alg["primitive"] = "other"
        mat = cp.get("relatedCryptoMaterialProperties")
        if mat is not None:
            rel = mat.pop("relatedCryptographicAssets", [])
            mat.pop("fingerprint", None)
            for r in rel:
                if r["type"] == "algorithm":
                    mat["algorithmRef"] = r["ref"]
        cert = cp.get("certificateProperties")
        if cert is not None:
            for r in cert.pop("relatedCryptographicAssets", []):
                cert["signatureAlgorithmRef" if r["type"] == "algorithm" else "subjectPublicKeyRef"] = r["ref"]
            for k in ("activationDate", "creationDate", "deactivationDate", "destructionDate", "revocationDate",
                      "certificateState", "serialNumber", "fingerprint", "certificateExtensions"):
                cert.pop(k, None)
            if "certificateFileExtension" in cert:
                cert["certificateExtension"] = cert.pop("certificateFileExtension")
        proto = cp.get("protocolProperties")
        if proto is not None:
            rel = proto.pop("relatedCryptographicAssets", [])
            if rel:
                proto["cryptoRefArray"] = [r["ref"] for r in rel]
            for cs in proto.get("cipherSuites", []) or []:
                cs.pop("tlsGroups", None)
                cs.pop("tlsSignatureSchemes", None)
            if "cipherSuites" in proto:
                proto["cipherSuites"] = [cs for cs in proto["cipherSuites"] if cs.get("name") != _SUITE_GRUPOS]
                if not proto["cipherSuites"]:
                    del proto["cipherSuites"]
            if proto.get("type") in ("5g-aka", "dtls", "eap-aka", "eap-aka-prime", "prins", "quic"):
                proto["type"] = "other"
    return doc


def adaptar(doc: dict, version: str) -> dict:
    return a_1_7(doc) if version == "1.7" else a_1_6(doc)
