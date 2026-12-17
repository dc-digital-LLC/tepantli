"""Reglas de JWT y llaves en archivos de configuración de apps (PQC-JWTC-*).

Archivos: JSON, YAML, TOML, `.properties`, `.env`, `.conf`/`.cfg`/`.ini`. Solo lee texto, sin red.
Busca el algoritmo de firma (`alg`, `algorithm`, `jwt.algorithm`...), secretos HMAC cortos, llaves
`jwks.json` y exportaciones de Keycloak y Auth0.

**Nunca se guarda ni se muestra el valor de un secreto ni el material de una llave.** En un secreto
corto solo se dice que es corto (con su largo); en un JWKS solo salen `kty`, tamaño o curva. El
fragmento de esas líneas sale con el valor tapado (`<oculto>`).

Los nombres de campos y valores salen del conocimiento del agente, sin fuente web esta ronda:
quedan "por confirmar" en the pending-items list §23.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import base64
import json
import re
from typing import Optional

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

T: dict[str, tuple[str, str, str, str]] = {
    "ALG_RSA": (
        "{d} usa {v}: los tokens se firman con RSA, que rompe una computadora cuántica (podría falsificar las firmas).",
        "Deja el algoritmo configurable y planea pasar a ML-DSA cuando tu librería de JWT lo soporte. Mientras, llaves de 3072 bits o más y tokens de vida corta.",
        "{d} uses {v}: tokens are signed with RSA, which a quantum computer breaks (it could forge the signatures).",
        "Keep the algorithm configurable and plan the move to ML-DSA once your JWT library supports it. Meanwhile use 3072-bit or larger keys and short-lived tokens.",
    ),
    "ALG_EC": (
        "{d} usa {v}: los tokens se firman con curvas elípticas, que rompe una computadora cuántica (podría falsificar las firmas).",
        "Deja el algoritmo configurable y planea pasar a ML-DSA cuando tu librería de JWT lo soporte. Mientras, usa tokens de vida corta.",
        "{d} uses {v}: tokens are signed with elliptic curves, which a quantum computer breaks (it could forge the signatures).",
        "Keep the algorithm configurable and plan the move to ML-DSA once your JWT library supports it. Meanwhile use short-lived tokens.",
    ),
    "HS_CORTO": (
        "{d} es un secreto escrito en el archivo y mide solo {n} bytes: para HMAC (HS256 y similares) se piden al menos 32 bytes; uno corto se adivina por fuerza bruta y permite falsificar tokens. (El valor no se muestra.)",
        "Genera un secreto aleatorio de 32 bytes o más, sácalo del archivo (variable de entorno o gestor de secretos) y cámbialo: el que estuvo en el repositorio ya no es secreto.",
        "{d} is a secret written in the file and is only {n} bytes: HMAC (HS256 and similar) calls for at least 32 bytes; a short one can be brute-forced and lets anyone forge tokens. (The value is not shown.)",
        "Generate a random secret of 32 bytes or more, take it out of the file (environment variable or secrets manager) and rotate it: one that sat in the repository is no longer secret.",
    ),
    "ALG_NONE": (
        "{d} está en `none`: los tokens no llevan firma, así que cualquiera puede fabricar uno.",
        "Quita `none` y exige un algoritmo de firma fijo en el servidor (no el que diga el token).",
        "{d} is `none`: tokens carry no signature, so anyone can make one.",
        "Remove `none` and require a fixed signing algorithm on the server (not the one the token claims).",
    ),
    "JWKS_RSA": (
        "Este JWKS publica una llave RSA ({tam}): RSA lo rompe una computadora cuántica, y los tokens firmados con ella podrían falsificarse.",
        "Planea pasar a ML-DSA cuando tu proveedor de identidad y tus librerías lo soporten; publica la llave nueva junto a la vieja (`kid`) para migrar sin cortes.",
        "This JWKS publishes an RSA key ({tam}): a quantum computer breaks RSA, and tokens signed with it could be forged.",
        "Plan the move to ML-DSA once your identity provider and libraries support it; publish the new key next to the old one (`kid`) to migrate without downtime.",
    ),
    "JWKS_EC": (
        "Este JWKS publica una llave de curva elíptica ({tam}): las curvas elípticas las rompe una computadora cuántica, y los tokens firmados con ella podrían falsificarse.",
        "Planea pasar a ML-DSA cuando tu proveedor de identidad y tus librerías lo soporten; publica la llave nueva junto a la vieja (`kid`) para migrar sin cortes.",
        "This JWKS publishes an elliptic-curve key ({tam}): a quantum computer breaks elliptic curves, and tokens signed with it could be forged.",
        "Plan the move to ML-DSA once your identity provider and libraries support it; publish the new key next to the old one (`kid`) to migrate without downtime.",
    ),
    "JWKS_PRIVADA": (
        "Este archivo trae el campo `{campo}` de una llave `{kty}`: es material privado o secreto, y quien lo lea puede firmar tokens. (El valor no se muestra.)",
        "Saca la parte privada del archivo y del repositorio, genera una llave nueva y publica solo la parte pública (sin `d`, `p`, `q`, `k`...).",
        "This file carries the `{campo}` field of a `{kty}` key: it is private or secret material, and anyone who reads it can sign tokens. (The value is not shown.)",
        "Take the private part out of the file and the repository, generate a new key and publish only the public part (no `d`, `p`, `q`, `k`...).",
    ),
    "KC_RSA": (
        "Esta exportación de Keycloak define un proveedor de llaves RSA (`{v}`){tam}: Keycloak firma (o cifra, con `rsa-enc-generated`) sus tokens con RSA, que rompe una computadora cuántica.",
        "Planea pasar a ML-DSA cuando Keycloak lo ofrezca; mientras, llaves de 3072 bits o más y rotación periódica.",
        "This Keycloak export defines an RSA key provider (`{v}`){tam}: Keycloak signs (or encrypts, with `rsa-enc-generated`) its tokens with RSA, which a quantum computer breaks.",
        "Plan the move to ML-DSA when Keycloak offers it; meanwhile use 3072-bit or larger keys and rotate them regularly.",
    ),
    "KC_EC": (
        "Esta exportación de Keycloak define un proveedor de llaves de curva elíptica (`{v}`): sus tokens se firman con curvas elípticas, que rompe una computadora cuántica.",
        "Planea pasar a ML-DSA cuando Keycloak lo ofrezca; mientras, rotación periódica y tokens de vida corta.",
        "This Keycloak export defines an elliptic-curve key provider (`{v}`): its tokens are signed with elliptic curves, which a quantum computer breaks.",
        "Plan the move to ML-DSA when Keycloak offers it; meanwhile rotate keys regularly and use short-lived tokens.",
    ),
    "KC_DEFECTO": (
        "Esta exportación de Keycloak no fija un algoritmo de firma: Keycloak usa RS256 (RSA) por defecto, que rompe una computadora cuántica.",
        "Revisa en Keycloak qué algoritmo firma tus tokens y planea pasar a ML-DSA cuando lo ofrezca; deja el algoritmo explícito en la exportación.",
        "This Keycloak export does not set a signing algorithm: Keycloak defaults to RS256 (RSA), which a quantum computer breaks.",
        "Check in Keycloak which algorithm signs your tokens and plan the move to ML-DSA when it is offered; keep the algorithm explicit in the export.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- qué archivos
_EXT = (".json", ".yaml", ".yml", ".toml", ".properties", ".env", ".conf", ".cfg", ".ini")
_PISTA = re.compile(r"\b(?:RS|PS|ES|HS)(?:256|384|512)\b|ES256K|EdDSA|\bnone\b|kty|secret|signing|jwt|hmac|rsa-generated|ecdsa-generated|\"realm\"", re.I)


def es_config(rel: str) -> bool:
    n = rel.lower().rsplit("/", 1)[-1]
    return n.endswith(_EXT) or n == ".env" or n.startswith(".env.")


# --------------------------------------------------------------------------- lectura de claves
_LINEA = re.compile(r"^(?P<sangria>\s*)(?:-\s+)?[\"']?(?P<clave>[A-Za-z_][\w.\-]*)[\"']?\s*(?P<sep>[:=])\s*(?P<valor>.*?)\s*,?\s*$")
_ALG_VALOR = re.compile(r"(?<![A-Za-z0-9])(RS256|RS384|RS512|PS256|PS384|PS512|ES256K|ES256|ES384|ES512|EdDSA|HS256|HS384|HS512)(?![A-Za-z0-9])")
_CLAVE_ALG = re.compile(r"alg", re.I)
_CLAVE_ALG_NONE = re.compile(r"^(?:alg|[\w.\-]*(?:jwt|jws|token|sign|signing|signature|sig)[\w.\-]*alg(?:orithm)?|[\w.\-]*alg(?:orithm)?[\w.\-]*(?:jwt|jws))$", re.I)


def _norm(k: str) -> str:
    return re.sub(r"[^a-z0-9]", "", k.lower())


def _limpio(v: str) -> str:
    return v.strip().strip(",").strip().strip("\"'").strip()


def _padres(lineas: list[str], i: int) -> list[str]:
    """Claves de las secciones que contienen la línea `i` (YAML/JSON por sangría; TOML por `[seccion]`)."""
    ruta: list[str] = []
    sang = len(lineas[i]) - len(lineas[i].lstrip())
    for j in range(i - 1, max(-1, i - 400), -1):  # tope: sin él, un archivo enorme era cuadrático
        l = lineas[j]
        if not l.strip():
            continue
        m = re.match(r"^\s*\[+\s*([\w.\-]+)\s*\]+\s*$", l)
        if m and not l.lstrip().startswith("[\""):
            ruta.insert(0, m.group(1))
            break
        s = len(l) - len(l.lstrip())
        if s < sang:
            m = re.match(r"^\s*[\"']?([A-Za-z_][\w.\-]*)[\"']?\s*:\s*[{\[]?\s*$", l)
            if m:
                ruta.insert(0, m.group(1))
            sang = s
            if sang == 0:
                break  # ya no hay secciones más arriba
    return ruta


def _items(lineas: list[str], i: int, valor: str) -> tuple[str, list[int]]:
    """Texto de la lista que empieza en la línea `i` (inline o con `- x` / `"x",` debajo) y las líneas que ocupa."""
    texto = valor
    usadas = [i + 1]
    if "[" in valor and "]" not in valor:
        for j in range(i + 1, min(len(lineas), i + 60)):
            texto += " " + lineas[j]
            usadas.append(j + 1)
            if "]" in lineas[j]:
                break
    elif not valor:
        base = len(lineas[i]) - len(lineas[i].lstrip())
        for j in range(i + 1, min(len(lineas), i + 40)):
            l = lineas[j]
            if not l.strip():
                continue
            if re.match(r"^\s*-\s+", l) and len(l) - len(l.lstrip()) >= base:
                texto += " " + l
                usadas.append(j + 1)
            else:
                break
    return texto, usadas


# --------------------------------------------------------------------------- algoritmos y secretos
_RSA_ALG = ("RS", "PS")
_NOMBRES_SECRETO = {"jwtsecret", "jwtsecretkey", "jwtkey", "jwtsigningkey", "jwtsignkey", "tokensecret", "tokensecretkey",
                    "tokensigningkey", "signingkey", "signingsecret", "hmacsecret", "hmackey", "jwtsigningsecret"}
_GENERICOS = {"secret", "secretkey", "key", "signkey"}
_PLACEHOLDER = re.compile(r"^(?:\$|\{\{|<|%|ENC\(|vault:|file:|env:|ref\+|!|\*|&)", re.I)


def _es_secreto_jwt(clave: str, lineas: list[str], i: int, hay_hs: bool) -> bool:
    k = _norm(clave)
    if any(x in k for x in ("client", "password", "api", "public", "access", "refresh")) and k not in _NOMBRES_SECRETO:
        return False
    if k in _NOMBRES_SECRETO or any(k.endswith(x) for x in ("jwtsecret", "jwtkey")):
        return True  # (`createTokenSecret`, `bearerTokenSecret`... nombran un Secret de Kubernetes, no la llave)
    if k in _GENERICOS:
        completo = _norm("".join(_padres(lineas, i)) + clave)
        if "client" in completo:
            return False  # secreto de cliente OAuth/Keycloak: no es la llave HMAC del token
        return any(x in completo for x in ("jwt", "token", "signing", "hmac")) or hay_hs
    return False


def _alg_lineas(lineas: list[str]) -> list[tuple[int, str, str, str, list[str], list[int]]]:
    """(línea, clave, separador, valor, algoritmos en el valor) de las líneas cuya clave nombra un algoritmo."""
    salida = []
    for i, l in enumerate(lineas):
        m = _LINEA.match(l)
        if not m or not _CLAVE_ALG.search(m.group("clave")):
            continue
        valor, usadas = _items(lineas, i, m.group("valor"))
        algs = _ALG_VALOR.findall(valor)
        if not algs and _limpio(m.group("valor")).lower() == "none" and _CLAVE_ALG_NONE.match(m.group("clave")):
            algs = ["none"]
        if algs:
            salida.append((i, m.group("clave"), m.group("sep"), m.group("valor"), algs, usadas))
    return salida


def _revisar_texto(lineas: list[str], s: _Salida, cub: set[int]) -> bool:
    """Algoritmos y secretos HMAC. Devuelve True si encontró un algoritmo de firma."""
    algs = _alg_lineas(lineas)
    hay_hs = any(a.startswith("HS") for _, _, _, _, lst, _u in algs for a in lst)
    for i, clave, sep, valor_crudo, lst, usadas in algs:
        d = f"`{clave}`"
        num = i + 1
        vistos = set(lst)
        cub.update(usadas)
        n0 = len(s.hallazgos)
        rsa = sorted(a for a in vistos if a[:2] in _RSA_ALG)
        ec = sorted(a for a in vistos if a[:2] == "ES" or a == "EdDSA")
        if "none" in vistos:
            s.add(num, "PQC-JWTC-004", "rojo", "alg none", "JWT", "signature", _t("ALG_NONE", d=d), "jwt-config", directiva=clave)
            cub.add(num)
        if rsa:
            s.add(num, "PQC-JWTC-001", "amarillo", "/".join(rsa), "RSA", "signature",
                  _t("ALG_RSA", d=d, v="/".join(rsa)), "jwt-config", directiva=clave)
            cub.add(num)
        if ec:
            s.add(num, "PQC-JWTC-002", "amarillo", "/".join(ec), "ECC", "signature",
                  _t("ALG_EC", d=d, v="/".join(ec)), "jwt-config", directiva=clave)
            cub.add(num)
        corto = f"{clave}{sep} {valor_crudo}".strip()[:120]
        for h in s.hallazgos[n0:]:
            h.fragmento = corto  # solo la clave y su valor: en un JSON de una línea no sale el resto
    for i, l in enumerate(lineas):
        m = _LINEA.match(l)
        if not m:
            continue
        clave = m.group("clave")
        if not _es_secreto_jwt(clave, lineas, i, hay_hs):
            continue
        valor = _limpio(m.group("valor"))
        if not valor or _PLACEHOLDER.match(valor) or valor in ("{", "[", "|", ">", "null", "~") or re.fullmatch(r"[*xX•\-]+", valor) \
                or valor.lower() in ("true", "false", "yes", "no", "on", "off", "{}", "[]"):
            continue
        n = len(valor.encode("utf-8"))
        if n < 32:
            s.add(i + 1, "PQC-JWTC-003", "rojo", "Secreto HMAC corto", "HMAC", "mac",
                  _t("HS_CORTO", d=f"`{clave}`", n=n), "jwt-config", directiva=clave, bytes=n)
            s.hallazgos[-1].fragmento = f"{clave}{m.group('sep')}{' ' if m.group('sep') == ':' else ''}<oculto>"
            cub.add(i + 1)
    return bool(algs)


# --------------------------------------------------------------------------- JWKS (JSON)
_PRIVADOS = {"RSA": ("d", "p", "q", "dp", "dq", "qi"), "EC": ("d",), "OKP": ("d",), "oct": ("k",)}


def _b64_bytes(s: str) -> Optional[int]:
    try:
        b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    return len(b.lstrip(b"\x00"))


def _jwks(texto: str, lineas: list[str], s: _Salida, cub: set[int]) -> None:
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):  # JSON roto o anidado sin fin
        return
    claves: list[dict] = []

    def recorre(x) -> None:
        if isinstance(x, dict):
            if isinstance(x.get("kty"), str):
                claves.append(x)
            for v in x.values():
                recorre(v)
        elif isinstance(x, list):
            for v in x:
                recorre(v)
    recorre(datos)
    if not claves:
        return
    posiciones = [i for i, l in enumerate(lineas) for _ in re.finditer(r"[\"']kty[\"']\s*:", l)]
    for k, jwk in enumerate(claves):
        if k >= len(posiciones):
            break
        i = posiciones[k]
        kty = jwk["kty"]
        # Criterio único (O-074): una JWKS de JWT firma; si la llave dice `"use": "enc"` (o `key_ops` de cifrado), cifra.
        uso = _S.SECRETO if jwk.get("use") == "enc" else _S.FIRMA
        if isinstance(jwk.get("key_ops"), list) and _S.uso_operaciones(jwk["key_ops"]) == _S.SECRETO:
            uso = _S.SECRETO
        if kty == "RSA":
            bits = _b64_bytes(jwk["n"]) * 8 if isinstance(jwk.get("n"), str) and _b64_bytes(jwk["n"]) else None
            tam = f"{bits} bits" if bits else "tamaño no indicado"
            nivel = _S.nivel(uso, bits=bits)
            s.add(i + 1, "PQC-JWTC-010", nivel, f"RSA-{bits}" if bits else "RSA", "RSA", "signature",
                  _t("JWKS_RSA", tam=tam), "jwks", directiva="kty", kty="RSA", **({"tamano": bits} if bits else {}))
            s.hallazgos[-1].fragmento = f'"kty": "RSA"'
            cub.add(i + 1)
        elif kty in ("EC", "OKP"):
            crv = jwk.get("crv") if isinstance(jwk.get("crv"), str) else None
            tam = f"curva {crv}" if crv else "curva no indicada"
            s.add(i + 1, "PQC-JWTC-011", _S.nivel(uso), crv or kty, "ECC", "signature", _t("JWKS_EC", tam=tam), "jwks", directiva="kty",
                  kty=kty, **({"curva": crv} if crv else {}))
            s.hallazgos[-1].fragmento = f'"kty": "{kty}"'
            cub.add(i + 1)
        for campo in _PRIVADOS.get(kty, ()):
            if isinstance(jwk.get(campo), str) and jwk[campo]:
                # línea del campo: la primera `"campo":` después del `kty`, dentro del mismo objeto
                j = next((j for j in range(max(i - 15, 0), min(i + 40, len(lineas)))
                          if re.search(r"[\"']" + campo + r"[\"']\s*:", lineas[j])), i)
                s.add(j + 1, "PQC-JWTC-012", "rojo", f"JWK {kty} con material privado", "RSA" if kty == "RSA" else "ECC",
                      "signature", _t("JWKS_PRIVADA", campo=campo, kty=kty), "jwks", directiva=campo, kty=kty)
                s.hallazgos[-1].fragmento = f'"{campo}": <oculto>'
                cub.add(j + 1)
                break


# --------------------------------------------------------------------------- Keycloak
_KC_RSA = ("rsa-generated", "rsa", "rsa-enc-generated")
_KC_PROV = re.compile(r"[\"']providerId[\"']\s*:\s*[\"']([\w\-]+)[\"']")


def _keycloak(texto: str, lineas: list[str], s: _Salida, cub: set[int], hay_alg: bool) -> None:
    if not re.search(r"[\"']realm[\"']\s*:", texto) or not re.search(r"[\"'](?:clients|components|users|roles)[\"']\s*:", texto):
        return
    hay = False
    for i, l in enumerate(lineas):
        m = _KC_PROV.search(l)
        if not m:
            continue
        p = m.group(1).lower()
        if p in _KC_RSA:
            tam = ""
            ventana = " ".join(lineas[max(i - 10, 0):i + 20])
            mk = re.search(r"[\"']keySize[\"']\s*:\s*\[?\s*[\"']?(\d{3,5})", ventana)
            if mk:
                tam = f" de {mk.group(1)} bits"
            s.add(i + 1, "PQC-JWTC-020", "amarillo", "RSA (Keycloak)", "RSA", "signature", _t("KC_RSA", v=p, tam=tam), "keycloak", directiva="providerId")
            s.hallazgos[-1].fragmento = f'"providerId": "{p}"'
            cub.add(i + 1)
            hay = True
        elif p == "ecdsa-generated":
            s.add(i + 1, "PQC-JWTC-021", "amarillo", "ECDSA (Keycloak)", "ECC", "signature", _t("KC_EC", v=p), "keycloak", directiva="providerId")
            s.hallazgos[-1].fragmento = f'"providerId": "{p}"'
            cub.add(i + 1)
            hay = True
    if not hay and not hay_alg:
        i = next((k for k, l in enumerate(lineas) if re.search(r"[\"']realm[\"']\s*:", l)), 0)
        s.add(i + 1, "PQC-JWTC-022", "amarillo", "RS256 por defecto (Keycloak)", "RSA", "signature", _t("KC_DEFECTO"), "keycloak", directiva="realm")
        cub.add(i + 1)


# --------------------------------------------------------------------------- entrada
def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-JWTC-*, líneas que cubren: el motor no les aplica las reglas JWT genéricas)."""
    if not es_config(rel) or not _PISTA.search(texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    es_json = rel.lower().endswith(".json")
    lineas = crudas if es_json else limpiar_comentarios(texto, "hash")
    hay_alg = _revisar_texto(lineas, s, cub)
    if es_json:
        _jwks(texto, lineas, s, cub)
        _keycloak(texto, lineas, s, cub, hay_alg)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub


def filtrar_genericas(hallazgos: list[Hallazgo], cubiertas: set[int]) -> list[Hallazgo]:
    """Quita las reglas genéricas de las líneas que ya explica una regla PQC-JWTC-* (así tampoco repiten el texto de la línea,
    que en un JWKS o un secreto podría traer material de llave)."""
    if not cubiertas:
        return hallazgos
    return [h for h in hallazgos if h.linea not in cubiertas]
