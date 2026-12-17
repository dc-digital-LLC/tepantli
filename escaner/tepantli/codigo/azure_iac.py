"""Reglas de Azure en Bicep y plantillas ARM (PQC-AZ-*) y políticas de certificados de Key Vault.

- Application Gateway (`Microsoft.Network/applicationGateways`, propiedad `sslPolicy`): `policyName` de las políticas
  predefinidas (AppGwSslPolicy20150501 permite TLS 1.0 y 20170401 TLS 1.1: rojo; las otras tres exigen TLS 1.2: amarillo) y
  `minProtocolVersion` de las políticas personalizadas (TLSv1_0 y TLSv1_1 rojo; TLSv1_2 y TLSv1_3 amarillo).
- Política de certificado de Key Vault (archivo JSON de `az keyvault certificate create --policy`): `key_properties` /
  `key_props` / `keyProperties` con `key_type` / `kty` / `keyType` RSA o EC (y `key_size`, `curve` / `crv`): amarillo
  (RSA de menos de 2048 rojo). Key Vault no ofrece tipos postcuánticos para certificados, así que no hay verde.
- `minimumTlsVersion` (Storage, Front Door, CDN) y `minTlsVersion` (App Service) las sigue revisando PQC-IAC-013/014;
  este módulo solo hace que se lean las plantillas ARM en JSON, que antes no se escaneaban.

Un valor que viene de un parámetro o una variable (`parameters('x')`, `tlsParam`) no se marca. Nunca se lee material de
llave. Fuentes: project docs (R20.9). Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re
from typing import Optional

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

T: dict[str, tuple[str, str, str, str]] = {
    "AGW_VIEJA": (
        "Esta política TLS predefinida de Application Gateway (`{v}`) acepta desde TLS {min}: TLS 1.0 y 1.1 ya no son seguros hoy y Azure los retira de Application Gateway. Además, la documentación de la política no menciona ningún intercambio de llaves postcuántico.",
        "Cambia a `AppGwSslPolicy20220101` (TLS 1.2 como mínimo y TLS 1.3 disponible) o, mejor, a una política `CustomV2` con `minProtocolVersion: 'TLSv1_3'` si tus clientes lo permiten. Revisa los clientes viejos antes de cambiar.",
        "This predefined Application Gateway TLS policy (`{v}`) accepts TLS {min} and up: TLS 1.0 and 1.1 are not safe today and Azure is retiring them from Application Gateway. Also, the policy's documentation does not mention any post-quantum key exchange.",
        "Switch to `AppGwSslPolicy20220101` (TLS 1.2 minimum and TLS 1.3 available) or, better, to a `CustomV2` policy with `minProtocolVersion: 'TLSv1_3'` if your clients allow it. Check legacy clients before changing.",
    ),
    "AGW_12": (
        "Esta política TLS predefinida de Application Gateway (`{v}`) exige TLS 1.2 como mínimo. Es lo correcto hoy, pero la documentación de Application Gateway no menciona ningún intercambio de llaves postcuántico (ML-KEM): el tráfico grabado hoy podría descifrarse después.",
        "Sin cambio urgente. Si tus clientes lo permiten, usa una política `CustomV2` con `minProtocolVersion: 'TLSv1_3'`, y revisa la documentación de Application Gateway en cada versión nueva por si agrega un intercambio postcuántico.",
        "This predefined Application Gateway TLS policy (`{v}`) requires TLS 1.2 or higher. That is right today, but Application Gateway's documentation does not mention any post-quantum key exchange (ML-KEM): traffic recorded today could be decrypted later.",
        "No urgent change. If your clients allow it, use a `CustomV2` policy with `minProtocolVersion: 'TLSv1_3'`, and check Application Gateway's documentation on each new version in case it adds a post-quantum exchange.",
    ),
    "AGW_MIN_VIEJO": (
        "La política TLS personalizada de este Application Gateway acepta desde `{v}`: TLS 1.0 y 1.1 ya no son seguros hoy y Azure los retira de Application Gateway.",
        "Sube `minProtocolVersion` a `TLSv1_2` o, mejor, `TLSv1_3` (con `policyType: 'CustomV2'`). Revisa los clientes viejos antes de cambiar.",
        "This Application Gateway's custom TLS policy accepts from `{v}`: TLS 1.0 and 1.1 are not safe today and Azure is retiring them from Application Gateway.",
        "Raise `minProtocolVersion` to `TLSv1_2` or, better, `TLSv1_3` (with `policyType: 'CustomV2'`). Check legacy clients before changing.",
    ),
    "AGW_MIN_12": (
        "La política TLS personalizada de este Application Gateway pide `{v}` como mínimo. Es lo correcto hoy, pero la documentación de Application Gateway no menciona ningún intercambio de llaves postcuántico (ML-KEM): el tráfico grabado hoy podría descifrarse después.",
        "Sin cambio urgente. Revisa la documentación de Application Gateway en cada versión nueva por si agrega un intercambio postcuántico.",
        "This Application Gateway's custom TLS policy requires `{v}` as the minimum. That is right today, but Application Gateway's documentation does not mention any post-quantum key exchange (ML-KEM): traffic recorded today could be decrypted later.",
        "No urgent change. Check Application Gateway's documentation on each new version in case it adds a post-quantum exchange.",
    ),
    "KVCERT_RSA": (
        "Esta política de certificado de Azure Key Vault crea el certificado con una llave RSA{tam}: una computadora cuántica rompe RSA, y el certificado queda expuesto con el tiempo.",
        "La API de Key Vault (certificados, versión 7.5) solo lista `EC`, `EC-HSM`, `RSA`, `RSA-HSM`, `oct` y `oct-HSM` como tipo de llave: hoy no hay opción postcuántica. Mientras tanto usa `key_size` 3072 o 4096 o una curva `P-384`, vigencias cortas, y revisa la API en cada versión nueva. Una llave nueva se crea y se migra; no se cambia la de un certificado ya emitido.",
        "This Azure Key Vault certificate policy creates the certificate with an RSA key{tam_en}: a quantum computer breaks RSA, and the certificate is exposed over time.",
        "The Key Vault API (certificates, version 7.5) only lists `EC`, `EC-HSM`, `RSA`, `RSA-HSM`, `oct` and `oct-HSM` as key type: there is no post-quantum option today. Meanwhile use a `key_size` of 3072 or 4096 or a `P-384` curve, short validity periods, and check the API on each new version. A new key is created and migrated to; the key of an already issued certificate is not changed.",
    ),
    "KVCERT_EC": (
        "Esta política de certificado de Azure Key Vault crea el certificado con una llave de curva elíptica ({v}): una computadora cuántica rompe las curvas elípticas, y el certificado queda expuesto con el tiempo.",
        "La API de Key Vault (certificados, versión 7.5) solo lista `EC`, `EC-HSM`, `RSA`, `RSA-HSM`, `oct` y `oct-HSM` como tipo de llave: hoy no hay opción postcuántica. Revisa la API en cada versión nueva y usa vigencias cortas. Una llave nueva se crea y se migra; no se cambia la de un certificado ya emitido.",
        "This Azure Key Vault certificate policy creates the certificate with an elliptic-curve key ({v}): a quantum computer breaks elliptic curves, and the certificate is exposed over time.",
        "The Key Vault API (certificates, version 7.5) only lists `EC`, `EC-HSM`, `RSA`, `RSA-HSM`, `oct` and `oct-HSM` as key type: there is no post-quantum option today. Check the API on each new version and use short validity periods. A new key is created and migrated to; the key of an already issued certificate is not changed.",
    ),
}

_MIN_PREDEFINIDA = {"AppGwSslPolicy20150501": "1.0", "AppGwSslPolicy20170401": "1.1", "AppGwSslPolicy20170401S": "1.2",
                    "AppGwSslPolicy20220101": "1.2", "AppGwSslPolicy20220101S": "1.2"}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    fmt.setdefault("tam_en", fmt.get("tam", "").replace(" de ", " of "))
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- contexto
_BICEP_RES = re.compile(r"^\s*resource\s+\w+\s+['\"](Microsoft\.[\w./]+)@[\w\-]+['\"]")
_ARM_TIPO = re.compile(r"^(\s*)[\"']type[\"']\s*:\s*[\"'](Microsoft\.[\w./]+)[\"']\s*,?\s*$", re.I)


def _contextos_bicep(lineas: list[str]) -> list[Optional[str]]:
    ctx: list[Optional[str]] = []
    actual, prof = None, 0
    for l in lineas:
        m = _BICEP_RES.match(l)
        if m and actual is None:
            actual, prof = m.group(1).lower(), 0
        ctx.append(actual)
        if actual is not None:
            prof += l.count("{") - l.count("}")
            if prof <= 0 and ("{" in l or "}" in l):
                actual = None
    return ctx


def _contextos_arm(lineas: list[str]) -> list[Optional[str]]:
    ctx: list[Optional[str]] = []
    actual, sangria = None, 0
    for l in lineas:
        if l.strip():
            m = _ARM_TIPO.match(l)
            if m:
                actual, sangria = m.group(2).lower(), len(m.group(1))
            elif actual is not None and (len(l) - len(l.lstrip())) < sangria:
                actual = None
        ctx.append(actual)
    return ctx


# --------------------------------------------------------------------------- Application Gateway
_AGW_POLITICA = re.compile(r"(?:^|[\s{,])[\"']?policyName[\"']?\s*[:=]\s*[\"'](AppGwSslPolicy\w+)[\"']")
_AGW_MIN = re.compile(r"(?:^|[\s{,])[\"']?minProtocolVersion[\"']?\s*[:=]\s*[\"'](TLSv1_[0-3])[\"']")


def _agw(lineas: list[str], ctx: list[Optional[str]], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        if not (ctx[i] or "").startswith("microsoft.network/applicationgateways"):
            continue
        m = _AGW_POLITICA.search(l)
        if m and m.group(1) in _MIN_PREDEFINIDA:
            v, minimo = m.group(1), _MIN_PREDEFINIDA[m.group(1)]
            if minimo in ("1.0", "1.1"):
                s.add(i + 1, "PQC-AZ-001", "rojo", f"TLS {minimo}", "TLS", "protocol", _t("AGW_VIEJA", v=v, min=minimo),
                      "azure-appgw", directiva="policyName", politica=v)
            else:
                s.add(i + 1, "PQC-AZ-001", "amarillo", "TLS 1.2", "TLS", "protocol", _t("AGW_12", v=v), "azure-appgw",
                      directiva="policyName", politica=v)
            cub.add(i + 1)
            continue
        m = _AGW_MIN.search(l)
        if m:
            v = m.group(1)
            if v in ("TLSv1_0", "TLSv1_1"):
                s.add(i + 1, "PQC-AZ-002", "rojo", "TLS " + v[-3:].replace("_", "."), "TLS", "protocol",
                      _t("AGW_MIN_VIEJO", v=v), "azure-appgw", directiva="minProtocolVersion")
            else:
                s.add(i + 1, "PQC-AZ-002", "amarillo", "TLS " + v[-3:].replace("_", "."), "TLS", "protocol",
                      _t("AGW_MIN_12", v=v), "azure-appgw", directiva="minProtocolVersion")
            cub.add(i + 1)


# --------------------------------------------------------------------------- política de certificado de Key Vault
_KV_INICIO = re.compile(r"^\s*[\"'](?:key_properties|key_props|keyProperties)[\"']\s*:\s*\{")
_KV_TIPO = re.compile(r"^\s*[\"'](?:key_type|kty|keyType)[\"']\s*:\s*[\"'](RSA-HSM|RSA|EC-HSM|EC)[\"']\s*,?\s*$")
_KV_TAM = re.compile(r"^\s*[\"'](?:key_size|keySize)[\"']\s*:\s*(\d+)\s*,?\s*$")
_KV_CURVA = re.compile(r"^\s*[\"'](?:curve|crv)[\"']\s*:\s*[\"'](P-256K|P-256|P-384|P-521)[\"']\s*,?\s*$")


def _politica_kv(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    i, n = 0, len(lineas)
    while i < n:
        if not _KV_INICIO.match(lineas[i]):
            i += 1
            continue
        prof, j, bloque = 0, i, []
        while j < n:
            prof += lineas[j].count("{") - lineas[j].count("}")
            bloque.append(j)
            if prof <= 0:
                break
            j += 1
        tipo = next((k for k in bloque if _KV_TIPO.match(lineas[k])), None)
        if tipo is not None:
            v = _KV_TIPO.match(lineas[tipo]).group(1)
            if v.upper().startswith("RSA"):
                kt = next((k for k in bloque if _KV_TAM.match(lineas[k])), None)
                bits = int(_KV_TAM.match(lineas[kt]).group(1)) if kt is not None else None
                if kt is not None:
                    cub.add(kt + 1)
                s.add(tipo + 1, "PQC-AZ-010", _S.nivel(_S.FIRMA, bits=bits), f"RSA-{bits}" if bits else "RSA",
                      "RSA", "signature", _t("KVCERT_RSA", tam=f" de {bits} bits" if bits else ""), "azure-keyvault-cert",
                      directiva="key_type", **({"tamano": bits} if bits else {}))
            else:
                kc = next((k for k in bloque if _KV_CURVA.match(lineas[k])), None)
                curva = _KV_CURVA.match(lineas[kc]).group(1) if kc is not None else None
                if kc is not None:
                    cub.add(kc + 1)
                s.add(tipo + 1, "PQC-AZ-011", "amarillo", f"{v} {curva}" if curva else v, "ECC", "signature",
                      _t("KVCERT_EC", v=f"{v} {curva}" if curva else v), "azure-keyvault-cert", directiva="key_type")
            cub.add(tipo + 1)
        i = j + 1


# --------------------------------------------------------------------------- entrada
_PISTA = re.compile(r"applicationGateways|key_properties|key_props|keyProperties", re.I)


def es_plantilla_arm(texto: str) -> bool:
    """Plantilla ARM (JSON): `$schema` de deploymentTemplate o recursos `Microsoft.*`."""
    return "deploymentTemplate.json" in texto or bool(re.search(r"[\"']type[\"']\s*:\s*[\"']Microsoft\.\w+/", texto))


def es_politica_certificado_kv(texto: str) -> bool:
    return bool(re.search(r"[\"'](?:key_properties|key_props|keyProperties)[\"']\s*:\s*\{", texto)) and bool(
        re.search(r"[\"'](?:key_type|kty|keyType)[\"']\s*:", texto))


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-AZ-*, líneas que cubren: el motor no les aplica las reglas genéricas ni PQC-IAC-013)."""
    n = rel.lower()
    if not n.endswith((".bicep", ".json", ".template")) or not _PISTA.search(texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    if n.endswith(".bicep"):
        lineas = limpiar_comentarios(texto, "tf")
        _agw(lineas, _contextos_bicep(lineas), s, cub)
    else:
        _agw(crudas, _contextos_arm(crudas), s, cub)
        _politica_kv(crudas, s, cub)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub
