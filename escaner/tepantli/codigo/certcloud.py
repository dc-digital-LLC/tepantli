"""Reglas de certificados y autoridades certificadoras (CA) administradas en la nube (PQC-CAC-*).

Archivos: Terraform (`.tf`, `.hcl`, `.tfvars`) y CloudFormation (YAML/JSON). Solo lee texto, sin red; los comentarios
no marcan. Una CA o un certificado no cambian de algoritmo después de crearse: el arreglo siempre es crear uno nuevo.

- AWS Private CA: `key_algorithm` y `signing_algorithm` de `aws_acmpca_certificate_authority` y `KeyAlgorithm` /
  `SigningAlgorithm` de `AWS::ACMPCA::CertificateAuthority`. RSA y curvas elípticas amarillo (RSA de menos de 2048
  rojo). `ML_DSA_44/65/87` verde solo en Terraform (proveedor AWS 6.21.0 o más nuevo); en CloudFormation el esquema no
  lista valores, así que no se da por verde. `aws_acm_certificate` / `AWS::CertificateManager::Certificate` los
  sigue revisando PQC-IAC-011.
- Google: `key_spec.algorithm` de `google_privateca_certificate_authority` y `key_algorithm` de
  `google_certificate_manager_certificate_issuance_config` (la llave de los certificados administrados de
  `google_certificate_manager_certificate`, que no tiene algoritmo propio). Solo RSA y EC: no hay verde.
- Azure: `key_properties.key_type` / `key_size` / `curve` de `azurerm_key_vault_certificate`. Solo RSA y EC: no hay verde.

Nunca se lee material de llave. Fuentes: project docs (R20.5).
Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re
from typing import Optional

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR, _curva

_NUEVA = "Una CA o un certificado no cambian de algoritmo después de crearse: se crea uno nuevo y se migra."
_NUEVA_EN = "A CA or a certificate does not change algorithm after it is created: you create a new one and migrate."

T: dict[str, tuple[str, str, str, str]] = {
    "ACMPCA_RSA": (
        "Esta CA de AWS Private CA usa una llave RSA ({v}): una computadora cuántica rompe RSA, y todo lo que firme esta CA queda expuesto con el tiempo. En el proveedor de Terraform el cambio de `key_algorithm` obliga a reemplazar la CA.",
        "Planea una CA nueva con `key_algorithm = \"ML_DSA_65\"` y `signing_algorithm = \"ML_DSA_65\"` (el proveedor AWS de Terraform 6.21.0 o más nuevo los acepta) cuando tus clientes validen ML-DSA; mientras tanto usa `RSA_4096` o una curva `EC_secp384r1` y vigencias cortas. " + _NUEVA,
        "This AWS Private CA uses an RSA key ({v}): a quantum computer breaks RSA, and everything this CA signs is exposed over time. In the Terraform provider, changing `key_algorithm` forces the CA to be replaced.",
        "Plan a new CA with `key_algorithm = \"ML_DSA_65\"` and `signing_algorithm = \"ML_DSA_65\"` (Terraform AWS provider 6.21.0 or newer accepts them) once your clients validate ML-DSA; meanwhile use `RSA_4096` or an `EC_secp384r1` curve and short validity periods. " + _NUEVA_EN,
    ),
    "ACMPCA_EC": (
        "Esta CA de AWS Private CA usa una llave de curva elíptica ({v}): una computadora cuántica rompe las curvas elípticas, y todo lo que firme esta CA queda expuesto con el tiempo.",
        "Planea una CA nueva con `key_algorithm = \"ML_DSA_65\"` y `signing_algorithm = \"ML_DSA_65\"` (el proveedor AWS de Terraform 6.21.0 o más nuevo los acepta) cuando tus clientes validen ML-DSA. " + _NUEVA,
        "This AWS Private CA uses an elliptic-curve key ({v}): a quantum computer breaks elliptic curves, and everything this CA signs is exposed over time.",
        "Plan a new CA with `key_algorithm = \"ML_DSA_65\"` and `signing_algorithm = \"ML_DSA_65\"` (Terraform AWS provider 6.21.0 or newer accepts them) once your clients validate ML-DSA. " + _NUEVA_EN,
    ),
    "ACMPCA_FIRMA": (
        "Esta CA de AWS Private CA firma los certificados con `{v}`, un algoritmo de firma clásico (RSA, ECDSA o SM2): una computadora cuántica permite falsificar esas firmas.",
        "Cuando tus clientes validen ML-DSA, usa una CA nueva con `signing_algorithm = \"ML_DSA_65\"` (junto con `key_algorithm = \"ML_DSA_65\"`); mientras tanto usa `SHA384WITHECDSA` o `SHA384WITHRSA` según la llave de la CA, nunca SHA-1. " + _NUEVA,
        "This AWS Private CA signs certificates with `{v}`, a classical signature algorithm (RSA, ECDSA or SM2): a quantum computer allows those signatures to be forged.",
        "Once your clients validate ML-DSA, use a new CA with `signing_algorithm = \"ML_DSA_65\"` (together with `key_algorithm = \"ML_DSA_65\"`); meanwhile use `SHA384WITHECDSA` or `SHA384WITHRSA` to match the CA key, never SHA-1. " + _NUEVA_EN,
    ),
    "ACMPCA_PQ": (
        "Esta CA de AWS Private CA usa `{v}` (ML-DSA, FIPS 204): postcuántico. Bien hecho. El proveedor AWS de Terraform lo acepta desde la versión 6.21.0.",
        "Nada que cambiar. Confirma que los clientes que validan la cadena (navegadores, servicios, dispositivos) soportan certificados ML-DSA y que tu proveedor de Terraform es 6.21.0 o más nuevo.",
        "This AWS Private CA uses `{v}` (ML-DSA, FIPS 204): post-quantum. Well done. The Terraform AWS provider accepts it since version 6.21.0.",
        "Nothing to change. Confirm the clients that validate the chain (browsers, services, devices) support ML-DSA certificates and that your Terraform provider is 6.21.0 or newer.",
    ),
    "GCP_CA_RSA": (
        "Esta CA de Google Certificate Authority Service usa una llave RSA ({v}): una computadora cuántica rompe RSA, y todo lo que firme esta CA queda expuesto con el tiempo.",
        "El proveedor de Google de Terraform (8.12.0) solo lista algoritmos RSA y EC para `key_spec.algorithm`: hoy este recurso no ofrece una opción postcuántica. Mientras tanto usa `RSA_PKCS1_4096_SHA256` o `EC_P384_SHA384`, vigencias cortas y revisa el proveedor en cada versión nueva. " + _NUEVA,
        "This Google Certificate Authority Service CA uses an RSA key ({v}): a quantum computer breaks RSA, and everything this CA signs is exposed over time.",
        "The Google Terraform provider (8.12.0) only lists RSA and EC algorithms for `key_spec.algorithm`: this resource offers no post-quantum option today. Meanwhile use `RSA_PKCS1_4096_SHA256` or `EC_P384_SHA384`, short validity periods, and check the provider on every new version. " + _NUEVA_EN,
    ),
    "GCP_CA_EC": (
        "Esta CA de Google Certificate Authority Service usa una llave de curva elíptica ({v}): una computadora cuántica rompe las curvas elípticas, y todo lo que firme esta CA queda expuesto con el tiempo.",
        "El proveedor de Google de Terraform (8.12.0) solo lista algoritmos RSA y EC para `key_spec.algorithm`: hoy este recurso no ofrece una opción postcuántica. Revisa el proveedor en cada versión nueva y usa vigencias cortas. " + _NUEVA,
        "This Google Certificate Authority Service CA uses an elliptic-curve key ({v}): a quantum computer breaks elliptic curves, and everything this CA signs is exposed over time.",
        "The Google Terraform provider (8.12.0) only lists RSA and EC algorithms for `key_spec.algorithm`: this resource offers no post-quantum option today. Check the provider on every new version and use short validity periods. " + _NUEVA_EN,
    ),
    "GCP_CM": (
        "Los certificados administrados de Google Certificate Manager que usan esta configuración de emisión generan su llave con `{v}`, clásica: una computadora cuántica rompe {que}.",
        "El proveedor de Google de Terraform (8.12.0) solo acepta `RSA_2048` y `ECDSA_P256` en `key_algorithm`: no hay opción postcuántica todavía. Prefiere `ECDSA_P256` si tus clientes lo permiten y revisa el proveedor en cada versión nueva. " + _NUEVA,
        "The Google Certificate Manager managed certificates that use this issuance configuration generate their key with `{v}`, which is classical: a quantum computer breaks {que_en}.",
        "The Google Terraform provider (8.12.0) only accepts `RSA_2048` and `ECDSA_P256` in `key_algorithm`: there is no post-quantum option yet. Prefer `ECDSA_P256` if your clients allow it and check the provider on every new version. " + _NUEVA_EN,
    ),
    "AZ_CERT_RSA": (
        "Este certificado de Azure Key Vault se crea con una llave RSA{tam}: una computadora cuántica rompe RSA, y el certificado queda expuesto con el tiempo.",
        "El proveedor azurerm (5.16.0) solo lista `EC`, `EC-HSM`, `RSA`, `RSA-HSM` y `oct` en `key_type`: hoy este recurso no ofrece una opción postcuántica. Mientras tanto usa `key_size = 3072` o `4096` o una curva `P-384`, vigencias cortas, y revisa el proveedor en cada versión nueva. " + _NUEVA,
        "This Azure Key Vault certificate is created with an RSA key{tam_en}: a quantum computer breaks RSA, and the certificate is exposed over time.",
        "The azurerm provider (5.16.0) only lists `EC`, `EC-HSM`, `RSA`, `RSA-HSM` and `oct` for `key_type`: this resource offers no post-quantum option today. Meanwhile use `key_size = 3072` or `4096` or a `P-384` curve, short validity periods, and check the provider on every new version. " + _NUEVA_EN,
    ),
    "AZ_CERT_EC": (
        "Este certificado de Azure Key Vault se crea con una llave de curva elíptica ({v}): una computadora cuántica rompe las curvas elípticas, y el certificado queda expuesto con el tiempo.",
        "El proveedor azurerm (5.16.0) solo lista `EC`, `EC-HSM`, `RSA`, `RSA-HSM` y `oct` en `key_type`: hoy este recurso no ofrece una opción postcuántica. Revisa el proveedor en cada versión nueva y usa vigencias cortas. " + _NUEVA,
        "This Azure Key Vault certificate is created with an elliptic-curve key ({v}): a quantum computer breaks elliptic curves, and the certificate is exposed over time.",
        "The azurerm provider (5.16.0) only lists `EC`, `EC-HSM`, `RSA`, `RSA-HSM` and `oct` for `key_type`: this resource offers no post-quantum option today. Check the provider on every new version and use short validity periods. " + _NUEVA_EN,
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    fmt = {**fmt}
    fmt.setdefault("tam_en", fmt.get("tam", "").replace(" de ", " of ").replace("bits", "bits"))
    fmt.setdefault("que_en", fmt.get("que", ""))
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- contexto (qué recurso es cada línea)
_TF_RES = re.compile(r"^\s*resource\s+[\"'](\w+)[\"']")
_CFN_TIPO = re.compile(r"^(\s*)[\"']?Type[\"']?\s*:\s*[\"']?(AWS::\w+::\w+)[\"']?\s*,?\s*$")


def _contextos_tf(lineas: list[str]) -> list[Optional[str]]:
    ctx: list[Optional[str]] = []
    actual, prof = None, 0
    for l in lineas:
        m = _TF_RES.match(l)
        if m and actual is None:
            actual, prof = m.group(1), 0
        ctx.append(actual)
        if actual is not None:
            prof += l.count("{") - l.count("}")
            if prof <= 0 and ("{" in l or "}" in l):
                actual = None
    return ctx


def _contextos_cfn(lineas: list[str]) -> list[Optional[str]]:
    ctx: list[Optional[str]] = []
    actual, sangria = None, 0
    for l in lineas:
        if l.strip():
            m = _CFN_TIPO.match(l)
            if m:
                actual, sangria = m.group(2), len(m.group(1))
            elif actual is not None and (len(l) - len(l.lstrip())) < sangria:
                actual = None      # empezó otro recurso (menos sangría)
        ctx.append(actual)
    return ctx


# --------------------------------------------------------------------------- AWS
_AWS_LINEA = re.compile(r"^\s*(?:-\s+)?[\"']?(key_?algorithm|signing_?algorithm)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_]+)[\"']?\s*,?\s*$", re.I)
_AWS_RSA = re.compile(r"^RSA_(\d{3,5})$")
_AWS_EC = re.compile(r"^EC_(prime256v1|secp384r1|secp521r1)$")
_AWS_PQ = re.compile(r"^ML_DSA_(44|65|87)$")
_AWS_FIRMA = re.compile(r"^(?:SHA(?:256|384|512)WITH(?:ECDSA|RSA(?:_PSS)?)|SM3WITHSM2)$")


def _aws(lineas: list[str], ctx: list[Optional[str]], s: _Salida, cub: set[int], formato: str) -> None:
    tipos = ("aws_acmpca_certificate_authority", "AWS::ACMPCA::CertificateAuthority")
    for i, l in enumerate(lineas):
        if ctx[i] not in tipos:
            continue
        m = _AWS_LINEA.match(l)
        if not m:
            continue
        clave, v = m.group(1), m.group(2)
        es_firma = clave.lower().startswith("signing")
        directiva = clave
        if _AWS_PQ.match(v):
            if formato == "terraform":
                s.add(i + 1, "PQC-CAC-004", "verde", v.replace("_", "-"), "PQ", "signature", _t("ACMPCA_PQ", v=v),
                      "aws-acmpca", directiva=directiva)
                cub.add(i + 1)
            continue      # CloudFormation: el esquema no lista valores; no se da por verde (por confirmar)
        if es_firma:
            if _AWS_FIRMA.match(v):
                s.add(i + 1, "PQC-CAC-003", "amarillo", v, "ECC" if "ECDSA" in v or "SM2" in v else "RSA", "signature",
                      _t("ACMPCA_FIRMA", v=v), "aws-acmpca", directiva=directiva)
                cub.add(i + 1)
            continue
        r = _AWS_RSA.match(v)
        if r:
            bits = int(r.group(1))
            s.add(i + 1, "PQC-CAC-001", _S.nivel(_S.FIRMA, bits=bits), f"RSA-{bits}", "RSA", "signature",
                  _t("ACMPCA_RSA", v=v), "aws-acmpca", directiva=directiva, tamano=bits)
            cub.add(i + 1)
        elif _AWS_EC.match(v) or v == "SM2":
            nombre = _curva(v.split("_", 1)[1]) if v != "SM2" else "SM2"
            s.add(i + 1, "PQC-CAC-002", "amarillo", nombre, "ECC", "signature", _t("ACMPCA_EC", v=v), "aws-acmpca",
                  directiva=directiva)
            cub.add(i + 1)


# --------------------------------------------------------------------------- Google
_GCP_ALG = re.compile(r"^\s*[\"']?algorithm[\"']?\s*=\s*[\"']([A-Z0-9_]+)[\"']\s*$")
_GCP_RSA = re.compile(r"^RSA_(?:PSS|PKCS1)_(\d{4})_SHA\d+$")
_GCP_EC = re.compile(r"^EC_P(256|384)_SHA\d+$")
_GCP_CM = re.compile(r"^\s*[\"']?key_algorithm[\"']?\s*=\s*[\"'](RSA_2048|ECDSA_P256)[\"']\s*$")


def _google(lineas: list[str], ctx: list[Optional[str]], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        if ctx[i] == "google_privateca_certificate_authority":
            m = _GCP_ALG.match(l)
            if not m:
                continue
            v = m.group(1)
            r = _GCP_RSA.match(v)
            e = _GCP_EC.match(v)
            if r:
                bits = int(r.group(1))
                s.add(i + 1, "PQC-CAC-010", _S.nivel(_S.FIRMA, bits=bits), f"RSA-{bits}", "RSA", "signature",
                      _t("GCP_CA_RSA", v=v), "gcp-privateca", directiva="key_spec.algorithm", tamano=bits)
            elif e:
                s.add(i + 1, "PQC-CAC-011", "amarillo", f"ECC P-{e.group(1)}", "ECC", "signature", _t("GCP_CA_EC", v=v),
                      "gcp-privateca", directiva="key_spec.algorithm")
            else:
                continue
            cub.add(i + 1)
        elif ctx[i] == "google_certificate_manager_certificate_issuance_config":
            m = _GCP_CM.match(l)
            if not m:
                continue
            v = m.group(1)
            if v == "RSA_2048":
                s.add(i + 1, "PQC-CAC-012", "amarillo", "RSA-2048", "RSA", "signature",
                      _t("GCP_CM", v=v, que="RSA", que_en="RSA"), "gcp-certmanager", directiva="key_algorithm", tamano=2048)
            else:
                s.add(i + 1, "PQC-CAC-012", "amarillo", "ECC P-256", "ECC", "signature",
                      _t("GCP_CM", v=v, que="las curvas elípticas", que_en="elliptic curves"), "gcp-certmanager",
                      directiva="key_algorithm")
            cub.add(i + 1)


# --------------------------------------------------------------------------- Azure
_AZ_TIPO = re.compile(r"^\s*[\"']?key_type[\"']?\s*=\s*[\"'](RSA-HSM|RSA|EC-HSM|EC)[\"']\s*$", re.I)
_AZ_TAM = re.compile(r"^\s*[\"']?key_size[\"']?\s*=\s*(\d+)\s*$")
_AZ_CURVA = re.compile(r"^\s*[\"']?curve[\"']?\s*=\s*[\"'](P-256K|P-256|P-384|P-521)[\"']\s*$")


def _azure(lineas: list[str], ctx: list[Optional[str]], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        if ctx[i] != "azurerm_key_vault_certificate":
            continue
        m = _AZ_TIPO.match(l)
        if not m:
            continue
        v = m.group(1)
        vecinas = [j for j in range(len(lineas)) if ctx[j] == "azurerm_key_vault_certificate" and abs(j - i) <= 12]
        if v.upper().startswith("RSA"):
            jt = next((j for j in vecinas if _AZ_TAM.match(lineas[j])), None)
            bits = int(_AZ_TAM.match(lineas[jt]).group(1)) if jt is not None else None
            if jt is not None:
                cub.add(jt + 1)
            tam = f" de {bits} bits" if bits else ""
            s.add(i + 1, "PQC-CAC-020", _S.nivel(_S.FIRMA, bits=bits), f"RSA-{bits}" if bits else "RSA",
                  "RSA", "signature", _t("AZ_CERT_RSA", tam=tam, tam_en=f" of {bits} bits" if bits else ""),
                  "azure-keyvault-cert", directiva="key_type", **({"tamano": bits} if bits else {}))
        else:
            jc = next((j for j in vecinas if _AZ_CURVA.match(lineas[j])), None)
            curva = _AZ_CURVA.match(lineas[jc]).group(1) if jc is not None else None
            if jc is not None:
                cub.add(jc + 1)
            s.add(i + 1, "PQC-CAC-021", "amarillo", f"{v} {curva}" if curva else v, "ECC", "signature",
                  _t("AZ_CERT_EC", v=f"{v} {curva}" if curva else v), "azure-keyvault-cert", directiva="key_type")
        cub.add(i + 1)


# --------------------------------------------------------------------------- entrada
_PISTA = re.compile(r"acmpca_certificate_authority|ACMPCA::CertificateAuthority|privateca_certificate_authority|"
                    r"certificate_manager_certificate_issuance_config|azurerm_key_vault_certificate")
_EXT = (".tf", ".hcl", ".tfvars", ".tf.json", ".yaml", ".yml", ".json", ".template")


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-CAC-*, líneas que cubren: el motor no les aplica las reglas genéricas ni PQC-IAC-011)."""
    n = rel.lower()
    if not n.endswith(_EXT) or not _PISTA.search(texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    if n.endswith((".tf", ".hcl", ".tfvars")):
        lineas = limpiar_comentarios(texto, "tf")
        ctx = _contextos_tf(lineas)
        _aws(lineas, ctx, s, cub, "terraform")
        _google(lineas, ctx, s, cub)
        _azure(lineas, ctx, s, cub)
    else:
        lineas = crudas if n.endswith((".json", ".template")) and texto.lstrip().startswith("{") else limpiar_comentarios(texto, "hash")
        _aws(lineas, _contextos_cfn(lineas), s, cub, "cloudformation")
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub
