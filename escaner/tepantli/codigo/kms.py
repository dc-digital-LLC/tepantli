"""Reglas de llaves en servicios de llaves de la nube (PQC-KMS-*): AWS KMS, Google Cloud KMS y Azure Key Vault.

Archivos: Terraform (`.tf`), CloudFormation (YAML/JSON), Bicep (`.bicep`) y plantillas ARM (JSON). Solo lee
texto, sin red. Los comentarios no marcan.

- AWS: `customer_master_key_spec` (`aws_kms_key`), `key_spec` (`aws_kms_external_key`), `KeySpec` (CloudFormation).
  RSA_* y las curvas ECC_* (y SM2) siguen el criterio único (`tepantli/semaforo_uso.py`, O-074) con el
  `KeyUsage`/`key_usage` del mismo recurso: SIGN_VERIFY amarillo; ENCRYPT_DECRYPT o KEY_AGREEMENT rojo; sin uso
  escrito también rojo, porque AWS usa ENCRYPT_DECRYPT si no se dice (O-076: botocore ca0ccb11ae8b y la doc de
  `aws_kms_key`; ver `semaforo_uso.AWS_KEY_USAGE`). `ML_DSA_*` y `ML_KEM_*` son verde (postcuánticos);
  `SYMMETRIC_DEFAULT` (AES-256) y `HMAC_*` no los rompe una computadora cuántica: verde, sin hallazgo.
- Google: `algorithm` de `version_template` (`google_kms_crypto_key`): el nombre dice el uso (RSA_SIGN_*/EC_SIGN_*
  amarillo, RSA_DECRYPT_* rojo); `ML_KEM_*`, `KEM_XWING`, `PQ_SIGN_*` verde.
- Azure: `key_type`/`key_size`/`curve` (`azurerm_key_vault_key`) y `kty`/`keySize`/`curveName` (Bicep/ARM,
  `Microsoft.KeyVault/vaults/keys`), con `key_opts`/`keyOps`: solo sign/verify amarillo; encrypt, decrypt,
  wrapKey, unwrapKey o sin operaciones escritas rojo. La API de Key Vault no lista tipos postcuánticos (ver
  project docs, R17.3), así que no hay verde.
- En los tres, RSA de menos de 2048 bits es rojo siempre (ya es débil hoy).

Los nombres y valores salen de fuentes oficiales (ver project docs, R17.3). Una llave de KMS no cambia de tipo
después de crearse: el arreglo siempre es crear una llave nueva y migrar.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

import re
from typing import Optional

from .. import semaforo_uso as _S
from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import IGNORAR

T: dict[str, tuple[str, str, str, str]] = {
    "AWS_RSA": (
        "Esta llave de AWS KMS usa `{v}` (RSA): una computadora cuántica rompe RSA, y en KMS el tipo de llave no se puede cambiar después de crearla.",
        "Crea una llave nueva con un tipo postcuántico (KMS lista `ML_DSA_44/65/87` para firmas y `ML_KEM_512/768/1024`) y migra los servicios a ella; revisa antes que tus servicios y librerías lo soporten. Mientras, `RSA_3072` o más.",
        "This AWS KMS key uses `{v}` (RSA): a quantum computer breaks RSA, and in KMS the key type cannot be changed after the key is created.",
        "Create a new key with a post-quantum type (KMS lists `ML_DSA_44/65/87` for signatures and `ML_KEM_512/768/1024`) and move your services to it; first check that your services and libraries support it. Meanwhile use `RSA_3072` or larger.",
    ),
    "AWS_ECC": (
        "Esta llave de AWS KMS usa `{v}` (curva elíptica): una computadora cuántica rompe las curvas elípticas, y en KMS el tipo de llave no se puede cambiar después de crearla.",
        "Crea una llave nueva con un tipo postcuántico (KMS lista `ML_DSA_44/65/87` para firmas y `ML_KEM_512/768/1024`) y migra los servicios a ella; revisa antes que tus servicios y librerías lo soporten.",
        "This AWS KMS key uses `{v}` (elliptic curve): a quantum computer breaks elliptic curves, and in KMS the key type cannot be changed after the key is created.",
        "Create a new key with a post-quantum type (KMS lists `ML_DSA_44/65/87` for signatures and `ML_KEM_512/768/1024`) and move your services to it; first check that your services and libraries support it.",
    ),
    "AWS_PQ": (
        "Esta llave de AWS KMS usa `{v}`, un tipo postcuántico (NIST). Bien hecho.",
        "Nada que cambiar. Confirma que las librerías y servicios que usan la llave soportan ese tipo.",
        "This AWS KMS key uses `{v}`, a NIST post-quantum type. Well done.",
        "Nothing to change. Confirm the libraries and services that use the key support this type.",
    ),
    "AWS_KEM_CFN": (   # O-077: verde PQ + aviso informativo (no cuenta en el semáforo ni en la letra)
        "Esta llave de AWS KMS usa `{v}`, un tipo postcuántico (NIST). Bien hecho. Aviso informativo: el esquema AWS::KMS::Key todavía no acepta este valor; revisa que el despliegue funcione (esquema leído el 2026-12-17, aws-cloudformation-resource-providers-kms 074efa5; en Terraform sí se acepta).",
        "Nada que cambiar en la llave. Prueba el despliegue de la plantilla; si CloudFormation la rechaza, crea la llave con Terraform o con el SDK de AWS.",
        "This AWS KMS key uses `{v}`, a NIST post-quantum type. Well done. Informational notice: the AWS::KMS::Key schema does not accept this value yet; check that the deployment works (schema read 2026-12-17, aws-cloudformation-resource-providers-kms 074efa5; Terraform does accept it).",
        "Nothing to change in the key. Test the template deployment; if CloudFormation rejects it, create the key with Terraform or the AWS SDK.",
    ),
    "GCP_RSA": (
        "Esta llave de Cloud KMS usa el algoritmo `{v}` (RSA): una computadora cuántica rompe RSA, y el algoritmo de las versiones se fija en la plantilla de la llave.",
        "Crea una llave nueva con un algoritmo postcuántico (Cloud KMS lista `PQ_SIGN_ML_DSA_44/65/87`, `PQ_SIGN_SLH_DSA_SHA2_128S`, `ML_KEM_768/1024` y `KEM_XWING`) y migra a ella; revisa que tus clientes lo soporten. Mientras, RSA de 3072 bits o más.",
        "This Cloud KMS key uses the `{v}` algorithm (RSA): a quantum computer breaks RSA, and the version algorithm is fixed in the key's template.",
        "Create a new key with a post-quantum algorithm (Cloud KMS lists `PQ_SIGN_ML_DSA_44/65/87`, `PQ_SIGN_SLH_DSA_SHA2_128S`, `ML_KEM_768/1024` and `KEM_XWING`) and move to it; check your clients support it. Meanwhile use RSA of 3072 bits or more.",
    ),
    "GCP_EC": (
        "Esta llave de Cloud KMS usa el algoritmo `{v}` (curva elíptica): una computadora cuántica rompe las curvas elípticas, y el algoritmo de las versiones se fija en la plantilla de la llave.",
        "Crea una llave nueva con un algoritmo postcuántico (Cloud KMS lista `PQ_SIGN_ML_DSA_44/65/87`, `PQ_SIGN_SLH_DSA_SHA2_128S`, `ML_KEM_768/1024` y `KEM_XWING`) y migra a ella; revisa que tus clientes lo soporten.",
        "This Cloud KMS key uses the `{v}` algorithm (elliptic curve): a quantum computer breaks elliptic curves, and the version algorithm is fixed in the key's template.",
        "Create a new key with a post-quantum algorithm (Cloud KMS lists `PQ_SIGN_ML_DSA_44/65/87`, `PQ_SIGN_SLH_DSA_SHA2_128S`, `ML_KEM_768/1024` and `KEM_XWING`) and move to it; check your clients support it.",
    ),
    "GCP_PQ": (
        "Esta llave de Cloud KMS usa el algoritmo `{v}`, postcuántico. Bien hecho.",
        "Nada que cambiar. Confirma que tus clientes y librerías soportan ese algoritmo.",
        "This Cloud KMS key uses the `{v}` algorithm, which is post-quantum. Well done.",
        "Nothing to change. Confirm your clients and libraries support this algorithm.",
    ),
    "AZ_RSA": (
        "Esta llave de Azure Key Vault es `{v}` RSA{tam}: una computadora cuántica rompe RSA. La definición de la API de Key Vault que revisamos no lista tipos postcuánticos (solo EC, EC-HSM, RSA, RSA-HSM y oct-HSM).",
        "Usa RSA de 3072 bits o más mientras Key Vault no ofrezca un tipo postcuántico, y anota la migración; revisa las novedades de Key Vault.",
        "This Azure Key Vault key is `{v}` RSA{tam}: a quantum computer breaks RSA. The Key Vault API definition we checked lists no post-quantum types (only EC, EC-HSM, RSA, RSA-HSM and oct-HSM).",
        "Use RSA of 3072 bits or more until Key Vault offers a post-quantum type, and note the migration; keep an eye on Key Vault announcements.",
    ),
    "AZ_EC": (
        "Esta llave de Azure Key Vault es `{v}` de curva elíptica ({curva}): una computadora cuántica rompe las curvas elípticas. La definición de la API de Key Vault que revisamos no lista tipos postcuánticos.",
        "Anota la migración y revisa las novedades de Key Vault; mientras, no hay un tipo postcuántico que escoger.",
        "This Azure Key Vault key is `{v}` elliptic curve ({curva}): a quantum computer breaks elliptic curves. The Key Vault API definition we checked lists no post-quantum types.",
        "Note the migration and keep an eye on Key Vault announcements; for now there is no post-quantum type to choose.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- AWS
_AWS_CLAVE = re.compile(r"^\s*(?:-\s+)?[\"']?(customer_master_key_spec|key_spec|KeySpec|CustomerMasterKeySpec)[\"']?\s*[:=]\s*[\"']?([A-Z0-9_]+)[\"']?\s*,?\s*$")
_AWS_RSA = {"RSA_2048", "RSA_3072", "RSA_4096"}
_AWS_ECC = {"ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521", "ECC_SECG_P256K1", "ECC_NIST_EDWARDS25519", "SM2"}
_AWS_PQ = {"ML_DSA_44", "ML_DSA_65", "ML_DSA_87", "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"}


_AWS_USO = re.compile(r"^\s*(?:-\s+)?[\"']?(?:key_usage|KeyUsage)[\"']?\s*[:=]\s*[\"']?([A-Z_]+)[\"']?\s*,?\s*$")


def _uso_aws(lineas: list[str], i: int) -> Optional[str]:
    """`KeyUsage`/`key_usage` del mismo recurso (None si no está escrito)."""
    return next((m.group(1) for j in _ventana(lineas, i) for m in [_AWS_USO.match(lineas[j])] if m), None)


MOTIVO_DEFECTO = (
    " No se declara `KeyUsage`/`key_usage`: AWS usa ENCRYPT_DECRYPT si no se dice, así que es una llave de cifrado "
    "(lo que cifra hoy se puede abrir después).",
    " `KeyUsage`/`key_usage` is not set: AWS uses ENCRYPT_DECRYPT when it is not given, so this is an encryption key "
    "(what it encrypts today can be opened later).",
)


def _con_defecto(textos: dict, ku: Optional[str]) -> dict:
    """O-076: si no se escribe el uso, la explicación dice por qué es cifrado (no «no se sabe»)."""
    if ku:
        return textos
    return {**textos, "explicacion_es": textos["explicacion_es"] + MOTIVO_DEFECTO[0],
            "explicacion_en": textos["explicacion_en"] + MOTIVO_DEFECTO[1]}


def _aws(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = _AWS_CLAVE.match(l)
        if not m:
            continue
        clave, v = m.group(1), m.group(2)
        if v in _AWS_RSA or v in _AWS_ECC:
            ku = _uso_aws(lineas, i)
            uso = _S.uso_aws(ku)
            # O-076: sin `KeyUsage`/`key_usage`, AWS usa ENCRYPT_DECRYPT -> cifrado (rojo) con motivo claro
            extra = {"uso": uso, **({"key_usage": ku} if ku else {"key_usage": _S.AWS_USO_POR_DEFECTO,
                                                                    "key_usage_por_defecto": True})}
        if v in _AWS_RSA:
            bits = int(v.split("_")[1])
            s.add(i + 1, "PQC-KMS-001", _S.nivel(uso, bits=bits), v.replace("_", "-"), "RSA",
                  "signature" if uso == _S.FIRMA else "pke", _con_defecto(_t("AWS_RSA", v=v), ku), "aws-kms",
                  directiva=clave, tamano=bits, **extra)
        elif v in _AWS_ECC:
            s.add(i + 1, "PQC-KMS-002", _S.nivel(uso), v, "ECC", "key-agree" if uso == _S.SECRETO else "signature",
                  _con_defecto(_t("AWS_ECC", v=v), ku), "aws-kms", directiva=clave, **extra)
        elif v in _AWS_PQ and v.startswith("ML_KEM") and clave in ("KeySpec", "CustomerMasterKeySpec"):
            # CloudFormation (esquema AWS::KMS::Key) solo lista ML_DSA_*: verde con aviso informativo (O-077; antes amarillo, R18.6)
            s.add(i + 1, "PQC-KMS-003", "verde", v, "PQ", "kem", _t("AWS_KEM_CFN", v=v), "aws-kms", directiva=clave,
                  aviso="esquema_cfn")   # O-077: verde PQ; el aviso es informativo (verde no cuenta en semáforo ni letra)
        elif v in _AWS_PQ:
            s.add(i + 1, "PQC-KMS-003", "verde", v, "PQ", "kem" if v.startswith("ML_KEM") else "signature", _t("AWS_PQ", v=v),
                  "aws-kms", directiva=clave)
        else:
            continue
        cub.add(i + 1)


# --------------------------------------------------------------------------- Google
_GCP_CLAVE = re.compile(r"^\s*(?:-\s+)?[\"']?(algorithm)[\"']?\s*[:=]\s*[\"']?([A-Z0-9_]+)[\"']?\s*,?\s*$")
_GCP_RSA = re.compile(r"^RSA_(?:SIGN|DECRYPT)_(?:PSS|PKCS1|RAW_PKCS1|OAEP)_(\d{4})(?:_SHA\d+)?$")
_GCP_EC = {"EC_SIGN_P256_SHA256", "EC_SIGN_P384_SHA384", "EC_SIGN_SECP256K1_SHA256", "EC_SIGN_ED25519"}
_GCP_PQ = re.compile(r"^(?:ML_KEM_(?:768|1024)|KEM_XWING|PQ_SIGN_[A-Z0-9_]+)$")


def _gcp(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = _GCP_CLAVE.match(l)
        if not m:
            continue
        v = m.group(2)
        r = _GCP_RSA.match(v)
        if r:
            bits = int(r.group(1))
            uso = _S.uso_gcp(v)
            s.add(i + 1, "PQC-KMS-010", _S.nivel(uso, bits=bits), f"RSA-{bits}", "RSA",
                  "pke" if "DECRYPT" in v else "signature", _t("GCP_RSA", v=v), "gcp-kms", directiva="algorithm", tamano=bits,
                  uso=uso)
        elif v in _GCP_EC:
            s.add(i + 1, "PQC-KMS-011", _S.nivel(_S.uso_gcp(v)), v, "ECC", "signature", _t("GCP_EC", v=v), "gcp-kms", directiva="algorithm")
        elif _GCP_PQ.match(v):
            s.add(i + 1, "PQC-KMS-012", "verde", v, "PQ", "kem" if "KEM" in v else "signature", _t("GCP_PQ", v=v), "gcp-kms",
                  directiva="algorithm")
        else:
            continue
        cub.add(i + 1)


# --------------------------------------------------------------------------- Azure
_AZ_TIPO = re.compile(r"^\s*(?:-\s+)?[\"']?(key_type|kty)[\"']?\s*[:=]\s*[\"']?(RSA-HSM|RSA|EC-HSM|EC)[\"']?\s*,?\s*$", re.I)
_AZ_TAM = re.compile(r"^\s*[\"']?(?:key_size|keySize)[\"']?\s*[:=]\s*[\"']?(\d+)[\"']?\s*,?\s*$")
_AZ_CURVA = re.compile(r"^\s*[\"']?(?:curve|curveName)[\"']?\s*[:=]\s*[\"']?(P-256K|P-256|P-384|P-521)[\"']?\s*,?\s*$")
_AZ_OPS = re.compile(r"^\s*[\"']?(?:key_opts|keyOps)[\"']?\s*[:=]")
_AZ_INICIO = re.compile(r"^\s*resource\s|^\s*resource\"|^\s*\"type\"\s*:|^\s*(?:-\s*)?Type\s*:|^\s*type\s*:", re.I)


def _ventana(lineas: list[str], i: int) -> range:
    """Líneas del mismo recurso (hasta el `resource`/`type` anterior y el siguiente)."""
    a = i
    while a > 0 and i - a < 40 and not _AZ_INICIO.match(lineas[a]):
        a -= 1
    b = i + 1
    while b < len(lineas) and b - i < 40 and not _AZ_INICIO.match(lineas[b]):
        b += 1
    return range(a, b)


def _ops_azure(lineas: list[str], w: range) -> tuple[list[str], Optional[int]]:
    """`key_opts`/`keyOps` del mismo recurso: (operaciones, línea). La lista puede ocupar varias líneas."""
    j = next((j for j in w if _AZ_OPS.match(lineas[j])), None)
    if j is None:
        return [], None
    texto = ""
    for k in range(j, min(j + 12, len(lineas))):
        texto += " " + lineas[k]
        if "]" in lineas[k]:
            break
    ops = re.findall(r"\b(encrypt|decrypt|sign|verify|wrapKey|unwrapKey|import)\b", texto.split("=", 1)[-1].split(":", 1)[-1])
    return ops, j


def _azure(lineas: list[str], s: _Salida, cub: set[int], texto: str) -> None:
    if not re.search(r"azurerm_key_vault_key|Microsoft\.KeyVault/vaults/keys|Microsoft\.KeyVault/managedHSMs/keys", texto):
        return
    for i, l in enumerate(lineas):
        m = _AZ_TIPO.match(l)
        if not m:
            continue
        tipo = m.group(2).upper()
        v = m.group(2)
        w = _ventana(lineas, i)
        ops, _ = _ops_azure(lineas, w)
        uso = _S.uso_operaciones(ops)
        if tipo.startswith("RSA"):
            jt = next((j for j in w if _AZ_TAM.match(lineas[j])), None)
            tam = int(_AZ_TAM.match(lineas[jt]).group(1)) if jt is not None else None
            if jt is not None:
                cub.add(jt + 1)
            bits = tam or 2048  # la definición de la API: "Default for RSA and RSA-HSM keys is 2048"
            texto_tam = f" de {bits} bits" + ("" if tam else " (tamaño por defecto)")
            s.add(i + 1, "PQC-KMS-020", _S.nivel(uso, bits=bits), f"RSA-{bits}", "RSA",
                  "signature" if uso == _S.FIRMA else "pke", _t("AZ_RSA", v=v, tam=texto_tam),
                  "azure-keyvault", directiva=m.group(1), tamano=bits, uso=uso)
        else:
            jc = next((j for j in w if _AZ_CURVA.match(lineas[j])), None)
            curva = _AZ_CURVA.match(lineas[jc]).group(1) if jc is not None else "P-256 por defecto"
            if jc is not None:
                cub.add(jc + 1)
            s.add(i + 1, "PQC-KMS-021", _S.nivel(uso), f"{v} {curva}", "ECC", "signature", _t("AZ_EC", v=v, curva=curva),
                  "azure-keyvault", directiva=m.group(1), uso=uso)
        cub.add(i + 1)


# --------------------------------------------------------------------------- entrada
_PISTA = re.compile(r"KeySpec|key_spec|customer_master_key_spec|CustomerMasterKeySpec|version_template|azurerm_key_vault_key|"
                    r"Microsoft\.KeyVault|google_kms|cloudkms", re.I)


def es_plantilla_azure(texto: str) -> bool:
    return "Microsoft.KeyVault/" in texto


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-KMS-*, líneas que cubren: el motor no les aplica las reglas genéricas)."""
    n = rel.lower()
    if not n.endswith((".tf", ".tf.json", ".yaml", ".yml", ".json", ".bicep", ".template", ".hcl", ".tfvars")) or not _PISTA.search(texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    if n.endswith((".tf", ".bicep", ".hcl")):
        lineas = limpiar_comentarios(texto, "tf")
    elif n.endswith(".json"):
        lineas = crudas
    else:
        lineas = limpiar_comentarios(texto, "hash")
    _aws(lineas, s, cub)
    if re.search(r"version_template|google_kms|cloudkms", texto):
        _gcp(lineas, s, cub)
    _azure(lineas, s, cub, texto)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub


def filtrar_genericas(hallazgos: list[Hallazgo], cubiertas: set[int]) -> list[Hallazgo]:
    """Quita las reglas genéricas de las líneas que ya explica una regla PQC-KMS-*."""
    if not cubiertas:
        return hallazgos
    return [h for h in hallazgos if not (h.linea in cubiertas and h.nivel != "verde")]
