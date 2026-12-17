"""Reglas de la PKI de la empresa (PQC-PKI-*): HashiCorp Vault PKI, cert-manager con CA propia y step-ca.

- Vault: `key_type`/`key_bits`/`parameter_set` en Terraform (`vault_pki_secret_backend_role`, `_root_cert`,
  `_intermediate_cert_request`) y en comandos `vault write` de roles, `root/generate` e `intermediate/generate`.
  Son llaves de firma (CA y certificados), así que siguen el criterio único (`tepantli/semaforo_uso.py`, O-074):
  `rsa` (sin tamaño: 2048, el valor por defecto de Vault), `ec` y `ed25519` amarillo, y RSA de menos de 2048 bits
  rojo (ya es débil hoy); `ml-dsa` verde. `any` no se marca.
- cert-manager: un `Certificate` con `isCA: true` (la llave de la CA propia que firma el `Issuer`/`ClusterIssuer`
  de tipo `ca`). `privateKey.algorithm` RSA/ECDSA/Ed25519 igual que arriba; `MLDSA` verde. Un `Issuer` `ca` sin
  el `Certificate` de su CA en el mismo archivo se avisa como amarillo (su llave vive en un secreto que no se lee).
- step-ca: `ca.json`, llaves JWK públicas de los provisioners (`kty`, `crv`, y el tamaño del módulo RSA).

Nunca se lee ni se guarda material de llave: solo tipo, tamaño y curva. Fuentes: project docs (R18.1).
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

_NUBE = "(Una llave nueva se crea y se migra; la llave de una CA vieja no cambia de tipo.)"

T: dict[str, tuple[str, str, str, str]] = {
    "VAULT_RSA": (
        "Esta PKI de Vault genera llaves `rsa`{tam}: una computadora cuántica rompe RSA, y los certificados que firma esta CA o este rol quedan expuestos.",
        "Planea un rol/CA nuevo con `key_type = \"ml-dsa\"` (Vault lo trae desde la versión 2.2.0, junto con `parameter_set` `ml-dsa-44/65/87`) cuando tus clientes validen ML-DSA, y rota a ella; mientras, `key_bits` de 3072 o 4096.",
        "This Vault PKI generates `rsa` keys{tam}: a quantum computer breaks RSA, and the certificates signed by this CA or role are exposed.",
        "Plan a new role/CA with `key_type = \"ml-dsa\"` (Vault has it since version 2.2.0, with `parameter_set` `ml-dsa-44/65/87`) once your clients validate ML-DSA, and rotate to it; meanwhile use `key_bits` of 3072 or 4096.",
    ),
    "VAULT_EC": (
        "Esta PKI de Vault genera llaves `{v}`: una computadora cuántica rompe las curvas elípticas, y los certificados que firma esta CA o este rol quedan expuestos.",
        "Planea un rol/CA nuevo con `key_type = \"ml-dsa\"` (Vault lo trae desde la versión 2.2.0, junto con `parameter_set` `ml-dsa-44/65/87`) cuando tus clientes validen ML-DSA, y rota a ella.",
        "This Vault PKI generates `{v}` keys: a quantum computer breaks elliptic curves, and the certificates signed by this CA or role are exposed.",
        "Plan a new role/CA with `key_type = \"ml-dsa\"` (Vault has it since version 2.2.0, with `parameter_set` `ml-dsa-44/65/87`) once your clients validate ML-DSA, and rotate to it.",
    ),
    "VAULT_PQ": (
        "Esta PKI de Vault genera llaves `ml-dsa`{tam}, postcuánticas (NIST). Bien hecho.",
        "Nada que cambiar. Confirma que los clientes que validan estos certificados soportan ML-DSA.",
        "This Vault PKI generates `ml-dsa` keys{tam}, which are post-quantum (NIST). Well done.",
        "Nothing to change. Confirm the clients that validate these certificates support ML-DSA.",
    ),
    "CM_RSA": (
        "La CA propia de cert-manager (`isCA: true`) usa una llave RSA{tam}: una computadora cuántica rompe RSA, y todo lo que firma esta CA depende de esa llave.",
        "Cuando tu cert-manager y tus clientes lo soporten, crea la CA con `privateKey.algorithm: MLDSA` (existe desde cert-manager v1.22, todavía en versión preliminar: hay que encender la puerta `MLDSAPrivateKeys`, que viene apagada) y vuelve a emitir; mientras, `size: 3072` o `4096`. Si no pones `algorithm`, cert-manager usa RSA 2048.",
        "The cert-manager own CA (`isCA: true`) uses an RSA key{tam}: a quantum computer breaks RSA, and everything this CA signs depends on that key.",
        "When your cert-manager and clients support it, create the CA with `privateKey.algorithm: MLDSA` (it exists since cert-manager v1.22, still a pre-release: you must turn on the `MLDSAPrivateKeys` feature gate, which is off by default) and re-issue; meanwhile `size: 3072` or `4096`. If you leave out `algorithm`, cert-manager uses RSA 2048.",
    ),
    "CM_EC": (
        "La CA propia de cert-manager (`isCA: true`) usa una llave `{v}`: una computadora cuántica rompe las curvas elípticas, y todo lo que firma esta CA depende de esa llave.",
        "Cuando tu cert-manager y tus clientes lo soporten, crea la CA con `privateKey.algorithm: MLDSA` (existe desde cert-manager v1.22, todavía en versión preliminar: hay que encender la puerta `MLDSAPrivateKeys`, que viene apagada) y vuelve a emitir.",
        "The cert-manager own CA (`isCA: true`) uses a `{v}` key: a quantum computer breaks elliptic curves, and everything this CA signs depends on that key.",
        "When your cert-manager and clients support it, create the CA with `privateKey.algorithm: MLDSA` (it exists since cert-manager v1.22, still a pre-release: you must turn on the `MLDSAPrivateKeys` feature gate, which is off by default) and re-issue.",
    ),
    "CM_PQ": (
        "La CA propia de cert-manager (`isCA: true`) usa `MLDSA`, postcuántico (NIST). Bien hecho.",
        "Nada que cambiar. Confirma que los clientes que validan la cadena soportan ML-DSA.",
        "The cert-manager own CA (`isCA: true`) uses `MLDSA`, which is post-quantum (NIST). Well done.",
        "Nothing to change. Confirm the clients that validate the chain support ML-DSA.",
    ),
    "CM_ISSUER": (
        "Este `Issuer`/`ClusterIssuer` de tipo `ca` firma con la llave de un secreto de Kubernetes. Este archivo no dice qué algoritmo tiene esa llave (no se lee el secreto): si es RSA o curva elíptica, una computadora cuántica la rompe.",
        "Revisa cómo se creó el `Certificate` de esa CA (`privateKey.algorithm` y `size`) y cámbialo a `MLDSA` cuando cert-manager y tus clientes lo soporten; si el `Certificate` está en otro archivo, escanéalo también.",
        "This `ca` `Issuer`/`ClusterIssuer` signs with the key of a Kubernetes secret. This file does not say which algorithm that key uses (the secret is not read): if it is RSA or an elliptic curve, a quantum computer breaks it.",
        "Check how that CA's `Certificate` was created (`privateKey.algorithm` and `size`) and change it to `MLDSA` when cert-manager and your clients support it; if the `Certificate` is in another file, scan it too.",
    ),
    "STEP_RSA": (
        "Este provisioner JWK de step-ca usa una llave RSA{tam} para firmar los tokens con los que se piden certificados: una computadora cuántica rompe RSA. (Solo se mira el tipo y el tamaño, nunca la llave.)",
        "Planea un provisioner nuevo con otra llave cuando step-ca soporte algoritmos postcuánticos en JWK (su CHANGELOG dice que ML-DSA aún no es compatible con los flujos JOSE) y retira el viejo; mientras, usa RSA de 3072 bits o más.",
        "This step-ca JWK provisioner uses an RSA key{tam} to sign the tokens used to request certificates: a quantum computer breaks RSA. (Only type and size are read, never the key.)",
        "Plan a new provisioner with another key once step-ca supports post-quantum algorithms in JWK (its CHANGELOG says ML-DSA is not yet supported in JOSE flows) and retire the old one; meanwhile use RSA of 3072 bits or more.",
    ),
    "STEP_EC": (
        "Este provisioner JWK de step-ca usa una llave `{v}` para firmar los tokens con los que se piden certificados: una computadora cuántica rompe las curvas elípticas. (Solo se mira el tipo y la curva, nunca la llave.)",
        "Planea un provisioner nuevo con otra llave cuando step-ca soporte algoritmos postcuánticos en JWK (su CHANGELOG dice que ML-DSA aún no es compatible con los flujos JOSE) y retira el viejo.",
        "This step-ca JWK provisioner uses a `{v}` key to sign the tokens used to request certificates: a quantum computer breaks elliptic curves. (Only type and curve are read, never the key.)",
        "Plan a new provisioner with another key once step-ca supports post-quantum algorithms in JWK (its CHANGELOG says ML-DSA is not yet supported in JOSE flows) and retire the old one.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


def _tam(bits: Optional[int], es: bool = True) -> str:
    return (f" de {bits} bits" if es else f" of {bits} bits") if bits else ""


def _rsa(s: _Salida, num: int, regla: str, clave: str, bits: Optional[int], formato: str, **extra) -> None:
    """RSA de firma (criterio único): amarillo; menos de 2048 bits rojo. `bits` ya trae el valor por defecto si faltaba."""
    nivel = _S.nivel(_S.FIRMA, bits=bits)
    t = _t(clave, tam=_tam(bits))
    t["explicacion_en"] = T[clave][2].format(tam=_tam(bits, False), v="rsa")
    t["arreglo_en"] = T[clave][3].format(tam=_tam(bits, False), v="rsa")
    s.add(num, regla, nivel, f"RSA-{bits}" if bits else "RSA", "PKI", "signature", t, formato,
          **({"tamano": bits} if bits else {}), **extra)


_PISTA = re.compile(r"vault_pki_secret_backend|vault\s+write|cert-manager\.io|\"provisioners\"", re.I)
_EXT = (".tf", ".hcl", ".sh", ".bash", ".zsh", ".ps1", ".yaml", ".yml", ".json", ".template")


# --------------------------------------------------------------------------- Vault
_V_RES = re.compile(r"^\s*resource\s+[\"']vault_pki_secret_backend_(role|root_cert|intermediate_cert_request)[\"']")
_V_FIN = re.compile(r"^(?:resource|data|module|variable|output|locals|provider)\b")
_V_KV = re.compile(r"^\s*(key_type|key_bits|parameter_set)\s*=\s*[\"']?([\w\-]+)[\"']?\s*(?:#.*)?$")
_V_CLI = re.compile(r"\bvault\s+write\b")
_V_RUTA = re.compile(r"\b[\w\-/]*pki[\w\-/]*/(?:roles/[\w\-.]+|root/(?:generate|rotate)/\w+|intermediate/(?:generate|rotate)/\w+|issuers/generate/\w+/\w+)")
_V_ARG = re.compile(r"\b(key_type|key_bits|parameter_set)=[\"']?([\w\-]+)[\"']?")


def _vault_emitir(s: _Salida, cub: set[int], num: int, kt: str, kb: Optional[int], formato: str) -> None:
    kt = kt.lower()
    if kt == "rsa":
        _rsa(s, num, "PQC-PKI-001", "VAULT_RSA", kb or 2048, formato, directiva="key_type")
    elif kt in ("ec", "ed25519"):
        s.add(num, "PQC-PKI-002", _S.nivel(_S.FIRMA), kt.upper() if kt == "ec" else "Ed25519", "PKI", "signature",
              _t("VAULT_EC", v=kt), formato, directiva="key_type")
    elif kt == "ml-dsa":
        s.add(num, "PQC-PKI-003", "verde", "ML-DSA", "PKI", "signature", _t("VAULT_PQ", tam=""), formato,
              directiva="key_type")
    else:
        return
    cub.add(num)


def _vault_tf(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    n = len(lineas)
    for i, l in enumerate(lineas):
        if not _V_RES.match(l):
            continue
        j = i + 1
        kt = kb = None
        kt_num = ps_num = 0
        while j < n and not _V_FIN.match(lineas[j]):
            m = _V_KV.match(lineas[j])
            if m:
                if m.group(1) == "key_type":
                    kt, kt_num = m.group(2), j + 1
                elif m.group(1) == "key_bits" and m.group(2).isdigit():
                    kb = int(m.group(2))
                elif m.group(1) == "parameter_set":
                    ps_num = j + 1
            j += 1
        if kt:
            _vault_emitir(s, cub, kt_num, kt, kb, "terraform-vault")
            if ps_num and kt.lower() == "ml-dsa":
                cub.add(ps_num)


def _vault_cli(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    n = len(lineas)
    i = 0
    while i < n:
        if not _V_CLI.search(lineas[i]):
            i += 1
            continue
        j = i
        while j + 1 < n and lineas[j].rstrip().endswith("\\"):
            j += 1
        bloque = " ".join(x.rstrip("\\ ") for x in lineas[i:j + 1])
        if _V_RUTA.search(bloque):
            args = {m.group(1): m.group(2) for m in _V_ARG.finditer(bloque)}
            kt = args.get("key_type")
            if kt:
                num = next((k + 1 for k in range(i, j + 1) if "key_type=" in lineas[k]), i + 1)
                kb = int(args["key_bits"]) if args.get("key_bits", "").isdigit() else None
                _vault_emitir(s, cub, num, kt, kb, "vault-cli")
        i = j + 1


# --------------------------------------------------------------------------- cert-manager
def _docs(lineas: list[str]) -> list[tuple[int, int]]:
    """(inicio, fin) de cada documento YAML separado por `---`."""
    out, ini = [], 0
    for i, l in enumerate(lineas):
        if l.startswith("---"):
            out.append((ini, i))
            ini = i + 1
    out.append((ini, len(lineas)))
    return out


def _indent(l: str) -> int:
    return len(l) - len(l.lstrip(" \t-"))


def _cert_manager(lineas: list[str], s: _Salida, cub: set[int], texto: str) -> None:
    if "cert-manager.io" not in texto:
        return
    docs = _docs(lineas)
    hay_ca_cert = False
    issuers: list[int] = []
    for a, b in docs:
        cuerpo = lineas[a:b]
        kind = next((m.group(1) for l in cuerpo if (m := re.match(r"^kind\s*:\s*[\"']?(\w+)", l))), None)
        if kind == "Certificate":
            ica = next((a + k for k, l in enumerate(cuerpo) if re.match(r"^\s*isCA\s*:\s*[\"']?true[\"']?\s*$", l, re.I)), None)
            if ica is None:
                continue
            hay_ca_cert = True
            alg, alg_num, tam = None, ica + 1, None
            for k, l in enumerate(cuerpo):
                if not re.match(r"^\s*privateKey\s*:\s*$", l):
                    continue
                base = _indent(l)
                for m2 in range(k + 1, len(cuerpo)):
                    l2 = cuerpo[m2]
                    if not l2.strip():
                        continue
                    if _indent(l2) <= base:
                        break
                    ma = re.match(r"^\s*algorithm\s*:\s*[\"']?(RSA|ECDSA|Ed25519|MLDSA)[\"']?\s*(?:#.*)?$", l2, re.I)
                    if ma:
                        alg, alg_num = ma.group(1), a + m2 + 1
                    mt = re.match(r"^\s*size\s*:\s*[\"']?(\d+)[\"']?\s*(?:#.*)?$", l2)
                    if mt:
                        tam = int(mt.group(1))
            a2 = (alg or "RSA").upper()
            if a2 == "RSA":
                _rsa(s, alg_num, "PQC-PKI-010", "CM_RSA", tam or 2048, "cert-manager-ca", directiva="isCA")
            elif a2 == "MLDSA":
                s.add(alg_num, "PQC-PKI-012", "verde", "ML-DSA", "PKI", "signature", _t("CM_PQ"), "cert-manager-ca",
                      directiva="isCA")
            else:
                nombre = "ECDSA" if a2 == "ECDSA" else "Ed25519"
                s.add(alg_num, "PQC-PKI-011", _S.nivel(_S.FIRMA), nombre, "PKI", "signature", _t("CM_EC", v=nombre),
                      "cert-manager-ca", directiva="isCA")
            cub.add(alg_num)
        elif kind in ("Issuer", "ClusterIssuer"):
            for k, l in enumerate(cuerpo):
                if re.match(r"^\s{2}ca\s*:\s*$", l):
                    issuers.append(a + k + 1)
                    break
    if not hay_ca_cert:
        for num in issuers:
            s.add(num, "PQC-PKI-013", "amarillo", "CA propia (algoritmo no visible)", "PKI", "signature", _t("CM_ISSUER"),
                  "cert-manager-ca", directiva="ca")
            cub.add(num)


# --------------------------------------------------------------------------- step-ca
def _b64_bytes(v: str) -> Optional[int]:
    try:
        b = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    except Exception:
        return None
    return len(b.lstrip(b"\x00")) or None


def _step_ca(lineas: list[str], s: _Salida, cub: set[int], texto: str) -> None:
    if '"provisioners"' not in texto or '"kty"' not in texto:
        return
    try:
        datos = json.loads(texto)
    except (ValueError, RecursionError):
        return
    claves: list[tuple[dict, bool]] = []

    def recorre(x, en_prov: bool) -> None:
        if isinstance(x, dict):
            if isinstance(x.get("kty"), str):
                claves.append((x, en_prov))
            for k, v in x.items():
                recorre(v, en_prov or k == "provisioners")
        elif isinstance(x, list):
            for v in x:
                recorre(v, en_prov)
    recorre(datos, False)
    pos = [i for i, l in enumerate(lineas) for _ in re.finditer(r"[\"']kty[\"']\s*:", l)]
    for k, (jwk, en_prov) in enumerate(claves):
        if k >= len(pos) or not en_prov:
            continue
        i, kty = pos[k], jwk["kty"]
        if kty == "RSA":
            nb = _b64_bytes(jwk["n"]) if isinstance(jwk.get("n"), str) else None
            _rsa(s, i + 1, "PQC-PKI-030", "STEP_RSA", nb * 8 if nb else None, "step-ca", directiva="kty", kty="RSA")
        elif kty in ("EC", "OKP"):
            crv = jwk.get("crv") if isinstance(jwk.get("crv"), str) else None
            s.add(i + 1, "PQC-PKI-031", _S.nivel(_S.FIRMA), crv or kty, "PKI", "signature", _t("STEP_EC", v=crv or kty), "step-ca",
                  directiva="kty", kty=kty, **({"curva": crv} if crv else {}))
        else:
            continue
        s.hallazgos[-1].fragmento = f'"kty": "{kty}"'
        cub.add(i + 1)


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-PKI-*, líneas que cubren: el motor quita las reglas parecidas de esas líneas)."""
    n = rel.lower()
    if not n.endswith(_EXT) or not _PISTA.search(texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    if n.endswith((".tf", ".hcl")):
        lineas = limpiar_comentarios(texto, "tf")
        _vault_tf(lineas, s, cub)
    elif n.endswith(".json"):
        _step_ca(crudas, s, cub, texto)
    else:
        lineas = limpiar_comentarios(texto, "hash")
        _vault_cli(lineas, s, cub)
        _cert_manager(lineas, s, cub, texto)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub


def filtrar_genericas(hallazgos: list[Hallazgo], cubiertas: set[int]) -> list[Hallazgo]:
    """Quita las reglas parecidas (genéricas, IAC-010 y JWTC de la llave) de las líneas que explica PQC-PKI-*."""
    if not cubiertas:
        return hallazgos
    return [h for h in hallazgos
            if not (h.linea in cubiertas and h.regla != "PQC-JWTC-012"
                    and (h.nivel != "verde" or h.regla.startswith("PQC-PQ-")))]
