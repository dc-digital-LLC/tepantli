"""Pasos GUIADOS de rotación (R19.4) para llaves de KMS, PKI/CA, almacenes y certificados. Solo texto: nunca escribe ni ejecuta nada.

Siempre los mismos cuatro pasos, en este orden: 1) crear la llave o CA nueva, 2) convivir (alias, cadena doble), 3) cambiar el uso en las
aplicaciones y servicios, 4) retirar la vieja tras un periodo de espera. Los comandos de ejemplo salen SOLO donde hay fuente en project docs
(Terraform de AWS KMS, Google KMS, Azure Key Vault y Vault; `algorithm: MLDSA` de cert-manager). En lo demás hay descripción sin comando.
Algoritmo: ML-DSA solo donde la fuente lo dice (AWS KMS `ML_DSA_*`, Google `PQ_SIGN_ML_DSA_*`, Vault `ml-dsa`, cert-manager `MLDSA`); donde
no (Azure Key Vault, step-ca, certificados, almacenes) se propone un puente clásico (RSA 3072 o curva P-256/P-384) y se dice así.
Fuentes: project docs (KMS R14/R18.6, PKI R18.1). Las versiones o valores sin fuente dicen "por confirmar".
"""
from __future__ import annotations

PASOS = {
    "es": ("Crear la llave o CA nueva", "Convivir (la vieja sigue funcionando)", "Cambiar el uso en aplicaciones y servicios",
           "Retirar la vieja tras un periodo"),
    "en": ("Create the new key or CA", "Coexist (the old one keeps working)", "Switch usage in applications and services",
           "Retire the old one after a waiting period"),
}
AVISO_GENERAL = ("Rotación guiada: pqc-scan no crea, mueve ni borra llaves, alias, CA ni certificados. Cada paso lo hace y lo aprueba una persona.",
                 "Guided rotation: pqc-scan does not create, move or delete keys, aliases, CAs or certificates. A person does and approves each step.")

# familia -> (prefijos de regla, reglas que NO entran porque ya son verdes o informativas)
FAMILIAS = {
    "kms-aws": (("PQC-KMS-001", "PQC-KMS-002"), "infra", "S2"),
    "kms-gcp": (("PQC-KMS-010", "PQC-KMS-011"), "infra", "S2"),
    "kms-azure": (("PQC-KMS-020", "PQC-KMS-021"), "infra", "S2"),
    "pki-vault": (("PQC-PKI-001", "PQC-PKI-002"), "infra", "S2"),
    "pki-certmanager": (("PQC-PKI-010", "PQC-PKI-011", "PQC-PKI-013"), "infra", "S2"),
    "pki-step": (("PQC-PKI-030", "PQC-PKI-031"), "infra", "S2"),
    "almacen-llave": (("PQC-ALM-KEY-001", "PQC-ALM-P12-001"), "eng", "S0"),
    "almacen-venc": (("PQC-ALM-VENC-001", "PQC-ALM-VENC-002"), "infra", "S0"),
    "almacen": (("PQC-ALM-JKS-001", "PQC-ALM-P12-002", "PQC-ALM-P12-003"), "eng", "S2"),
    "certificado": (("PQC-CERT-000", "PQC-CERT-RSA-001", "PQC-CERT-EC-001", "PQC-CERT-ED-001", "PQC-CERT-DSA-001", "PQC-CERT-HASH-001"), "infra", "S2"),
}


def familia_de(regla: str) -> str | None:
    for fam, (reglas, _r, _e) in FAMILIAS.items():
        if regla in reglas:
            return fam
    return None


def rol_etapa(fam: str) -> tuple[str, str]:
    return FAMILIAS[fam][1], FAMILIAS[fam][2]


def _kms_aws(i):
    return {
        "es": ["Crea una llave NUEVA: el tipo de una llave de KMS no se puede cambiar después de crearla (AWS: «You can't change the KeySpec value after the KMS key is created»). Para firmar, ML-DSA (`ML_DSA_44/65/87`); si la llave sirve para cifrar o envolver, `ML_KEM_*` solo está en el SDK (no en la doc de Terraform): puente RSA_3072 o ECC_NIST_P256/P384.",
               "Deja el alias apuntando a la llave vieja y crea las dos en paralelo; el alias se mueve a la nueva solo cuando todas las apps ya la aceptan. Lo cifrado o firmado con la vieja se valida o descifra todavía con la vieja.",
               "Cambia, app por app (primero pruebas), la referencia a la llave nueva (alias o ARN) y vuelve a firmar o a cifrar lo que haga falta. Los verificadores deben aceptar la firma nueva ANTES de que se firme con ella.",
               "Cuando nada use la vieja (revisa registros de uso), desactívala primero y deja pasar un periodo (por ejemplo 30 días) antes de programar su eliminación; la eliminación en KMS tiene periodo de espera (duración exacta: por confirmar en la documentación de AWS)."],
        "en": ["Create a NEW key: a KMS key's type cannot be changed after creation (AWS: \"You can't change the KeySpec value after the KMS key is created\"). For signing, ML-DSA (`ML_DSA_44/65/87`); if the key is used to encrypt or wrap, `ML_KEM_*` is only in the SDK (not in the Terraform docs): bridge with RSA_3072 or ECC_NIST_P256/P384.",
               "Leave the alias on the old key and create both in parallel; move the alias to the new one only when every app accepts it. What was encrypted or signed with the old one is still verified or decrypted with the old one.",
               "Switch, app by app (test first), the reference to the new key (alias or ARN) and re-sign or re-encrypt what is needed. Verifiers must accept the new signature BEFORE anything is signed with it.",
               "When nothing uses the old one (check usage logs), disable it first and let a period pass (e.g. 30 days) before scheduling its deletion; KMS deletion has a waiting period (exact length: to be confirmed in the AWS documentation)."],
        "ej": ['# Terraform (ejemplo con fuente: terraform-provider-aws, `customer_master_key_spec` acepta ML_DSA_*)',
               'resource "aws_kms_key" "firma_nueva" {',
               '  customer_master_key_spec = "ML_DSA_65"   # puente si no aplica: "RSA_3072"',
               '  key_usage                = "SIGN_VERIFY"',
               '}'] if i == 0 else None}


def _kms_gcp(i):
    return {
        "es": ["Crea una CryptoKey NUEVA con un algoritmo postcuántico de la lista de Google (`PQ_SIGN_ML_DSA_*` para firmar, `ML_KEM_768/1024` o `KEM_XWING` para intercambio); el valor exacto de cada nombre: el de la lista de tu versión del proveedor. Si no aplica, puente RSA 3072 (`RSA_SIGN_PSS_3072_SHA256`, `RSA_DECRYPT_OAEP_3072_SHA256`) o `EC_SIGN_P384_SHA384`.",
               "Mantén las dos llaves habilitadas: la vieja para lo ya firmado o cifrado y la nueva para lo nuevo.",
               "Cambia, servicio por servicio (primero pruebas), el nombre de la llave que usan; los verificadores deben aceptar la nueva antes de firmar con ella.",
               "Cuando nada use la vieja, desactiva sus versiones y deja pasar un periodo antes de programar su destrucción (el periodo de destrucción de Google: por confirmar en su documentación)."],
        "en": ["Create a NEW CryptoKey with a post-quantum algorithm from Google's list (`PQ_SIGN_ML_DSA_*` to sign, `ML_KEM_768/1024` or `KEM_XWING` for key exchange); the exact value of each name is the one in your provider version's list. If it does not apply, bridge with RSA 3072 (`RSA_SIGN_PSS_3072_SHA256`, `RSA_DECRYPT_OAEP_3072_SHA256`) or `EC_SIGN_P384_SHA384`.",
               "Keep both keys enabled: the old one for what was already signed or encrypted and the new one for new work.",
               "Switch, service by service (test first), the name of the key they use; verifiers must accept the new one before anything is signed with it.",
               "When nothing uses the old one, disable its versions and let a period pass before scheduling destruction (Google's destruction period: to be confirmed in its documentation)."],
        "ej": ['# Terraform (con fuente: terraform-provider-google, `version_template.algorithm`)',
               'resource "google_kms_crypto_key" "nueva" {',
               '  version_template {',
               '    algorithm = "..."   # un valor PQ_SIGN_ML_DSA_* (o el puente RSA/EC) de la lista de tu versión del proveedor',
               '  }',
               '}'] if i == 0 else None}


def _kms_azure(i):
    return {
        "es": ["Crea una llave NUEVA en Key Vault. Azure Key Vault NO tiene ML-DSA ni ML-KEM confirmados (R18.6): usa el puente RSA 3072 (`key_type = \"RSA\"`, `key_size = 3072`) o una curva P-384 y apunta en el plan que habrá otra rotación cuando Azure ofrezca un algoritmo postcuántico.",
               "Mantén la llave vieja habilitada mientras las apps aprenden la nueva (versiones o nombre nuevo).",
               "Cambia, app por app (primero pruebas), el identificador de la llave que usan; los verificadores deben aceptar la nueva antes de firmar con ella.",
               "Cuando nada use la vieja, desactívala y deja pasar un periodo antes de eliminarla (Key Vault guarda lo eliminado un tiempo si tiene eliminación suave: por confirmar en su documentación)."],
        "en": ["Create a NEW key in Key Vault. Azure Key Vault has NO confirmed ML-DSA or ML-KEM (R18.6): use the RSA 3072 bridge (`key_type = \"RSA\"`, `key_size = 3072`) or a P-384 curve and note in the plan that another rotation will be needed when Azure offers a post-quantum algorithm.",
               "Keep the old key enabled while the apps learn the new one (new versions or name).",
               "Switch, app by app (test first), the key identifier they use; verifiers must accept the new one before anything is signed with it.",
               "When nothing uses the old one, disable it and let a period pass before deleting it (Key Vault keeps deleted items for a while if soft delete is on: to be confirmed in its documentation)."],
        "ej": ['# Terraform (con fuente: terraform-provider-azurerm, `azurerm_key_vault_key`)',
               'resource "azurerm_key_vault_key" "puente" {',
               '  key_type = "RSA"',
               '  key_size = 3072',
               '  # ... name, key_vault_id, key_opts',
               '}'] if i == 0 else None}


def _pki_vault(i):
    return {
        "es": ["Crea una CA intermedia NUEVA (y un rol nuevo) con `key_type = \"ml-dsa\"` y su `parameter_set` (`ml-dsa-44/65/87`; requiere Vault 2.2.0 o más nuevo y, si usas Terraform, terraform-provider-vault 5.13.0 o más nuevo; los clientes y sistemas que validan la cadena deben soportar ML-DSA en X.509: por confirmar). Si no, puente `rsa` con `key_bits = 3072` o `ec`.",
               "Convivir: emite el certificado de la CA nueva y distribuye una cadena doble (la raíz sigue firmando la vieja y la nueva); los roles viejos siguen emitiendo hasta terminar.",
               "Cambia, servicio por servicio (primero pruebas), el rol o la ruta de emisión y renueva sus certificados con la CA nueva.",
               "Cuando ya no quede ningún certificado vigente de la CA vieja, revócala o déjala vencer, y retírala de la cadena tras un periodo."],
        "en": ["Create a NEW intermediate CA (and a new role) with `key_type = \"ml-dsa\"` and its `parameter_set` (`ml-dsa-44/65/87`; requires Vault 2.2.0 or newer and, if you use Terraform, terraform-provider-vault 5.13.0 or newer; clients and systems that validate the chain must support ML-DSA in X.509: to be confirmed). Otherwise bridge with `rsa` and `key_bits = 3072` or `ec`.",
               "Coexist: issue the new CA's certificate and distribute a double chain (the root signs both the old and the new one); old roles keep issuing until done.",
               "Switch, service by service (test first), the role or issuing path and renew their certificates with the new CA.",
               "When no valid certificate from the old CA remains, revoke it or let it expire, and remove it from the chain after a period."],
        "ej": ['# Terraform (con fuente: terraform-provider-vault, `vault_pki_secret_backend_role`)',
               'resource "vault_pki_secret_backend_role" "nuevo" {',
               '  key_type      = "ml-dsa"',
               '  parameter_set = "ml-dsa-65"   # ml-dsa-44/65/87; Vault >= 2.2.0 y terraform-provider-vault >= 5.13.0',
               '  # ... backend, name',
               '}'] if i == 0 else None}


def _pki_cm(i):
    return {
        "es": ["Crea un `Certificate` NUEVO para la CA (`isCA: true`) con `privateKey.algorithm: MLDSA` (valores del campo: RSA, ECDSA, Ed25519, MLDSA; PRELIMINAR (alfa): existe desde cert-manager v1.22.0-alpha.0, requiere activar la puerta `MLDSAPrivateKeys` y la versión estable v1.21.3 no lo tiene, así que no es una opción lista para producción) y un `Secret` nuevo; si tus clientes no validan ML-DSA, puente `RSA` con `size: 3072` o `ECDSA`.",
               "Convivir: crea un `Issuer`/`ClusterIssuer` nuevo que apunte al secreto nuevo, junto al viejo, y distribuye las dos CA como confianza (cadena doble) hasta migrar todo.",
               "Cambia, `Certificate` por `Certificate` (primero un entorno de pruebas), el `issuerRef` al emisor nuevo y deja que cert-manager reemita.",
               "Cuando ningún certificado vigente use la CA vieja, quita su `Issuer` y su secreto tras un periodo y retírala de la confianza."],
        "en": ["Create a NEW `Certificate` for the CA (`isCA: true`) with `privateKey.algorithm: MLDSA` (field values: RSA, ECDSA, Ed25519, MLDSA; PRELIMINARY (alpha): it exists since cert-manager v1.22.0-alpha.0, requires turning on the `MLDSAPrivateKeys` feature gate, and the stable v1.21.3 does not have it, so it is not a production-ready option) and a new `Secret`; if your clients do not validate ML-DSA, bridge with `RSA` and `size: 3072` or `ECDSA`.",
               "Coexist: create a new `Issuer`/`ClusterIssuer` pointing to the new secret next to the old one, and distribute both CAs as trust (double chain) until everything is migrated.",
               "Switch, `Certificate` by `Certificate` (a test environment first), the `issuerRef` to the new issuer and let cert-manager reissue.",
               "When no valid certificate uses the old CA, remove its `Issuer` and secret after a period and take it out of the trust."],
        "ej": ['# cert-manager (con fuente: types_certificate.go, `Enum=RSA;ECDSA;Ed25519;MLDSA`)',
               'spec:',
               '  isCA: true',
               '  privateKey:',
               '    algorithm: MLDSA   # PRELIMINAR (alfa): requiere la puerta MLDSAPrivateKeys; puente: RSA con size: 3072'] if i == 0 else None}


def _pki_step(i):
    return {
        "es": ["Crea una llave NUEVA para el provisioner JWK (y, si cambia la CA, una CA nueva). step-ca no tiene un algoritmo postcuántico confirmado aquí: puente RSA 3072 o EC P-256/P-384. Sin comando de ejemplo: no hay fuente confirmada para ellos.",
               "Convivir: agrega el provisioner nuevo en `ca.json` sin quitar el viejo; ambos emiten mientras migras.",
               "Cambia, servicio por servicio (primero pruebas), el provisioner con el que piden certificados.",
               "Cuando nadie use el provisioner viejo, quítalo de `ca.json` tras un periodo y revoca su llave."],
        "en": ["Create a NEW key for the JWK provisioner (and, if the CA changes, a new CA). step-ca has no post-quantum algorithm confirmed here: bridge with RSA 3072 or EC P-256/P-384. No example command: there is no confirmed source for them.",
               "Coexist: add the new provisioner to `ca.json` without removing the old one; both issue while you migrate.",
               "Switch, service by service (test first), the provisioner they request certificates with.",
               "When nobody uses the old provisioner, remove it from `ca.json` after a period and revoke its key."],
        "ej": None}


def _almacen_llave(i):
    return {
        "es": ["Trata la llave privada que está en el repositorio como EXPUESTA: crea una llave nueva FUERA del repositorio (en un gestor de secretos o KMS). Algoritmo: el de tu autoridad certificadora; puente RSA 3072 o EC P-256 (ML-DSA en X.509: por confirmar).",
               "Convivir: emite el certificado de la llave nueva y deja el viejo funcionando solo el tiempo mínimo, mientras preparas el cambio.",
               "Cambia el uso en las aplicaciones y servicios (primero pruebas) para que lean la llave nueva de su lugar seguro, no del repositorio.",
               "Revoca el certificado viejo, borra la llave del repositorio Y de su historial (decisión tuya con tu equipo; pqc-scan nunca lo hace) y rota cualquier secreto que estuviera junto."],
        "en": ["Treat the private key stored in the repository as EXPOSED: create a new key OUTSIDE the repository (in a secrets manager or KMS). Algorithm: your certificate authority's; bridge with RSA 3072 or EC P-256 (ML-DSA in X.509: to be confirmed).",
               "Coexist: issue the new key's certificate and keep the old one running only the minimum time while you prepare the switch.",
               "Switch usage in applications and services (test first) so they read the new key from its safe place, not from the repository.",
               "Revoke the old certificate, delete the key from the repository AND its history (your decision with your team; pqc-scan never does it) and rotate any secret that sat next to it."],
        "ej": None}


def _almacen_venc(i):
    return {
        "es": ["Pide a tu autoridad certificadora un certificado NUEVO (llave nueva) para lo que está vencido o por vencer. Algoritmo: el que ya ofrezca; puente RSA 3072 o EC P-256 (ML-DSA en X.509: por confirmar).",
               "Convivir: cuando sea posible, instala el nuevo junto al viejo (dos certificados, cadena doble) y prueba antes de quitar el viejo.",
               "Cambia el uso en los servicios que lean ese almacén o archivo (primero pruebas) y recárgalos tú.",
               "Retira el certificado viejo del almacén tras un periodo y confirma que nada falla."],
        "en": ["Ask your certificate authority for a NEW certificate (new key) for what is expired or about to expire. Algorithm: the one it already offers; bridge with RSA 3072 or EC P-256 (ML-DSA in X.509: to be confirmed).",
               "Coexist: when possible, install the new one next to the old one (two certificates, double chain) and test before removing the old one.",
               "Switch usage in the services that read that store or file (test first) and reload them yourself.",
               "Remove the old certificate from the store after a period and confirm nothing fails."],
        "ej": None}


def _almacen(i):
    return {
        "es": ["Crea el almacén NUEVO (por ejemplo PKCS#12 con contraseña fuerte, o mejor el gestor de secretos) con el certificado y la llave renovados; pqc-scan no abre ni modifica almacenes.",
               "Convivir: deja el almacén viejo en su lugar y el nuevo junto a él, y prueba con el nuevo en un entorno de pruebas.",
               "Cambia la ruta y la contraseña del almacén en las aplicaciones (primero pruebas) y reinicia tú las que lo lean al arrancar.",
               "Retira el almacén viejo y su contraseña tras un periodo; guarda las contraseñas nuevas fuera del repositorio."],
        "en": ["Create the NEW store (for example a PKCS#12 with a strong password, or better the secrets manager) with the renewed certificate and key; pqc-scan does not open or modify stores.",
               "Coexist: leave the old store in place with the new one next to it, and test the new one in a test environment.",
               "Switch the store path and password in the applications (test first) and restart yourself the ones that read it at startup.",
               "Remove the old store and its password after a period; keep new passwords out of the repository."],
        "ej": None}


def _certificado(i):
    return {
        "es": ["Renueva con llave NUEVA (no reuses la privada) con el algoritmo que tu autoridad certificadora ya ofrezca; si ofrece ML-DSA y tus clientes lo validan (por confirmar en tu caso), úsalo; si no, puente RSA 3072 o EC P-256/P-384.",
               "Convivir: sirve el certificado nuevo junto al viejo cuando tu servidor lo permita (dos certificados o cadena doble) y comprueba la cadena completa.",
               "Cambia el uso en los servidores y balanceadores (primero pruebas), recarga tú el servicio y revisa con `pqc-scan red DOMINIO:443`.",
               "Retira el certificado viejo y revoca el anterior tras un periodo, cuando ningún cliente lo necesite."],
        "en": ["Renew with a NEW key (do not reuse the private key) using the algorithm your certificate authority already offers; if it offers ML-DSA and your clients validate it (to be confirmed in your case), use it; otherwise bridge with RSA 3072 or EC P-256/P-384.",
               "Coexist: serve the new certificate next to the old one when your server allows it (two certificates or double chain) and check the full chain.",
               "Switch usage on servers and load balancers (test first), reload the service yourself and check with `pqc-scan red DOMAIN:443`.",
               "Retire the old certificate and revoke the previous one after a period, when no client needs it."],
        "ej": None}


_GUIAS = {"kms-aws": _kms_aws, "kms-gcp": _kms_gcp, "kms-azure": _kms_azure, "pki-vault": _pki_vault, "pki-certmanager": _pki_cm,
          "pki-step": _pki_step, "almacen-llave": _almacen_llave, "almacen-venc": _almacen_venc, "almacen": _almacen, "certificado": _certificado}


def guia(fam: str, idioma: str) -> list[dict]:
    """Los cuatro pasos de rotación de la familia, en orden: [{n, titulo, texto, ejemplo}]. Solo texto."""
    idioma = "en" if idioma == "en" else "es"
    out = []
    for i in range(4):
        g = _GUIAS[fam](i)
        out.append({"n": i + 1, "titulo": PASOS[idioma][i], "texto": g[idioma][i], "ejemplo": g["ej"] or []})
    return out


def aviso_general(idioma: str) -> str:
    return AVISO_GENERAL[1 if idioma == "en" else 0]
