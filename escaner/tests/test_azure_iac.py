"""Azure en Bicep y plantillas ARM (PQC-AZ-*, y PQC-IAC-013/014 y PQC-KMS-020/021 leídos también en ARM JSON). Código inventado."""
from __future__ import annotations

import json

import pytest

from tepantli.codigo.escaner import escanear_texto


def _arm(recurso_tipo, propiedades, api="2023-09-01"):
    return json.dumps({
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "resources": [{"type": recurso_tipo, "apiVersion": api, "name": "x", "properties": propiedades}],
    }, indent=2)


def _bicep(tipo, cuerpo, api="2023-09-01"):
    return f"resource r '{tipo}@{api}' = {{\n  name: 'x'\n  properties: {{\n{cuerpo}\n  }}\n}}\n"


def reglas(texto, archivo):
    return sorted((h.regla, h.nivel) for h in escanear_texto(texto, archivo) if h.nivel != "verde" or h.regla.startswith("PQC-AZ"))


def az(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-AZ")]


def todo(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo)]


AGW = "Microsoft.Network/applicationGateways"


@pytest.mark.parametrize("pol,esperado", [
    ("AppGwSslPolicy20150501", "rojo"), ("AppGwSslPolicy20170401", "rojo"),
    ("AppGwSslPolicy20170401S", "amarillo"), ("AppGwSslPolicy20220101", "amarillo"), ("AppGwSslPolicy20220101S", "amarillo"),
])
def test_appgw_politica_predefinida(pol, esperado):
    b = _bicep(AGW, f"    sslPolicy: {{\n      policyType: 'Predefined'\n      policyName: '{pol}'\n    }}")
    assert todo(b, "agw.bicep") == [("PQC-AZ-001", esperado)]
    a = _arm(AGW, {"sslPolicy": {"policyType": "Predefined", "policyName": pol}})
    assert todo(a, "azuredeploy.json") == [("PQC-AZ-001", esperado)]


@pytest.mark.parametrize("v,esperado", [("TLSv1_0", "rojo"), ("TLSv1_1", "rojo"), ("TLSv1_2", "amarillo"), ("TLSv1_3", "amarillo")])
def test_appgw_min_protocol_version(v, esperado):
    b = _bicep(AGW, f"    sslPolicy: {{\n      policyType: 'Custom'\n      minProtocolVersion: '{v}'\n    }}")
    assert todo(b, "agw.bicep") == [("PQC-AZ-002", esperado)]
    a = _arm(AGW, {"sslPolicy": {"policyType": "Custom", "minProtocolVersion": v}})
    assert todo(a, "azuredeploy.json") == [("PQC-AZ-002", esperado)]


def test_appgw_sin_verde_pqc():
    for v in ("TLSv1_3",):
        b = _bicep(AGW, f"    sslPolicy: {{\n      policyType: 'CustomV2'\n      minProtocolVersion: '{v}'\n    }}")
        assert all(h.nivel != "verde" for h in escanear_texto(b, "agw.bicep"))


def test_appgw_parametros_y_variables_no_se_marcan():
    b = _bicep(AGW, "    sslPolicy: {\n      policyName: policyParam\n      minProtocolVersion: tlsVar\n    }")
    assert todo(b, "agw.bicep") == []
    a = _arm(AGW, {"sslPolicy": {"policyName": "[parameters('pol')]", "minProtocolVersion": "[variables('v')]"}})
    assert todo(a, "azuredeploy.json") == []


def test_appgw_comentado_no_se_marca():
    b = _bicep(AGW, "    sslPolicy: {\n      // policyName: 'AppGwSslPolicy20150501'\n      policyName: 'AppGwSslPolicy20220101'\n    }")
    assert todo(b, "agw.bicep") == [("PQC-AZ-001", "amarillo")]


def test_appgw_solo_dentro_del_recurso_correcto():
    b = _bicep("Microsoft.Network/networkSecurityGroups", "    policyName: 'AppGwSslPolicy20150501'")
    assert az(b, "x.bicep") == []
    a = _arm("Microsoft.Network/networkSecurityGroups", {"policyName": "AppGwSslPolicy20150501"})
    assert az(a, "x.json") == []


def test_appgw_arm_una_linea():
    a = ('{"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",\n'
         '"resources": [\n{\n"type": "Microsoft.Network/applicationGateways",\n"apiVersion": "2023-09-01",\n'
         '"properties": {"sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"}}\n}\n]}\n')
    assert todo(a, "azuredeploy.json") == [("PQC-AZ-001", "rojo")]


# ---------------------------------------------------------------- minimumTlsVersion y minTlsVersion en ARM JSON
@pytest.mark.parametrize("tipo,prop,viejo,bueno", [
    ("Microsoft.Storage/storageAccounts", "minimumTlsVersion", "TLS1_0", "TLS1_2"),
    ("Microsoft.Web/sites", "minTlsVersion", "1.0", "1.2"),
    ("Microsoft.Cdn/profiles/customDomains", "minimumTlsVersion", "TLS10", "TLS12"),
])
def test_min_tls_en_arm_y_bicep(tipo, prop, viejo, bueno):
    for extension, hacer in (("json", lambda v: _arm(tipo, {prop: v})), ("bicep", lambda v: _bicep(tipo, f"    {prop}: '{v}'"))):
        assert [r for r in todo(hacer(viejo), f"p.{extension}")] == [("PQC-IAC-013", "rojo")], (tipo, extension)
        # O-077: TLS mínimo 1.2 en Azure (PQC-IAC-014) es rojo «alto» por decisión del DIRECTOR; ningún otro rojo
        assert all(h.nivel != "rojo" or h.regla == "PQC-IAC-014" for h in escanear_texto(hacer(bueno), f"p.{extension}")), (tipo, extension)


def test_min_tls_en_arm_parametro_no_se_marca():
    a = _arm("Microsoft.Storage/storageAccounts", {"minimumTlsVersion": "[parameters('tls')]"})
    assert todo(a, "azuredeploy.json") == []
    b = _bicep("Microsoft.Storage/storageAccounts", "    minimumTlsVersion: tlsParam")
    assert todo(b, "s.bicep") == []


# ---------------------------------------------------------------- llaves de Key Vault en ARM JSON
def test_keyvault_llave_en_arm():
    a = _arm("Microsoft.KeyVault/vaults/keys", {"kty": "RSA", "keySize": 2048})
    assert [(r, n) for r, n in todo(a, "azuredeploy.json")] == [("PQC-KMS-020", "rojo")]
    a = _arm("Microsoft.KeyVault/vaults/keys", {"kty": "EC", "curveName": "P-256"})
    assert todo(a, "azuredeploy.json") == [("PQC-KMS-021", "rojo")]  # O-074: sin keyOps no se sabe el uso
    a = _arm("Microsoft.KeyVault/vaults/keys", {"kty": "EC", "curveName": "P-256", "keyOps": ["sign", "verify"]})
    assert todo(a, "azuredeploy.json") == [("PQC-KMS-021", "amarillo")]


def test_keyvault_llave_parametro_no_se_marca():
    a = _arm("Microsoft.KeyVault/vaults/keys", {"kty": "[parameters('t')]", "keySize": "[parameters('s')]"})
    assert todo(a, "azuredeploy.json") == []


# ---------------------------------------------------------------- política de certificado de Key Vault
def politica(tipo, **extra):
    return json.dumps({"issuer_parameters": {"name": "Self"},
                       "key_properties": {"exportable": True, "key_type": tipo, "reuse_key": False, **extra},
                       "x509_certificate_properties": {"subject": "CN=ejemplo.test"}}, indent=2)


def test_politica_certificado_rsa():
    assert todo(politica("RSA", key_size=2048), "policy.json") == [("PQC-AZ-010", "amarillo")]
    assert todo(politica("RSA-HSM", key_size=4096), "policy.json") == [("PQC-AZ-010", "amarillo")]
    assert todo(politica("RSA", key_size=1024), "policy.json") == [("PQC-AZ-010", "rojo")]


def test_politica_certificado_ec():
    assert todo(politica("EC", curve="P-256"), "policy.json") == [("PQC-AZ-011", "amarillo")]
    assert todo(politica("EC-HSM", curve="P-384"), "policy.json") == [("PQC-AZ-011", "amarillo")]


def test_politica_certificado_camel_y_kty():
    t = '{\n"keyProperties": {\n"kty": "RSA",\n"keySize": 3072\n}\n}\n'
    assert todo(t, "policy.json") == [("PQC-AZ-010", "amarillo")]
    t = '{\n"key_props": {\n"kty": "EC",\n"crv": "P-521"\n}\n}\n'
    assert todo(t, "policy.json") == [("PQC-AZ-011", "amarillo")]


def test_politica_certificado_oct_o_sin_tipo_no_se_marca():
    assert az(politica("oct"), "policy.json") == []
    assert az('{\n"key_properties": {\n"key_type": "[parameters(\'t\')]"\n}\n}\n', "policy.json") == []


def test_sin_verde_pqc_en_ningun_azure():
    for t, f in ((politica("RSA", key_size=2048), "p.json"),
                 (_arm(AGW, {"sslPolicy": {"minProtocolVersion": "TLSv1_3"}}), "a.json")):
        assert all(h.nivel != "verde" for h in escanear_texto(t, f))


def test_un_tf_da_un_solo_hallazgo_por_linea_cac_y_no_az(tmp_path):
    """R20.5 (PQC-CAC-*) cubre Terraform; PQC-AZ-010/011 solo Bicep/ARM: ningún .tf debe traer los dos."""
    from tepantli.codigo import escaner as E
    tf = ('resource "azurerm_key_vault_certificate" "c" {\n  certificate_policy {\n    key_properties {\n'
          '      key_type = "RSA"\n      key_size = 2048\n      exportable = true\n    }\n  }\n}\n')
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    hs = E.escanear_archivo(tmp_path / "main.tf", "main.tf")
    por_linea = {}
    for h in hs:
        por_linea.setdefault(h.linea, []).append(h.regla)
    assert all(len(v) == 1 for v in por_linea.values()), por_linea
    assert not any(h.regla.startswith("PQC-AZ-") for h in hs)
    assert any(h.regla == "PQC-CAC-020" for h in hs)
