"""Móvil y contenedores (PQC-MOV-*): al menos 2 casos malos y 2 buenos por formato. Código inventado."""
from __future__ import annotations

import pytest

from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def r(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-MOV")]


def tiene(texto, archivo, regla, nivel=None):
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in escanear_texto(texto, archivo))


NSC = "<?xml version='1.0'?>\n<network-security-config>\n{}\n</network-security-config>\n"


# ---------------------------------------------------------------- Android
def test_android_malos():
    assert tiene(NSC.format('<base-config cleartextTrafficPermitted="true"/>'), "res/xml/network_security_config.xml", "PQC-MOV-001", "rojo")
    assert tiene(NSC.format('<base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config>'),
                 "res/xml/network_security_config.xml", "PQC-MOV-003", "amarillo")
    assert tiene(NSC.format('<domain-config><pin-set><pin digest="SHA-1">x=</pin></pin-set></domain-config>'),
                 "res/xml/network_security_config.xml", "PQC-MOV-004", "rojo")
    assert tiene('<manifest><application android:usesCleartextTraffic="true"/></manifest>', "app/AndroidManifest.xml", "PQC-MOV-002", "rojo")


def test_android_buenos():
    assert not r(NSC.format('<base-config cleartextTrafficPermitted="false"><trust-anchors><certificates src="system"/>'
                            '</trust-anchors></base-config><domain-config><pin-set><pin digest="SHA-256">x=</pin></pin-set></domain-config>'),
                 "res/xml/network_security_config.xml")
    assert not r('<manifest><application android:usesCleartextTraffic="false"/></manifest>', "AndroidManifest.xml")
    # debug-overrides y comentarios no cuentan
    assert not r(NSC.format('<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>'),
                 "res/xml/network_security_config.xml")
    assert not r(NSC.format('<!-- <base-config cleartextTrafficPermitted="true"/> -->'), "res/xml/network_security_config.xml")


# ---------------------------------------------------------------- iOS
def plist(clave_valor):
    return f"<plist><dict><key>NSAppTransportSecurity</key><dict>\n{clave_valor}\n</dict></dict></plist>\n"


def test_ios_malos():
    assert tiene(plist("<key>NSAllowsArbitraryLoads</key>\n<true/>"), "Info.plist", "PQC-MOV-010", "rojo")
    assert tiene(plist("<key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0</string>"), "Info.plist", "PQC-MOV-012", "rojo")
    assert tiene(plist("<key>NSExceptionAllowsInsecureHTTPLoads</key><true/>"), "Info.plist", "PQC-MOV-011", "amarillo")
    assert tiene(plist("<key>NSExceptionRequiresForwardSecrecy</key><false/>"), "Info.plist", "PQC-MOV-013", "amarillo")


def test_ios_buenos():
    assert not r(plist("<key>NSAllowsArbitraryLoads</key><false/>"), "Info.plist")
    assert not r(plist("<key>NSExceptionMinimumTLSVersion</key><string>TLSv1.2</string>"
                       "<key>NSExceptionRequiresForwardSecrecy</key><true/>"), "Info.plist")
    assert not r(plist("<!-- <key>NSAllowsArbitraryLoads</key><true/> -->"), "Info.plist")


# ---------------------------------------------------------------- Dockerfile
def test_dockerfile_malos():
    assert tiene("FROM debian\nRUN sed -i 's/MinProtocol = TLSv1.2/MinProtocol = TLSv1/' /etc/ssl/openssl.cnf\n", "Dockerfile", "PQC-MOV-020", "rojo")
    assert tiene("ENV NODE_OPTIONS=--tls-min-v1.0\n", "Dockerfile", "PQC-MOV-021", "rojo")
    assert tiene("ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n", "Dockerfile", "PQC-MOV-022", "rojo")
    assert tiene("RUN echo 'CipherString = DEFAULT@SECLEVEL=0' >> /etc/ssl/openssl.cnf\n", "Dockerfile.prod", "PQC-MOV-020")


def test_dockerfile_buenos():
    assert not r("FROM debian\nENV NODE_OPTIONS=--tls-min-v1.2\nENV TZ=UTC\n", "Dockerfile")
    assert not r("# ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n# MinProtocol = TLSv1\nRUN apt-get update\n", "Dockerfile")


# ---------------------------------------------------------------- docker-compose
def test_compose_malos():
    c = "services:\n  web:\n    environment:\n      - NODE_TLS_REJECT_UNAUTHORIZED=0\n      NODE_OPTIONS: --tls-min-v1.1\n"
    assert tiene(c, "docker-compose.yml", "PQC-MOV-022") and tiene(c, "docker-compose.yml", "PQC-MOV-021")
    assert tiene("services:\n  a:\n    environment:\n      GIT_SSL_NO_VERIFY: 'true'\n", "compose.yaml", "PQC-MOV-022")


def test_compose_buenos():
    assert not r("services:\n  web:\n    environment:\n      - NODE_TLS_REJECT_UNAUTHORIZED=1\n      - PYTHONHTTPSVERIFY=1\n", "docker-compose.yml")
    assert not r("services:\n  web:\n    environment:\n      - NODE_TLS_REJECT_UNAUTHORIZED=0\n", "otro.yml")  # no es compose


# ---------------------------------------------------------------- Helm
def test_helm_malos():
    assert tiene("ingress:\n  tlsMinVersion: VersionTLS10\n", "values.yaml", "PQC-MOV-030", "rojo")
    assert tiene("config:\n  minTlsVersion: \"TLSv1.1\"\n", "charts/app/values-prod.yaml", "PQC-MOV-030", "rojo")
    assert tiene("tls:\n  enabled: false\n", "values.yaml", "PQC-MOV-031", "amarillo")
    assert tiene("tlsEnabled: false\n", "values.yaml", "PQC-MOV-031")
    assert tiene("certificate:\n  privateKey:\n    algorithm: RSA\n    size: 1024\n", "values.yaml", "PQC-IAC-010", "rojo")
    assert tiene("client:\n  insecureSkipVerify: true\n", "values.yaml", "PQC-MOV-022")


def test_helm_buenos():
    assert not r("ingress:\n  tlsMinVersion: VersionTLS12\ntls:\n  enabled: true\nclient:\n  insecureSkipVerify: false\n", "values.yaml")
    assert not r("# tlsMinVersion: VersionTLS10\n# tls:\n#   enabled: false\n", "values.yaml")
    assert not r("tlsMinVersion: VersionTLS10\n", "config.yaml")  # solo values*.yaml


def test_ignorar_y_escaneo_de_archivos(tmp_path):
    (tmp_path / "Info.plist").write_text(plist("<key>NSAllowsArbitraryLoads</key><true/>"))
    (tmp_path / "res").mkdir()
    (tmp_path / "res" / "network_security_config.xml").write_text(NSC.format('<base-config cleartextTrafficPermitted="true"/>'))
    (tmp_path / "Dockerfile").write_text("ENV NODE_TLS_REJECT_UNAUTHORIZED=0  # pqc-scan: ignorar\n")
    ids = sorted({h.regla for h in escanear_ruta(tmp_path) if h.regla.startswith("PQC-MOV")})
    assert ids == ["PQC-MOV-001", "PQC-MOV-010"]


def test_no_duplica_aviso_generico_de_tls_en_plist():
    hs = escanear_texto(plist("<key>NSExceptionMinimumTLSVersion</key><string>TLSv1.1</string>"), "Info.plist")
    assert [h.regla for h in hs] == ["PQC-MOV-012"]
