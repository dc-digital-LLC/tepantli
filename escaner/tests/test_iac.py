"""Pruebas de infraestructura como código (PQC-IAC-*): al menos 2 casos malos y 2 buenos por formato."""
from __future__ import annotations



import pytest

from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def ids(texto: str, archivo: str) -> list[tuple[str, str]]:
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo)]


def tiene(texto: str, archivo: str, regla: str, nivel: str | None = None) -> bool:
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in escanear_texto(texto, archivo))


def sin_iac(texto: str, archivo: str) -> bool:
    """Sin hallazgos PQC-IAC de aviso (las reglas genéricas de nombres de algoritmos no cuentan)."""
    return not [h for h in escanear_texto(texto, archivo) if h.nivel != "verde" and h.regla.startswith("PQC-IAC")]


# ------------------------------------------------------------------ nginx
def test_nginx_malos():
    assert tiene("ssl_protocols TLSv1 TLSv1.2;\n", "nginx.conf", "PQC-IAC-001", "rojo")
    assert tiene("ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n", "n.conf", "PQC-IAC-002", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("ssl_protocols TLSv1.2 TLSv1.3;\n", "n.conf", "PQC-IAC-003", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("ssl_ciphers RC4:HIGH:!aNULL;\n", "n.conf", "PQC-IAC-005", "rojo")


def test_nginx_buenos():
    ok = "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\nssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5:!RC4;\n"
    hs = escanear_texto(ok, "nginx.conf")
    assert [h.regla for h in hs if h.nivel == "verde"] == ["PQC-IAC-004"]
    assert not [h for h in hs if h.nivel != "verde" and h.regla.startswith("PQC-IAC")]
    assert not [h for h in escanear_texto("ssl_protocols TLSv1.3;\nssl_ecdh_curve mlkem768x25519-sha256;\n", "n.conf")
                if h.regla.startswith("PQC-IAC") and h.nivel != "verde"]


def test_nginx_comentarios_no_marcan():
    txt = "# ssl_protocols TLSv1 TLSv1.1;\n# ssl_ciphers RC4;\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;  # TLSv1\n"
    assert sin_iac(txt, "nginx.conf")


# ------------------------------------------------------------------ Apache
def test_apache_malos():
    assert tiene("SSLProtocol all -SSLv3\n", "ssl.conf", "PQC-IAC-001", "rojo")
    assert tiene("SSLProtocol +TLSv1.1 +TLSv1.2\nSSLOpenSSLConfCmd Curves prime256v1\n", "ssl.conf", "PQC-IAC-002")
    assert tiene("SSLCipherSuite HIGH:3DES:!aNULL\n", "ssl.conf", "PQC-IAC-005", "rojo")


def test_apache_buenos():
    assert sin_iac("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n", "ssl.conf")
    assert tiene("SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n", "a.conf", "PQC-IAC-004", "verde")
    assert sin_iac("# SSLProtocol all\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768\n", "a.conf")


# ------------------------------------------------------------------ HAProxy
def test_haproxy_malos():
    assert tiene("global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n", "haproxy.cfg", "PQC-IAC-001", "rojo")
    assert tiene("global\n  ssl-default-bind-curves P-256\n", "haproxy.cfg", "PQC-IAC-002", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("frontend f\n  bind :443 ssl crt /c.pem curves X25519 ciphers RC4:HIGH\n", "haproxy.cfg", "PQC-IAC-005")


def test_haproxy_buenos():
    assert tiene("global\n  ssl-default-bind-curves X25519MLKEM768:X25519\n", "haproxy.cfg", "PQC-IAC-004", "verde")
    assert sin_iac("global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n  ssl-default-bind-curves X25519MLKEM768:X25519\n"
                   "  # ssl-default-bind-options force-tlsv10\n", "haproxy.cfg")
    assert tiene("frontend f\n  bind :443 ssl crt /c.pem curves X25519MLKEM768:X25519\n", "h.cfg", "PQC-IAC-004", "verde")


# ------------------------------------------------------------------ SSH
def test_ssh_malos():
    assert tiene("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", "sshd_config", "PQC-IAC-006", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha1\n", "sshd_config", "PQC-IAC-007", "rojo")
    assert tiene("HostKeyAlgorithms ssh-ed25519,ssh-rsa\n", "sshd_config", "PQC-IAC-009", "rojo")
    assert tiene("PubkeyAcceptedAlgorithms +ssh-dss\n", "ssh_config", "PQC-IAC-009", "rojo")


def test_ssh_buenos():
    assert tiene("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n",
                 "sshd_config", "PQC-IAC-008", "verde")
    assert sin_iac("KexAlgorithms +curve25519-sha256\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n"
                   "PubkeyAcceptedAlgorithms -ssh-rsa\n# HostKeyAlgorithms ssh-rsa\n", "sshd_config")


# ------------------------------------------------------------------ Kubernetes
ING_MALO = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256:3DES"
"""
ING_BUENO = """metadata:
  annotations:
    # nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1"
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2 TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256:!3DES"
"""


def test_ingress_malo():
    assert tiene(ING_MALO, "ing.yaml", "PQC-IAC-001", "rojo")
    assert tiene(ING_MALO, "ing.yaml", "PQC-IAC-005", "rojo")


def test_ingress_bueno():
    hs = escanear_texto(ING_BUENO, "ing.yaml")
    assert not [h for h in hs if h.regla in ("PQC-IAC-001", "PQC-IAC-005")]
    assert [h.regla for h in hs if h.regla.startswith("PQC-IAC")] == ["PQC-IAC-003"]  # solo falta el híbrido


CERT_MALO = """apiVersion: cert-manager.io/v1
kind: Certificate
spec:
  privateKey:
    algorithm: RSA
    size: 1024
"""
CERT_RSA = CERT_MALO.replace("1024", "3072")
CERT_EC = CERT_MALO.replace("RSA", "ECDSA").replace("size: 1024", "size: 256")


def test_cert_manager_malos():
    assert tiene(CERT_MALO, "c.yaml", "PQC-IAC-010", "rojo")
    assert tiene(CERT_RSA, "c.yaml", "PQC-IAC-010", "amarillo")
    assert tiene(CERT_EC, "c.yaml", "PQC-IAC-010", "amarillo")


def test_cert_manager_buenos():
    assert not tiene("spec:\n  privateKey:\n    algorithm: RSA\n    size: 1024\n", "c.yaml", "PQC-IAC-010")  # no es cert-manager
    assert not tiene(CERT_MALO.replace("    algorithm: RSA", "    # algorithm: RSA"), "c.yaml", "PQC-IAC-010")


# ------------------------------------------------------------------ Terraform / CloudFormation
def test_terraform_acm_y_tls_key():
    assert tiene('resource "aws_acm_certificate" "c" {\n  key_algorithm = "RSA_2048"\n}\n', "a.tf", "PQC-IAC-011", "amarillo")
    assert tiene('resource "aws_acm_certificate" "c" {\n  key_algorithm = "RSA_1024"\n}\n', "a.tf", "PQC-IAC-011", "rojo")
    assert tiene('resource "tls_private_key" "k" {\n  algorithm = "RSA"\n  rsa_bits = 4096\n}\n', "k.tf", "PQC-IAC-012", "amarillo")
    assert tiene('resource "tls_private_key" "k" {\n  algorithm = "ECDSA"\n}\n', "k.tf", "PQC-IAC-012", "amarillo")
    assert tiene('resource "tls_private_key" "k" {\n  algorithm = "RSA"\n  rsa_bits = 1024\n}\n', "k.tf", "PQC-IAC-012", "rojo")


def test_terraform_buenos_y_comentarios():
    assert not tiene('# key_algorithm = "RSA_2048"\n// algorithm = "RSA"\n', "a.tf", "PQC-IAC-011")
    assert not escanear_texto('# ssl_policy = "ELBSecurityPolicy-2016-08"\n/* TLSv1 */\n', "a.tf")
    assert tiene('resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n}\n',
                 "lb.tf", "PQC-CLOUD-003", "verde")


def test_alb_terraform_y_cloudformation_sugieren_politica_pq():
    for txt, nombre in (('ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"\n', "lb.tf"),
                        ("      SslPolicy: ELBSecurityPolicy-2016-08\n", "t.yaml"),
                        ('"SslPolicy": "ELBSecurityPolicy-2016-08",\n"Type": "AWS::ElasticLoadBalancingV2::Listener"\n', "t.json")):
        hs = [h for h in escanear_texto(txt, nombre) if h.regla.startswith("PQC-CLOUD")]
        assert hs and "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" in hs[0].arreglo_es


def test_cloudformation_json_se_escanea(tmp_path):
    (tmp_path / "t.json").write_text('{"Resources":{"L":{"Type":"AWS::ElasticLoadBalancingV2::Listener",'
                                     '"Properties":{"SslPolicy": "ELBSecurityPolicy-2016-08"}}}}')
    (tmp_path / "otro.json").write_text('{"SslPolicy": "ELBSecurityPolicy-2016-08"}')
    assert [h.archivo for h in escanear_ruta(tmp_path)] == ["t.json"]


def test_azure_y_gcp():
    assert tiene('resource "azurerm_storage_account" "s" {\n  min_tls_version = "TLS1_0"\n}\n', "a.tf", "PQC-IAC-013", "rojo")
    assert tiene('resource "azurerm_mssql_server" "s" {\n  minimum_tls_version = "1.1"\n}\n', "a.tf", "PQC-IAC-013", "rojo")
    h = [x for x in escanear_texto('min_tls_version = "1.2"\n', "a.tf") if x.regla == "PQC-IAC-014"][0]
    assert "verificar con el proveedor" in h.arreglo_es
    gcp = 'resource "google_compute_ssl_policy" "p" {\n  min_tls_version = "TLS_1_0"\n  profile = "COMPATIBLE"\n}\n'
    assert tiene(gcp, "g.tf", "PQC-IAC-013", "rojo") and tiene(gcp, "g.tf", "PQC-IAC-015", "amarillo")
    assert tiene('post_quantum_key_exchange = "DEFERRED"\n', "g.tf", "PQC-IAC-016", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    # buenos
    assert sin_iac('resource "google_compute_ssl_policy" "p" {\n  min_tls_version = "TLS_1_2"\n  profile = "MODERN"\n}\n', "g.tf")
    assert sin_iac('resource "azurerm_storage_account" "s" {\n  # min_tls_version = "TLS1_0"\n}\n', "a.tf")


def test_cloudfront_viejo_sigue_rojo():
    assert tiene('minimum_protocol_version = "TLSv1_2016"\n', "cf.tf", "PQC-CLOUD-004", "rojo")


# ------------------------------------------------------------------ reglas
def test_todas_las_reglas_tienen_textos_es_en_y_sin_promesas():
    import re
    from tepantli.codigo.iac import T
    for k, partes in T.items():
        assert all(partes), k
        for p in partes:
            assert not re.search(r"certificad[oa] (de )?cumpl|garantiz|cumple con", p, re.I), (k, p)


def test_ignorar_en_linea():
    assert sin_iac("ssl_protocols TLSv1;  # pqc-scan: ignorar\n", "nginx.conf")


def test_azure_arreglo_con_fuente_y_sin_inventar():
    h = [x for x in escanear_texto('min_tls_version = "1.2"\n', "a.tf") if x.regla == "PQC-IAC-014"][0]
    assert "X25519MLKEM768" in h.arreglo_es and "Standard" in h.arreglo_es and "App Service" in h.arreglo_es
    assert "verificar con el proveedor" in h.arreglo_es and "Application Gateway" in h.arreglo_es
    assert "Front Door" in h.arreglo_en and "automatic" in h.arreglo_en


@pytest.mark.parametrize("codigo,archivo", [
    ("using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);", "a.cs"),
    ("var d = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);", "a.cs"),
    ('KeyPairGenerator.getInstance("ML-KEM");', "A.java"),
    ('KeyPairGenerator.getInstance("ML-DSA-65");', "A.java"),
    ('import "crypto/mlkem"', "a.go"),
    ("k, err := mlkem.GenerateKey768()", "a.go"),
])
def test_apis_postcuanticas_salen_verde(codigo, archivo):
    hs = escanear_texto(codigo + "\n", archivo)
    assert hs and all(h.nivel == "verde" for h in hs)


@pytest.mark.parametrize("texto,archivo,regla,nivel", [
    ('security_policy = "SecurityPolicy_TLS13_1_2_PQ_2025_09"\n', "a.tf", "PQC-CLOUD-005", "verde"),
    ("    SecurityPolicy: SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09\n", "t.yaml", "PQC-CLOUD-005", "verde"),
    ('security_policy = "SecurityPolicy_TLS13_1_2_2021_06"\n', "a.tf", "PQC-CLOUD-006", "rojo"),  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    ('security_policy = "TLS_1_2"\n', "a.tf", "PQC-CLOUD-006", "rojo"),  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    ('security_policy = "TLS_1_0"\n', "a.tf", "PQC-CLOUD-007", "rojo"),
    ('ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n', "nlb.tf", "PQC-CLOUD-003", "verde"),
    ('ssl_policy = "ELBSecurityPolicy-2016-08"\n', "nlb.tf", "PQC-CLOUD-002", "rojo"),
])
def test_politicas_api_gateway_y_nlb(texto, archivo, regla, nivel):
    assert tiene(texto, archivo, regla, nivel)


def test_api_gateway_no_confunde_cloud_armor_ni_comentarios():
    assert not escanear_texto("security_policy = google_compute_security_policy.x.id\n", "a.tf")
    assert not escanear_texto('# security_policy = "TLS_1_0"\n', "a.tf")


def test_cloudfront_texto_con_valores_confirmados():
    h = [x for x in escanear_texto('minimum_protocol_version = "TLSv1"\n', "cf.tf") if x.regla == "PQC-CLOUD-004"][0]
    assert "TLSv1.3_2025" in h.arreglo_es and "TLSv1.2_2025" in h.arreglo_es and "terraform validate" in h.arreglo_es
    assert "TLS1.3_2025" not in h.arreglo_es.replace("TLSv1.3_2025", "")
