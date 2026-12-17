"""`pqc-scan red --desde` con kubeconfig: archivos inventados; nunca se abre un socket ni sale ningún secreto."""
import base64
import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from tepantli.cli import main
from tepantli.red import desde

import socket

SECRETOS = ["SECRETO-LLAVE-CLIENTE-XYZ", "SECRETO-TOKEN-ABC", "SECRETO-CLAVE-PASS"]


@pytest.fixture(autouse=True)
def sin_red(monkeypatch):
    def no(*a, **k):
        raise AssertionError("--desde no debe abrir conexiones")
    monkeypatch.setattr(socket, "create_connection", no)
    monkeypatch.setattr(socket.socket, "connect", no)


def _cert(llave, algo_hash, nombre="prueba"):
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre)])
    ahora = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(llave.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(ahora - dt.timedelta(days=1))
            .not_valid_after(ahora + dt.timedelta(days=365)).sign(llave, algo_hash))


def _b64_pem(c):
    return base64.b64encode(c.public_bytes(serialization.Encoding.PEM)).decode()


def _b64_der(c):
    return base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()


@pytest.fixture
def kubeconfig(tmp_path):
    ca = _cert(rsa.generate_private_key(65537, 2048), hashes.SHA256(), "ca-rsa")
    cli = _cert(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), "cliente-ec")
    texto = f"""apiVersion: v1
kind: Config
current-context: prod
clusters:
- cluster:
    certificate-authority-data: {_b64_pem(ca)}
    server: https://k8s.ejemplo.mx:6443
  name: prod
- cluster:
    server: https://10.0.0.9
  name: dev
- cluster:
    server: http://claro.ejemplo.mx:8080
  name: sin-tls
contexts:
- context:
    cluster: prod
    user: admin
  name: prod
users:
- name: admin
  user:
    client-certificate-data: {_b64_der(cli)}
    client-key-data: {SECRETOS[0]}
- name: bot
  user:
    token: {SECRETOS[1]}
    password: {SECRETOS[2]}
"""
    f = tmp_path / "config"
    f.write_text(texto)
    return str(f)


def test_servidores_y_certificados(kubeconfig):
    lec = desde.leer(kubeconfig)
    assert lec.formato == "kubeconfig"
    assert [(o.host, o.puerto, o.tipo, o.grupo) for o in lec.objetivos] == [
        ("k8s.ejemplo.mx", 6443, "tls", "prod"), ("10.0.0.9", 443, "tls", "dev")]
    assert lec.saltados == 1
    por = {h.evidencia["origen"]: h for h in lec.hallazgos}
    ca = por["kubeconfig:cluster/prod/CA"]
    cl = por["kubeconfig:user/admin/cert-cliente"]
    assert ca.nivel == "amarillo" and "RSA" in ca.algoritmo.upper()  # O-074: credenciales que firman
    assert cl.nivel == "amarillo" and "EC" in cl.algoritmo.upper()


def test_cli_sin_secretos(kubeconfig, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    salida = tmp_path / "r.json"
    main(["red", "--desde", kubeconfig, "--json", str(salida), "--salida-lista", str(tmp_path / "l.csv")])
    cap = capsys.readouterr()
    todo = cap.out + cap.err + salida.read_text() + (tmp_path / "l.csv").read_text()
    for s in SECRETOS:
        assert s not in todo
    for nombre in ("client-key-data", "token", "password"):
        assert nombre not in todo
    assert json.loads(salida.read_text())["hallazgos"]
    assert "k8s.ejemplo.mx,6443,tls,prod" in (tmp_path / "l.csv").read_text()


def test_kubeconfig_sin_certificados_basta_con_servidores(tmp_path):
    f = tmp_path / "kc.yaml"
    f.write_text("kind: Config\nclusters:\n- name: a\n  cluster:\n    server: https://a.ejemplo.mx:443\n")
    lec = desde.leer(str(f))
    assert [(o.host, o.puerto) for o in lec.objetivos] == [("a.ejemplo.mx", 443)]
    assert lec.hallazgos == []


def test_certificado_roto_no_truena(tmp_path):
    f = tmp_path / "kc"
    f.write_text("kind: Config\nclusters:\n- name: a\n  cluster:\n    server: https://a.ejemplo.mx\n"
                 "    certificate-authority-data: bm8gZXMgdW4gY2VydGlmaWNhZG8=\n")
    assert len(desde.leer(str(f)).objetivos) == 1


# ---- R23.3: certificate-authority con ruta a archivo (solo dentro de la raíz) ----
def _kc_ruta(ruta_ca, extra=""):
    return ("kind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://k8s.ejemplo.mx:6443\n"
            f"    certificate-authority: {ruta_ca}\n{extra}")


def _pem_rsa():
    c = _cert(rsa.generate_private_key(65537, 2048), hashes.SHA256(), "ca-archivo")
    return c.public_bytes(serialization.Encoding.PEM)


def test_ca_ruta_relativa_dentro_de_la_raiz(tmp_path):
    (tmp_path / "pki").mkdir()
    (tmp_path / "pki" / "ca.crt").write_bytes(_pem_rsa())
    f = tmp_path / "config"
    f.write_text(_kc_ruta("pki/ca.crt"))
    lec = desde.leer(str(f))
    assert lec.avisos == []
    assert [h.evidencia["origen"] for h in lec.hallazgos] == ["kubeconfig:cluster/prod/CA-archivo"]
    assert lec.hallazgos[0].nivel == "amarillo"  # O-074: firma


def test_ca_ruta_absoluta_dentro_de_la_raiz(tmp_path):
    (tmp_path / "ca.crt").write_bytes(_pem_rsa())
    f = tmp_path / "config"
    f.write_text(_kc_ruta(str(tmp_path / "ca.crt")))
    assert len(desde.leer(str(f)).hallazgos) == 1


def test_ca_ruta_fuera_de_la_raiz_no_se_lee(tmp_path):
    (tmp_path / "afuera").mkdir()
    (tmp_path / "afuera" / "ca.crt").write_bytes(_pem_rsa())
    (tmp_path / "kube").mkdir()
    for ruta in ("../afuera/ca.crt", str(tmp_path / "afuera" / "ca.crt")):
        f = tmp_path / "kube" / "config"
        f.write_text(_kc_ruta(ruta))
        lec = desde.leer(str(f))
        assert lec.hallazgos == [] and len(lec.objetivos) == 1
        assert "fuera de la raíz" in lec.avisos[0]
    # con otra raíz explícita sí se permite
    assert len(desde.leer(str(f), raiz=str(tmp_path)).hallazgos) == 1


def test_ca_symlink_hacia_fuera_no_se_lee(tmp_path):
    (tmp_path / "afuera").mkdir()
    (tmp_path / "afuera" / "ca.crt").write_bytes(_pem_rsa())
    (tmp_path / "kube").mkdir()
    (tmp_path / "kube" / "ca.crt").symlink_to(tmp_path / "afuera" / "ca.crt")
    f = tmp_path / "kube" / "config"
    f.write_text(_kc_ruta("ca.crt"))
    lec = desde.leer(str(f))
    assert lec.hallazgos == [] and "fuera de la raíz" in lec.avisos[0]


def test_ca_archivo_faltante_avisa_y_no_truena(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "config"
    f.write_text(_kc_ruta("no-existe.crt"))
    lec = desde.leer(str(f))
    assert lec.hallazgos == [] and len(lec.objetivos) == 1 and "no existe" in lec.avisos[0]
    main(["red", "--desde", str(f), "--salida-lista", str(tmp_path / "l.csv")])
    assert "Aviso:" in capsys.readouterr().err


def test_ca_data_manda_sobre_la_ruta(tmp_path):
    (tmp_path / "ca.crt").write_bytes(_pem_rsa())
    ca = _cert(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), "ca-data")
    f = tmp_path / "config"
    f.write_text(_kc_ruta("ca.crt", f"    certificate-authority-data: {_b64_pem(ca)}\n"))
    lec = desde.leer(str(f))
    assert [h.evidencia["origen"] for h in lec.hallazgos] == ["kubeconfig:cluster/prod/CA"]


# ---- R24: client-certificate con ruta, insecure-skip-tls-verify y --raiz ----
def _kc_cliente(ruta, extra_cluster=""):
    return ("kind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://k8s.ejemplo.mx:6443\n"
            f"{extra_cluster}users:\n- name: admin\n  user:\n    client-certificate: {ruta}\n"
            "    client-key: SECRETO-LLAVE-CLIENTE-XYZ\n")


def test_client_certificate_ruta_dentro_de_la_raiz(tmp_path):
    (tmp_path / "cli.crt").write_bytes(_pem_rsa())
    f = tmp_path / "config"
    f.write_text(_kc_cliente("cli.crt"))
    lec = desde.leer(str(f))
    assert lec.avisos == []
    assert [h.evidencia["origen"] for h in lec.hallazgos] == ["kubeconfig:user/admin/cert-cliente-archivo"]
    assert "SECRETO" not in repr(lec)


def test_client_certificate_fuera_de_la_raiz_no_se_lee_y_con_raiz_si(tmp_path):
    (tmp_path / "afuera").mkdir()
    (tmp_path / "afuera" / "cli.crt").write_bytes(_pem_rsa())
    (tmp_path / "kube").mkdir()
    f = tmp_path / "kube" / "config"
    f.write_text(_kc_cliente(str(tmp_path / "afuera" / "cli.crt")))
    lec = desde.leer(str(f))
    assert lec.hallazgos == [] and "fuera de la raíz" in lec.avisos[0] and "client-certificate" in lec.avisos[0]
    assert len(desde.leer(str(f), raiz=str(tmp_path)).hallazgos) == 1


def test_client_certificate_data_manda_sobre_la_ruta(tmp_path):
    (tmp_path / "cli.crt").write_bytes(_pem_rsa())
    c = _cert(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256(), "data")
    f = tmp_path / "config"
    f.write_text(f"kind: Config\nclusters:\n- name: p\n  cluster:\n    server: https://a.mx\nusers:\n- name: u\n  user:\n"
                 f"    client-certificate: cli.crt\n    client-certificate-data: {_b64_pem(c)}\n")
    assert [h.evidencia["origen"] for h in desde.leer(str(f)).hallazgos] == ["kubeconfig:user/u/cert-cliente"]


def test_insecure_skip_tls_verify_da_hallazgo_rojo(tmp_path):
    f = tmp_path / "config"
    f.write_text("kind: Config\nclusters:\n- name: dev\n  cluster:\n    server: https://k8s.ejemplo.mx:6443\n"
                 "    insecure-skip-tls-verify: true\n- name: ok\n  cluster:\n    server: https://b.mx\n"
                 "    insecure-skip-tls-verify: false\n")
    hs = desde.leer(str(f)).hallazgos
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-K8S-001", "rojo")]
    assert "dev" in hs[0].explicacion_es and "dev" in hs[0].explicacion_en


def test_cli_raiz_permite_ca_en_otra_carpeta(tmp_path, capsys):
    (tmp_path / "afuera").mkdir()
    (tmp_path / "afuera" / "ca.crt").write_bytes(_pem_rsa())
    (tmp_path / "kube").mkdir()
    f = tmp_path / "kube" / "config"
    f.write_text(_kc_ruta(str(tmp_path / "afuera" / "ca.crt")))
    main(["red", "--desde", str(f), "--salida-lista", str(tmp_path / "a.csv")])
    assert "fuera de la raíz" in capsys.readouterr().err
    main(["red", "--desde", str(f), "--raiz", str(tmp_path), "--salida-lista", str(tmp_path / "b.csv")])
    assert "fuera de la raíz" not in capsys.readouterr().err


# ---- R25.3: insecure-skip-tls-verify amarillo SOLO con loopback literal ----
import pytest  # noqa: E402


def _kc_insec(server, extra=""):
    return ("kind: Config\nclusters:\n- name: kind-dev\n  cluster:\n    server: " + server +
            "\n    insecure-skip-tls-verify: true\n" + extra)


@pytest.mark.parametrize("server", ["https://127.0.0.1:6443", "https://127.5.6.7:6443", "https://localhost:8443",
                                    "https://LOCALHOST", "https://[::1]:6443"])
def test_insecure_loopback_literal_es_amarillo(tmp_path, server):
    f = tmp_path / "config"
    f.write_text(_kc_insec(server))
    hs = desde.leer(str(f)).hallazgos
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-K8S-001", "amarillo")]
    assert "túnel" in hs[0].explicacion_es and "tunnel" in hs[0].explicacion_en


@pytest.mark.parametrize("server", ["https://10.0.0.5:6443", "https://192.168.1.10:6443", "https://localhost.evil.com",
                                    "https://127.0.0.1.nip.io:6443", "https://127.0.0.1@example.com", "https://evil.com#127.0.0.1",
                                    "https://[::ffff:7f00:1]:6443", "https://[::2]", "https://0.0.0.0:6443",
                                    "", "https://", "no es url", "https://127.0.0.1:abc", "http://127.0.0.1:8080",
                                    "https://k8s.ejemplo.mx:6443",
                                    "https://evil.com\\@localhost", "https://evil.com\\@127.0.0.1",
                                    "https://localhost\\.evil.com", "https://user@localhost", "https://localhost :6443"])
def test_insecure_no_loopback_es_rojo(tmp_path, server):
    f = tmp_path / "config"
    f.write_text(_kc_insec(server))
    assert [(h.regla, h.nivel) for h in desde.leer(str(f)).hallazgos] == [("PQC-K8S-001", "rojo")]


def test_insecure_loopback_con_proxy_url_es_rojo(tmp_path):
    f = tmp_path / "config"
    f.write_text(_kc_insec("https://127.0.0.1:6443", "    proxy-url: http://proxy.ejemplo.mx:3128\n"))
    assert [h.nivel for h in desde.leer(str(f)).hallazgos] == ["rojo"]


def test_nombre_del_cluster_no_baja_el_nivel(tmp_path):
    f = tmp_path / "config"
    f.write_text("kind: Config\nclusters:\n- name: minikube\n  cluster:\n    server: https://10.1.1.1:8443\n"
                 "    insecure-skip-tls-verify: true\n- name: kind-prod\n  cluster:\n    server: https://k8s.prod.mx\n"
                 "    insecure-skip-tls-verify: true\n")
    assert [h.nivel for h in desde.leer(str(f)).hallazgos] == ["rojo", "rojo"]


def test_tls_server_name_va_en_la_evidencia_y_no_se_leen_secretos(tmp_path):
    f = tmp_path / "config"
    f.write_text(_kc_insec("https://127.0.0.1:6443", "    tls-server-name: kubernetes\n") +
                 "users:\n- name: u\n  user:\n    token: SECRETO123\n    client-key-data: SECRETO456\n")
    h = desde.leer(str(f)).hallazgos[0]
    assert h.evidencia["tls-server-name"] == "kubernetes"
    assert "SECRETO" not in repr(h)


@pytest.mark.parametrize("url", ["https://evil.com\\@localhost", "https://evil.com\\@127.0.0.1", "https://loc\talhost",
                                 "https://localhost\n.evil.com", "https://127.0.0.1\x00", "https://user@localhost",
                                 "https://localhost :6443", " https://localhost"])
def test_loopback_literal_rechaza_barra_invertida_userinfo_y_control(url):
    assert desde._es_loopback_literal(url) is False
    assert desde._es_loopback_literal("https://localhost:6443") is True
