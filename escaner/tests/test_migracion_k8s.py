"""R9.4: Kubernetes (ingress-nginx y cert-manager) con diff, copia, aplicar uno por uno y deshacer byte a byte."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.plan import texto as plan_texto

ING = """\
# ConfigMap del controlador ingress-nginx  (el orden y los comentarios deben quedar igual)
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
data:
  ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2"   # heredado
  ssl-ecdh-curve: 'prime256v1'
  proxy-body-size: "8m"
"""
ANOT = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: tienda
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.2"
    nginx.ingress.kubernetes.io/proxy-body-size: "8m"
"""
CERT = """\
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: tienda
spec:
  secretName: tienda-tls
  privateKey:
    algorithm: RSA   # llave clásica
    size: 2048
"""


def _h(regla, archivo, linea=1):
    return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "TLS", "archivo": archivo, "linea": linea}


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ingress.yaml").write_text(ING)
    (tmp_path / "cert.yaml").write_text(CERT)
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path),
           "hallazgos": [_h("PQC-IAC-001", "ingress.yaml", 7), _h("PQC-IAC-002", "ingress.yaml", 8),
                         _h("PQC-IAC-010", "cert.yaml", 8)]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


def test_ingress_cambia_solo_las_dos_anotaciones():
    p = proponer("kubernetes", ING)
    nuevo = p.nuevo.splitlines()
    orig = ING.splitlines()
    assert nuevo[6] == '  ssl-protocols: "TLSv1.2 TLSv1.3"   # heredado'
    assert nuevo[7] == "  ssl-ecdh-curve: 'X25519MLKEM768:X25519:prime256v1'"
    assert [i for i, (a, b) in enumerate(zip(orig, nuevo)) if a != b] == [6, 7] and len(orig) == len(nuevo)
    aviso = " ".join(p.avisos)
    assert "OpenSSL 3.5" in aviso and "ConfigMap" in aviso and "POR CONFIRMAR" not in aviso


def test_idempotente_crlf_y_ya_moderno():
    p = proponer("kubernetes", ING)
    assert not proponer("kubernetes", p.nuevo).hay_cambios
    crlf = proponer("kubernetes", ING.replace("\n", "\r\n")).nuevo
    assert "\n" not in crlf.replace("\r\n", "") and "X25519MLKEM768" in crlf
    assert not proponer("kubernetes", 'ssl-protocols: "TLSv1.3"\nssl-ecdh-curve: "X25519MLKEM768:X25519"\n').hay_cambios


def test_anotacion_con_prefijo_no_se_edita_solo_guia():
    p = proponer("kubernetes", ANOT)
    assert not p.hay_cambios and p.nuevo == ANOT and p.a_mano
    assert "no lista" in " ".join(p.avisos) and "ConfigMap" in " ".join(p.avisos)


def test_configmap_sin_prefijo_y_comentadas_no_se_tocan():
    t = 'data:\n  ssl-protocols: TLSv1 TLSv1.2\n  # ssl-ecdh-curve: "prime256v1"\n'
    p = proponer("kubernetes", t)
    assert "  ssl-protocols: TLSv1.2 TLSv1.3\n" in p.nuevo and "# ssl-ecdh-curve: \"prime256v1\"" in p.nuevo


def test_cert_manager_solo_guia_nunca_cambia():
    p = proponer("kubernetes", CERT)
    assert not p.hay_cambios and p.a_mano and p.nuevo == CERT
    aviso = " ".join(p.avisos)
    assert "NO se aplica solo" in aviso and "RSA" in aviso and "por confirmar" in aviso


def test_adivina_tipo():
    assert adivinar_tipo("ingress.yaml", ING) == "kubernetes"
    assert adivinar_tipo("cert.yaml", CERT) == "kubernetes"


@pytest.mark.parametrize("n,nombre", [(2, "ingress.yaml")])
def test_flujo_diff_copia_aplicar_deshacer(proyecto, capsys, n, nombre):
    f = proyecto / nombre
    antes = f.read_bytes()
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0
    s = capsys.readouterr().out
    assert "[kubernetes] ingress.yaml" in s and "[kubernetes] cert.yaml" in s and "decidir a mano" in s
    assert main(base + ["--aplicar", str(n)]) == 2 and f.read_bytes() == antes     # sin diff previo
    assert main(base + ["--uno", str(n), "--copia", "prueba"]) in (0, 1)
    assert f.read_bytes() == antes and b"X25519MLKEM768" in (proyecto / "prueba" / nombre).read_bytes()
    assert main(base + ["--aplicar", str(n)]) == 0 and f.read_bytes() != antes
    assert main(base + ["--deshacer", str(n)]) == 0 and f.read_bytes() == antes     # byte a byte


def test_cert_manager_no_se_aplica(proyecto, capsys):
    f = proyecto / "cert.yaml"
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base + ["--uno", "1"]) == 0
    assert "decidir a mano" in capsys.readouterr().out
    assert main(base + ["--aplicar", "1"]) == 0 and f.read_text() == CERT and not list(proyecto.glob("cert.yaml.pqc-respaldo-*"))


def test_arreglar_tls_acepta_kubernetes(proyecto, capsys):
    assert main(["arreglar", "tls", "ingress.yaml", "--tipo", "kubernetes"]) == 0
    assert "+++" in capsys.readouterr().out and (proyecto / "ingress.yaml").read_text() == ING


def test_plan_incluye_kubernetes(proyecto):
    md = plan_texto(json.loads((proyecto / "res.json").read_text()), "es", "2026-12-12")
    assert "ingress.yaml" in md and "kubectl apply --dry-run=server" in md and "--deshacer 2" in md and "cert.yaml" in md
