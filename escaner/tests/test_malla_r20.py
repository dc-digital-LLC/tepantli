"""Malla de servicios (R20.3): Istio (meshConfig, Gateway, COMPLIANCE_POLICY), Consul Connect y `arreglar malla`. Ejemplos inventados."""
from __future__ import annotations

import json

import pytest

from tepantli.codigo.escaner import escanear_texto
from tepantli.migracion.malla import es_malla, proponer_malla
from tepantli.migracion.tls import adivinar_tipo, proponer


def malla(texto, rel):
    return [(h.linea, h.regla, h.nivel) for h in escanear_texto(texto, rel) if h.regla.startswith("PQC-MALLA")]


MESH_CONFIG = """meshConfig:
  tlsDefaults:
    ecdhCurves:
    - P-256
    cipherSuites:
    - ECDHE-RSA-AES128-SHA
    - ECDHE-RSA-AES128-GCM-SHA256
"""

GATEWAY = """apiVersion: networking.istio.io/v1
kind: Gateway
spec:
  servers:
  - tls:
      mode: SIMPLE
      maxProtocolVersion: TLSV1_2
      ecdhCurves: [X25519MLKEM768, X25519]
"""

CONSUL_HCL = """Kind = "mesh"
TLS {
  Incoming {
    TLSMinVersion = "TLSv1_1"
    ECDHCurves = ["P-256"]
  }
  Outgoing {
    ecdh_curves = ["X25519MLKEM768", "P-256"]
  }
}
"""


# ------------------------------------------------------------------ escáner: malas
def test_istio_mesh_config_curvas_sin_pq_y_cifrado_debil():
    assert malla(MESH_CONFIG, "mesh.yaml") == [(3, "PQC-MALLA-012", "rojo"), (5, "PQC-MALLA-014", "amarillo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    h = [h for h in escanear_texto(MESH_CONFIG, "mesh.yaml") if h.regla == "PQC-MALLA-012"][0]
    assert "COMPLIANCE_POLICY=pqc" in h.arreglo_es and "1.32.0" in h.arreglo_es and "meshMTLS" in h.arreglo_es
    assert "since 1.27" in h.arreglo_en


def test_gateway_maximo_tls12_amarillo_y_curvas_con_pq_verde():
    assert malla(GATEWAY, "gw.yaml") == [(7, "PQC-MALLA-011", "rojo"), (8, "PQC-MALLA-013", "verde")]  # O-077: rojo «alto» (antes amarillo)


def test_consul_min_viejo_rojo_curvas_sin_y_con_pq():
    assert malla(CONSUL_HCL, "mesh.hcl") == [(4, "PQC-MALLA-010", "rojo"), (5, "PQC-MALLA-012", "rojo"), (8, "PQC-MALLA-013", "verde")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    h = [h for h in escanear_texto(CONSUL_HCL, "mesh.hcl") if h.regla == "PQC-MALLA-012"][0]
    assert "2.1.0" in h.arreglo_es and "P-256" in h.arreglo_es


def test_consul_max_tls12_amarillo():
    assert malla('Kind = "mesh"\nTLS {\n  Incoming {\n    TLSMaxVersion = "TLSv1_2"\n  }\n}\n', "m.hcl") == [(4, "PQC-MALLA-011", "rojo")]  # O-077: rojo «alto» (antes amarillo)


# ------------------------------------------------------------------ escáner: buenas
def test_compliance_policy_pqc_verde_en_dos_formas():
    assert malla("env:\n  - name: COMPLIANCE_POLICY\n    value: pqc\n", "v.yaml") == [(2, "PQC-MALLA-008", "verde")]
    assert malla("pilot:\n  env:\n    COMPLIANCE_POLICY: pqc\n", "v.yaml") == [(3, "PQC-MALLA-008", "verde")]
    h = escanear_texto("pilot:\n  env:\n    COMPLIANCE_POLICY: pqc\n", "v.yaml")[0]
    assert "1.27" in h.explicacion_es and h.nivel == "verde"


def test_otro_compliance_policy_o_cifrados_buenos_no_marcan():
    assert malla("pilot:\n  env:\n    COMPLIANCE_POLICY: fips-140-3\n", "v.yaml") == []
    assert malla("tls:\n  cipherSuites:\n  - ECDHE-RSA-AES128-GCM-SHA256\n  - ECDHE-ECDSA-AES256-GCM-SHA384\n", "v.yaml") == []


def test_comentarios_y_ignorar_no_marcan():
    assert malla("# ecdhCurves: [P-256]\n", "v.yaml") == []
    assert malla("tlsDefaults:\n  ecdhCurves: [P-256]  # pqc-scan: ignorar\n", "v.yaml") == []


# ------------------------------------------------------------------ arreglar malla
def test_arreglo_bloque_y_flujo_conservan_lo_clasico():
    p = proponer_malla(MESH_CONFIG)
    assert "    ecdhCurves:\n    - X25519MLKEM768\n    - P-256\n" in p.nuevo
    assert p.hay_cambios and p.cambios[0].startswith("ecdhCurves (línea 3)")
    p2 = proponer_malla("meshConfig:\n  tlsDefaults:\n    ecdhCurves: [P-256, X25519]  # nota\n")
    assert "ecdhCurves: [X25519MLKEM768, P-256, X25519]  # nota\n" in p2.nuevo


def test_arreglo_hcl_de_una_linea_y_comillas():
    p = proponer_malla(CONSUL_HCL)
    assert 'ECDHCurves = ["X25519MLKEM768", "P-256"]' in p.nuevo
    assert p.nuevo.count("X25519MLKEM768") == 2   # la segunda lista ya lo tenía: no se repite


def test_arreglo_es_idempotente():
    una = proponer_malla(MESH_CONFIG)
    dos = proponer_malla(una.nuevo)
    assert not dos.hay_cambios and dos.nuevo == una.nuevo


def test_arreglo_no_toca_meshmtls_ni_listas_largas_ni_crlf_se_pierde():
    t = "meshConfig:\n  meshMTLS:\n    ecdhCurves: [P-256]\n"
    p = proponer_malla(t)
    assert not p.hay_cambios and any("meshMTLS" in a for a in p.avisos)
    largo = 'Kind = "mesh"\nTLS {\n  Incoming {\n    ECDHCurves = [\n      "P-256",\n    ]\n  }\n}\n'
    p = proponer_malla(largo)
    assert not p.hay_cambios and any("a mano" in a for a in p.avisos)
    crlf = "meshConfig:\r\n  tlsDefaults:\r\n    ecdhCurves: [P-256]\r\n"
    assert proponer_malla(crlf).nuevo == "meshConfig:\r\n  tlsDefaults:\r\n    ecdhCurves: [X25519MLKEM768, P-256]\r\n"


def test_guia_siempre_menciona_linkerd_y_compliance_policy():
    p = proponer_malla("kind: Gateway\nspec: {}\n")
    assert any("Linkerd" in a for a in p.avisos) and any("COMPLIANCE_POLICY=pqc" in a for a in p.avisos)


def test_se_adivina_el_tipo_y_proponer_lo_acepta():
    assert es_malla(MESH_CONFIG, "mesh.yaml") and adivinar_tipo("mesh.yaml", MESH_CONFIG) == "malla"
    assert not es_malla("ecdhCurves: [P-256]\n", "otro.yaml")   # sin Istio ni Consul
    assert proponer("malla", MESH_CONFIG).hay_cambios


def test_cli_diff_copia_aplicar_y_deshacer(tmp_path, capsys):
    from tepantli.cli import main
    f = tmp_path / "mesh.yaml"
    f.write_text(MESH_CONFIG)
    reg = str(tmp_path / "reg.json")
    assert main(["arreglar", "malla", str(f), "--registro", reg]) == 0
    assert f.read_text() == MESH_CONFIG                       # solo diff
    assert main(["arreglar", "malla", str(f), "--copia", str(tmp_path / "c"), "--registro", reg]) == 0
    assert f.read_text() == MESH_CONFIG and "X25519MLKEM768" in (tmp_path / "c" / "mesh.yaml").read_text()
    assert main(["arreglar", "malla", str(f), "--aplicar", "--registro", reg]) == 0
    assert "- X25519MLKEM768" in f.read_text()
    assert main(["arreglar", "malla", str(f), "--deshacer", "--registro", reg]) == 0
    assert f.read_text() == MESH_CONFIG


def test_pendientes_incluye_la_malla(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)  # R27.9 (V-1): la raíz de validación es la carpeta de trabajo
    from tepantli.cli import main
    (tmp_path / "mesh.yaml").write_text(MESH_CONFIG)
    res = tmp_path / "res.json"
    assert main(["codigo", str(tmp_path), "--json", str(res)]) in (0, 1, 2, 3)
    capsys.readouterr()
    assert main(["arreglar", "pendientes", "--resultados", str(res), "--registro", str(tmp_path / "r.json")]) == 0
    assert "malla" in capsys.readouterr().out
