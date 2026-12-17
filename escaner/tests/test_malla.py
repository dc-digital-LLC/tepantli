"""Malla y proxys (PQC-MALLA-*): Istio, Envoy, Linkerd, Traefik, Caddy. Al menos 2 malos y 2 buenos por formato."""
from __future__ import annotations

from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def hs(texto, archivo):
    return [h for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-MALLA")]


def tiene(texto, archivo, regla, nivel=None):
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in hs(texto, archivo))


def sin_malla(texto, archivo):
    return not [h for h in hs(texto, archivo) if h.nivel != "verde"]


PEER = "apiVersion: security.istio.io/v1\nkind: PeerAuthentication\nmetadata:\n  name: x\nspec:\n  mtls:\n    mode: {m}\n"
DR = "apiVersion: networking.istio.io/v1\nkind: DestinationRule\nmetadata:\n  name: x\nspec:\n  host: a\n  trafficPolicy:\n    tls:\n      mode: {m}\n"


# ---------------------------------------------------------------- Istio
def test_istio_malos():
    assert tiene(PEER.format(m="DISABLE"), "peer.yaml", "PQC-MALLA-001", "rojo")
    assert tiene(PEER.format(m="PERMISSIVE"), "peer.yaml", "PQC-MALLA-002", "amarillo")
    assert tiene(DR.format(m="DISABLE"), "dr.yaml", "PQC-MALLA-003", "rojo")
    assert tiene("meshConfig:\n  meshMTLS:\n    minProtocolVersion: TLSV1_0\n", "values.yaml", "PQC-MALLA-004", "rojo")
    assert tiene("spec:\n  meshConfig:\n    enableAutoMtls: false\n", "operator.yaml", "PQC-MALLA-005", "amarillo")


def test_istio_buenos():
    assert sin_malla(PEER.format(m="STRICT"), "peer.yaml")
    assert sin_malla(DR.format(m="ISTIO_MUTUAL"), "dr.yaml")
    assert sin_malla("meshConfig:\n  meshMTLS:\n    minProtocolVersion: TLSV1_3\n  enableAutoMtls: true\n", "values.yaml")


def test_istio_mode_disable_en_otro_tipo_no_marca():
    assert not hs("kind: ConfigMap\ndata:\n  mode: DISABLE\n", "cm.yaml")


def test_istio_varios_documentos():
    t = PEER.format(m="STRICT") + "---\n" + PEER.format(m="DISABLE")
    h = [x for x in hs(t, "peer.yaml") if x.regla == "PQC-MALLA-001"]
    assert len(h) == 1 and h[0].linea == 15


# ---------------------------------------------------------------- Envoy
ENVOY = """static_resources:
  listeners:
  - name: l
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          common_tls_context:
            tls_params:
{params}
"""


def envoy(p):
    return ENVOY.format(params="\n".join("              " + x for x in p.splitlines()))


def test_envoy_malos():
    assert tiene(envoy("tls_minimum_protocol_version: TLSv1_0"), "envoy.yaml", "PQC-MALLA-010", "rojo")
    assert tiene(envoy("tls_minimum_protocol_version: TLSv1_1"), "envoy.yaml", "PQC-MALLA-010")
    assert tiene(envoy("tls_maximum_protocol_version: TLSv1_2"), "envoy.yaml", "PQC-MALLA-011", "rojo")  # O-077: rojo «alto» (antes amarillo)
    assert tiene(envoy("ecdh_curves:\n- X25519\n- P-256"), "envoy.yaml", "PQC-MALLA-012", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene(envoy('"ecdh_curves": ["X25519", "P-256"]'), "envoy.json", "PQC-MALLA-012")


def test_envoy_buenos():
    assert sin_malla(envoy("tls_minimum_protocol_version: TLSv1_2\ntls_maximum_protocol_version: TLSv1_3"), "envoy.yaml")
    assert tiene(envoy("ecdh_curves:\n- X25519MLKEM768\n- X25519"), "envoy.yaml", "PQC-MALLA-013", "verde")
    assert tiene(envoy("ecdh_curves: [X25519MLKEM768, P-256]"), "envoy.yaml", "PQC-MALLA-013", "verde")
    assert sin_malla(envoy("ecdh_curves:\n- X25519MLKEM768\n- X25519"), "envoy.yaml")


def test_envoy_comentario_no_marca():
    assert not hs(envoy("# tls_minimum_protocol_version: TLSv1_0"), "envoy.yaml")


def test_envoy_lista_multilinea_json():
    t = '{\n "tls_params": {\n  "ecdh_curves": [\n   "X25519MLKEM768",\n   "X25519"\n  ]\n }\n}\n'
    assert tiene(t, "envoy.json", "PQC-MALLA-013")


# ---------------------------------------------------------------- Linkerd
def test_linkerd_malos():
    assert tiene('metadata:\n  annotations:\n    linkerd.io/inject: disabled\n', "dep.yaml", "PQC-MALLA-020", "amarillo")
    assert tiene('metadata:\n  annotations:\n    config.linkerd.io/skip-outbound-ports: "3306,5432"\n', "dep.yaml", "PQC-MALLA-021")
    assert tiene('metadata:\n  annotations:\n    config.linkerd.io/skip-inbound-ports: 25\n', "dep.yaml", "PQC-MALLA-021")
    assert tiene("kind: NetworkAuthentication\nspec:\n  networks:\n  - cidr: 0.0.0.0/0\n", "na.yaml", "PQC-MALLA-022")


def test_linkerd_buenos():
    assert sin_malla("metadata:\n  annotations:\n    linkerd.io/inject: enabled\n", "dep.yaml")
    assert sin_malla("kind: NetworkAuthentication\nspec:\n  networks:\n  - cidr: 10.0.0.0/8\n", "na.yaml")
    assert sin_malla("kind: Other\nspec:\n  - cidr: 0.0.0.0/0\n", "x.yaml")


# ---------------------------------------------------------------- Traefik
def test_traefik_malos():
    t = "tls:\n  options:\n    default:\n      minVersion: VersionTLS10\n"
    assert tiene(t, "dynamic.yml", "PQC-MALLA-030", "rojo")
    assert tiene('[tls.options.default]\n  minVersion = "VersionTLS11"\n', "traefik.toml", "PQC-MALLA-030")
    # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("tls:\n  options:\n    d:\n      curvePreferences:\n        - CurveP521\n        - CurveP384\n", "dynamic.yml", "PQC-MALLA-031", "rojo")
    assert tiene("kind: TLSOption\nspec:\n  maxVersion: VersionTLS12\n", "opt.yaml", "PQC-MALLA-033", "rojo")  # O-077: rojo «alto» (antes amarillo)


def test_traefik_buenos():
    assert sin_malla("tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      maxVersion: VersionTLS13\n", "dynamic.yml")
    assert tiene("kind: TLSOption\nspec:\n  curvePreferences:\n    - X25519MLKEM768\n    - CurveP256\n", "opt.yaml", "PQC-MALLA-032", "verde")
    assert sin_malla("kind: TLSOption\nspec:\n  minVersion: VersionTLS13\n", "opt.yaml")


# ---------------------------------------------------------------- Caddy
def test_caddy_malos():
    assert tiene("example.com {\n  tls {\n    protocols tls1.0 tls1.3\n  }\n}\n", "Caddyfile", "PQC-MALLA-040", "amarillo")
    assert tiene("example.com {\n  tls {\n    protocols tls1.1\n  }\n}\n", "Caddyfile", "PQC-MALLA-040")
    assert tiene("example.com {\n  tls {\n    protocols tls1.2 tls1.2\n  }\n}\n", "Caddyfile", "PQC-MALLA-043", "rojo")  # O-077: rojo «alto» (antes amarillo)
    assert tiene("example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n", "Caddyfile", "PQC-MALLA-041", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_caddy_buenos():
    assert sin_malla("example.com {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}\n", "Caddyfile")
    assert tiene("example.com {\n  tls {\n    curves x25519mlkem768 x25519\n  }\n}\n", "Caddyfile", "PQC-MALLA-042", "verde")
    # `protocols h1 h2 h3` (opción global de servidores) no es TLS
    assert not hs("{\n  servers {\n    protocols h1 h2 h3\n  }\n}\n", "Caddyfile")


def test_caddy_comentario_no_marca():
    assert not hs("example.com {\n  # protocols tls1.0\n  tls internal\n}\n", "Caddyfile")


def test_caddy_solo_en_caddyfile():
    assert not hs("  protocols tls1.0 tls1.3\n", "notas.md")


def test_malla_en_carpeta(tmp_path):
    (tmp_path / "peer.yaml").write_text(PEER.format(m="DISABLE"))
    (tmp_path / "Caddyfile").write_text("a.com {\n  tls {\n    curves x25519\n  }\n}\n")
    r = escanear_ruta(str(tmp_path))
    hallazgos = r.hallazgos if hasattr(r, "hallazgos") else r
    assert {h.regla for h in hallazgos if h.regla.startswith("PQC-MALLA")} == {"PQC-MALLA-001", "PQC-MALLA-041"}


def test_ignorar_en_la_linea():
    assert not hs(PEER.format(m="DISABLE").replace("mode: DISABLE", "mode: DISABLE  # pqc-scan: ignorar"), "peer.yaml")


# ---------------------------------------------------------------- R14.6: confirmado en la documentación oficial
def test_caddy_no_acepta_tls10_y_curves_pq_por_defecto():
    h = [x for x in __import__("tepantli.codigo.malla", fromlist=["revisar"]).revisar(
        "example.com {\n  tls {\n    protocols tls1.0\n  }\n}\n", "Caddyfile")[0] if x.regla == "PQC-MALLA-040"][0]
    assert "unsupported protocol_min" in h.explicacion_es and h.nivel == "amarillo"
    c = [x for x in __import__("tepantli.codigo.malla", fromlist=["revisar"]).revisar(
        "example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n", "Caddyfile")[0] if x.regla == "PQC-MALLA-041"][0]
    assert "x25519mlkem768" in c.arreglo_es


def test_traefik_nombres_de_curvas_confirmados():
    # nombres en minúsculas (RFC) y en Go, y MLKEM1024 solo postcuántico
    for nombre in ("x25519mlkem768", "SecP256r1MLKEM768", "secp384r1mlkem1024", "MLKEM1024"):
        t = f"kind: TLSOption\nspec:\n  curvePreferences:\n    - {nombre}\n"
        assert tiene(t, "opt.yaml", "PQC-MALLA-032", "verde"), nombre
    # VersionSSL30 no es un valor válido de Traefik: no se marca como regla de Traefik
    assert sin_malla("tls:\n  options:\n    d:\n      minVersion: VersionSSL30\n", "dynamic.yml")


def test_envoy_e_istio_nombres_confirmados():
    e = "tls_params:\n  tls_minimum_protocol_version: TLSv1_1\n  ecdh_curves:\n    - P-256\n"
    assert tiene(e, "envoy.yaml", "PQC-MALLA-010", "rojo") and tiene(e, "envoy.yaml", "PQC-MALLA-012")
    assert tiene("tlsDefaults:\n  ecdhCurves:\n    - X25519MLKEM768\n    - P-256\n", "mesh.yaml", "PQC-MALLA-013", "verde")
    assert tiene("servers:\n- tls:\n    minProtocolVersion: TLSV1_1\n", "gw.yaml", "PQC-MALLA-004", "rojo")
    assert sin_malla("meshConfig:\n  meshMTLS:\n    minProtocolVersion: TLSV1_2\n", "mesh.yaml")
