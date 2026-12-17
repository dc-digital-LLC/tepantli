"""Curvas/grupos TLS en Caddy (Caddyfile y JSON), Envoy y Traefik (YAML, TOML, CRD y etiquetas) (R19.48)."""
import json

from tepantli.codigo.escaner import escanear_texto


def mal(texto, archivo):
    return [(h.regla, h.nivel) for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-MALLA")]


# ---------------------------------------------------------------- Caddy
def test_caddyfile_y_json():
    assert mal("ejemplo.mx {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n", "Caddyfile") == [("PQC-MALLA-041", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert mal("ejemplo.mx {\n  tls {\n    curves x25519mlkem768 x25519\n  }\n}\n", "Caddyfile") == [("PQC-MALLA-042", "verde")]
    j = {"apps": {"http": {"servers": {"s": {"tls_connection_policies": [{"curves": ["x25519", "secp256r1"]}]}}}}}
    jmal = json.dumps(j, indent=2).replace("tls_connection_policies", "connection_policies")
    assert mal(jmal, "caddy.json") == [("PQC-MALLA-041", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    jbien = jmal.replace('"x25519",', '"x25519mlkem768",\n "x25519",')
    assert mal(jbien, "caddy.json") == [("PQC-MALLA-042", "verde")]
    inline = '{"apps":{"http":{"servers":{"s":{"connection_policies":[{\n"curves": ["x25519","secp256r1"]\n}]}}}}}'
    assert mal(inline, "config.json") == [("PQC-MALLA-041", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_caddy_sin_curves_o_json_ajeno_no_dice_nada():
    assert mal("ejemplo.mx {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}\n", "Caddyfile") == []
    assert mal('{"curves": ["a", "b"]}', "otra-cosa.json") == []           # no es JSON de Caddy (sin connection_policies)
    assert mal('{"connection_policies": [{"alpn": ["h2"]}]}', "caddy.json") == []


# ---------------------------------------------------------------- Envoy
ENVOY = "common_tls_context:\n  tls_params:\n    ecdh_curves:\n{c}\n"


def test_envoy_lista_explicita():
    assert mal(ENVOY.format(c="    - X25519\n    - P-256"), "envoy.yaml") == [("PQC-MALLA-012", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert mal(ENVOY.format(c="    - X25519MLKEM768\n    - X25519"), "envoy.yaml") == [("PQC-MALLA-013", "verde")]
    h = [x for x in escanear_texto(ENVOY.format(c="    - X25519"), "envoy.yaml") if x.regla == "PQC-MALLA-012"][0]
    assert "1.40.0" in h.arreglo_es and "reemplaza" in h.arreglo_es


def test_envoy_sin_lista_usa_el_valor_por_defecto():
    assert mal("common_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_2\n", "envoy.yaml") == []


# ---------------------------------------------------------------- Traefik
def test_traefik_yaml_toml_y_crd():
    y = "tls:\n  options:\n    default:\n      curvePreferences:\n        - CurveP256\n        - CurveP384\n"
    assert mal(y, "dynamic/traefik.yml") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert mal(y.replace("CurveP256", "X25519MLKEM768"), "dynamic/traefik.yml") == [("PQC-MALLA-032", "verde")]
    t = '[tls.options.default]\n  curvePreferences = ["CurveP256", "CurveP384"]\n'
    assert mal(t, "dynamic/traefik.toml") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert mal(t.replace("CurveP256", "SecP256r1MLKEM768"), "dynamic/traefik.toml") == [("PQC-MALLA-032", "verde")]
    crd = "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nmetadata:\n  name: x\nspec:\n  curvePreferences:\n    - CurveP521\n"
    assert mal(crd, "tlsoption.yaml") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    st = "apiVersion: traefik.io/v1alpha1\nkind: ServersTransport\nmetadata:\n  name: x\nspec:\n  curvePreferences:\n    - X25519\n"
    assert mal(st, "st.yaml") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert mal(crd.replace("CurveP521", "MLKEM1024"), "tlsoption.yaml") == [("PQC-MALLA-032", "verde")]


def test_traefik_etiquetas():
    compose = ('services:\n  app:\n    labels:\n'
               '      - "traefik.http.serverstransports.back.curvepreferences=CurveP256,CurveP384"\n'
               '      - "traefik.http.routers.r.rule=Host(`a.mx`)"\n')
    assert mal(compose, "docker-compose.yml") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert mal(compose.replace("CurveP256,", "X25519MLKEM768,"), "docker-compose.yml") == [("PQC-MALLA-032", "verde")]
    mapa = "services:\n  app:\n    labels:\n      traefik.http.serversTransports.back.curvePreferences: \"CurveP256\"\n"
    assert mal(mapa, "compose.yaml") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    df = 'FROM x\nLABEL traefik.http.serverstransports.b.curvepreferences="CurveP256"\n'
    assert mal(df, "Dockerfile") == [("PQC-MALLA-031", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    otra = 'labels:\n  - "traefik.http.routers.r.tls.options=foobar@file"\n'
    assert mal(otra, "docker-compose.yml") == []


def test_la_ficha_dice_las_versiones_confirmadas():
    for archivo, texto, v in (("Caddyfile", "e.mx {\n tls {\n  curves x25519\n }\n}\n", "2.10.0"),
                              ("t.yml", "tls:\n  options:\n    default:\n      curvePreferences:\n        - CurveP256\n", "v3.8.1")):
        h = [x for x in escanear_texto(texto, archivo) if x.regla.startswith("PQC-MALLA-04") or x.regla.startswith("PQC-MALLA-031")][0]
        assert v in h.arreglo_es and v in h.arreglo_en or v in h.explicacion_es


# ---------------------------------------------------------------- arreglar tls (Envoy y Traefik)
def test_arreglar_envoy_y_traefik():
    from tepantli.migracion.tls import adivinar_tipo, proponer
    e = proponer("envoy", ENVOY.format(c="    - X25519\n    - P-256"))
    assert e.nuevo == ENVOY.format(c="    - X25519MLKEM768\n    - X25519\n    - P-256")
    assert proponer("envoy", e.nuevo).hay_cambios is False
    assert proponer("envoy", "ecdh_curves: [X25519]\n").nuevo == "ecdh_curves: [X25519MLKEM768, X25519]\n"
    y = "      curvePreferences:\n        - CurveP256\n        - CurveP384\n      minVersion: VersionTLS12\n"
    assert proponer("traefik", y).nuevo == y.replace("        - CurveP384\n", "        - CurveP384\n        - X25519MLKEM768\n")
    t = proponer("traefik", '  curvePreferences = ["CurveP256"]\n')
    assert t.nuevo == '  curvePreferences = ["CurveP256", "X25519MLKEM768"]\n'
    lab = '      - "traefik.http.serverstransports.b.curvepreferences=CurveP256"\n'
    assert proponer("traefik", lab).nuevo == lab.replace("CurveP256", "CurveP256,X25519MLKEM768")
    assert "v3.8.1" in proponer("traefik", y).avisos[0] and "por confirmar" in e.avisos[0]
    assert adivinar_tipo("envoy.yaml", ENVOY.format(c="    - X25519")) == "envoy"
    assert adivinar_tipo("traefik.yml", y) == "traefik"


def test_arreglar_sin_lista_es_guia():
    from tepantli.migracion.tls import proponer
    assert not proponer("traefik", "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n").hay_cambios
    assert proponer("envoy", "ecdh_curves: algo-raro\n").a_mano
