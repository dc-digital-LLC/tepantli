"""JWT y llaves en configuración (PQC-JWTC-*): YAML/TOML/properties/.env/JSON, JWKS, Keycloak y Auth0."""
from __future__ import annotations

import base64
import json

from tepantli.codigo.escaner import escanear_archivo, escanear_ruta, escanear_texto

SECRETO = "hunter2-ultra-secreto"


def hs(texto, archivo):
    return [h for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-JWT")]


def tiene(texto, archivo, regla, nivel=None):
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in hs(texto, archivo))


def sin(texto, archivo):
    return not hs(texto, archivo)


def b64(n):
    return base64.urlsafe_b64encode(b"\x80" + b"\x01" * (n - 1)).decode().rstrip("=")


def archivo_json(tmp_path, nombre, datos):
    r = tmp_path / nombre
    r.write_text(json.dumps(datos, indent=2) if not isinstance(datos, str) else datos)
    return r


# ---------------------------------------------------------------- algoritmos
def test_alg_rsa_amarillo_en_todos_los_formatos():
    assert tiene("jwt:\n  algorithm: RS256\n", "application.yml", "PQC-JWTC-001", "amarillo")
    assert tiene("jwt.algorithm=PS384\n", "application.properties", "PQC-JWTC-001", "amarillo")
    assert tiene("JWT_ALGORITHM=RS512\n", ".env", "PQC-JWTC-001")
    assert tiene('[auth]\nalg = "RS256"\n', "config.toml", "PQC-JWTC-001")


def test_alg_ec_amarillo():
    assert tiene("jwt:\n  algorithm: ES256\n", "a.yaml", "PQC-JWTC-002", "amarillo")
    assert tiene("signing.algorithm=ES384\n", "a.properties", "PQC-JWTC-002")
    assert tiene("alg: EdDSA\n", "a.yml", "PQC-JWTC-002")


def test_alg_lista_en_varias_lineas():
    h = hs("jwt:\n  algorithms:\n    - RS256\n    - ES256\n", "a.yml")
    assert {x.regla for x in h} == {"PQC-JWTC-001", "PQC-JWTC-002"}  # sin el JWT-001/002 genérico repetido


def test_alg_none_rojo():
    assert tiene('[jwt]\nalg = "none"\n', "a.toml", "PQC-JWTC-004", "rojo")
    assert tiene("jwt.algorithm=none\n", "a.properties", "PQC-JWTC-004", "rojo")


def test_algoritmos_buenos_o_ajenos():
    assert sin("encryption:\n  algorithm: AES-256-GCM\n", "a.yml")
    assert sin("compression:\n  algorithm: none\n", "a.yml")
    assert sin("jwt:\n  algorithm: HS256\n  secret: ${JWT_SECRET}\n", "a.yml")


def test_comentarios_no_marcan():
    assert sin("# jwt.algorithm=RS256\n# alg: none\n", "a.properties")
    assert sin("# algorithm: RS256\n", "a.yml")


def test_ignorar_en_la_linea():
    assert sin("algorithm: RS256  # pqc-scan: ignorar\n", "a.yml")


# ---------------------------------------------------------------- secretos HMAC
def test_secreto_corto_rojo_y_no_se_muestra():
    for t, f in ((f"jwt:\n  algorithm: HS256\n  secret: {SECRETO[:10]}\n", "a.yml"),
                 (f"jwt.algorithm=HS256\njwt.secret={SECRETO[:10]}\n", "a.properties"),
                 (f"JWT_SECRET={SECRETO[:10]}\n", ".env"),
                 (f'[jwt]\nsecret = "{SECRETO[:10]}"\n', "a.toml")):
        h = [x for x in hs(t, f) if x.regla == "PQC-JWTC-003"]
        assert h and h[0].nivel == "rojo", (f, t)
        volcado = json.dumps(h[0].a_dict(), ensure_ascii=False)
        assert SECRETO[:10] not in volcado and "<oculto>" in h[0].fragmento
        assert h[0].evidencia["bytes"] == 10


def test_secreto_corto_no_sale_en_ninguna_otra_regla():
    todos = escanear_texto(f"jwt.algorithm=RS256\njwt.secret={SECRETO[:10]}\n", "a.properties")
    assert SECRETO[:10] not in json.dumps([h.a_dict() for h in todos])


def test_secreto_largo_o_externo_no_marca():
    assert sin(f"jwt.secret={'x' * 32}\n", "a.properties")
    assert sin(f"jwt.secret={'x' * 64}\n", "a.properties")
    assert sin("jwt:\n  secret: ${JWT_SECRET}\n", "a.yml")
    assert sin("JWT_SECRET=$SECRET\n", ".env")
    assert sin("jwt:\n  secret: '{{ vault_secret }}'\n", "a.yml")
    assert sin("jwt:\n  secret:\n", "a.yml")


def test_secreto_de_cliente_oauth_no_es_hmac():
    assert sin("oauth:\n  client:\n    secret: corto\n", "a.yml")
    assert sin("client_secret=abc\njwt.algorithm=HS256\n", "a.properties")
    assert sin('secret: "**********"\nalg: HS256\n', "a.yml")


def test_secret_generico_solo_con_pista_jwt():
    assert sin("app:\n  secret: corto\n", "a.yml")
    assert tiene("app:\n  secret: corto\n  alg: HS256\n", "a.yml", "PQC-JWTC-003")


# ---------------------------------------------------------------- JWKS
def test_jwks_rsa_y_ec(tmp_path):
    jwks = {"keys": [{"kty": "RSA", "kid": "a", "n": b64(256), "e": "AQAB"},
                     {"kty": "EC", "kid": "b", "crv": "P-256", "x": "xx", "y": "yy"}]}
    hh = escanear_archivo(archivo_json(tmp_path, "jwks.json", jwks), "jwks.json")
    por = {h.regla: h for h in hh}
    assert por["PQC-JWTC-010"].nivel == "amarillo" and por["PQC-JWTC-010"].evidencia["tamano"] == 2048
    assert por["PQC-JWTC-011"].evidencia["curva"] == "P-256"
    volcado = json.dumps([h.a_dict() for h in hh])
    assert b64(256)[:30] not in volcado and '"x": "xx"' not in volcado


def test_jwks_rsa_corta_es_roja(tmp_path):
    jwks = {"keys": [{"kty": "RSA", "n": b64(128), "e": "AQAB"}]}
    hh = escanear_archivo(archivo_json(tmp_path, "jwks.json", jwks), "jwks.json")
    assert hh[0].regla == "PQC-JWTC-010" and hh[0].nivel == "rojo" and hh[0].evidencia["tamano"] == 1024


def test_jwks_con_material_privado(tmp_path):
    jwks = {"keys": [{"kty": "EC", "crv": "P-256", "x": "xx", "y": "yy", "d": "PRIVADO-SECRETO"},
                     {"kty": "oct", "k": "OTRO-SECRETO"}]}
    hh = escanear_archivo(archivo_json(tmp_path, "jwks.json", jwks), "jwks.json")
    priv = [h for h in hh if h.regla == "PQC-JWTC-012"]
    assert len(priv) == 2 and all(h.nivel == "rojo" for h in priv)
    volcado = json.dumps([h.a_dict() for h in hh])
    assert "PRIVADO-SECRETO" not in volcado and "OTRO-SECRETO" not in volcado


def test_jwks_en_json_de_una_linea(tmp_path):
    t = json.dumps({"keys": [{"kty": "RSA", "n": b64(384), "e": "AQAB"}, {"kty": "EC", "crv": "P-384", "x": "a", "y": "b"}]})
    hh = escanear_archivo(archivo_json(tmp_path, "keys.json", t), "keys.json")
    assert {h.regla for h in hh} == {"PQC-JWTC-010", "PQC-JWTC-011"}
    assert all(len(h.fragmento) < 40 for h in hh)


def test_json_sin_llaves_o_roto(tmp_path):
    assert escanear_archivo(archivo_json(tmp_path, "otro.json", {"nombre": "x", "kty": 5}), "otro.json") == []
    assert escanear_archivo(archivo_json(tmp_path, "roto.json", '{"keys": [ {"kty": "RSA"'), "roto.json") == []
    assert escanear_archivo(archivo_json(tmp_path, "ok.json", {"keys": []}), "ok.json") == []


def test_json_de_configuracion_con_alg(tmp_path):
    cfg = {"Jwt": {"Algorithm": "RS256", "alg": "ES256"}}
    hh = escanear_archivo(archivo_json(tmp_path, "appsettings.json", cfg), "appsettings.json")
    assert {h.regla for h in hh} == {"PQC-JWTC-001", "PQC-JWTC-002"}


# ---------------------------------------------------------------- Keycloak y Auth0
def realm(componentes=None, extra=None):
    d = {"realm": "demo", "enabled": True, "clients": [{"clientId": "web", "secret": "**********", "attributes": extra or {}}],
         "components": {"org.keycloak.keys.KeyProvider": componentes or []}}
    return d


def test_keycloak_rsa_generated(tmp_path):
    d = realm([{"name": "rsa-generated", "providerId": "rsa-generated", "config": {"keySize": ["2048"], "priority": ["100"]}}])
    hh = escanear_archivo(archivo_json(tmp_path, "realm-export.json", d), "realm-export.json")
    h = [x for x in hh if x.regla == "PQC-JWTC-020"]
    assert h and h[0].nivel == "amarillo" and "2048" in h[0].explicacion_es
    assert not any(x.regla == "PQC-JWTC-022" for x in hh)


def test_keycloak_ecdsa_y_alg_de_clientes(tmp_path):
    d = realm([{"providerId": "ecdsa-generated", "config": {}}],
              {"access.token.signed.response.alg": "RS256", "id.token.signed.response.alg": "ES256"})
    hh = escanear_archivo(archivo_json(tmp_path, "demo-realm.json", d), "demo-realm.json")
    assert {"PQC-JWTC-021", "PQC-JWTC-001", "PQC-JWTC-002"} <= {h.regla for h in hh}
    assert "**********" not in json.dumps([h.a_dict() for h in hh])


def test_keycloak_sin_algoritmo_explicito(tmp_path):
    hh = escanear_archivo(archivo_json(tmp_path, "realm-export.json", realm()), "realm-export.json")
    assert [h.regla for h in hh] == ["PQC-JWTC-022"] and hh[0].nivel == "amarillo"


def test_auth0_jwt_configuration(tmp_path):
    t = "clients:\n  - name: app\n    jwt_configuration:\n      alg: RS256\n      lifetime_in_seconds: 36000\n"
    assert tiene(t, "tenant.yaml", "PQC-JWTC-001", "amarillo")
    assert tiene(t.replace("RS256", "HS256") + "    client_secret: abc\n", "tenant.yaml", "PQC-JWTC-003") is False
    assert sin(t.replace("RS256", "HS256"), "tenant.yaml")


def test_en_carpeta(tmp_path):
    (tmp_path / "application.yml").write_text("jwt:\n  algorithm: HS256\n  secret: zq9wvv\n")
    (tmp_path / "jwks.json").write_text(json.dumps({"keys": [{"kty": "RSA", "n": b64(256), "e": "AQAB"}]}))
    r = escanear_ruta(str(tmp_path))
    hh = r.hallazgos if hasattr(r, "hallazgos") else r
    assert {"PQC-JWTC-003", "PQC-JWTC-010"} <= {h.regla for h in hh}
    assert "zq9wvv" not in json.dumps([h.a_dict() for h in hh if h.regla == "PQC-JWTC-003"])
