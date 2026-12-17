"""O-076 (ronda 40): grupos sin ML-KEM = rojo; dos clases de rojo («crítico» y «alto»); KMS sin uso = cifrado.

(a) Las reglas de configuración «grupos sin ML-KEM» (IaC, VPN, malla, grupos TLS) salen ROJO, como TLS sin ML-KEM.
(b) Solo un rojo «crítico» (roto hoy) topa la letra A–E en C; un rojo «alto» (riesgo cuántico) suma puntos, no topa.
    Campo nuevo `gravedad` en el JSON y `pqcGravedad` en SARIF. El reporte del dueño dice «hoy casi todos los sitios
    están así; se arregla activando X25519MLKEM768» y separa «lo arreglas tú» de «lo arregla tu proveedor».
(c) AWS KMS: sin `KeyUsage`, AWS usa ENCRYPT_DECRYPT -> cifrado ROJO con motivo; SYMMETRIC_DEFAULT/HMAC_* no marcan
    (verde); ML_DSA_* y ML_KEM_* verde.
Código inventado; sin red.
"""
from __future__ import annotations

import json
import re

import pytest

from tepantli import semaforo_uso as S
from tepantli.codigo import kms
from tepantli.codigo.escaner import escanear_texto
from tepantli.codigo.salidas import sarif as a_sarif
from tepantli.modelo import Hallazgo, Resultado
from tepantli.reportes import letra
from tepantli.reportes.pagina import a_html, a_markdown
from tepantli.reportes.reglas import catalogo
from tepantli.reportes.resumen import resumen_dueno

PROMESA = re.compile(r"certificad|cumple|garantiz|certified|guarantee|compliant", re.I)

# (texto, archivo, regla) de cada regla «grupos sin ML-KEM»
GRUPOS = [
    ("ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n", "nginx.conf", "PQC-IAC-002"),
    ("ssl_protocols TLSv1.2 TLSv1.3;\n", "nginx.conf", "PQC-IAC-003"),
    ("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n", "sshd_config", "PQC-IAC-006"),
    ('resource "google_compute_ssl_policy" "p" {\n  post_quantum_key_exchange = "DEFERRED"\n}\n', "g.tf", "PQC-IAC-016"),
    ("tls_eecdh_auto_curves = prime256v1 secp384r1\n", "main.cf", "PQC-SVC-005"),
    ("ssl_groups = 'X25519:prime256v1'\n", "postgresql.conf", "PQC-SVC-022"),
    ("tls-groups prime256v1\n", "redis.conf", "PQC-SVC-042"),
    ('ENV JAVA_OPTS="-Djdk.tls.namedGroups=secp256r1,x25519"\n', "Dockerfile", "PQC-SVC-060"),
    ("connections {\n  c {\n    proposals = aes256-sha256-modp2048\n  }\n}\n", "swanctl.conf", "PQC-VPN-002"),
    ("connections {\n  c {\n    proposals = aes256-sha256-ecp256\n  }\n}\n", "swanctl.conf", "PQC-VPN-003"),
    ("client\ntls-groups secp256r1:X25519\n", "client.ovpn", "PQC-VPN-012"),
    ("static_resources:\n  ecdh_curves:\n  - X25519\n  - P-256\n", "envoy.yaml", "PQC-MALLA-012"),
    ("tls:\n  options:\n    d:\n      curvePreferences:\n        - CurveP521\n", "dynamic.yml", "PQC-MALLA-031"),
    ("example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n}\n", "Caddyfile", "PQC-MALLA-041"),
    ("c := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}\n", "a.go", "PQC-TLS-GRP-001"),
]


def _hs(texto, archivo):
    return escanear_texto(texto, archivo)


# ----------------------------------------------------------------------------- (a) grupos sin ML-KEM = rojo
@pytest.mark.parametrize("texto,archivo,regla", GRUPOS, ids=[g[2] for g in GRUPOS])
def test_grupos_sin_mlkem_son_rojo_alto(texto, archivo, regla):
    hs = [h for h in _hs(texto, archivo) if h.regla == regla]
    assert hs, regla
    for h in hs:
        assert h.nivel == "rojo" == S.nivel(S.SECRETO)
        assert S.gravedad(h) == S.ALTO
        assert h.a_dict()["gravedad"] == "alto"


def test_lista_de_grupos_coincide_con_el_catalogo_y_el_semaforo():
    cat = {r["id"]: r["nivel"] for r in catalogo()}
    for regla in S.REGLAS_GRUPOS_SIN_PQ:
        assert cat.get(regla) == "rojo", regla
    probadas = {g[2] for g in GRUPOS}
    assert probadas <= S.REGLAS_GRUPOS_SIN_PQ


def test_grupo_con_mlkem_sigue_verde():
    hs = _hs("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n", "nginx.conf")
    assert not [h for h in hs if h.nivel == "rojo"]


# ----------------------------------------------------------------------------- (b) crítico y alto
@pytest.mark.parametrize("h", [
    {"regla": "PQC-TLS-VER-001", "nivel": "rojo", "algoritmo": "TLSv1"},
    {"regla": "PQC-TLS-VER-001", "nivel": "rojo", "algoritmo": "TLSv1.1"},
    {"regla": "PQC-IAC-001", "nivel": "rojo", "algoritmo": "TLS 1.0"},
    {"regla": "PQC-RSA-002", "nivel": "rojo", "algoritmo": "RSA-1024"},
    {"regla": "PQC-KMS-001", "nivel": "rojo", "algoritmo": "RSA-1024", "evidencia": {"familia": "RSA", "tamano": 1024}},
    {"regla": "PQC-CERT-HASH-001", "nivel": "rojo", "algoritmo": "SHA-1 en firma"},
    {"regla": "PQC-MD5-001", "nivel": "rojo", "algoritmo": "MD5"},
    {"regla": "PQC-SIM-001", "nivel": "rojo", "algoritmo": "DES"},
    {"regla": "PQC-SIM-003", "nivel": "rojo", "algoritmo": "RC4"},
    {"regla": "PQC-IAC-005", "nivel": "rojo", "algoritmo": "Cifrados débiles", "evidencia": {"cifrados": ["RC4-SHA"]}},
    {"regla": "PQC-IAC-009", "nivel": "rojo", "algoritmo": "x", "evidencia": {"algoritmos": ["ssh-dss"]}},
    {"regla": "PQC-DSA-001", "nivel": "rojo", "algoritmo": "DSA"},
    {"regla": "PQC-VPN-001", "nivel": "rojo", "algoritmo": "modp1024"},
    {"regla": "PQC-MALUSO-001", "nivel": "rojo", "algoritmo": "AES-GCM"},   # decisión O-076: roto hoy
    {"regla": "PQC-TLS-PLANO-001", "nivel": "rojo", "algoritmo": "texto plano"},   # no es riesgo cuántico
    {"regla": "PQC-ALM-KEY-001", "nivel": "rojo", "algoritmo": "llave privada"},
])
def test_critico(h):
    assert S.gravedad(h) == S.CRITICO


@pytest.mark.parametrize("h", [
    {"regla": "PQC-TLS-KEX-002", "nivel": "rojo", "algoritmo": "TLS 1.3 sin ML-KEM"},
    {"regla": "PQC-TLS-VER-002", "nivel": "rojo", "algoritmo": "TLS 1.2"},
    {"regla": "PQC-SSH-KEX-002", "nivel": "rojo", "algoritmo": "curve25519-sha256"},
    {"regla": "PQC-RSA-001", "nivel": "rojo", "algoritmo": "RSA"},          # uso desconocido
    {"regla": "PQC-DH-001", "nivel": "rojo", "algoritmo": "DH"},
    {"regla": "PQC-ECC-001", "nivel": "rojo", "algoritmo": "ECDH"},
    {"regla": "PQC-KMS-001", "nivel": "rojo", "algoritmo": "RSA-2048", "evidencia": {"familia": "RSA", "tamano": 2048}},
    {"regla": "PQC-VPN-002", "nivel": "rojo", "algoritmo": "modp2048"},
])
def test_alto(h):
    assert S.gravedad(h) == S.ALTO


def test_sin_gravedad_si_no_es_rojo():
    assert S.gravedad({"regla": "PQC-TLS-VER-001", "nivel": "amarillo", "algoritmo": "TLSv1"}) is None
    h = Hallazgo(regla="PQC-ECC-002", nivel="amarillo", categoria="codigo", algoritmo="Ed25519",
                 explicacion_es="x", arreglo_es="y")
    assert "gravedad" not in h.a_dict()
    # el contexto de pruebas baja el nivel, no la clase: se mira el nivel de la regla
    assert S.gravedad({"regla": "PQC-MD5-001", "nivel": "amarillo", "nivel_original": "rojo", "algoritmo": "MD5"}) == S.CRITICO


def test_json_y_sarif_llevan_campo_nuevo_sin_renombrar():
    hs = _hs("ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve X25519;\n", "nginx.conf")
    res = Resultado(tipo="codigo", objetivo=".", hallazgos=hs)
    d = json.loads(res.a_json())
    rojos = [x for x in d["hallazgos"] if x["nivel"] == "rojo"]
    grav = {x["regla"]: x["gravedad"] for x in rojos}
    assert grav["PQC-IAC-001"] == "critico" and grav["PQC-IAC-002"] == "alto"
    assert all("gravedad" not in x for x in d["hallazgos"] if x["nivel"] != "rojo")
    assert all(k in rojos[0] for k in ("regla", "nivel", "categoria", "algoritmo"))   # nada renombrado
    sarif = a_sarif(res)
    props = {r["ruleId"]: (r.get("properties") or {}).get("pqcGravedad") for r in sarif["runs"][0]["results"]}
    assert props["PQC-IAC-001"] == "critico" and props["PQC-IAC-002"] == "alto"


# --- letra: solo los críticos topan ------------------------------------------------------------------
def test_letra_calcular_solo_criticos_topan():
    # 1 rojo, todo arreglable, ambas áreas: 12 puntos = B; antes topaba en C
    assert letra.calcular(1, 0, 1, 1, 0, ["codigo", "red"], criticos=0)["letra"] == "B"
    d = letra.calcular(1, 0, 1, 1, 0, ["codigo", "red"], criticos=1)
    assert d["letra"] == "C" and "rojo" in d["topes"]
    # sin el dato se comporta como antes (todo rojo es crítico)
    assert letra.calcular(1, 0, 1, 1, 0, ["codigo", "red"])["letra"] == "C"


def _res(hs, tipo="codigo"):
    return [{"tipo": tipo, "objetivo": ".", "fecha": "2026-12-01T00:00:00+00:00", "hallazgos": hs}]


def _red(regla, alg, nivel="rojo"):
    return {"regla": regla, "nivel": nivel, "categoria": "tls", "algoritmo": alg, "objetivo": "127.0.0.1:443",
            "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x", "arreglo_en": "y"}


def test_letra_con_rojo_alto_no_topa_y_con_critico_si():
    alto = resumen_dueno(_res([_red("PQC-TLS-KEX-002", "TLS 1.3 sin ML-KEM")], "red") + _res([]))["letra"]
    assert "rojo" not in alto["topes"] and alto["rojos_altos"] == 1 and alto["rojos_criticos"] == 0
    crit = resumen_dueno(_res([_red("PQC-TLS-VER-001", "TLSv1")], "red") + _res([]))["letra"]
    assert crit["rojos_criticos"] == 1 and letra.LETRAS.index(crit["letra"]) >= letra.LETRAS.index("C")


# --- reporte del dueño --------------------------------------------------------------------------------
@pytest.mark.parametrize("idioma", ("es", "en"))
def test_dueno_dice_casi_todos_y_quien_lo_arregla(idioma):
    tls_red = _red("PQC-TLS-KEX-002", "TLS 1.3 sin ML-KEM")
    conf = {"regla": "PQC-IAC-002", "nivel": "rojo", "categoria": "codigo", "algoritmo": "Grupos TLS sin híbrido",
            "archivo": "nginx.conf", "linea": 2, "explicacion_es": "x", "arreglo_es": "y", "explicacion_en": "x",
            "arreglo_en": "y", "evidencia": {"familia": "TLS", "primitiva": "protocol"}}
    r = resumen_dueno(_res([tls_red], "red") + _res([conf]), idioma=idioma)
    todos = r["problemas"] + r["otros"]
    nota = S.NOTA_TLS_ALTO[idioma]
    con_nota = [p for p in todos if p.get("nota_alto")]
    assert len(con_nota) == 2
    for p in con_nota:
        assert nota in p["por_que_importa"] and p["gravedad"] == "alto"
        for campo in ("titulo", "que_pasa", "por_que_importa", "que_hacer"):
            assert not PROMESA.search(p[campo])
    assert {p["arregla"] for p in con_nota} == {"tu", "proveedor"}
    q = r["quien_arregla"]
    assert q["tu"] and q["proveedor"]
    md, html = a_markdown(r), a_html(r)
    assert "X25519MLKEM768" in md and "X25519MLKEM768" in html
    if idioma == "es":
        assert "Lo arreglas tú" in md and "Lo arregla tu proveedor" in md and "hoy casi todos los sitios" in md.lower()
    else:
        assert "You fix it" in md and "Your vendor fixes it" in md and "almost every site" in md.lower()


def test_dueno_rojo_critico_no_lleva_nota():
    r = resumen_dueno(_res([_red("PQC-TLS-VER-001", "TLSv1")], "red") + _res([]))
    p = r["problemas"][0]
    assert p["gravedad"] == "critico" and "nota_alto" not in p and "quien_arregla" not in r


def test_textos_es_en_en_pareja():
    assert set(S.NOTA_TLS_ALTO) == {"es", "en"}
    assert len(S.CRITERIO_ES) == len(S.CRITERIO_EN)
    from tepantli.reportes.resumen import ARREGLA
    assert set(ARREGLA["es"]) == set(ARREGLA["en"])
    textos = list(S.NOTA_TLS_ALTO.values()) + [letra.TEXTOS[i]["techo_rojo"] for i in ("es", "en")]
    for i in ("es", "en"):
        textos += [ARREGLA[i][k] for k in ("titulo", "intro", "tu", "proveedor")] + list(ARREGLA[i]["gravedad"].values())
    for x in textos:
        assert not PROMESA.search(x), x


# ----------------------------------------------------------------------------- (c) KMS
def _aws(spec, uso=None):
    linea = f'  key_usage = "{uso}"\n' if uso else ""
    return f'resource "aws_kms_key" "k" {{\n  customer_master_key_spec = "{spec}"\n{linea}}}\n'


def _kms(texto, rel="main.tf"):
    return [h for h in kms.revisar(texto, rel)[0] if h.regla.startswith("PQC-KMS-0")]


@pytest.mark.parametrize("spec,regla", [("RSA_2048", "PQC-KMS-001"), ("RSA_4096", "PQC-KMS-001"),
                                        ("ECC_NIST_P256", "PQC-KMS-002")])
def test_kms_sin_uso_es_cifrado_rojo_con_motivo(spec, regla):
    [h] = _kms(_aws(spec))
    assert (h.regla, h.nivel) == (regla, "rojo")
    assert h.evidencia["uso"] == S.SECRETO != S.DESCONOCIDO
    assert h.evidencia["key_usage"] == "ENCRYPT_DECRYPT" and h.evidencia["key_usage_por_defecto"] is True
    assert "AWS usa ENCRYPT_DECRYPT si no se dice" in h.explicacion_es
    assert "AWS uses ENCRYPT_DECRYPT when it is not given" in h.explicacion_en
    assert S.gravedad(h) == S.ALTO


def test_kms_con_uso_escrito_no_lleva_motivo_de_defecto():
    [h] = _kms(_aws("RSA_2048", "SIGN_VERIFY"))
    assert h.nivel == "amarillo" and "key_usage_por_defecto" not in h.evidencia
    assert "si no se dice" not in h.explicacion_es
    [h] = _kms(_aws("RSA_3072", "ENCRYPT_DECRYPT"))
    assert h.nivel == "rojo" and "si no se dice" not in h.explicacion_es
    [h] = _kms(_aws("ECC_NIST_P384", "KEY_AGREEMENT"))
    assert h.nivel == "rojo"


def test_kms_valores_de_key_usage_confirmados():
    assert S.AWS_KEY_USAGE == ("SIGN_VERIFY", "ENCRYPT_DECRYPT", "GENERATE_VERIFY_MAC", "KEY_AGREEMENT",
                               "ENCAPSULATE_DECAPSULATE")
    assert S.uso_aws(None) == S.uso_aws("") == S.uso_aws("ENCRYPT_DECRYPT") == S.SECRETO
    assert S.uso_aws("ENCAPSULATE_DECAPSULATE") == S.SECRETO
    assert S.uso_aws("SIGN_VERIFY") == S.FIRMA
    assert S.uso_aws("ENCRYPT_DECRIPT") == S.DESCONOCIDO      # mal escrito: no se sabe (rojo igual)
    assert S.nivel(S.uso_aws("ENCRYPT_DECRIPT")) == "rojo"


@pytest.mark.parametrize("spec", ["SYMMETRIC_DEFAULT", "HMAC_224", "HMAC_256", "HMAC_384", "HMAC_512"])
def test_kms_simetrica_y_hmac_verde_sin_hallazgo(spec):
    for uso in (None, "ENCRYPT_DECRYPT", "GENERATE_VERIFY_MAC"):
        assert not [h for h in kms.revisar(_aws(spec, uso), "k.tf")[0] if h.nivel != "verde"], (spec, uso)


@pytest.mark.parametrize("spec", ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87", "ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"])
def test_kms_postcuanticas_verde(spec):
    assert [(h.regla, h.nivel) for h in _kms(_aws(spec))] == [("PQC-KMS-003", "verde")]


def test_kms_sin_por_confirmar_en_los_nombres():
    import inspect
    fuente = inspect.getsource(kms) + inspect.getsource(S)
    for nombre in ("ENCRYPT_DECRYPT", "SIGN_VERIFY", "KEY_AGREEMENT", "ML_DSA", "ML_KEM"):
        for linea in fuente.splitlines():
            if nombre in linea:
                assert "por confirmar" not in linea.lower(), linea
    assert "ca0ccb11ae8b" in inspect.getsource(S)   # fuente anotada


# ----------------------------------------------------------------------------- O-077 (respuesta del DIRECTOR)
O077 = [
    ("client\ndev tun\ntls-version-max 1.2\n", "client.ovpn", "PQC-VPN-011"),
    ("tls_params:\n  tls_maximum_protocol_version: TLSv1_2\n", "envoy.yaml", "PQC-MALLA-011"),
    ("kind: TLSOption\nspec:\n  maxVersion: VersionTLS12\n", "opt.yaml", "PQC-MALLA-033"),
    ("example.com {\n  tls {\n    protocols tls1.2 tls1.2\n  }\n}\n", "Caddyfile", "PQC-MALLA-043"),
    ('min_tls_version = "1.2"\n', "a.tf", "PQC-IAC-014"),
    ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n", "a.py", "PQC-TLS-002"),
    ("[Interface]\nPrivateKey = {k}\nAddress = 10.0.0.1/24\n\n[Peer]\nPublicKey = AAAA\nAllowedIPs = 10.0.0.2/32\n",
     "wg0.conf", "PQC-VPN-020"),
    ("go 1.24\ngodebug tlsmlkem=0\n", "go.mod", "PQC-DEP-031"),
]


def _o077_texto(texto):
    return texto.replace("{k}", "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")


@pytest.mark.parametrize("texto,archivo,regla", O077, ids=[g[2] for g in O077])
def test_o077_rojo_alto_con_arreglo_propio(texto, archivo, regla, tmp_path):
    hs = [h for h in _hs(_o077_texto(texto), archivo) if h.regla == regla]
    if not hs:   # go.mod lo revisa el escáner de dependencias
        from tepantli.codigo.dependencias import escanear_manifiesto
        hs = [h for h in escanear_manifiesto(archivo, _o077_texto(texto), archivo) if h.regla == regla]
    assert hs, regla
    for h in hs:
        assert h.nivel == "rojo" and S.gravedad(h) == S.ALTO, (regla, h.algoritmo)
    assert regla in S.REGLAS_O077 and regla in S.REGLAS_TLS_SIN_PQ
    assert {r["id"]: r["nivel"] for r in catalogo()}[regla].startswith("rojo")
    # arreglo claro en el reporte del dueño, ES y EN
    d = hs[0].a_dict()
    for idioma in ("es", "en"):
        r = resumen_dueno(_res([d]) + _res([], "red"), idioma=idioma)
        [p] = [p for p in r["problemas"] + r["otros"] if p.get("nota_alto")]
        assert S.nota_alto(regla, idioma) in p["por_que_importa"]
        assert p["gravedad"] == "alto" and p["arregla"] == "tu"
        assert not PROMESA.search(p["por_que_importa"])


def test_o077_notas_es_en_y_arreglo_concreto():
    assert "TLS 1.3" in S.nota_alto("PQC-VPN-011") and "TLS 1.3" in S.nota_alto("PQC-VPN-011", "en")
    assert "PresharedKey" in S.nota_alto("PQC-VPN-020") and "PresharedKey" in S.nota_alto("PQC-VPN-020", "en")
    assert "tlsmlkem=0" in S.nota_alto("PQC-DEP-031") and "tlsmlkem=0" in S.nota_alto("PQC-DEP-031", "en")
    assert S.nota_alto("PQC-IAC-002") == S.NOTA_TLS_ALTO["es"]


def test_o077_maximo_tls_11_sigue_critico():
    assert S.gravedad({"regla": "PQC-VPN-011", "nivel": "rojo", "algoritmo": "Máximo TLS 1.1"}) == S.CRITICO


def test_o077_wireguard_con_psk_sigue_amarillo():
    t = ("[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.1/24\n\n[Peer]\n"
         "PublicKey = AAAA\nAllowedIPs = 10.0.0.2/32\nPresharedKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n")
    assert [(h.regla, h.nivel) for h in _hs(t, "wg0.conf") if h.regla.startswith("PQC-VPN")] == [("PQC-VPN-021", "amarillo")]


def test_o077_kms_ml_kem_en_cloudformation_verde_con_aviso_informativo():
    cfn = "Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: %s\n"
    for v in ("ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"):
        [h] = _kms(cfn % v, "t.yaml")
        assert (h.regla, h.nivel) == ("PQC-KMS-003", "verde") and h.evidencia["aviso"] == "esquema_cfn"
        assert "el esquema AWS::KMS::Key todavía no acepta este valor; revisa que el despliegue funcione" in h.explicacion_es
        assert "the AWS::KMS::Key schema does not accept this value yet; check that the deployment works" in h.explicacion_en
    # no cuenta en el semáforo ni en la letra
    res = Resultado(tipo="codigo", objetivo=".", hallazgos=_kms(cfn % "ML_KEM_768", "t.yaml"))
    assert res.resumen()["semaforo"] == "verde"
    d = resumen_dueno([json.loads(res.a_json())] + _res([], "red"))
    assert d["semaforo"] == "verde" and d["letra"]["letra"] == "A" and d["letra"]["puntos"] == 0
    # ML_DSA en CloudFormation: verde sin aviso
    [h] = _kms(cfn % "ML_DSA_65", "t.yaml")
    assert h.nivel == "verde" and "aviso" not in h.evidencia


@pytest.mark.parametrize("texto,archivo", [
    ("ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n", "a.py"),
    ("smtpd_tls_mandatory_protocols = >=TLSv1.2\n", "main.cf"),
    ("[mysqld]\ntls_version = TLSv1.2,TLSv1.3\n", "my.cnf"),
])
def test_o077_tls12_como_minimo_o_con_13_queda_amarillo(texto, archivo):
    hs = [h for h in _hs(texto, archivo) if h.regla == "PQC-TLS-002"]
    assert hs and all(h.nivel == "amarillo" and h.evidencia.get("tls12_minimo") for h in hs)


def test_o077_tls12_fijo_o_maximo_es_rojo():
    for t in ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n", "ctx.maximum_version = ssl.TLSVersion.TLSv1_2\n"):
        assert [(h.regla, h.nivel) for h in _hs(t, "a.py")] == [("PQC-TLS-002", "rojo")], t
