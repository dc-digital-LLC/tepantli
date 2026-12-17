"""R19.10: herramientas MCP de solo lectura al día con las rondas 17-19: `escanear(familia)`, `plan_arreglo`
(java.security, strongSwan, OpenVPN), `plantilla_ci` y `sarif`. Ninguna escribe; ninguna usa la red; sin código en la salida.
"""
from __future__ import annotations

import hashlib
import inspect
import os
import json

import pytest

from tepantli import ci
from tepantli.mcp import herramientas
from tepantli.migracion import proponer
from test_mcp_cliente import ClienteMCP, _iniciar

JAVA = "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES\njdk.certpath.disabledAlgorithms=MD2, MD5\n"
SWAN = "connections {\n  c {\n    children {\n      n {\n        esp_proposals = aes256-sha256-modp2048\n      }\n    }\n    proposals = aes256-sha256-modp2048\n  }\n}\n"
OVPN = "client\ndev tun\ntls-version-min 1.0\ncipher BF-CBC\n"
SECRETO = "CLAVE_SECRETA_AL_DIA_777"
APP = f"import hashlib\nclave = '{SECRETO}'\nh = hashlib.md5(clave.encode())\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
ESPERADAS = {"plan_arreglo", "plantilla_ci", "sarif"}


@pytest.fixture
def raiz(tmp_path):
    r = tmp_path / "proy"
    r.mkdir()
    (r / "java.security").write_text(JAVA, encoding="utf-8")
    (r / "swanctl.conf").write_text(SWAN, encoding="utf-8")
    (r / "cliente.ovpn").write_text(OVPN, encoding="utf-8")
    (r / "app.py").write_text(APP, encoding="utf-8")
    (r / "nginx.conf").write_text("server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n", encoding="utf-8")
    return r


def _huellas(raiz):
    return {p.relative_to(raiz).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(raiz.rglob("*")) if p.is_file()}


@pytest.mark.parametrize("extra", [(), ("--solo-lectura",)])
def test_se_listan_con_esquema_cerrado_y_sin_aplicar(raiz, extra):
    c = ClienteMCP(raiz, extra)
    try:
        _iniciar(c)
        tools = {t["name"]: t for t in c.pedir("tools/list")["result"]["tools"]}
    finally:
        c.cerrar()
    assert ESPERADAS <= set(tools)
    for n in ESPERADAS:
        e = tools[n]["inputSchema"]
        assert e["additionalProperties"] is False and "aplicar" not in e["properties"], n
        assert "SOLO LECTURA" in tools[n]["description"].upper() or n == "sarif" or "no escribe" in tools[n]["description"].lower()
    assert set(tools["plan_arreglo"]["inputSchema"]["properties"]["tipo"]["enum"]) == {"java", "strongswan", "openvpn"}
    assert set(tools["plantilla_ci"]["inputSchema"]["properties"]["plantilla"]["enum"]) == set(ci.PLANTILLAS)
    assert tools["plan_arreglo"]["inputSchema"]["required"] == ["archivo"]
    assert "familia" in tools["escanear"]["inputSchema"]["properties"] and "familia" in tools["sarif"]["inputSchema"]["properties"]


@pytest.mark.parametrize("archivo,tipo", [("java.security", "java"), ("swanctl.conf", "strongswan"), ("cliente.ovpn", "openvpn")])
def test_plan_arreglo_da_el_mismo_diff_que_arreglar_y_no_escribe(raiz, archivo, tipo):
    antes = _huellas(raiz)
    texto = (raiz / archivo).read_text(encoding="utf-8")
    p = proponer(tipo, texto)
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        sin = c.llamar("plan_arreglo", archivo=archivo)
        con = c.llamar("plan_arreglo", archivo=archivo, tipo=tipo)
        ajeno = c.llamar("plan_arreglo", archivo=archivo, aplicar=True)  # argumento ajeno: no escribe
    finally:
        c.cerrar()
    for r in (sin, con, ajeno):
        assert r["isError"] is False and r["datos"]["aplicado"] is False
    d = sin["datos"]
    assert d["tipo"] == tipo and d["hay_cambios"] is p.hay_cambios and d["cambios"] == p.cambios
    assert "(propuesta)" in d["diff"] and d["diff"] == con["datos"]["diff"]
    assert _huellas(raiz) == antes and not (raiz / ".pqc").exists()


def test_plan_arreglo_rechaza_lo_que_no_es_suyo(raiz, tmp_path):
    (tmp_path / "afuera.conf").write_text(JAVA)
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        malos = [c.llamar("plan_arreglo", archivo="nginx.conf"), c.llamar("plan_arreglo", archivo="nginx.conf", tipo="nginx"),
                 c.llamar("plan_arreglo", archivo="../afuera.conf"), c.llamar("plan_arreglo", archivo="nada.conf"),
                 c.llamar("plan_arreglo", archivo=str(tmp_path / "afuera.conf")), c.llamar("plan_arreglo")]
    finally:
        c.cerrar()
    assert all(m["isError"] is True for m in malos)


@pytest.mark.parametrize("clave", ci.PLANTILLAS)
@pytest.mark.parametrize("idioma", ["es", "en"])
def test_plantilla_ci_igual_que_el_comando_y_no_escribe(raiz, clave, idioma):
    antes = _huellas(raiz)
    c = ClienteMCP(raiz, ("--solo-lectura",))
    try:
        _iniciar(c)
        r = c.llamar("plantilla_ci", plantilla=clave, idioma=idioma)
        malo = c.llamar("plantilla_ci", plantilla="travis")
    finally:
        c.cerrar()
    assert r["isError"] is False and r["datos"]["texto"] == ci.plantilla(clave, idioma) and r["datos"]["escribio_archivos"] is False
    assert malo["isError"] is True
    assert _huellas(raiz) == antes


def test_escanear_con_familia_filtra_y_no_pisa_el_ultimo_escaneo(raiz):
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        todo = c.llamar("escanear")["datos"]
        guardado = (raiz / ".pqc").exists()
        filtrado = c.llamar("escanear", familia="rsa")["datos"]
        malo = c.llamar("escanear", familia="no válida!")
    finally:
        c.cerrar()
    assert guardado and malo["isError"] is True
    assert filtrado["familia"] == "RSA" and filtrado["hallazgos"] and all(h["regla"].split("-")[1] == "RSA" for h in filtrado["hallazgos"])
    assert len(filtrado["hallazgos"]) < len(todo["hallazgos"])
    assert filtrado["por_familia"] == todo["por_familia"] and "RSA" in todo["por_familia"]
    assert "nota_familia" in filtrado and "familia" not in todo


def test_escanear_con_familia_no_cambia_lo_que_reverifica(raiz):
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        c.llamar("escanear")
        ultimo = {p.name: p.read_bytes() for p in (raiz / ".pqc" / "mcp").glob("ultimo-*.json")}
        c.llamar("escanear", familia="MD5")
        despues = {p.name: p.read_bytes() for p in (raiz / ".pqc" / "mcp").glob("ultimo-*.json")}
    finally:
        c.cerrar()
    assert ultimo and ultimo == despues


def test_sarif_sin_codigo_con_tope_y_sin_escribir(raiz):
    antes = _huellas(raiz)
    c = ClienteMCP(raiz, ("--solo-lectura",))
    try:
        _iniciar(c)
        r = c.llamar("sarif")
        uno = c.llamar("sarif", max_resultados=1)
        fam = c.llamar("sarif", familia="MD5")
        malo = c.pedir("tools/call", {"name": "sarif", "arguments": {"max_resultados": 0}})  # fuera del esquema
    finally:
        c.cerrar()
    d = r["datos"]
    assert r["isError"] is False and d["sarif"]["version"] == "2.1.0" and d["escribio_archivos"] is False and d["incluye_codigo"] is False
    assert SECRETO not in json.dumps(r) and "hashlib.md5(clave" not in json.dumps(r)
    niveles = [x["level"] for x in d["sarif"]["runs"][0]["results"]]
    assert niveles == sorted(niveles, key=lambda n: {"error": 0, "warning": 1, "note": 2}[n])
    u = uno["datos"]
    assert len(u["sarif"]["runs"][0]["results"]) == 1 and u["omitidos"] == len(niveles) - 1 and u["sarif"]["runs"][0]["results"][0]["level"] == "error"
    assert all(x["ruleId"].split("-")[1] == "MD5" for x in fam["datos"]["sarif"]["runs"][0]["results"])
    assert "error" in malo or malo["result"]["isError"] is True
    assert _huellas(raiz) == antes or {k: v for k, v in _huellas(raiz).items() if not k.startswith(".pqc/")} == antes


def test_sin_red_ni_escritura_en_el_codigo():
    for nombre in ("plan_arreglo", "plantilla_ci", "sarif"):
        fuente = inspect.getsource(getattr(herramientas.Conector, nombre))
        for prohibido in ("socket", "urllib", "http", "write_", "open(", ".aplicar(", "_ap.", "mkdir", "unlink", "escribir_sarif"):
            assert prohibido not in fuente, (nombre, prohibido)


def test_la_guia_y_las_instrucciones_las_mencionan():
    assert all(n in herramientas.INSTRUCCIONES for n in ESPERADAS)
    leeme = os.path.join(os.path.dirname(herramientas.__file__), "LEEME.md")   # sin "/": en Windows la ruta lleva "\\"
    texto = open(leeme, encoding="utf-8").read()
    assert all(f"`{n}" in texto for n in ESPERADAS)
