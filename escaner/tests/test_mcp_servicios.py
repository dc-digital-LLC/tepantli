"""R16.5: herramienta MCP `arreglos_servicios` (PostgreSQL, Redis, Postfix, Dovecot): solo propone, nunca escribe.

Usa el cliente MCP de prueba de `test_mcp_cliente.py` (servidor real por stdio). Archivos inventados.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from tepantli.mcp import herramientas
from tepantli.migracion import proponer
from test_mcp_cliente import ClienteMCP, _iniciar

PG = "ssl = on\nssl_min_protocol_version = 'TLSv1.1'\nport = 5432\n"
REDIS = 'tls-port 6379\ntls-protocols "TLSv1 TLSv1.1 TLSv1.2"\n'
POSTFIX = ("smtpd_tls_security_level = may\nsmtpd_tls_protocols = SSLv3, TLSv1\n"
           "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3\n")
DOVECOT = "ssl = required\nssl_min_protocol = TLSv1\n"
SECRETO = "CLAVE_SECRETA_DEL_CLIENTE_555"
ARCHIVOS = {"postgresql": ("postgresql.conf", PG), "redis": ("redis.conf", REDIS),
            "postfix": ("main.cf", POSTFIX), "dovecot": ("conf.d/10-ssl.conf", DOVECOT)}


@pytest.fixture
def raiz(tmp_path):
    r = tmp_path / "proy"
    r.mkdir()
    for nombre, texto in ARCHIVOS.values():
        (r / nombre).parent.mkdir(exist_ok=True)
        (r / nombre).write_text(texto, encoding="utf-8", newline="\n")   # newline: en Windows, sin CRLF (eso sale en `diff_con_escapes`)
    (r / "nginx.conf").write_text("server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n", encoding="utf-8", newline="\n")
    (r / "postgresql-secreto.conf").write_text(f"ssl = on\nssl_min_protocol_version = 'TLSv1'\n# {SECRETO}\n",
                                               encoding="utf-8", newline="\n")
    return r


def _huellas(raiz):
    return {p.relative_to(raiz).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(raiz.rglob("*")) if p.is_file()}


@pytest.mark.parametrize("extra", [(), ("--solo-lectura",)])
@pytest.mark.parametrize("tipo", list(ARCHIVOS))
def test_diff_igual_que_arreglar_servicios_y_no_escribe(raiz, tipo, extra):
    nombre, texto = ARCHIVOS[tipo]
    antes = _huellas(raiz)
    c = ClienteMCP(raiz, extra)
    try:
        _iniciar(c)
        r = c.llamar("arreglos_servicios", archivo=nombre)
        con_tipo = c.llamar("arreglos_servicios", archivo=nombre, tipo=tipo)
    finally:
        c.cerrar()
    d = r["datos"]
    esperado = proponer(tipo, texto)  # la misma función que usa `arreglar servicios`: nada duplicado
    assert r["isError"] is False and d["tipo"] == tipo and d["hay_cambios"] is True
    assert d["cambios"] == esperado.cambios and d["avisos"] == esperado.avisos and d["a_mano"] == esperado.a_mano
    assert d["aplicado"] is False and d["incluye_codigo"] is False
    assert f"--- {nombre} (actual)" in d["diff"] and f"+++ {nombre} (propuesta)" in d["diff"]
    assert con_tipo["datos"] == d
    assert _huellas(raiz) == antes                       # ningún archivo cambió
    assert not (raiz / ".pqc" / "arreglos.json").exists()  # ni registro ni respaldo


def test_avisos_a_mano_y_sin_cambios(raiz):
    (raiz / "redis.conf").write_text("tls-port 6379\n", encoding="utf-8")   # el defecto ya es seguro
    (raiz / "dovecot-raro.conf").write_text("ssl = required\nssl_min_protocol = TLSv9\n", encoding="utf-8")
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        sin = c.llamar("arreglos_servicios", archivo="redis.conf")["datos"]
        raro = c.llamar("arreglos_servicios", archivo="dovecot-raro.conf", tipo="dovecot")["datos"]
    finally:
        c.cerrar()
    assert sin["hay_cambios"] is False and sin["diff"] == "" and "Nada que cambiar" in sin["mensaje"]
    assert sin["avisos"] == proponer("redis", "tls-port 6379\n").avisos
    assert raro["hay_cambios"] is False and raro["a_mano"] is True
    assert any("no reconozco" in a for a in raro["avisos"])


def test_minimo_tls_solo_postgresql(raiz):
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        d = c.llamar("arreglos_servicios", archivo="postgresql.conf", minimo_tls="1.3")
        r = c.llamar("arreglos_servicios", archivo="redis.conf", minimo_tls="1.3")
        m = c.llamar("arreglos_servicios", archivo="postgresql.conf", minimo_tls="1.0")
    finally:
        c.cerrar()
    assert "'TLSv1.3'" in d["datos"]["diff"]
    assert r["isError"] is True and "PostgreSQL" in r["datos"]["mensaje"]
    assert m["isError"] is True


def test_rechazos(raiz, tmp_path):
    (tmp_path / "afuera.conf").write_text(PG, encoding="utf-8")
    (raiz / "enlace.conf").symlink_to(tmp_path / "afuera.conf")
    (raiz / "master.cf").write_text("smtp inet n - y - - smtpd\n", encoding="utf-8")
    carpeta = raiz / "carpeta"
    carpeta.mkdir()
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        casos = {
            "fuera": c.llamar("arreglos_servicios", archivo=str(tmp_path / "afuera.conf")),
            "punto-punto": c.llamar("arreglos_servicios", archivo="../afuera.conf"),
            "enlace": c.llamar("arreglos_servicios", archivo="enlace.conf"),
            "no-existe": c.llamar("arreglos_servicios", archivo="nada.conf"),
            "carpeta": c.llamar("arreglos_servicios", archivo="carpeta"),
            "no-servicio": c.llamar("arreglos_servicios", archivo="nginx.conf"),
            "tipo-nginx": c.llamar("arreglos_servicios", archivo="nginx.conf", tipo="nginx"),
            "master": c.llamar("arreglos_servicios", archivo="master.cf"),
            "sin-archivo": c.llamar("arreglos_servicios"),
        }
    finally:
        c.cerrar()
    for nombre, r in casos.items():
        assert r["isError"] is True, nombre
    for nombre in ("fuera", "punto-punto", "enlace"):
        assert casos[nombre]["datos"]["error"] == "ruta_no_permitida", nombre
    assert PG not in json.dumps(casos)
    assert "arreglar_tls" in casos["tipo-nginx"]["datos"]["mensaje"]


def test_tope_de_tamano(raiz, monkeypatch):
    monkeypatch.setattr(herramientas, "MAX_BYTES_CONFIG", 100)
    (raiz / "postgresql-grande.conf").write_text(PG + "# " + "x" * 500 + "\n", encoding="utf-8")
    con = herramientas.Conector(raiz)
    datos, error = con.llamar("arreglos_servicios", {"archivo": "postgresql-grande.conf", "tipo": "postgresql"})
    assert error is True and "demasiado grande" in datos["mensaje"]
    datos, error = con.llamar("arreglos_servicios", {"archivo": "postgresql.conf"})
    assert error is False and datos["hay_cambios"]


def test_solo_lectura_sin_aplicar_y_disponible(raiz):
    antes = _huellas(raiz)
    c = ClienteMCP(raiz, ("--solo-lectura",))
    try:
        _iniciar(c)
        tools = {t["name"]: t for t in c.pedir("tools/list")["result"]["tools"]}
        esquema = tools["arreglos_servicios"]["inputSchema"]
        assert "aplicar" not in esquema["properties"] and esquema["additionalProperties"] is False
        assert set(esquema["properties"]) == {"archivo", "tipo", "minimo_tls"}
        r = c.llamar("arreglos_servicios", archivo="postgresql.conf", aplicar=True)  # argumento ajeno: no escribe
        ok = c.llamar("arreglos_servicios", archivo="postgresql.conf")
    finally:
        c.cerrar()
    assert ok["isError"] is False and ok["datos"]["diff"]
    assert r["datos"].get("aplicado", False) is False
    assert _huellas(raiz) == antes


def test_sin_red_ni_escritura_en_el_codigo():
    import inspect
    fuente = inspect.getsource(herramientas.Conector.arreglos_servicios)
    for prohibido in ("socket", "urllib", "http", "write_", "open(", ".aplicar(", "_ap.", "mkdir", "unlink"):
        assert prohibido not in fuente, prohibido


def test_no_mezcla_otro_contenido_ni_codigo(raiz):
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        r = c.llamar("arreglos_servicios", archivo="postgresql-secreto.conf", tipo="postgresql")
    finally:
        c.cerrar()
    # La salida solo trae estos campos: el diff (cambios y su contexto), sin el archivo completo ni fragmentos aparte.
    assert set(r["datos"]) == {"archivo", "tipo", "hay_cambios", "cambios", "avisos", "a_mano", "diff", "aplicado",
                               "incluye_codigo", "mensaje", "aviso_datos"}
