"""R19.30: el servidor MCP habla las dos épocas del protocolo.

- Legacy (`initialize`, 2025-11-25 y anteriores): igual que siempre; no se agregó ningún campo nuevo a sus respuestas.
- Moderna (2026-07-28): sin `initialize`; `server/discover` y `_meta` por petición (versión y capacidades obligatorias),
  `resultType`, `ttlMs`/`cacheScope`, `serverInfo` en `_meta`, UnsupportedProtocolVersionError (-32022), `ping` ya no existe y
  recurso inexistente = -32602.
Fuente: modelcontextprotocol/modelcontextprotocol commit f440e1e, docs/specification/2026-07-28 y schema/2026-07-28/schema.json.
"""
from __future__ import annotations

import json
import pathlib
import re
import time

import pytest

from tepantli.mcp.protocolo import VERSIONES, VERSIONES_MODERNAS
from test_mcp_cliente import APP, HERRAMIENTAS, NGINX, ClienteMCP, _iniciar

V = "2026-07-28"
KV, KC, KS = ("io.modelcontextprotocol/protocolVersion", "io.modelcontextprotocol/clientCapabilities",
              "io.modelcontextprotocol/serverInfo")


def _meta(**extra):
    return {KV: V, KC: {}, "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"}, **extra}


def pedir_mod(c: ClienteMCP, metodo: str, params: dict | None = None, meta: dict | None = None) -> dict:
    p = dict(params or {})
    p["_meta"] = {**_meta(), **(p.get("_meta") or {})} if meta is None else meta
    return c.pedir(metodo, p)


def llamar_mod(c: ClienteMCP, nombre: str, **args) -> dict:
    r = pedir_mod(c, "tools/call", {"name": nombre, "arguments": args})["result"]
    assert r["resultType"] == "complete" and isinstance(r["isError"], bool)
    r["datos"] = json.loads(r["content"][0]["text"])
    return r


def _proyecto(base: pathlib.Path, nombre: str) -> pathlib.Path:
    r = base / nombre
    r.mkdir()
    (r / "app.py").write_text(APP, encoding="utf-8")
    (r / "nginx.conf").write_text(NGINX, encoding="utf-8")
    return r


@pytest.fixture
def raiz(tmp_path):
    return _proyecto(tmp_path, "proy")


# ------------------------------------------------------------------ cliente nuevo: solo server/discover
def test_cliente_nuevo_sin_initialize_discover_y_lista(raiz):
    c = ClienteMCP(raiz)
    try:
        d = pedir_mod(c, "server/discover")["result"]
        assert d["resultType"] == "complete" and V in d["supportedVersions"]
        assert set(VERSIONES) <= set(d["supportedVersions"])
        assert {"tools", "prompts", "resources"} <= set(d["capabilities"])
        assert isinstance(d["ttlMs"], int) and d["ttlMs"] >= 0 and d["cacheScope"] in ("public", "private")
        info = d["_meta"][KS]
        assert info["name"] == "pqc-scan" and isinstance(info["version"], str)
        assert "reverificar" in d["instructions"]
        t = pedir_mod(c, "tools/list")["result"]
        assert t["resultType"] == "complete" and {x["name"] for x in t["tools"]} == HERRAMIENTAS
        assert t["ttlMs"] >= 0 and t["cacheScope"] in ("public", "private") and KS in t["_meta"]
        for m, clave in (("prompts/list", "prompts"), ("resources/list", "resources")):
            r = pedir_mod(c, m)["result"]
            assert r["resultType"] == "complete" and r[clave] and r["ttlMs"] >= 0 and r["cacheScope"] in ("public", "private")
        uri = pedir_mod(c, "resources/list")["result"]["resources"][0]["uri"]
        leido = pedir_mod(c, "resources/read", {"uri": uri})["result"]
        assert leido["resultType"] == "complete" and leido["contents"] and leido["ttlMs"] == 0
        p = pedir_mod(c, "prompts/get", {"name": pedir_mod(c, "prompts/list")["result"]["prompts"][0]["name"]})["result"]
        assert p["resultType"] == "complete" and p["messages"]
    finally:
        c.cerrar()


def test_cliente_nuevo_errores_de_la_especificacion(raiz):
    c = ClienteMCP(raiz)
    try:
        # falta la versión o las capacidades: -32602 (basic/index.mdx, "A request missing any required field is malformed")
        assert c.pedir("server/discover", {})["error"]["code"] == -32602
        assert pedir_mod(c, "tools/list", meta={KV: V})["error"]["code"] == -32602
        assert pedir_mod(c, "tools/list", meta={KV: V, KC: "no"})["error"]["code"] == -32602
        assert pedir_mod(c, "tools/list", meta={KV: 5, KC: {}})["error"]["code"] == -32602
        # versión desconocida: UnsupportedProtocolVersionError con supported y requested
        e = pedir_mod(c, "tools/list", meta={KV: "1900-01-01", KC: {}})["error"]
        assert e["code"] == -32022 and e["data"]["requested"] == "1900-01-01"
        assert V in e["data"]["supported"] and e["data"]["supported"][0] == V
        # la versión llega antes que los demás campos: el cliente puede reintentar
        e2 = pedir_mod(c, "server/discover", meta={KV: "2099-01-01"})["error"]
        assert e2["code"] == -32022
        # una versión legacy dentro de `_meta` no es modo moderno: se rechaza con la lista (por confirmar en la especificación)
        assert pedir_mod(c, "tools/list", meta={KV: "2025-11-25", KC: {}})["error"]["code"] == -32022
        # métodos que ya no existen en la revisión nueva
        for m in ("ping", "logging/setLevel", "resources/subscribe", "subscriptions/listen", "tasks/list"):
            assert pedir_mod(c, m)["error"]["code"] == -32601, m
        # recurso inexistente: -32602, nunca -32002 (prohibido en esta revisión)
        assert pedir_mod(c, "resources/read", {"uri": "pqc://no-existe"})["error"]["code"] == -32602
        assert pedir_mod(c, "tools/call", {"name": "borrar_todo", "arguments": {}})["error"]["code"] == -32602
        assert pedir_mod(c, "tools/call", {"name": "escanear", "arguments": 3})["error"]["code"] == -32602
        assert pedir_mod(c, "prompts/get", {"name": "no-existe"})["error"]["code"] == -32602
    finally:
        c.cerrar()


# ------------------------------------------------------------------ cliente viejo: initialize, sin campos nuevos
def test_cliente_viejo_igual_que_siempre(raiz):
    c = ClienteMCP(raiz)
    try:
        for version in VERSIONES:
            r = c.pedir("initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
            assert r["protocolVersion"] == version and "resultType" not in r and "ttlMs" not in r
            assert r["capabilities"]["tools"] == {"listChanged": False}
        c.notificar("notifications/initialized")
        t = c.pedir("tools/list")["result"]
        assert set(t) == {"tools"}  # sin resultType, ttlMs, cacheScope ni _meta
        assert c.pedir("ping")["result"] == {}
        assert c.pedir("resources/read", {"uri": "pqc://no-existe"})["error"]["code"] == -32002
        assert c.pedir("server/discover")["error"]["code"] == -32602  # sin `_meta` es una petición mal formada (la sonda real sí lo lleva)
        assert c.pedir("server/otra-cosa")["error"]["code"] == -32601
        r = c.pedir("tools/call", {"name": "doctor", "arguments": {}})["result"]
        assert set(r) == {"content", "isError", "structuredContent"}
    finally:
        c.cerrar()


def test_version_desconocida_en_initialize_responde_la_mas_nueva_legacy(raiz):
    c = ClienteMCP(raiz)
    try:
        r = c.pedir("initialize", {"protocolVersion": "2099-01-01", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
        assert r["protocolVersion"] == VERSIONES[0] and VERSIONES[0] not in VERSIONES_MODERNAS
        # incluso pidiendo la moderna por `initialize`: se contesta con una legacy (la moderna no usa saludo)
        r = c.pedir("initialize", {"protocolVersion": V, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
        assert r["protocolVersion"] == VERSIONES[0]
    finally:
        c.cerrar()


# ------------------------------------------------------------------ cliente de las dos épocas
def test_cliente_de_las_dos_epocas_sonda_y_cae_a_initialize_o_se_queda(raiz):
    # (a) la sonda de la especificación (stdio) funciona contra nosotros: DiscoverResult -> se queda moderno
    c = ClienteMCP(raiz)
    try:
        d = pedir_mod(c, "server/discover")["result"]
        assert V in d["supportedVersions"]
        assert llamar_mod(c, "doctor")["isError"] is False
        # (b) en el mismo proceso, un cliente viejo puede abrir con initialize y seguir (el servidor sirve las dos épocas)
        _iniciar(c)
        assert {x["name"] for x in c.pedir("tools/list")["result"]["tools"]} == HERRAMIENTAS
        assert c.llamar("doctor")["isError"] is False
        assert "resultType" not in c.pedir("tools/list")["result"]
    finally:
        c.cerrar()
    # (c) sonda con versión que no hablamos: error moderno con lista; el cliente reintenta con una de `supported`
    c = ClienteMCP(raiz)
    try:
        e = pedir_mod(c, "server/discover", meta={KV: "2027-01-01", KC: {}})["error"]
        assert e["code"] == -32022
        elegida = next(v for v in e["data"]["supported"] if v == V)
        assert pedir_mod(c, "server/discover", meta={KV: elegida, KC: {}})["result"]["resultType"] == "complete"
    finally:
        c.cerrar()


# ------------------------------------------------------------------ ninguna herramienta cambia entre versiones
LLAMADAS = [("doctor", {}), ("escanear", {}), ("escanear", {"limite": 1}), ("escanear", {"familia": "rsa"}),
            ("explicar_hallazgo", {"regla": "PQC-RSA-001"}), ("explicar_hallazgo", {"regla": "NO-EXISTE"}),
            ("sugerir_cambio", {"archivo": "app.py", "linea": 1}), ("arreglar_tls", {"archivo": "nginx.conf"}),
            ("arreglos_servicios", {}), ("arreglos_pendientes", {}), ("proveedores", {}), ("resumen_dueno", {}),
            ("plantilla_ci", {"plantilla": "github"}), ("sarif", {}), ("gancho_probar", {}), ("escanear", {"ruta": "../"}),
            ("reverificar", {})]


def _normal(texto: str, raiz) -> str:
    # en Windows la ruta va en el JSON con las barras invertidas duplicadas o con `/` (doctor): se enmascara también así
    texto = re.sub(r"e\d+-\d+:", "e<N>:", texto.replace(json.dumps(str(raiz))[1:-1], "<R>").replace(str(raiz), "<R>")
                                                      .replace(pathlib.Path(raiz).as_posix(), "<R>"))
    # `reverificar` mete la hora UTC (a segundos) en la huella de la prueba, en el nombre del archivo y en `fecha_anterior`; los dos servidores
    # corren en segundos distintos, así que esos dos valores (y solo esos) se enmascaran. Se exige que tengan la forma
    # correcta: 64 hex la huella y `prueba-<hora>-<8 hex>.json` el nombre.
    # (`fecha_anterior` es la hora del escaneo anterior guardado: también a segundos y distinta en cada servidor.)
    texto = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", "<FECHA>", texto)
    texto = re.sub(r'("huella_sha256": ")[0-9a-f]{64}"', r'\1<HUELLA>"', texto)
    texto = re.sub(r"prueba-\d{4}-\d{2}-\d{2}T\d{6}Z\d{4}-[0-9a-f]{8}\.json", "prueba-<HORA>-<HUELLA8>.json", texto)
    d = json.loads(texto)

    def limpiar(x):
        if isinstance(x, dict):
            return {k: limpiar(v) for k, v in x.items() if k not in ("fecha", "id_escaneo", "siguiente_cursor", "cursor")}
        if isinstance(x, list):
            return [limpiar(v) for v in x]
        return x
    return json.dumps(limpiar(d), sort_keys=True, ensure_ascii=False)


@pytest.mark.parametrize("extra", [(), ("--solo-lectura",)])
def test_ninguna_herramienta_cambia_entre_epocas(tmp_path, extra):
    vieja, nueva = _proyecto(tmp_path, "vieja"), _proyecto(tmp_path, "nueva")
    a, b = ClienteMCP(vieja, extra), ClienteMCP(nueva, extra)
    try:
        _iniciar(a)
        lv = a.pedir("tools/list")["result"]["tools"]
        ln = pedir_mod(b, "tools/list")["result"]["tools"]
        assert lv == ln  # mismas herramientas y mismos esquemas (cerrados)
        for t in ln:
            assert t["inputSchema"]["additionalProperties"] is False
        for nombre, args in LLAMADAS:
            rv = a.pedir("tools/call", {"name": nombre, "arguments": args})["result"]
            rn = pedir_mod(b, "tools/call", {"name": nombre, "arguments": args})["result"]
            assert rn.pop("resultType") == "complete"
            assert rn.pop("_meta")[KS]["name"] == "pqc-scan"
            assert rv["isError"] == rn["isError"], nombre
            assert _normal(rv["content"][0]["text"], vieja) == _normal(rn["content"][0]["text"], nueva), nombre
            if "structuredContent" in rv:
                assert _normal(json.dumps(rv["structuredContent"]), vieja) == _normal(json.dumps(rn["structuredContent"]), nueva), nombre
            assert set(rv) == set(rn)
        # solo lectura: la herramienta de aplicar sigue escondida en las dos épocas
        if extra:
            for cli, mod in ((a, False), (b, True)):
                r = (pedir_mod(cli, "tools/call", {"name": "arreglar_tls", "arguments": {"archivo": "nginx.conf", "aplicar": True}})
                     if mod else cli.pedir("tools/call", {"name": "arreglar_tls", "arguments": {"archivo": "nginx.conf", "aplicar": True}}))
                assert r["result"]["isError"] is True
        assert (vieja / "nginx.conf").read_text() == NGINX == (nueva / "nginx.conf").read_text()
        d = pedir_mod(b, "server/discover")["result"]
        assert (d["_meta"][KS].get("readOnly") is True) is bool(extra)
    finally:
        a.cerrar()
        b.cerrar()


def test_paginacion_y_cursor_iguales_en_la_epoca_moderna(tmp_path):
    r = tmp_path / "p"
    r.mkdir()
    for i in range(30):
        (r / f"m{i}.py").write_text("h = hashlib.md5(x)\n", encoding="utf-8")
    c = ClienteMCP(r)
    try:
        p1 = llamar_mod(c, "escanear", limite=10)["datos"]
        assert p1["pagina"]["devueltos"] == 10 and p1["pagina"]["total"] == 30 and p1["pagina"]["siguiente_cursor"]
        vistos = [(h["archivo"], h["linea"]) for h in p1["hallazgos"]]
        p = p1
        while p["pagina"]["restantes"]:
            p = llamar_mod(c, "escanear", cursor=p["pagina"]["siguiente_cursor"], limite=10)["datos"]
            vistos += [(h["archivo"], h["linea"]) for h in p["hallazgos"]]
        assert len(vistos) == 30 == len(set(vistos))
        assert llamar_mod(c, "escanear", cursor="e0-0:1")["isError"] is True
    finally:
        c.cerrar()


def test_cancelacion_en_la_epoca_moderna(tmp_path):
    r = _proyecto(tmp_path, "c")
    c = ClienteMCP(r)
    try:
        # cancelar antes de que empiece: la especificación pide no contestar esa petición (id 1), y la siguiente (id 2) sí se contesta
        c._enviar({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
        time.sleep(0.3)
        c._enviar({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "escanear", "arguments": {}, "_meta": _meta()}})
        c.n = 1
        resp = pedir_mod(c, "tools/list")
        assert resp["id"] == 2 and resp["result"]["resultType"] == "complete"
    finally:
        c.cerrar()


def test_sin_red_ni_escritura_en_el_servidor_moderno(raiz):
    import hashlib
    antes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in raiz.iterdir() if p.is_file()}
    c = ClienteMCP(raiz, ("--solo-lectura",))
    try:
        pedir_mod(c, "server/discover")
        llamar_mod(c, "escanear")
        llamar_mod(c, "arreglar_tls", archivo="nginx.conf")
    finally:
        c.cerrar()
    despues = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in raiz.iterdir() if p.is_file()}
    assert antes == despues and not (raiz / ".pqc" / "mcp" / "ultimo-nada").exists()
