"""Cliente MCP de prueba por stdio (R4.3), solo librería estándar.

Lanza `python -m tepantli mcp --raiz <tmp>` como subproceso y hace el saludo completo
(initialize -> notifications/initialized -> tools/list -> tools/call de las 8
herramientas), validando cada respuesta contra la especificación MCP 2025-06-18
(campos obligatorios: protocolVersion, capabilities, serverInfo.name/version;
Tool.name/inputSchema; CallToolResult.content[] con type="text"; isError booleano).
Campos confirmados el 2026-12-11 contra la especificación oficial (R5.3):
- Lifecycle: https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle
- Tools: https://modelcontextprotocol.io/specification/2025-06-18/server/tools
- Prompts: https://modelcontextprotocol.io/specification/2025-06-18/server/prompts
Revisión más nueva publicada: 2025-11-25 (changelog:
https://modelcontextprotocol.io/specification/2025-11-25/changelog); también la hablamos.
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]
VERSION_MCP = "2025-06-18"
HERRAMIENTAS = {"escanear", "explicar_hallazgo", "sugerir_cambio", "reverificar", "arreglar_tls", "arreglos_servicios", "plan_arreglo", "plantilla_ci", "sarif", "arreglos_pendientes",
               "doctor", "gancho_probar", "verificar", "proveedores", "resumen_dueno", "tareas_pendientes", "cuestionario", "inventario_sin_red", "comparar", "delta_puntaje", "certificados_por_vencer", "objetos_por_hallazgo", "ejemplos_arreglo", "paquete_triaje", "aplicar_triaje"}
SECRETO = "SECRETO_CLIENTE_XYZ_987"

NGINX = "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n"
APP = f"k = RSA.generate(2048)\nh = hashlib.md5(x)  # {SECRETO}\n"


class ClienteMCP:
    def __init__(self, raiz: pathlib.Path, extra: tuple = (), env_extra: dict | None = None):
        env = {**os.environ, "PYTHONPATH": str(ESCANER), **(env_extra or {})}
        self.p = subprocess.Popen(
            [sys.executable, "-m", "tepantli", "mcp", "--raiz", str(raiz), *extra],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=str(raiz))
        self.n = 0
        self.crudo: list[str] = []  # todo lo que salió por stdout

    def _enviar(self, msg: dict) -> None:
        linea = json.dumps(msg, ensure_ascii=False)
        assert "\n" not in linea
        self.p.stdin.write(linea.encode() + b"\n")
        self.p.stdin.flush()

    def notificar(self, metodo: str) -> None:
        self._enviar({"jsonrpc": "2.0", "method": metodo})

    def pedir(self, metodo: str, params: dict | None = None) -> dict:
        self.n += 1
        msg = {"jsonrpc": "2.0", "id": self.n, "method": metodo}
        if params is not None:
            msg["params"] = params
        self._enviar(msg)
        linea = self.p.stdout.readline()
        assert linea, "el servidor cerró stdout: " + self.p.stderr.read().decode("utf-8", "replace")
        self.crudo.append(linea.decode("utf-8"))
        r = json.loads(linea)
        # JSON-RPC 2.0: la respuesta repite el id y trae result XOR error.
        assert r["jsonrpc"] == "2.0" and r["id"] == self.n
        assert ("result" in r) != ("error" in r)
        return r

    def llamar(self, nombre: str, **args) -> dict:
        r = self.pedir("tools/call", {"name": nombre, "arguments": args})["result"]
        # CallToolResult: content[] obligatorio; isError booleano.
        assert isinstance(r["content"], list) and r["content"]
        for c in r["content"]:
            assert c["type"] == "text" and isinstance(c["text"], str)
        assert isinstance(r["isError"], bool)
        datos = json.loads(r["content"][0]["text"])
        if "structuredContent" in r:
            assert r["structuredContent"] == datos
        r["datos"] = datos
        return r

    def cerrar(self) -> int:
        self.p.stdin.close()
        codigo = self.p.wait(timeout=20)
        self.p.stdout.close()
        self.p.stderr.close()
        return codigo


@pytest.fixture
def raiz(tmp_path):
    r = tmp_path / "proy"
    r.mkdir()
    (r / "app.py").write_text(APP, encoding="utf-8")
    (r / "nginx.conf").write_text(NGINX, encoding="utf-8")
    return r


def test_ciclo_completo_stdio(raiz):
    c = ClienteMCP(raiz)
    try:
        # 1. initialize: InitializeResult exige protocolVersion, capabilities y serverInfo.
        ini = c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {},
                                     "clientInfo": {"name": "cliente-prueba", "version": "0"}})["result"]
        assert ini["protocolVersion"] == VERSION_MCP
        assert isinstance(ini["capabilities"], dict) and "tools" in ini["capabilities"]
        assert isinstance(ini["serverInfo"]["name"], str) and isinstance(ini["serverInfo"]["version"], str)
        # 2. notifications/initialized: notificación, sin id y sin respuesta.
        c.notificar("notifications/initialized")
        # 3. tools/list: cada Tool lleva name e inputSchema de tipo object.
        lista = c.pedir("tools/list")["result"]["tools"]
        assert {t["name"] for t in lista} == HERRAMIENTAS
        for t in lista:
            assert t["inputSchema"]["type"] == "object" and t["description"]
        # 4. tools/call de las 8 herramientas.
        e = c.llamar("escanear")
        assert not e["isError"] and e["datos"]["resumen"]["semaforo"] == "rojo"
        reglas = {h["regla"] for h in e["datos"]["hallazgos"]}
        assert {"PQC-RSA-001", "PQC-MD5-001"} <= reglas
        x = c.llamar("explicar_hallazgo", regla="PQC-RSA-001")
        assert not x["isError"]
        s = c.llamar("sugerir_cambio", archivo="app.py", linea=1)
        assert not s["isError"] and s["datos"]["hallazgos"]
        # Propuesta de TLS: no cambia nada.
        antes = (raiz / "nginx.conf").read_text(encoding="utf-8")
        t = c.llamar("arreglar_tls", archivo="nginx.conf")
        assert not t["isError"] and t["datos"]["aplicado"] is False and t["datos"]["diff"]
        assert (raiz / "nginx.conf").read_text(encoding="utf-8") == antes
        ap = c.llamar("arreglos_pendientes")
        assert not ap["isError"] and ap["datos"]["aplicado"] is False
        assert (raiz / "nginx.conf").read_text(encoding="utf-8") == antes
        pv = c.llamar("proveedores")
        assert not pv["isError"] and pv["datos"]["incluye_codigo"] is False
        assert pv["datos"]["total"] == 0  # el proyecto de prueba no usa proveedores de la base
        rs = c.llamar("resumen_dueno", idioma="en")
        assert not rs["isError"] and rs["datos"]["semaforo"] == "rojo" and rs["datos"]["resumen_markdown"]
        rs_es = c.llamar("resumen_dueno")
        assert not rs_es["isError"] and rs_es["datos"]["idioma"] == "es"
        assert c.llamar("resumen_dueno", idioma="fr")["isError"] is True
        assert c.llamar("proveedores", ruta="../")["isError"] is True
        # La "IA" aplica el cambio a mano en la copia y se reverifica.
        (raiz / "app.py").write_text(APP.replace("2048", "3072"), encoding="utf-8")
        v = c.llamar("reverificar")
        assert not v["isError"] and v["datos"]["prueba"]["huella_sha256"]
        assert len(v["datos"]["prueba"]["huella_sha256"]) == 64
        # Error de herramienta: isError=true dentro del resultado (no error JSON-RPC).
        malo = c.llamar("explicar_hallazgo", regla="NO-EXISTE")
        assert malo["isError"] is True
        fuera = c.llamar("escanear", ruta="../")
        assert fuera["isError"] is True
        # Herramienta inexistente: error de protocolo -32602.
        assert c.pedir("tools/call", {"name": "borrar_todo", "arguments": {}})["error"]["code"] == -32602
        # Privacidad: el texto de la línea nunca salió sin pedirlo.
        assert SECRETO not in "".join(c.crudo)
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


def test_prompts(raiz):
    c = ClienteMCP(raiz)
    try:
        ini = c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {},
                                     "clientInfo": {"name": "cliente-prueba", "version": "0"}})["result"]
        assert "prompts" in ini["capabilities"]
        c.notificar("notifications/initialized")
        lista = c.pedir("prompts/list")["result"]["prompts"]
        assert {p["name"] for p in lista} == {"migrar-proyecto", "explicar-al-dueno"}
        for p in lista:  # Prompt: name obligatorio; arguments con name
            assert p["description"] and all("name" in a for a in p["arguments"])
        r = c.pedir("prompts/get", {"name": "migrar-proyecto", "arguments": {"ruta": "src"}})["result"]
        m = r["messages"][0]  # PromptMessage: role y content con type="text"
        assert m["role"] == "user" and m["content"]["type"] == "text"
        t = m["content"]["text"]
        for h in ("escanear", "sugerir_cambio", "reverificar"):
            assert h in t
        assert "APROBACIÓN" in t and '"src"' in t
        en = c.pedir("prompts/get", {"name": "migrar-proyecto", "arguments": {"idioma": "en"}})["result"]
        assert "APPROVAL" in en["messages"][0]["content"]["text"]
        d = c.pedir("prompts/get", {"name": "explicar-al-dueno"})["result"]["messages"][0]["content"]["text"]
        assert "dueño" in d and "certificado" not in d.lower().replace("«certificado»", "")
        assert c.pedir("prompts/get", {"name": "no-existe"})["error"]["code"] == -32602
        assert c.pedir("prompts/get", {"name": "migrar-proyecto", "arguments": {"idioma": "fr"}})["error"]["code"] == -32602
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


@pytest.mark.parametrize("version", ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"])
def test_negociacion_de_version(raiz, version):
    """Lifecycle: si el servidor soporta la versión pedida, DEBE responder la misma."""
    c = ClienteMCP(raiz)
    try:
        r = c.pedir("initialize", {"protocolVersion": version, "capabilities": {},
                                   "clientInfo": {"name": "cliente-prueba", "version": "0"}})["result"]
        assert r["protocolVersion"] == version
        c.notificar("notifications/initialized")
        assert {t["name"] for t in c.pedir("tools/list")["result"]["tools"]} == HERRAMIENTAS
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


def test_version_futura_responde_la_mas_nueva_nuestra(raiz):
    """La 2026-07-28 quita initialize (modo sin estado): no la anunciamos; se responde 2025-11-25."""
    c = ClienteMCP(raiz)
    try:
        r = c.pedir("initialize", {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}})
        assert r["result"]["protocolVersion"] == "2025-11-25"
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


def test_campos_obligatorios_segun_la_especificacion(raiz):
    """Tool: name e inputSchema obligatorios; Prompt: name; PromptMessage: role user|assistant y content con type;
    errores de protocolo -32602; errores de herramienta con isError (tools) en el resultado."""
    c = ClienteMCP(raiz)
    try:
        c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}})
        c.notificar("notifications/initialized")
        for t in c.pedir("tools/list")["result"]["tools"]:
            assert isinstance(t["name"], str) and 1 <= len(t["name"]) <= 128
            assert re.fullmatch(r"[A-Za-z0-9_.\-]+", t["name"])  # guía de nombres (2025-11-25)
            assert t["inputSchema"]["type"] == "object"
        for p in c.pedir("prompts/list")["result"]["prompts"]:
            assert isinstance(p["name"], str)
            for a in p.get("arguments", []):
                assert isinstance(a["name"], str)
        msgs = c.pedir("prompts/get", {"name": "migrar-proyecto"})["result"]["messages"]
        assert all(m["role"] in ("user", "assistant") and m["content"]["type"] == "text" for m in msgs)
        assert c.pedir("tools/call", {"name": "no_existe"})["error"]["code"] == -32602
        assert c.pedir("prompts/get", {"name": "no_existe"})["error"]["code"] == -32602
        # 2025-11-25: los errores de validación de entrada son errores de herramienta (isError), no de protocolo.
        assert c.llamar("escanear", max_hallazgos="abc")["isError"] is True
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


def test_proveedores_detectados_sin_codigo(tmp_path):
    r = tmp_path / "proy"
    r.mkdir()
    (r / "pago.py").write_text(f"import requests\nU = 'https://api.stripe.com/v1'  # {SECRETO}\nk = RSA.generate(2048)\n",
                               encoding="utf-8")
    c = ClienteMCP(r)
    try:
        c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {},
                               "clientInfo": {"name": "cliente-prueba", "version": "0"}})
        c.notificar("notifications/initialized")
        pv = c.llamar("proveedores")
        assert not pv["isError"] and pv["datos"]["total"] >= 1
        assert "stripe" in {p["id"] for p in pv["datos"]["proveedores"]}
        for p in pv["datos"]["proveedores"]:
            assert p["semaforo"] in ("rojo", "amarillo", "verde") and "fuentes" in p
        rs = c.llamar("resumen_dueno")
        assert not rs["isError"] and rs["datos"]["resumen_markdown"]
        assert SECRETO not in "".join(c.crudo)
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


# ---------------------------------------------------------------- resources y progreso (R8.3)
def _iniciar(c: ClienteMCP) -> dict:
    r = c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {},
                               "clientInfo": {"name": "cliente-prueba", "version": "0"}})["result"]
    c.notificar("notifications/initialized")
    return r


def _pedir_con_avisos(c: ClienteMCP, metodo: str, params: dict) -> tuple[dict, list[dict]]:
    """Como `pedir`, pero junta las notificaciones que llegan antes de la respuesta."""
    c.n += 1
    c._enviar({"jsonrpc": "2.0", "id": c.n, "method": metodo, "params": params})
    avisos = []
    while True:
        linea = c.p.stdout.readline()
        assert linea
        m = json.loads(linea)
        if "id" not in m:
            avisos.append(m)
            continue
        assert m["id"] == c.n
        return m, avisos


def test_resources_capacidad_lista_y_lectura(raiz):
    c = ClienteMCP(raiz)
    try:
        assert "resources" in _iniciar(c)["capabilities"]
        lista = c.pedir("resources/list")["result"]["resources"]
        assert {r["uri"] for r in lista} == {"pqc://reglas", "pqc://ultimo-resumen", "pqc://hoja-de-ruta"}
        for r in lista:  # Resource: uri y name obligatorios
            assert isinstance(r["uri"], str) and isinstance(r["name"], str) and r["mimeType"]
        reglas = c.pedir("resources/read", {"uri": "pqc://reglas"})["result"]["contents"][0]
        assert reglas["uri"] == "pqc://reglas" and reglas["mimeType"] == "text/markdown"
        assert "PQC-RSA-001" in reglas["text"]
        # Sin escaneo todavía.
        vacio = json.loads(c.pedir("resources/read", {"uri": "pqc://ultimo-resumen"})["result"]["contents"][0]["text"])
        assert vacio["hay_escaneo"] is False
        c.llamar("escanear")
        res = c.pedir("resources/read", {"uri": "pqc://ultimo-resumen"})["result"]["contents"][0]
        assert res["mimeType"] == "application/json"
        datos = json.loads(res["text"])
        assert datos["hay_escaneo"] and {"PQC-RSA-001", "PQC-MD5-001"} <= {h["regla"] for h in datos["hallazgos"]}
        assert SECRETO not in res["text"] and "generate" not in res["text"]
        hoja = json.loads(c.pedir("resources/read", {"uri": "pqc://hoja-de-ruta"})["result"]["contents"][0]["text"])
        assert hoja["hay_escaneo"] and hoja["etapas"] and hoja["siguiente_etapa"]
        assert all({"id", "nombre", "responsable", "fecha_objetivo"} <= set(e) for e in hoja["etapas"])
        assert SECRETO not in json.dumps(hoja)
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


def test_resources_solo_las_tres_uri_y_sin_codigo(raiz, tmp_path):
    (tmp_path / "afuera.txt").write_text(SECRETO, encoding="utf-8")
    # Un archivo de estado con un campo de más: la lectura usa lista blanca y no lo deja pasar.
    estado = raiz / ".pqc" / "mcp"
    estado.mkdir(parents=True)
    (estado / "ultimo-x.json").write_text(json.dumps({
        "fecha": "2026-12-11T00:00:00+00:00", "ruta": ".", "resumen": {"rojo": 1},
        "hallazgos": [{"regla": "PQC-RSA-001", "nivel": "rojo", "algoritmo": "RSA", "archivo": "app.py",
                       "linea": 1, "fragmento": SECRETO}]}), encoding="utf-8")
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        t = c.pedir("resources/read", {"uri": "pqc://ultimo-resumen"})["result"]["contents"][0]["text"]
        assert SECRETO not in t and "PQC-RSA-001" in t
        for uri in ("file:///etc/passwd", f"file://{tmp_path}/afuera.txt", "pqc://../afuera", "pqc://reglas/../x",
                    "app.py", "pqc://otra"):
            r = c.pedir("resources/read", {"uri": uri})
            assert r["error"]["code"] == -32002, uri  # "recurso no encontrado" (por confirmar en la especificación)
        assert c.pedir("resources/read", {})["error"]["code"] == -32602
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


def test_progreso_solo_si_el_cliente_manda_token(tmp_path):
    raiz = tmp_path / "grande"
    raiz.mkdir()
    for i in range(60):
        (raiz / f"m{i}.py").write_text(f"h = hashlib.md5(x{i})\n", encoding="utf-8")
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        r, avisos = _pedir_con_avisos(c, "tools/call", {"name": "escanear", "arguments": {},
                                                          "_meta": {"progressToken": "tok-1"}})
        assert r["result"]["isError"] is False and len(avisos) >= 2
        valores = []
        for a in avisos:
            assert a["method"] == "notifications/progress" and a["params"]["progressToken"] == "tok-1"
            valores.append(a["params"]["progress"])
            assert a["params"]["total"] == 60 and "m1" not in json.dumps(a)  # sin nombres de archivo
        assert valores == sorted(set(valores)) and valores[-1] == 60  # estrictamente creciente, termina en el total
        assert len(avisos) <= 25
        # Sin token: ningún aviso.
        r, avisos = _pedir_con_avisos(c, "tools/call", {"name": "escanear", "arguments": {}})
        assert avisos == [] and r["result"]["isError"] is False
        # Otras herramientas con token: tampoco avisan.
        r, avisos = _pedir_con_avisos(c, "tools/call", {"name": "explicar_hallazgo", "arguments": {"regla": "PQC-RSA-001"},
                                                          "_meta": {"progressToken": 7}})
        assert avisos == []
    finally:
        if c.p.poll() is None:
            assert c.cerrar() == 0


# ---------------------------------------------------------------- R10.3: solo lectura, doctor, gancho_probar
def _texto_res(r: dict) -> str:
    return json.dumps(r, ensure_ascii=False)


def test_doctor_y_gancho_probar_sin_codigo_ni_escribir(raiz):
    subprocess.run(["git", "init", "-q", str(raiz)], check=True)
    subprocess.run(["git", "-C", str(raiz), "add", "app.py"], check=True)
    antes = sorted(p.name for p in raiz.iterdir())
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        d = c.llamar("doctor")
        assert not d.get("isError")
        sc = d["structuredContent"]
        assert sc["tipo"] == "doctor" and sc["semaforo"] in ("verde", "amarillo", "rojo")
        g = c.llamar("gancho_probar")
        assert not g.get("isError")
        sg = g["structuredContent"]
        assert sg["gancho_instalado"] is False and sg["archivos_preparados"] == 1
        assert sg["bloquearia"] is True and sg["bloqueantes"]
        for b in sg["bloqueantes"]:
            assert set(b) == {"regla", "nivel", "algoritmo", "archivo", "linea", "arreglo_corto"}
        assert SECRETO not in _texto_res(d) + _texto_res(g)
        assert "fragmento" not in _texto_res(g)
    finally:
        c.cerrar()
    assert sorted(p.name for p in raiz.iterdir()) == antes  # ni .pqc ni gancho
    assert not (raiz / ".git" / "hooks" / "pre-commit").exists()


def test_gancho_probar_fuera_de_git_da_error_claro(raiz):
    c = ClienteMCP(raiz)
    try:
        _iniciar(c)
        r = c.llamar("gancho_probar")
    finally:
        c.cerrar()
    assert r["isError"] is True


def test_solo_lectura_anuncia_y_rechaza_aplicar(raiz):
    nginx_antes = (raiz / "nginx.conf").read_bytes()
    c = ClienteMCP(raiz, ("--solo-lectura",))
    try:
        ini = _iniciar(c)
        assert ini["serverInfo"]["readOnly"] is True and "solo lectura" in ini["serverInfo"]["title"]
        assert "SOLO LECTURA" in ini["instructions"]
        tools = {t["name"]: t for t in c.pedir("tools/list")["result"]["tools"]}
        assert set(tools) == HERRAMIENTAS - {"aplicar_triaje"}   # R35: lo único que escribe no existe en solo lectura
        for n in ("arreglar_tls", "arreglos_pendientes"):
            assert "aplicar" not in tools[n]["inputSchema"]["properties"]
        for n, a in (("arreglar_tls", {"archivo": "nginx.conf", "aplicar": True}),
                     ("arreglos_pendientes", {"numero": 1, "aplicar": True})):
            r = c.llamar(n, **a)
            assert r["isError"] is True
            assert "solo lectura" in _texto_res(r)
        # proponer sigue funcionando
        p = c.llamar("arreglar_tls", archivo="nginx.conf")
        assert not p.get("isError")
        assert c.llamar("escanear").get("isError") is not True
    finally:
        c.cerrar()
    assert (raiz / "nginx.conf").read_bytes() == nginx_antes
    assert not (raiz / ".pqc" / "arreglos.json").exists()


def test_sin_solo_lectura_no_se_anuncia(raiz):
    c = ClienteMCP(raiz)
    try:
        ini = _iniciar(c)
        assert "readOnly" not in ini["serverInfo"] and "SOLO LECTURA" not in ini["instructions"]
        t = {t["name"]: t for t in c.pedir("tools/list")["result"]["tools"]}
        assert "aplicar" in t["arreglar_tls"]["inputSchema"]["properties"]
    finally:
        c.cerrar()
