"""Pruebas del conector MCP (`pqc-scan mcp`, R3.3 / P.5).

Un cliente de prueba arranca el servidor como subproceso y le habla por stdio
(JSON-RPC 2.0, un mensaje por línea), igual que Claude Code u otro cliente MCP.
"""
from __future__ import annotations

import json
import os
import pathlib
import queue
import subprocess
import sys
import threading

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]

APP = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    "h = hashlib.md5(datos)\n"
)
NGINX = """\
server {
    listen 443 ssl;
    ssl_certificate     /etc/ssl/e.crt;
    ssl_certificate_key /etc/ssl/e.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
}
"""
SECRETO = "SECRETO_DEL_CLIENTE_123"


class Cliente:
    """Cliente MCP mínimo por stdio."""

    def __init__(self, raiz: pathlib.Path):
        env = {**os.environ, "PYTHONPATH": str(ESCANER)}
        self.p = subprocess.Popen(
            [sys.executable, "-m", "tepantli", "mcp", "--raiz", str(raiz)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(raiz),
        )
        self.n = 0

    def enviar(self, mensaje: dict) -> None:
        self.p.stdin.write(json.dumps(mensaje).encode("utf-8") + b"\n")
        self.p.stdin.flush()

    def recibir(self, tope: float = 60.0) -> dict:
        # R33 (O-039): con tope; un servidor que no contesta hace fallar la prueba en vez de colgar toda la suite
        # (en Windows se colgó 45 min). Un hilo lee y la prueba espera a lo más `tope` segundos.
        cola: queue.Queue = queue.Queue()
        threading.Thread(target=lambda: cola.put(self.p.stdout.readline()), daemon=True).start()
        try:
            linea = cola.get(timeout=tope)
        except queue.Empty:
            self.p.kill()
            raise AssertionError(f"el servidor MCP no contestó en {tope:.0f} s") from None
        assert linea, "el servidor cerró stdout: " + self.p.stderr.read().decode("utf-8", "replace")
        return json.loads(linea)

    def pedir(self, metodo: str, params: dict | None = None) -> dict:
        self.n += 1
        msg = {"jsonrpc": "2.0", "id": self.n, "method": metodo}
        if params is not None:
            msg["params"] = params
        self.enviar(msg)
        r = self.recibir()
        assert r["jsonrpc"] == "2.0" and r["id"] == self.n
        return r

    def herramienta(self, nombre: str, **argumentos) -> tuple[dict, bool, str]:
        r = self.pedir("tools/call", {"name": nombre, "arguments": argumentos})
        assert "result" in r, r
        res = r["result"]
        texto = res["content"][0]["text"]
        assert res["content"][0]["type"] == "text"
        return json.loads(texto), res["isError"], texto

    def cerrar(self) -> int:
        self.p.stdin.close()
        codigo = self.p.wait(timeout=20)
        self.p.stdout.close()
        self.p.stderr.close()
        return codigo


@pytest.fixture
def proyecto(tmp_path):
    raiz = tmp_path / "proyecto"
    (raiz / "src").mkdir(parents=True)
    (raiz / "src" / "app.py").write_text(APP + f"# {SECRETO}\nx = rsa  # {SECRETO}\n", encoding="utf-8")
    (raiz / "nginx.conf").write_text(NGINX, encoding="utf-8")
    afuera = tmp_path / "afuera"
    afuera.mkdir()
    (afuera / "otro.py").write_text("k = RSA.generate(1024)\n", encoding="utf-8")
    return raiz


@pytest.fixture
def cliente(proyecto):
    c = Cliente(proyecto)
    yield c
    if c.p.poll() is None:
        c.cerrar()


def _iniciar(c: Cliente) -> dict:
    r = c.pedir("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": "cliente-de-prueba", "version": "0"}})
    c.enviar({"jsonrpc": "2.0", "method": "notifications/initialized"})
    return r


def test_initialize_y_tools_list(cliente):
    r = _iniciar(cliente)["result"]
    assert r["protocolVersion"] == "2025-06-18"
    assert "tools" in r["capabilities"]
    assert r["serverInfo"]["name"] == "pqc-scan"
    # La notificación no lleva respuesta: lo siguiente que llega es el ping.
    assert cliente.pedir("ping")["result"] == {}
    herramientas = cliente.pedir("tools/list")["result"]["tools"]
    nombres = {h["name"] for h in herramientas}
    assert nombres == {"escanear", "explicar_hallazgo", "sugerir_cambio", "reverificar", "arreglar_tls", "arreglos_servicios", "plan_arreglo", "plantilla_ci", "sarif", "arreglos_pendientes", "doctor", "gancho_probar", "verificar", "proveedores", "resumen_dueno", "tareas_pendientes", "cuestionario", "inventario_sin_red", "comparar", "delta_puntaje", "certificados_por_vencer", "objetos_por_hallazgo", "ejemplos_arreglo", "paquete_triaje", "aplicar_triaje"}
    for h in herramientas:
        assert h["description"] and h["inputSchema"]["type"] == "object"
    assert cliente.cerrar() == 0


def test_version_desconocida_y_errores_de_protocolo(cliente):
    r = cliente.pedir("initialize", {"protocolVersion": "1999-01-01", "capabilities": {}})
    assert r["result"]["protocolVersion"] == "2025-11-25"  # la más nueva que hablamos
    assert cliente.pedir("no/existe")["error"]["code"] == -32601
    assert cliente.pedir("tools/call", {"name": "borrar_todo", "arguments": {}})["error"]["code"] == -32602
    cliente.p.stdin.write(b"esto no es json\n")
    cliente.p.stdin.flush()
    assert cliente.recibir()["error"]["code"] == -32700


def test_escanear_sin_codigo_por_defecto(cliente):
    _iniciar(cliente)
    datos, error, texto = cliente.herramienta("escanear")
    assert not error
    assert datos["resumen"]["semaforo"] == "rojo"
    reglas = {(h["regla"], h["archivo"]) for h in datos["hallazgos"]}
    assert ("PQC-RSA-001", "src/app.py") in reglas
    assert ("PQC-MD5-001", "src/app.py") in reglas
    for h in datos["hallazgos"]:
        assert {"regla", "nivel", "algoritmo", "archivo", "linea", "explicacion", "arreglo"} <= set(h)
        assert "fragmento" not in h
    assert datos["incluye_codigo"] is False
    # El texto del código no viaja a la IA si no se pide.
    assert SECRETO not in texto and "generate_private_key" not in texto


def test_escanear_con_fragmento_si_se_pide(cliente):
    _iniciar(cliente)
    datos, error, texto = cliente.herramienta("escanear", ruta="src", incluir_fragmento=True, idioma="en")
    assert not error and datos["incluye_codigo"] is True
    assert any("generate_private_key" in h.get("fragmento", "") for h in datos["hallazgos"])
    assert all(h["archivo"].startswith("src/") for h in datos["hallazgos"])


@pytest.mark.parametrize("ruta", ["..", "../afuera", "src/../../afuera", "/etc", "AFUERA_ABS"])
def test_rechaza_rutas_fuera_de_la_raiz(cliente, proyecto, ruta):
    if ruta == "AFUERA_ABS":
        ruta = str(proyecto.parent / "afuera")
    _iniciar(cliente)
    for nombre, args in (("escanear", {"ruta": ruta}), ("reverificar", {"ruta": ruta}),
                         ("sugerir_cambio", {"archivo": ruta + "/otro.py", "linea": 1}),
                         ("arreglar_tls", {"archivo": ruta + "/otro.py"})):
        datos, error, texto = cliente.herramienta(nombre, **args)
        assert error, (nombre, ruta, datos)
        assert datos["error"] == "ruta_no_permitida", (nombre, ruta, datos)
        assert "RSA.generate" not in texto


def test_rechaza_symlinks(cliente, proyecto):
    afuera = proyecto.parent / "afuera"
    try:
        (proyecto / "enlace").symlink_to(afuera, target_is_directory=True)
        (proyecto / "src" / "enlace.py").symlink_to(afuera / "otro.py")
    except (OSError, NotImplementedError):
        pytest.skip("este sistema no permite crear enlaces simbólicos")
    _iniciar(cliente)
    for nombre, args in (("escanear", {"ruta": "enlace"}), ("escanear", {"ruta": "enlace/otro.py"}),
                         ("sugerir_cambio", {"archivo": "src/enlace.py", "linea": 1}),
                         ("arreglar_tls", {"archivo": "src/enlace.py"})):
        datos, error, _ = cliente.herramienta(nombre, **args)
        assert error and datos["error"] == "ruta_no_permitida", (nombre, datos)
    # Y el escaneo de la raíz no se mete por el enlace.
    datos, error, _ = cliente.herramienta("escanear")
    assert not error
    assert not any("otro.py" in (h["archivo"] or "") for h in datos["hallazgos"])


def test_explicar_hallazgo(cliente):
    _iniciar(cliente)
    datos, error, _ = cliente.herramienta("explicar_hallazgo", regla="pqc-rsa-001")
    assert not error
    assert datos["regla"] == "PQC-RSA-001"
    for k in ("explicacion_es", "arreglo_es", "explicacion_en", "arreglo_en"):
        assert datos[k] and "{" not in datos[k]
    for regla in ("PQC-RSA-002", "PQC-DEP-001", "PQC-DEP-002", "PQC-TLS-002"):
        datos, error, _ = cliente.herramienta("explicar_hallazgo", regla=regla)
        assert not error and "{" not in datos["arreglo_es"], regla
    datos, error, _ = cliente.herramienta("explicar_hallazgo", regla="PQC-NO-999")
    assert error and "desconocida" in datos["mensaje"]


def test_sugerir_cambio(cliente):
    _iniciar(cliente)
    datos, error, texto = cliente.herramienta("sugerir_cambio", archivo="src/app.py", linea=2)
    assert not error
    h = datos["hallazgos"][0]
    assert h["regla"] == "PQC-RSA-001" and h["archivo"] == "src/app.py"
    assert h["guia"]["lenguaje"] == "python"
    assert any("ML-KEM" in p for p in h["guia"]["pasos"])
    assert "generate_private_key" not in texto  # sin código por defecto
    datos, error, _ = cliente.herramienta("sugerir_cambio", archivo="src/app.py", linea=3)
    assert not error and "SHA-256" in " ".join(datos["hallazgos"][0]["guia"]["pasos"])
    datos, error, _ = cliente.herramienta("sugerir_cambio", archivo="nginx.conf", linea=5)
    assert not error and datos["hallazgos"][0]["guia"].get("herramienta_sugerida") == "arreglar_tls"
    datos, error, _ = cliente.herramienta("sugerir_cambio", archivo="src/app.py", linea=1)
    assert not error and datos["hallazgos"] == []  # el import solo no cuenta: hay uso real
    # No editó nada.
    assert "generate_private_key" in (pathlib.Path(cliente.p.args[-1]) / "src" / "app.py").read_text()


def test_reverificar_ciclo_completo(cliente, proyecto):
    _iniciar(cliente)
    antes, error, _ = cliente.herramienta("escanear")
    assert not error
    total_antes = antes["resumen"]["total"]
    # "La IA del programador" cambia el código: quita MD5 y agrega SHA-1.
    app = proyecto / "src" / "app.py"
    app.write_text(app.read_text().replace("hashlib.md5(datos)", "hashlib.sha256(datos)")
                   + "v = hashlib.sha1(x)\n", encoding="utf-8")
    datos, error, texto = cliente.herramienta("reverificar")
    assert not error
    assert [h["regla"] for h in datos["arreglados"]] == ["PQC-MD5-001"]
    assert [h["regla"] for h in datos["nuevos"]] == ["PQC-SHA1-001"]
    assert any(h["regla"] == "PQC-RSA-001" for h in datos["siguen"])
    prueba = datos["prueba"]
    assert prueba["fecha"] and prueba["fecha_anterior"]
    assert prueba["antes"]["total"] == total_antes
    assert prueba["conteos"] == {"arreglados": 1, "cambiaron": 0, "siguen": total_antes - 1, "nuevos": 1}
    assert len(prueba["huella_sha256"]) == 64 and prueba["sin_rojos"] is False
    assert "certificad" not in prueba["aviso"].lower().replace("no es una certificación", "")
    guardada = proyecto / datos["prueba_guardada_en"]
    assert guardada.is_file()
    assert SECRETO not in texto and SECRETO not in guardada.read_text(encoding="utf-8")
    for f in (proyecto / ".pqc").rglob("*.json"):
        assert SECRETO not in f.read_text(encoding="utf-8") and "generate_private_key" not in f.read_text()
    # Una segunda reverificación compara contra la anterior: ya no hay nuevos.
    datos, error, _ = cliente.herramienta("reverificar")
    assert not error and datos["nuevos"] == [] and datos["arreglados"] == []


def test_reverificar_sin_escaneo_anterior(cliente):
    _iniciar(cliente)
    datos, error, _ = cliente.herramienta("reverificar", ruta="src")
    assert not error and "nota" in datos and datos["prueba"]["antes"] is None


def test_arreglar_tls_solo_propone_y_aplica_con_permiso(cliente, proyecto):
    _iniciar(cliente)
    conf = proyecto / "nginx.conf"
    datos, error, _ = cliente.herramienta("arreglar_tls", archivo="nginx.conf")
    assert not error and datos["hay_cambios"] and datos["aplicado"] is False
    assert "+++ nginx.conf (propuesta)" in datos["diff"] and "X25519MLKEM768" in datos["diff"]
    assert conf.read_text() == NGINX  # no cambió nada
    # "true" en texto no cuenta como permiso.
    datos, error, _ = cliente.herramienta("arreglar_tls", archivo="nginx.conf", aplicar="true")
    assert error and conf.read_text() == NGINX
    datos, error, _ = cliente.herramienta("arreglar_tls", archivo="nginx.conf", aplicar=True)
    assert not error and datos["aplicado"] is True
    assert conf.read_text() != NGINX and "X25519MLKEM768" in conf.read_text()
    assert (proyecto / datos["respaldo"]).read_text() == NGINX
    assert (proyecto / ".pqc" / "arreglos.json").is_file()
    datos, error, _ = cliente.herramienta("arreglar_tls", archivo="nginx.conf")
    assert not error and datos["hay_cambios"] is False


def test_diff_base_invalida(cliente):
    _iniciar(cliente)
    datos, error, _ = cliente.herramienta("escanear", diff_base="--output=/tmp/x")
    assert error and "referencia" in datos["mensaje"]


def test_escanear_con_diff_base(tmp_path):
    raiz = tmp_path / "repo"
    raiz.mkdir()

    def git(*a):
        subprocess.run(["git", "-C", str(raiz), "-c", "user.name=p", "-c", "user.email=p@p", *a],
                       check=True, capture_output=True)
    git("init", "-q")
    (raiz / "a.py").write_text("x = hashlib.md5(b)\n")
    git("add", ".")
    git("commit", "-qm", "base")
    git("tag", "base")
    (raiz / "a.py").write_text("x = hashlib.md5(b)\ny = hashlib.sha1(b)\n")
    git("commit", "-qam", "nuevo")
    c = Cliente(raiz)
    try:
        _iniciar(c)
        datos, error, _ = c.herramienta("escanear", diff_base="base")
        assert not error
        assert [h["regla"] for h in datos["hallazgos"]] == ["PQC-SHA1-001"]
    finally:
        c.cerrar()


def test_servidor_sin_red():
    """El paquete mcp no importa nada de red (lo vigila también test_privacidad)."""
    from tests.test_privacidad import modulos_de_red_prohibidos
    for f in (ESCANER / "tepantli" / "mcp").glob("*.py"):
        assert not modulos_de_red_prohibidos(f, f"mcp/{f.name}"), f


def test_reverificar_edicion_en_el_mismo_sitio_es_cambio_no_nuevo(cliente, proyecto):
    """RSA-2048 a RSA-3072 en la misma línea es un hallazgo que CAMBIÓ, no 'arreglado' + 'nuevo'."""
    _iniciar(cliente)
    cliente.herramienta("escanear")
    app = proyecto / "src" / "app.py"
    app.write_text(app.read_text().replace("key_size=2048", "key_size=3072"), encoding="utf-8")
    datos, error, _ = cliente.herramienta("reverificar")
    assert not error
    assert datos["nuevos"] == [] and datos["arreglados"] == []
    assert len(datos["cambiaron"]) >= 1
    c = datos["cambiaron"][0]
    assert c["antes"]["algoritmo"] != c["ahora"]["algoritmo"] and c["archivo"] == "src/app.py"
    assert c["mejoro"] is False  # RSA-3072 sigue en rojo
    assert datos["prueba"]["conteos"]["cambiaron"] == len(datos["cambiaron"])
    assert datos["prueba"]["conteos"]["nuevos"] == 0


def test_emparejar_cambios_unidad():
    from tepantli.mcp.herramientas import _emparejar_cambios
    a = [{"regla": "R1", "nivel": "amarillo", "algoritmo": "X", "archivo": "a.tf", "linea": 5}]
    n = [{"regla": "R2", "nivel": "verde", "algoritmo": "Y", "archivo": "a.tf", "linea": 5},
         {"regla": "R9", "nivel": "rojo", "algoritmo": "Z", "archivo": "b.py", "linea": 1}]
    arr, nue, cam = _emparejar_cambios(a, n)
    assert arr == [] and [h["archivo"] for h in nue] == ["b.py"]
    assert cam[0]["mejoro"] is True and cam[0]["antes"]["regla"] == "R1" and cam[0]["ahora"]["regla"] == "R2"


def test_instrucciones_cli():
    import subprocess
    for idioma, frase in (("es", "aprobación"), ("en", "approval")):
        r = subprocess.run([sys.executable, "-m", "tepantli", "mcp", "--instrucciones", "--idioma", idioma],
                           capture_output=True, env={**os.environ, "PYTHONPATH": str(ESCANER)}, timeout=30)
        assert r.returncode == 0
        t = r.stdout.decode("utf-8")
        assert frase in t and "reverificar" in t and "aplicar=true" in t


# ---------------------------------------------------------------- R4.26: arreglos_pendientes

def test_arreglos_pendientes_lista_diff_y_aplica_con_protecciones(cliente, proyecto):
    _iniciar(cliente)
    conf = proyecto / "nginx.conf"
    datos, error, _ = cliente.herramienta("arreglos_pendientes")
    assert not error and datos["pendientes"] >= 1 and datos["aplicado"] is False
    n = next(a["numero"] for a in datos["arreglos"] if a["archivo"] == "nginx.conf")
    assert conf.read_text() == NGINX

    # aplicar sin diff previo: error, no cambia nada
    datos, error, _ = cliente.herramienta("arreglos_pendientes", numero=n, aplicar=True)
    assert error and "diff" in datos["mensaje"] and conf.read_text() == NGINX
    # "true" en texto no cuenta; aplicar sin número tampoco
    assert cliente.herramienta("arreglos_pendientes", numero=n, aplicar="true")[1]
    assert cliente.herramienta("arreglos_pendientes", aplicar=True)[1]

    datos, error, _ = cliente.herramienta("arreglos_pendientes", numero=n)
    assert not error and "X25519MLKEM768" in datos["diff"] and datos["aplicado"] is False
    assert conf.read_text() == NGINX
    reg = json.loads((proyecto / ".pqc" / "arreglos.json").read_text())
    assert reg[-1]["modo"] == "propuesto"

    # el archivo cambia entre el diff y aplicar: se rechaza
    conf.write_text(NGINX + "# a mano\n")
    editado = conf.read_text()
    datos, error, _ = cliente.herramienta("arreglos_pendientes", numero=n, aplicar=True)
    assert error and "cambió" in datos["mensaje"] and conf.read_text() == editado
    conf.write_text(NGINX)

    cliente.herramienta("arreglos_pendientes", numero=n)
    datos, error, _ = cliente.herramienta("arreglos_pendientes", numero=n, aplicar=True)
    assert not error and datos["aplicado"] is True and "X25519MLKEM768" in conf.read_text()
    assert (proyecto / datos["respaldo"]).read_text() == NGINX


def test_arreglos_pendientes_rutas_protegidas(cliente, proyecto):
    _iniciar(cliente)
    for ruta in ("../afuera", str(proyecto.parent / "afuera")):
        datos, error, _ = cliente.herramienta("arreglos_pendientes", ruta=ruta)
        assert error and datos["error"] == "ruta_no_permitida"


def test_arreglos_pendientes_sin_pendientes(cliente, proyecto):
    _iniciar(cliente)
    datos, error, _ = cliente.herramienta("arreglos_pendientes", ruta="src")
    assert not error and datos["pendientes"] == 0 and "No hay arreglos pendientes" in datos["mensaje"]
