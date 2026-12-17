"""O-083 (R41): el ciclo completo con la IA, de punta a punta y sin red.

Un cliente MCP de prueba lanza el servidor de Tepantli como subproceso (stdio JSON-RPC, como lo haría Claude Code)
y recorre: initialize -> tools/list -> escanear -> pedir arreglo -> aplicar en COPIA -> volver a escanear -> prueba.
Se hace sobre una copia en tmp_path de pruebas/demo/tienda-avance (la demo «a medio migrar»).

Sin red: el subproceso arranca con un `sitecustomize` que hace fallar (y deja una marca) cualquier connect a una
dirección que no sea loopback ni socket Unix. Además la suite corre con la guardia `-p guardia_red`.
La edición de la IA (cambiar la llave RSA) se simula con una escritura en la copia; el servidor no escribe código.
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

from test_mcp_cliente import ESCANER, VERSION_MCP, ClienteMCP

RAIZ = pathlib.Path(__file__).resolve().parents[2]
DEMO = RAIZ / "pruebas" / "demo" / "tienda-avance"

SITECUSTOMIZE = '''
import os, socket, ipaddress
_MARCA = os.environ["TEPANTLI_MARCA_RED"]
def _permitido(dir_):
    if isinstance(dir_, (str, bytes)):          # AF_UNIX
        return True
    try:
        return ipaddress.ip_address(dir_[0]).is_loopback
    except ValueError:
        return dir_[0] == "localhost"
def _guardia(original):
    def f(self, direccion, *a, **k):
        if not _permitido(direccion):
            with open(_MARCA, "a") as m:
                m.write(repr(direccion) + "\\n")
            raise OSError("red bloqueada en la prueba (O-083)")
        return original(self, direccion, *a, **k)
    return f
socket.socket.connect = _guardia(socket.socket.connect)
socket.socket.connect_ex = _guardia(socket.socket.connect_ex)
'''


def _hash_arbol(raiz: pathlib.Path) -> dict:
    return {str(p.relative_to(raiz)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(raiz.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


def _entorno_sin_red(tmp_path: pathlib.Path) -> tuple[dict, pathlib.Path]:
    ayuda = tmp_path / "sin_red"
    ayuda.mkdir()
    (ayuda / "sitecustomize.py").write_text(SITECUSTOMIZE, encoding="utf-8")
    marca = tmp_path / "intentos_de_red.txt"
    return {"PYTHONPATH": os.pathsep.join([str(ESCANER), str(ayuda)]), "TEPANTLI_MARCA_RED": str(marca)}, marca


def _letra(md: str) -> str:
    import re
    return re.search(r"Letra ([A-E]):", md).group(1)


def _puntos(md: str) -> int:
    import re
    return int(re.search(r"Puntos de riesgo: (\d+)", md).group(1))


def test_la_guardia_del_hijo_bloquea_la_red(tmp_path):
    env, marca = _entorno_sin_red(tmp_path)
    r = subprocess.run(
        [sys.executable, "-c", "import socket\ns=socket.socket()\n"
         "try:\n s.connect(('192.0.2.1', 9))\nexcept OSError as e:\n print('bloqueado', e)\n"],
        env={**os.environ, **env}, capture_output=True, text=True, timeout=20)
    assert "bloqueado" in r.stdout and marca.read_text().strip()


def test_ciclo_con_la_ia_sobre_la_demo_a_medio_migrar(tmp_path):
    original_hash = _hash_arbol(DEMO)
    copia = tmp_path / "tienda-avance"
    shutil.copytree(DEMO, copia, ignore=shutil.ignore_patterns("__pycache__"))
    env, marca = _entorno_sin_red(tmp_path)
    c = ClienteMCP(copia, env_extra=env)
    try:
        # 1. saludo MCP
        ini = c.pedir("initialize", {"protocolVersion": VERSION_MCP, "capabilities": {},
                                     "clientInfo": {"name": "ia-simulada", "version": "0"}})["result"]
        assert ini["protocolVersion"] == VERSION_MCP
        c.notificar("notifications/initialized")
        nombres = {t["name"] for t in c.pedir("tools/list")["result"]["tools"]}
        assert {"escanear", "ejemplos_arreglo", "arreglos_pendientes", "reverificar", "resumen_dueno"} <= nombres

        # 2. escanear: la demo tiene 1 rojo (la llave RSA) y pendientes
        antes = c.llamar("escanear")["datos"]
        assert antes["resumen"]["rojo"] == 1 and antes["resumen"]["semaforo"] == "rojo"
        assert [h["archivo"] for h in antes["hallazgos"] if h["regla"] == "PQC-RSA-001"] == ["app/pagos.py"]
        md_antes = c.llamar("resumen_dueno")["datos"]["resumen_markdown"]
        letra_antes, puntos_antes = _letra(md_antes), _puntos(md_antes)

        # 3. pedir arreglo: ejemplos para la regla roja y la propuesta (sin aplicar) del servidor SSH pendiente
        ej = c.llamar("ejemplos_arreglo", regla="PQC-RSA-001")
        assert not ej["isError"] and ej["datos"]["recetas"]
        lista = c.llamar("arreglos_pendientes")["datos"]
        ssh = next(a for a in lista["arreglos"] if a["tipo"] == "ssh" and a["estado"] == "pendiente")
        prop = c.llamar("arreglos_pendientes", numero=ssh["numero"])["datos"]
        assert prop["aplicado"] is False and prop["diff"]
        assert (copia / ssh["archivo"]).read_text(encoding="utf-8") == (DEMO / ssh["archivo"]).read_text(encoding="utf-8")

        # 4. aplicar SOLO en la copia: arreglo guiado por el servidor + edición simulada de la IA en la llave RSA
        ap = c.llamar("arreglos_pendientes", numero=ssh["numero"], aplicar=True)
        assert not ap["isError"] and ap["datos"]["aplicado"] is True
        pagos = copia / "app" / "pagos.py"
        pagos.write_text(
            '"""Recibos de la tiendita (copia de prueba: la IA cambió la llave RSA por ML-KEM)."""\n'
            "import hashlib\n\nimport oqs\n\n\n"
            "def crear_llave_de_la_tienda():\n"
            '    return oqs.KeyEncapsulation("ML-KEM-768")\n\n\n'
            "def huella_del_recibo(texto: str) -> str:\n"
            '    return hashlib.sha256(texto.encode("utf-8")).hexdigest()\n', encoding="utf-8")

        # 5. volver a escanear + prueba
        rv = c.llamar("reverificar")["datos"]
        prueba = rv["prueba"]
        assert prueba["antes"]["rojo"] == 1 and prueba["ahora"]["rojo"] == 0
        assert any(h["regla"] == "PQC-RSA-001" for h in rv["arreglados"])
        assert prueba["conteos"]["arreglados"] >= 1
        assert {h["nivel"] for h in rv["nuevos"]} == {"verde"}  # lo nuevo es solo lo bueno (liboqs / ML-KEM)
        assert len(prueba["huella_sha256"]) == 64 and "no es una certificación" in prueba["aviso"].lower()
        assert (copia / rv["prueba_guardada_en"]).is_file()
        despues = c.llamar("escanear")["datos"]
        assert despues["resumen"]["rojo"] == 0 and despues["resumen"]["semaforo"] != "rojo"
        md_despues = c.llamar("resumen_dueno")["datos"]["resumen_markdown"]
        letra_despues, puntos_despues = _letra(md_despues), _puntos(md_despues)
        # la letra A–E y el puntaje: nunca peor y, aquí, el puntaje baja de verdad
        assert puntos_despues < puntos_antes and letra_despues <= letra_antes
        # el servidor no pasó código por la conexión
        assert "oqs.KeyEncapsulation(" not in "".join(c.crudo)
        print(f"LETRA {letra_antes} ({puntos_antes}) -> {letra_despues} ({puntos_despues})")
    finally:
        c.cerrar()

    # el original de la demo no cambió y el arreglo quedó solo en la copia
    assert _hash_arbol(DEMO) == original_hash
    assert "sntrup761x25519" in (copia / "infra" / "sshd_config").read_text(encoding="utf-8")
    assert "sntrup761x25519" not in (DEMO / "infra" / "sshd_config").read_text(encoding="utf-8")
    assert not (DEMO / ".pqc").exists()
    # sin red: ningún connect fuera de loopback
    assert not marca.exists(), marca.read_text()
