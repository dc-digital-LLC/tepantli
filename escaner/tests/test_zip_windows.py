"""O-045: zip de la app de escritorio para Windows (`hacer_zip_windows.py`) y su lanzador (`escritorio/tepantli_escritorio.py`).

Sin Windows ni python.org en las pruebas: el Python embebido y las ruedas son archivos FALSOS armados aquí,
con su SHA-256 calculado al vuelo. Se prueba el contenido del zip, no que corra en Windows.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import io
import ipaddress
import json
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.parse
import zipfile

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ESCANER))
sys.path.insert(0, str(ESCANER / "escritorio"))
import hacer_zip_windows as H   # noqa: E402
import tepantli_escritorio as L   # noqa: E402

DEMO = ESCANER.parent / "pruebas" / "demo" / "tienda"
PSF_FALSA = "PSF LICENSE AGREEMENT FOR PYTHON 3.13 (texto falso de prueba)"
PTH_ORIGINAL = "python313.zip\r\n.\r\n\r\n# Uncomment to run site.main() automatically\r\n#import site\r\n"
EMBEBIDO = {"python.exe": b"MZ falso", "pythonw.exe": b"MZ falso", "python313.dll": b"MZ falso", "python3.dll": b"MZ",
            "python313.zip": b"PK\x05\x06" + b"\0" * 18, "python313._pth": PTH_ORIGINAL.encode(),
            "_socket.pyd": b"MZ", "LICENSE.txt": PSF_FALSA.encode()}
SBOM = {"bomFormat": "CycloneDX", "components": [{"name": "openssl", "version": "3.x", "licenses": [{"expression": "Apache-2.0"}]}]}
RUEDAS = {
    "cryptography": {"cryptography/__init__.py": b"", "cryptography/hazmat/bindings/_rust.pyd": b"MZ",
                     "cryptography-51.0.1.dist-info/licenses/LICENSE": b"either LICENSE.APACHE or LICENSE.BSD",
                     "cryptography-51.0.1.dist-info/licenses/LICENSE.APACHE": b"Apache License Version 2.0 (falso)",
                     "cryptography-51.0.1.dist-info/licenses/LICENSE.BSD": b"Copyright (c) Individual contributors.",
                     "cryptography-51.0.1.dist-info/sboms/cryptography-rust.cyclonedx.json": json.dumps(SBOM).encode()},
    "cffi": {"cffi/__init__.py": b"", "_cffi_backend.cp313-win_amd64.pyd": b"MZ",
             "cffi-2.1.1.dist-info/licenses/LICENSE": b"MIT No Attribution (falso)"},
    "pycparser": {"pycparser/__init__.py": b"", "pycparser-3.12.dist-info/licenses/LICENSE": b"Eli Bendersky BSD (falso)"},
}
RED = {"socket", "socketserver", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp", "ftplib", "smtplib",
       "poplib", "imaplib", "telnetlib", "xmlrpc", "websocket", "websockets", "grpc", "paramiko", "asyncssh",
       "webbrowser", "subprocess", "ctypes", "multiprocessing", "asyncio"}


def _zip(entradas: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in entradas.items():
            z.writestr(n, d)
    return buf.getvalue()


def _descargas(carpeta: pathlib.Path, embebido=None) -> dict:
    fijos = copy.deepcopy(H.FIJOS)
    archivos = {"python": ("python-3.13-falso-embed-amd64.zip", _zip(embebido or EMBEBIDO))}
    for clave, ent in RUEDAS.items():
        archivos[clave] = (H.FIJOS[clave]["archivo"], _zip(ent))
    for clave, (nombre, datos) in archivos.items():
        (carpeta / nombre).write_bytes(datos)
        fijos[clave].update(archivo=nombre, sha256=hashlib.sha256(datos).hexdigest())
    fijos["python"].pop("sha512_nuget", None)   # el falso es un zip plano (acomodo del embebible), no un nupkg
    return fijos


def _hay_repo_git() -> bool:
    """La copia limpia pública no trae `.git`: el armado (S52-E5) toma tepantli de `git archive HEAD` y ahí no puede correr."""
    try:
        return H._git("rev-parse", "--git-dir").returncode == 0
    except OSError:
        return False


# R45: precompilar los .pyc del zip (O-093) solo se puede con el mismo Python que va dentro (3.13).
# En otro Python (p. ej. el CI con 3.10) las pruebas que arman el zip se saltan, no fallan.
SIN_PY_DEL_ZIP = sys.version_info[:2] != (3, int(H.PY_ETIQUETA[1:]))
MOTIVO_PY = (f"el zip se precompila con Python 3.{H.PY_ETIQUETA[1:]} (este es {sys.version.split()[0]}) / "
             f"the zip is precompiled with Python 3.{H.PY_ETIQUETA[1:]}")
requiere_py_del_zip = pytest.mark.skipif(SIN_PY_DEL_ZIP, reason=MOTIVO_PY)


@pytest.fixture(scope="module")
def armado(tmp_path_factory):
    if SIN_PY_DEL_ZIP:
        pytest.skip(MOTIVO_PY)
    if not _hay_repo_git():
        pytest.skip("sin repositorio git (copia limpia pública): el zip se arma desde el repo / no git repository (clean public copy): the zip is built from the repo")
    d = tmp_path_factory.mktemp("descargas")
    fijos = _descargas(d)
    a, b = d / "a" / "T.zip", d / "b" / "T.zip"
    H.construir(d, a, fijos)
    H.construir(d, b, fijos)
    return a, b, d


def _nombres(z: pathlib.Path) -> list[str]:
    with zipfile.ZipFile(z) as zz:
        return zz.namelist()


def _leer(z: pathlib.Path, n: str) -> bytes:
    with zipfile.ZipFile(z) as zz:
        return zz.read(n)


def test_reproducible(armado):
    a, b, _ = armado
    assert a.read_bytes() == b.read_bytes()
    with zipfile.ZipFile(a) as z:
        assert z.namelist() == sorted(z.namelist())
        assert {i.date_time for i in z.infolist()} == {H.FECHA_ZIP}


def test_pth_cerrado_sin_import_site(armado):
    pth = _leer(armado[0], "Tepantli/python/python313._pth").decode("ascii")
    assert pth.split("\r\n") == ["python313.zip", ".", "paquetes", ""]
    assert "import" not in pth and "site" not in pth
    assert [n for n in _nombres(armado[0]) if n.endswith("._pth")] == ["Tepantli/python/python313._pth"]


def test_sin_rutas_absolutas(armado):
    a, _, d = armado
    nombres = _nombres(a)
    assert all(H.nombre_seguro(n) and n.startswith("Tepantli/") for n in nombres)
    todo = a.read_bytes()
    with zipfile.ZipFile(a) as z:
        todo += b"".join(z.read(n) for n in nombres)
    for ruta in {str(ESCANER), str(ESCANER.parent), str(d)}:
        assert ruta.encode() not in todo, ruta
    for n in nombres:
        if n.endswith((".bat", "._pth")) or n.endswith("tepantli_escritorio.py") or n.split("/")[-1] in ("LEEME.txt", "README.txt"):
            texto = _leer(a, n).decode("utf-8")
            assert not [m for m in ("C:\\", "c:\\", "/home/", "/tmp/", "/root/", "/usr/") if m in texto], n


def test_lista_de_archivos_esperada(armado):
    nombres = set(_nombres(armado[0]))
    nuestros = {f"Tepantli/{n}" for n in ("Tepantli.bat", "Tepantli-aprobar.bat", "LEEME.txt", "README.txt", "LICENSE",
                                          "NOTICE", "THIRD_PARTY_NOTICES.txt")}
    python = {f"Tepantli/python/{n}" for n in EMBEBIDO}
    ruedas = {f"Tepantli/python/paquetes/{n}" for ent in RUEDAS.values() for n in ent}
    tepantli = {f"Tepantli/python/paquetes/{n}" for n, _ in H._tepantli()}
    lanzador = {"Tepantli/python/paquetes/tepantli_escritorio.py"}
    # R44/O-093: junto a cada `.py` importable de `paquetes` va su `.pyc` (el lanzador no se importa, no lleva)
    pycs = {"Tepantli/python/paquetes/" + H._pyc_de(n[len("Tepantli/python/paquetes/"):], b"")[0]
            for n in ruedas | tepantli if n.endswith(".py")}
    assert nombres == nuestros | python | ruedas | tepantli | lanzador | pycs
    assert not [n for n in nombres if "/tests/" in n]
    assert not [n for n in nombres if n.endswith(".pyc") and "/__pycache__/" not in n]
    # sin pip, sin instaladores ni otros paquetes de red
    assert not [n for n in nombres if n.split("/")[3:4] and n.split("/")[3].split("-")[0] in ("pip", "setuptools", "requests", "urllib3")]


def test_tepantli_identico_al_repo_guardia_de_red_igual(armado):
    """El paquete va byte a byte como en el repo: la guardia de `test_privacidad.py` (red solo en tepantli/red y el
    servidor local) sigue valiendo dentro del zip; no se agrega ni cambia código de red."""
    a = armado[0]
    for n, datos in H._tepantli():
        assert _leer(a, f"Tepantli/python/paquetes/{n}") == datos, n
    fuera = [n for n in _nombres(a) if n.startswith("Tepantli/python/paquetes/") and n.endswith(".py")
             and not n.startswith("Tepantli/python/paquetes/tepantli/")
             and n.split("/")[3] not in ("cryptography", "cffi", "pycparser", "tepantli_escritorio.py")]
    assert fuera == []


def _importados(texto: str) -> set[str]:
    mods = set()
    for n in ast.walk(ast.parse(texto)):
        if isinstance(n, ast.Import):
            mods |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            mods.add(n.module)
        elif isinstance(n, ast.Call) and getattr(n.func, "id", "") == "__import__":
            mods.add("__import__")
    return mods


def test_lanzador_sin_red_ni_puertos_propios(armado):
    texto = _leer(armado[0], "Tepantli/python/paquetes/tepantli_escritorio.py").decode("utf-8")
    mods = _importados(texto)
    # ctypes: excepción pedida por el REVISOR (S52-E2), solo para dos funciones de kernel32 (se comprueba abajo)
    assert not {m for m in mods if m.split(".")[0] in RED - {"ctypes"} or m == "__import__"}, mods
    uso = {n.attr for n in ast.walk(ast.parse(texto)) if isinstance(n, ast.Attribute) and
           isinstance(n.value, ast.Attribute) and n.value.attr == "windll" or
           isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "kernel"}
    assert uso <= {"kernel32", "SetDllDirectoryW", "SetDefaultDllDirectories"}, uso
    # el único servidor es la pantalla de tepantli.app.servidor (solo 127.0.0.0/8); el lanzador no enlaza nada
    assert {m for m in mods if m.startswith("tepantli")} <= {"tepantli.cli", "tepantli.app", "tepantli.seguro"}
    assert "bind" not in texto and "0.0.0.0" not in texto and "localhost" not in texto
    assert "http://" not in texto and "https://" not in texto


def test_bat_relativos_sin_red(armado):
    for n, modo in (("Tepantli.bat", "revisar"), ("Tepantli-aprobar.bat", "aprobar")):
        t = _leer(armado[0], f"Tepantli/{n}").decode("ascii")
        assert '"%~dp0python\\pythonw.exe" -E -s -B "%~dp0python\\paquetes\\tepantli_escritorio.py" ' + modo + " --linea\r\n" in t
        assert "\r\n" in t and "http" not in t.lower().replace("no network", "")


def test_avisos_de_terceros(armado):
    t = _leer(armado[0], "Tepantli/THIRD_PARTY_NOTICES.txt").decode("utf-8")
    assert PSF_FALSA in t and "PSF License Version 2" in t and "O-022" in t
    for ent in RUEDAS.values():
        for n, d in ent.items():
            if "/licenses/" in n:
                assert d.decode() in t, n
    assert "openssl 3.x: Apache-2.0" in t
    for clave in ("cryptography", "cffi", "pycparser"):
        assert H.FIJOS[clave]["archivo"] in t


def test_hash_distinto_falla_sin_escribir(tmp_path):
    fijos = _descargas(tmp_path)
    fijos["cffi"]["sha256"] = "0" * 64
    with pytest.raises(H.ErrorArmado, match="SHA-256"):
        H.construir(tmp_path, tmp_path / "x.zip", fijos)
    assert not (tmp_path / "x.zip").exists()


def test_python_fijado_de_nuget_y_sin_archivo_no_se_arma(tmp_path):
    f = H.FIJOS["python"]   # R43: python.org bloqueado; paquete `python` de nuget.org con SHA-256 y SHA-512 fijos
    assert len(f["sha256"]) == 64 and f["url"].startswith("https://api.nuget.org/") and f["sha512_nuget"]
    with pytest.raises(H.ErrorArmado, match="falta"):
        H.construir(tmp_path, tmp_path / "x.zip")
    assert H.main(["--descargas", str(tmp_path), "-o", str(tmp_path / "x.zip")]) == 2


def test_nupkg_sin_sha512_o_con_sha512_distinto_no_se_arma(tmp_path):
    """R43 (REVISOR): el .nupkg se verifica SIEMPRE con SHA-256 y SHA-512; sin el SHA-512 fijo o si no coincide, se niega."""
    f = copy.deepcopy(H.FIJOS)
    (tmp_path / f["python"]["archivo"]).write_bytes(b"cualquier cosa")
    f["python"]["sha256"] = hashlib.sha256(b"cualquier cosa").hexdigest()
    f["python"]["sha512_nuget"] = None
    with pytest.raises(H.ErrorArmado, match="SHA-512"):
        H.construir(tmp_path, tmp_path / "x.zip", f)
    f["python"]["sha512_nuget"] = "A" * 86 + "=="
    with pytest.raises(H.ErrorArmado, match="SHA-512"):
        H.construir(tmp_path, tmp_path / "x.zip", f)
    assert not (tmp_path / "x.zip").exists()


def test_ruedas_fijas_con_huella_y_fecha():
    for clave in ("cryptography", "cffi", "pycparser"):
        f = H.FIJOS[clave]
        assert len(f["sha256"]) == 64 and f["leido"] and f["url"].startswith("https://files.pythonhosted.org/")
        assert f["url"].endswith(f["archivo"])
    assert "cp313" in H.FIJOS["cffi"]["archivo"] and H.PY_ETIQUETA == "313"


@pytest.mark.parametrize("malo", ["../fuera.txt", "/abs.txt", "C:/x.txt", "sub/../../x"])
def test_embebido_con_rutas_peligrosas_falla(tmp_path, malo):
    fijos = _descargas(tmp_path, {**EMBEBIDO, malo: b"x"})
    with pytest.raises(H.ErrorArmado):
        H.construir(tmp_path, tmp_path / "x.zip", fijos)


def test_embebido_de_otra_version_falla(tmp_path):
    emb = {k.replace("313", "312"): v for k, v in EMBEBIDO.items()}
    with pytest.raises(H.ErrorArmado, match="3.13"):
        H.construir(tmp_path, tmp_path / "x.zip", _descargas(tmp_path, emb))


# ---------------------------------------------------------------- lanzador (corre en Linux con un "abrir" falso)

@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    p = tmp_path / "proyecto"
    shutil.copytree(DEMO, p)
    app = tmp_path / "Tepantli"
    app.mkdir()
    monkeypatch.setattr(L, "carpeta_app", lambda: app)
    monkeypatch.chdir(tmp_path)
    return p, app


def test_sin_carpeta_abre_la_guia(proyecto):
    _, app = proyecto
    abiertos = []
    assert L.main(["revisar", "--idioma", "en"], abrir=abiertos.append) == 0
    assert abiertos == [str(app / "README.txt")]


def test_enlace_simbolico_se_rechaza(proyecto, tmp_path):
    p, app = proyecto
    enlace = tmp_path / "enlace"
    enlace.symlink_to(p, target_is_directory=True)
    abiertos = []
    assert L.main(["revisar", str(enlace), "--idioma", "es"], abrir=abiertos.append) == 2
    assert abiertos == [str(app / L.ERROR)] and not (p / ".pqc").exists()


def test_revisar_y_aprobar_token_solo_al_navegador(proyecto, capsys):
    p, app = proyecto
    abiertos = []
    assert L.main(["revisar", str(p), "--idioma", "es"], abrir=abiertos.append) == 0
    assert abiertos == [str(p.resolve() / ".pqc" / "app" / "index.html")]
    assert (p / ".pqc" / "app" / "index.html").is_file()

    class Basta(Exception):
        pass

    urls = []

    def abrir(u):
        urls.append(u)
        raise Basta   # no se queda sirviendo en la prueba

    with pytest.raises(Basta):
        L.aprobar(p.resolve(), "es", abrir)
    u = urllib.parse.urlsplit(urls[0])
    assert u.scheme == "http" and ipaddress.IPv4Address(u.hostname) in ipaddress.IPv4Network("127.0.0.0/8")
    token = urllib.parse.parse_qs(u.query)["t"][0]
    assert len(token) >= 40
    sal = capsys.readouterr()
    assert token not in sal.out + sal.err
    for f in [*p.rglob("*"), *app.rglob("*")]:
        if f.is_file():
            assert token.encode() not in f.read_bytes(), f


def test_pantalla_del_lanzador_responde_solo_en_loopback(proyecto):
    import threading
    import urllib.request
    p, _ = proyecto
    assert L.main(["revisar", str(p), "--idioma", "es"], abrir=lambda _u: None) == 0
    pan = L.preparar_aprobar(p.resolve(), "es")
    assert ipaddress.IPv4Address(pan.httpd.server_address[0]) in ipaddress.IPv4Network("127.0.0.0/8")
    hilo = threading.Thread(target=pan.servir, daemon=True)
    hilo.start()
    try:
        abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())
        r = abridor.open(pan.url, timeout=10)
        assert r.status == 200 and r.url == pan.origen + "/"
    finally:
        pan.cerrar()
        hilo.join(10)


def test_lanzador_corre_desde_el_acomodo_del_zip(armado, tmp_path):
    """Se saca `paquetes/` del zip y se corre el lanzador con `-I` (sin el repo en la ruta): revisar abre el panel."""
    a = armado[0]
    with zipfile.ZipFile(a) as z:
        for n in z.namelist():
            if n.startswith("Tepantli/python/paquetes/tepantli") and ".pyd" not in n:
                z.extract(n, tmp_path)
    paq = tmp_path / "Tepantli" / "python" / "paquetes"
    p = tmp_path / "proyecto"
    shutil.copytree(DEMO, p)
    codigo = ("import sys; sys.path.insert(0, sys.argv[1]); import tepantli_escritorio as t, tepantli; "
              "assert tepantli.__file__.startswith(sys.argv[1]); ab = []; "
              "rc = t.main(['revisar', sys.argv[2], '--idioma', 'en'], abrir=ab.append); print(rc, ab, t.carpeta_app())")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    r = subprocess.run([sys.executable, "-I", "-c", codigo, str(paq), str(p)], capture_output=True, text=True,
                       timeout=180, cwd=tmp_path, env=env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("0 [") and "index.html" in r.stdout and str(tmp_path / "Tepantli") in r.stdout


def test_guias_es_en_pares():
    es = (ESCANER / "escritorio" / "LEEME.md").read_text(encoding="utf-8")
    en = (ESCANER / "escritorio" / "LEEME.en.md").read_text(encoding="utf-8")
    for t in (es, en):
        assert [ln[:2] for ln in t.splitlines() if ln[:2] in ("1.", "2.", "3.", "4.", "5.", "6.")] == ["1.", "2.", "3.", "4.", "5."]
        assert "Tepantli.bat" in t and "Tepantli-aprobar.bat" in t and "127.x.x.x" in t
    assert es.count("## ") == en.count("## ")
    assert "Tu código nunca sale de tu computadora" in es and "Your code never leaves your computer" in en
    assert "clave" not in es.lower() and "certificado" not in es.lower() and "garantizado" not in es.lower()


def test_armador_sin_red():
    """`hacer_zip_windows.py` no baja nada: solo comprueba huellas de archivos ya bajados."""
    texto = (ESCANER / "hacer_zip_windows.py").read_text(encoding="utf-8")
    mods = _importados(texto)
    # subprocess: excepción para S52-E5, solo para ejecutar `git` (se comprueba abajo); nada de red
    assert not {m for m in mods if m.split(".")[0] in RED - {"subprocess"} or m == "__import__"}, mods
    llamadas = [n for n in ast.walk(ast.parse(texto)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess"]
    assert len(llamadas) == 1 and llamadas[0].func.attr == "run"
    assert ast.literal_eval(llamadas[0].args[0].elts[0]) == "git"


# --- S52-E1 (REVISOR, ronda 34): inyección de comandos por el nombre de la carpeta arrastrada sobre el .bat ---

def test_bat_no_pasa_la_carpeta_por_cmd(armado):
    """El Explorador no pone comillas a `C:\\x\\a&calc`: con `%*` cmd.exe ejecutaría `calc`. Los .bat no usan `%*`/`%1`,
    copian la línea cruda con expansión retrasada y terminan con `exit` (lo que venga tras un `&` nunca corre)."""
    for n in ("Tepantli.bat", "Tepantli-aprobar.bat"):
        t = _leer(armado[0], f"Tepantli/{n}").decode("ascii")
        lineas = [x for x in t.split("\r\n") if x and not x.lower().startswith(("rem ", "@echo"))]
        assert lineas == ["setlocal EnableDelayedExpansion", 'set "TEPANTLI_LINEA=!cmdcmdline!"',
                          "setlocal DisableDelayedExpansion", lineas[3], "exit"], lineas
        assert lineas[3].startswith('start "" "%~dp0python\\pythonw.exe" -E -s -B ')
        for prohibido in ("%*", "%1", "%~1", "%2", "!"):
            assert prohibido not in lineas[3]


@pytest.mark.parametrize("linea,esperada", [
    (r'C:\Windows\system32\cmd.exe /c ""C:\Apps\Tepantli\Tepantli.bat" C:\x\proyecto&calc"', r"C:\x\proyecto&calc"),
    (r'C:\Windows\system32\cmd.exe /c ""C:\Mis Apps\Tepantli\Tepantli.bat" "C:\x\mi proyecto & calc""',
     r"C:\x\mi proyecto & calc"),
    (r'cmd.exe /c ""C:\T\TEPANTLI.BAT" C:\x\a%PATH%^b,c;d=e"', r"C:\x\a%PATH%^b,c;d=e"),
    (r'cmd.exe /c C:\T\Tepantli.bat C:\x\a&b', r"C:\x\a&b"),
    (r'C:\Windows\system32\cmd.exe /c ""C:\T\Tepantli.bat" "', None),   # doble clic sin carpeta
    (r'"C:\Windows\system32\cmd.exe"', None),                             # desde una consola
    ("", None),
    (None, None),
])
def test_carpeta_de_linea(linea, esperada):
    assert L.carpeta_de_linea(linea, "revisar") == esperada


def test_carpeta_de_linea_varias_se_rechaza():
    with pytest.raises(L.VariasCarpetas):
        L.carpeta_de_linea(r'cmd.exe /c ""C:\T\Tepantli.bat" C:\a "C:\b c""', "revisar")


def test_lanzador_usa_la_linea_cruda_con_ampersand(proyecto, tmp_path, monkeypatch):
    """Carpeta real con `&` y `%` en el nombre: el lanzador la revisa entera (no `C:\\x\\a`) y nada se ejecuta."""
    p, app = proyecto
    rara = tmp_path / "pro&calc%PATH%^x"
    shutil.copytree(p, rara)
    linea = f'C:\\Windows\\system32\\cmd.exe /c ""{app}\\Tepantli.bat" {rara}"'
    monkeypatch.setenv(L.VARIABLE_LINEA, linea)
    abiertos = []
    assert L.main(["revisar", "--linea", "--idioma", "es"], abrir=abiertos.append) == 0
    assert abiertos == [str(rara.resolve() / ".pqc" / "app" / "index.html")]
    monkeypatch.setenv(L.VARIABLE_LINEA, f'cmd.exe /c ""{app}\\Tepantli.bat" {rara} {p}"')
    abiertos.clear()
    assert L.main(["revisar", "--linea", "--idioma", "es"], abrir=abiertos.append) == 2
    assert abiertos == [str(app / L.ERROR)]
    assert "una sola carpeta" in (app / L.ERROR).read_text(encoding="utf-8")


# ---- Segunda pasada (R34, APP): S52-E2, E3, E5, E7 ----

def test_lanzador_no_cambia_el_directorio_a_la_carpeta_revisada(proyecto, monkeypatch):
    """S52-E2: ni `revisar` ni `aprobar` hacen chdir (el directorio de trabajo no es la carpeta revisada)."""
    p, app = proyecto
    cwd0 = os.getcwd()
    llamadas = []
    monkeypatch.setattr(os, "chdir", lambda r: llamadas.append(r))
    assert L.main(["revisar", str(p), "--idioma", "es"], abrir=lambda x: None) == 0
    pan = L.preparar_aprobar(p.resolve(), "es")
    pan.httpd.server_close()
    assert llamadas == [] and os.getcwd() == cwd0
    assert (p / ".pqc" / "app" / "index.html").is_file()
    texto = (ESCANER / "escritorio" / "tepantli_escritorio.py").read_text(encoding="utf-8")
    assert "os.chdir(" not in "\n".join(ln for ln in texto.splitlines() if not ln.lstrip().startswith(("#", '"""')))


def test_dll_endurecida_solo_en_windows(proyecto, monkeypatch):
    """S52-E2: en win32 se llama SetDllDirectoryW("") y SetDefaultDllDirectories; en Linux no pasa nada ni falla."""
    import types as T
    llamadas = []
    k = T.SimpleNamespace(SetDllDirectoryW=lambda x: llamadas.append(("dir", x)),
                          SetDefaultDllDirectories=lambda x: llamadas.append(("def", x)))
    falso = T.SimpleNamespace(windll=T.SimpleNamespace(kernel32=k))
    monkeypatch.setitem(sys.modules, "ctypes", falso)
    monkeypatch.setattr(sys, "platform", "linux")
    assert L.endurecer_dlls() is False and llamadas == []
    monkeypatch.setattr(sys, "platform", "win32")
    assert L.endurecer_dlls() is True
    assert llamadas == [("dir", ""), ("def", 0x1000)]
    # main() lo llama al arrancar
    llamadas.clear()
    p, app = proyecto
    L.main(["revisar"], abrir=lambda x: None)
    assert llamadas[:1] == [("dir", "")]
    # si la API no existe (o falla), no se cae
    monkeypatch.setitem(sys.modules, "ctypes", T.SimpleNamespace())
    assert L.endurecer_dlls() is False


def _repo_falso(tmp_path):
    r = tmp_path / "repo"
    (r / "tepantli").mkdir(parents=True)
    (r / "tepantli" / "a.py").write_bytes(b"x = 1\n")   # R45: bytes, no texto (en Windows write_text pone CRLF)
    env = ["-c", "user.name=t", "-c", "user.email=t@t"]
    for c in (["init", "-q"], ["add", "."], [*env, "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(r), *c], check=True, capture_output=True)
    return r


def test_armado_toma_tepantli_de_git_y_falla_si_esta_sucio(tmp_path, monkeypatch):
    """S52-E5: sale lo commiteado; cambios sin commitear o archivos nuevos hacen fallar el armado, nombrándolos."""
    r = _repo_falso(tmp_path)
    monkeypatch.setattr(H, "AQUI", r)
    assert H._tepantli() == [("tepantli/a.py", b"x = 1\n")]
    (r / "tepantli" / ".env").write_text("SECRETO=1\n")
    with pytest.raises(H.ErrorArmado, match=r"(?s)sin commitear.*\.env"):
        H._tepantli()
    (r / "tepantli" / ".env").unlink()
    (r / "tepantli" / "a.py").write_text("x = 2\n")
    with pytest.raises(H.ErrorArmado, match="sin commitear"):
        H._tepantli()


def test_armado_da_los_mismos_bytes_con_autocrlf(tmp_path, monkeypatch):
    """R45: con core.autocrlf=true (lo normal en Git for Windows) `git archive` convertía LF en CRLF; el armado lee los
    objetos de git tal cual, así que el zip es igual en Windows y en Linux."""
    r = _repo_falso(tmp_path)
    subprocess.run(["git", "-C", str(r), "config", "core.autocrlf", "true"], check=True, capture_output=True)
    ar = subprocess.run(["git", "-C", str(r), "archive", "--format=tar", "HEAD"], check=True, capture_output=True).stdout
    assert b"x = 1\r\n" in ar          # así se ve en Windows lo que daba `git archive`
    monkeypatch.setattr(H, "AQUI", r)
    assert H._tepantli() == [("tepantli/a.py", b"x = 1\n")]


def test_armado_sin_git_falla(tmp_path, monkeypatch):
    (tmp_path / "tepantli").mkdir()
    monkeypatch.setattr(H, "AQUI", tmp_path)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(H.ErrorArmado):
        H._tepantli()


def test_historial_ajeno_avisa_en_el_panel(proyecto, tmp_path):
    """S52-E7: .pqc/historial que ya estaba en una carpeta que esta máquina nunca revisó -> franja; la segunda vez, no."""
    p, app = proyecto
    ajena = tmp_path / "ajena"
    shutil.copytree(p, ajena)
    assert L.main(["revisar", str(p), "--idioma", "es"], abrir=lambda x: None) == 0
    shutil.rmtree(ajena)
    shutil.copytree(p, ajena)            # carpeta con .pqc/historial hecho "por otro"
    shutil.rmtree(p / ".pqc")
    (p / ".pqc").mkdir()
    index = ajena / ".pqc" / "app" / "index.html"
    assert L.main(["revisar", str(ajena), "--idioma", "es"], abrir=lambda x: None) == 0
    assert "<section class=\"aviso-historial\"" in index.read_text(encoding="utf-8") and "no lo generó esta computadora" in index.read_text(encoding="utf-8")
    assert L.main(["revisar", str(ajena), "--idioma", "en"], abrir=lambda x: None) == 0
    assert "no lo generó" not in index.read_text(encoding="utf-8") and "was not created by this computer" not in index.read_text(encoding="utf-8")   # ya la reviso esta máquina
    # carpeta limpia: nunca avisa
    limpia = tmp_path / "limpia"
    shutil.copytree(DEMO, limpia)
    assert not (limpia / ".pqc").exists()
    assert L.main(["revisar", str(limpia), "--idioma", "en"], abrir=lambda x: None) == 0
    assert "<section class=\"aviso-historial\"" not in (limpia / ".pqc" / "app" / "index.html").read_text(encoding="utf-8")


def test_guias_dicen_donde_descomprimir():
    es = (ESCANER / "escritorio" / "LEEME.md").read_text(encoding="utf-8")
    en = (ESCANER / "escritorio" / "LEEME.en.md").read_text(encoding="utf-8")
    assert "no en la raíz del disco (C:) ni en carpetas compartidas" in es
    assert "not in the root of the drive (C:) or in shared folders" in en


# ------------------------------------------------------------------ S52-E6: uniones de directorio (junctions)
def test_s52_e6_union_con_isjunction_se_rechaza(tmp_path, monkeypatch):
    d = tmp_path / "real"
    d.mkdir()
    assert L.carpeta_valida(str(d), "es") == d.resolve()
    if hasattr(os.path, "isjunction"):
        monkeypatch.setattr(os.path, "isjunction", lambda p: str(p) == str(d))
    else:
        monkeypatch.setattr(os.path, "isjunction", lambda p: str(p) == str(d), raising=False)
    with pytest.raises(ValueError):
        L.carpeta_valida(str(d), "es")


def test_s52_e6_respaldo_por_atributos_reparse_point(tmp_path, monkeypatch):
    """Python 3.10/3.11 (sin os.path.isjunction): FILE_ATTRIBUTE_REPARSE_POINT en lstat().st_file_attributes."""
    d = tmp_path / "real"
    d.mkdir()
    monkeypatch.delattr(os.path, "isjunction", raising=False)
    real = os.lstat

    class St:
        def __init__(self, st, attrs):
            self._st, self.st_file_attributes = st, attrs

        def __getattr__(self, n):
            return getattr(self._st, n)
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: St(real(p), 0x410))   # directorio + reparse point
    with pytest.raises(ValueError):
        L.carpeta_valida(str(d), "en")
    monkeypatch.setattr(os, "lstat", lambda p, *a, **k: St(real(p), 0x10))    # directorio normal
    assert L.carpeta_valida(str(d), "en") == d.resolve()


@requiere_py_del_zip
def test_pyc_reproducible_y_sin_revisar_fuente():
    """R44/O-093: el .pyc es de huella (UNCHECKED_HASH): mismo resultado siempre y no depende de la fecha del .py."""
    import importlib.util
    a = H._compilar("x/m.py", b"X = 1\n")
    assert a == H._compilar("x/m.py", b"X = 1\n")
    assert a[:4] == importlib.util.MAGIC_NUMBER
    assert int.from_bytes(a[4:8], "little") == 0b01     # bit 0: basado en huella; bit 1 (revisar) apagado
    assert a[8:16] == importlib.util.source_hash(b"X = 1\n")
    assert H._pyc_de("a/b.py", b"")[0] == "a/__pycache__/b.cpython-313.pyc"
    assert H._pyc_de("b.py", b"")[0] == "__pycache__/b.cpython-313.pyc"
    with pytest.raises(H.ErrorArmado):
        H._compilar("mal.py", b"def (:\n")


def test_python_de_otra_version_no_precompila(monkeypatch):
    monkeypatch.setattr(H.sys, "version_info", (3, 12, 0))
    with pytest.raises(H.ErrorArmado):
        H._compilar("x.py", b"")
