"""Licencia sin conexión (O-054): firma, alteración, vencimiento, llave ajena, formato, tamaño, fechas límite."""
from __future__ import annotations

import ast
import base64
import datetime as dt
import json
import pathlib
import socket

import pytest

from tepantli.app import licencia as L
from licencia_dev import emitir, generar_llaves  # tests/licencia_dev.py (fuera del paquete)

RAIZ = pathlib.Path(__file__).resolve().parents[1] / "tepantli"
HOY = dt.date(2026, 12, 17)


@pytest.fixture(scope="module")
def llaves():
    return generar_llaves()


def _emitir(priv, **kw):
    base = dict(id="T-1", para="Empresa de prueba", funciones=["panel", "reportes"],
                emitida="2026-12-01", vence="2027-12-01")
    base.update(kw)
    return emitir(priv, **base)


def _firmar(priv, datos):
    firma = base64.b64encode(priv.sign(L.bytes_canonicos(datos))).decode()
    return json.dumps({"licencia": datos, "algoritmo": "Ed25519", "firma": firma}).encode()


def test_valida(llaves):
    priv, pub = llaves
    r = L.verificar_bytes(_emitir(priv), pub, HOY)
    assert r.estado == L.VALIDA and r.activa and r.permite("panel") and not r.permite("otra")
    assert r.para == "Empresa de prueba" and r.vence == "2027-12-01"
    assert "válida" in r.mensaje_es and "Valid" in r.mensaje_en


def test_alterada(llaves):
    priv, pub = llaves
    doc = json.loads(_emitir(priv))
    doc["licencia"]["vence"] = "2099-01-01"
    assert L.verificar_bytes(json.dumps(doc).encode(), pub, HOY).estado == L.ALTERADA
    doc = json.loads(_emitir(priv))
    doc["licencia"]["funciones"].append("arreglos")
    r = L.verificar_bytes(json.dumps(doc).encode(), pub, HOY)
    assert r.estado == L.ALTERADA and not r.permite("arreglos")
    doc = json.loads(_emitir(priv))
    doc["firma"] = base64.b64encode(b"x" * 64).decode()
    assert L.verificar_bytes(json.dumps(doc).encode(), pub, HOY).estado == L.ALTERADA


def test_otra_llave(llaves):
    priv, pub = llaves
    _, otra_pub = generar_llaves()
    assert L.verificar_bytes(_emitir(priv), otra_pub, HOY).estado == L.ALTERADA


def test_fechas_limite(llaves):
    priv, pub = llaves
    lic = _emitir(priv, vence="2026-12-17")
    assert L.verificar_bytes(lic, pub, dt.date(2026, 12, 17)).estado == L.VALIDA  # el último día aún vale
    assert L.verificar_bytes(lic, pub, dt.date(2026, 12, 18)).estado == L.VENCIDA
    r = L.verificar_bytes(lic, pub, dt.date(2030, 1, 1))
    assert not r.activa and "venció" in r.mensaje_es and "expired" in r.mensaje_en
    assert L.verificar_bytes(_emitir(priv, emitida="2026-12-17", vence="2026-12-17"), pub, HOY).activa
    assert L.verificar_bytes(_emitir(priv, emitida="2026-12-17", vence="2026-12-16"), pub, HOY).estado == L.INVALIDA
    assert L.verificar_bytes(_emitir(priv, vence="2026-02-30"), pub, HOY).estado == L.INVALIDA


@pytest.mark.parametrize("contenido", [
    b"", b"no es json", b"[]", b"{}", b"null", b'{"licencia": 1, "algoritmo": "Ed25519", "firma": "AA=="}',
    b"\xff\xfe\x00", b'{"licencia":{},"algoritmo":"RSA","firma":"AA=="}',
    b'{"licencia":{},"algoritmo":"Ed25519","firma":5}', b'{"licencia":{},"algoritmo":"Ed25519","firma":"!!!"}',
    b"[" * 10000, b'{"a":' * 3000,
])
def test_formato_raro(llaves, contenido):
    _, pub = llaves
    r = L.verificar_bytes(contenido, pub, HOY)
    assert r.estado in (L.INVALIDA, L.ALTERADA) and not r.activa
    assert r.mensaje_es and r.mensaje_en


def test_campos_extra_o_formato_distinto(llaves):
    priv, pub = llaves
    doc = json.loads(_emitir(priv))
    doc["extra"] = 1
    assert L.verificar_bytes(json.dumps(doc).encode(), pub, HOY).estado == L.INVALIDA
    base = json.loads(_emitir(priv))["licencia"]
    for malo in (dict(base, formato=2), dict(base, funciones="panel"), dict(base, extra=1), dict(base, para="")):
        assert L.verificar_bytes(_firmar(priv, malo), pub, HOY).estado == L.INVALIDA


def test_tamano_enorme(llaves, tmp_path):
    priv, pub = llaves
    enorme = _emitir(priv) + b" " * (L.TAMANO_MAXIMO + 1)
    assert L.verificar_bytes(enorme, pub, HOY).estado == L.INVALIDA
    p = tmp_path / "grande.pqclic"
    p.write_bytes(enorme)
    assert L.verificar_archivo(p, pub, HOY).estado == L.INVALIDA
    assert L.verificar_bytes(_emitir(priv, funciones=[f"f{i}" for i in range(L.MAX_FUNCIONES + 1)]), pub, HOY).estado == L.INVALIDA
    assert L.verificar_bytes(_emitir(priv, para="x" * (L.MAX_TEXTO + 1)), pub, HOY).estado == L.INVALIDA


def test_archivo_ausente_y_enlace(llaves, tmp_path):
    priv, pub = llaves
    assert L.verificar_archivo(tmp_path / "no.pqclic", pub, HOY).estado == L.AUSENTE
    real = tmp_path / "real.pqclic"
    real.write_bytes(_emitir(priv))
    assert L.verificar_archivo(real, pub, HOY).estado == L.VALIDA
    enlace = tmp_path / "enlace.pqclic"
    enlace.symlink_to(real)
    assert not L.verificar_archivo(enlace, pub, HOY).activa  # no se siguen enlaces simbólicos
    assert L.verificar_archivo(tmp_path, pub, HOY).estado == L.INVALIDA  # carpeta


def test_sin_llave_de_produccion_no_hay_licencia_valida(llaves):
    priv, _ = llaves
    assert L.LLAVE_PUBLICA_PRODUCCION is None  # por definir con el titular del proyecto
    assert not L.verificar_bytes(_emitir(priv), None, HOY).activa
    assert L.verificar_bytes(None, None, HOY).estado == L.AUSENTE


def test_no_usa_red(llaves, monkeypatch):
    priv, pub = llaves

    def _prohibido(*a, **k):
        raise AssertionError("la verificación de licencia no puede usar red")
    for nombre in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, nombre, _prohibido)
    assert L.verificar_bytes(_emitir(priv), pub, HOY).activa


def _importados(archivo):
    nombres = set()
    for n in ast.walk(ast.parse(archivo.read_text(encoding="utf-8"))):
        if isinstance(n, ast.Import):
            nombres |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            nombres.add(("." * n.level) + (n.module or ""))
            nombres |= {(n.module or "") + "." + a.name for a in n.names}
    return nombres


def test_el_modulo_no_importa_red():
    prohibidos = {"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp", "socketserver"}
    for archivo in (RAIZ / "app" / "licencia.py", pathlib.Path(__file__).with_name("licencia_dev.py")):
        for m in _importados(archivo):
            assert m.split(".")[0] not in prohibidos, (archivo.name, m)


def test_el_escaner_gratis_nunca_depende_de_la_licencia():
    """Ningún módulo del paquete (salvo la propia licencia) importa tepantli.app.licencia*."""
    for archivo in RAIZ.rglob("*.py"):
        rel = archivo.relative_to(RAIZ).as_posix()
        if rel == "app/licencia.py":
            continue
        for m in _importados(archivo):
            assert not m.rstrip(".").endswith("app.licencia"), (rel, m)
            assert m.lstrip(".") != "licencia", (rel, m)


def test_escaner_codigo_funciona_con_licencia_rota(tmp_path, monkeypatch, capsys):
    """El comando gratis corre igual con un archivo de licencia basura al lado."""
    from tepantli.cli import main
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    (tmp_path / "licencia.pqclic").write_bytes(b"basura")
    monkeypatch.chdir(tmp_path)
    assert main(["codigo", str(tmp_path)]) in (0, 1, 2)
    assert capsys.readouterr().out


NOMBRES_EMISOR = ("licencia_dev", "emisor", "emitir", "firmador", "signer", "issuer")


def _es_emisor(rel: str) -> bool:
    base = pathlib.PurePosixPath(rel).name.lower()
    return base.endswith((".pem", ".key")) or any(n in base for n in NOMBRES_EMISOR)


def test_ningun_emisor_ni_llave_privada_dentro_del_paquete():
    """R34.2: el emisor de licencias no viaja en `tepantli/` (se ve en el código y en la rueda)."""
    for archivo in RAIZ.rglob("*"):
        if archivo.is_file() and "__pycache__" not in archivo.parts:
            rel = archivo.relative_to(RAIZ).as_posix()
            assert not _es_emisor(rel), f"{rel}: un emisor o llave privada no va dentro de tepantli/"


@pytest.mark.slow
def test_la_rueda_construida_no_trae_emisor(tmp_path):
    import subprocess
    import sys
    import zipfile
    fuente = RAIZ.parent
    r = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-q", "-w", str(tmp_path), str(fuente)],
                       capture_output=True, text=True, timeout=300)
    ruedas = list(tmp_path.glob("*.whl"))
    if r.returncode != 0 or not ruedas:
        pytest.skip("no se pudo construir la rueda aquí (sin setuptools/wheel): " + r.stderr[-200:])
    with zipfile.ZipFile(ruedas[0]) as z:
        malos = [n for n in z.namelist() if _es_emisor(n)]
    assert not malos, malos
