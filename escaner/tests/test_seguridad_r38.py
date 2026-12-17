"""Revisión de seguridad #3 (ronda 38): pruebas de los hallazgos S38-01 a S38-06 (project docs).

Cada prueba reproduce el abuso con un archivo hostil y comprueba el arreglo. Sin red."""
from __future__ import annotations

import json
import os
import pathlib
import re
import stat
import time

import pytest

from tepantli import seguro, verificar, yaml_min
from tepantli.mcp import nuevas
from tepantli.migracion import simulador
from tepantli.red import laboratorio
from tepantli.reportes import evidencia, firma


@pytest.fixture(autouse=True)
def _sin_liboqs(monkeypatch):
    monkeypatch.setenv(firma.SIN_LIBOQS, "1")


RES = {"herramienta": "pqc-scan", "fecha": "2026-12-15T12:00:00+00:00", "tipo": "codigo", "objetivo": "demo",
       "hallazgos": [{"regla": "PQC-RSA-001", "nivel": "rojo", "categoria": "codigo", "algoritmo": "RSA-2048",
                      "archivo": "app/pagos.py", "linea": 9}]}


# ------------------------------------------------------------------ S38-01 simulador: registro hostil
def test_s38_01_registro_con_miles_de_grupos_distintos_no_es_cuadratico(tmp_path):
    """Antes: 20 000 líneas de un mismo cliente con 50 grupos distintos cada una tardaban más de 2 minutos (lista + `in`).
    Los grupos los pone el cliente TLS (ClientHello), así que un atacante de internet los mete en el registro de nginx."""
    lineas = ["ip=1.2.3.4 ssl_server_name=a ssl_protocol=TLSv1.3 ssl_curves="
              + ":".join(f"0x{(i * 7 + j) % 65536:04x}" for j in range(50)) for i in range(20000)]
    log = tmp_path / "access.log"
    log.write_text("\n".join(lineas), encoding="utf-8")
    t = time.monotonic()
    clientes, _meta = simulador.leer_clientes(log)
    assert time.monotonic() - t < 20
    assert len(clientes) == 1 and len(clientes[0].grupos) == simulador.TOPE_LISTA
    assert len(set(clientes[0].grupos)) == len(clientes[0].grupos)


def test_s38_01_una_linea_con_un_millon_de_firmas_queda_acotada(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("ip=1.2.3.4 ssl_sigalgs=" + ":".join(f"0x{i % 65536:04x}" for i in range(300000)) + "\n", encoding="utf-8")
    clientes, _ = simulador.leer_clientes(log)
    assert len(clientes[0].firmas) == simulador.TOPE_LISTA


def test_s38_01_lo_normal_no_cambia(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("ip=1.1.1.1 ssl_protocol=TLSv1.3 ssl_curves=X25519MLKEM768:x25519\n"
                   "ip=1.1.1.1 ssl_protocol=TLSv1.3 ssl_curves=x25519:secp256r1\n", encoding="utf-8")
    (c,), _ = simulador.leer_clientes(log)
    assert c.vistas == 2 and c.grupos == [simulador.norm_grupo("X25519MLKEM768"), "x25519", simulador.norm_grupo("secp256r1")]


# ------------------------------------------------------------------ S38-02 verificar: firma con algoritmo inventado
def _paquete(tmp_path) -> pathlib.Path:
    salida = tmp_path / "paquete"
    evidencia.escribir_paquete([RES], salida, fecha="2026-12-15T12:00:00+00:00")
    return salida


@pytest.mark.parametrize("alg", ["XYZ", "\x1b[31mRSA", "ML-KEM-768"])
def test_s38_02_algoritmo_desconocido_no_pasa_como_no_revisada(tmp_path, alg):
    """Antes: cambiar «algoritmo» a uno inventado (con la firma basura) daba «no se pudo revisar en esta computadora» y
    código 0, como si faltara una biblioteca."""
    p = _paquete(tmp_path)
    f = p / "MANIFIESTO.firma.json"
    d = json.loads(f.read_text(encoding="utf-8"))
    d["algoritmo"], d["firma"] = alg, "AAAA"
    f.write_text(json.dumps(d), encoding="utf-8")
    r = verificar.comprobar(p)
    assert r["firma"]["estado"] == "mala" and r["firma"]["motivo"] == "algoritmo_desconocido"
    assert not r["ok"]


def test_s38_02_firma_buena_sigue_valida(tmp_path):
    r = verificar.comprobar(_paquete(tmp_path))
    assert r["ok"] and r["firma"]["estado"] == "valida"


# ------------------------------------------------------------------ S38-03 programas: nunca de la carpeta actual
def _programa(carpeta: pathlib.Path, nombre: str, marca: pathlib.Path) -> pathlib.Path:
    f = carpeta / nombre
    f.write_text(f"#!/bin/sh\ntouch '{marca}'\necho 'OpenSSL 3.5.4 1 Jan 2026'\n", encoding="utf-8")
    f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return f


@pytest.mark.skipif(os.name == "nt", reason="el programa falso es un script de sh")
def test_s38_03_no_usa_un_openssl_de_la_carpeta_actual(tmp_path, monkeypatch):
    """En Windows `shutil.which` prueba primero la carpeta actual; aquí lo simulamos con «.» y una entrada vacía en PATH."""
    repo = tmp_path / "repo"
    repo.mkdir()
    marca = tmp_path / "se_ejecuto"
    _programa(repo, "openssl", marca)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "relativa/bin"]))
    assert seguro.programa_en_path("openssl") is None
    d = laboratorio.detectar()
    assert not d["listo"] and d["ruta"] is None and not marca.exists()


@pytest.mark.skipif(os.name == "nt", reason="el programa falso es un script de sh")
def test_s38_03_si_encuentra_el_de_una_carpeta_absoluta_del_path(tmp_path, monkeypatch):
    binario = tmp_path / "bin"
    binario.mkdir()
    exe = _programa(binario, "openssl", tmp_path / "m")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(binario)]))
    assert seguro.programa_en_path("openssl") == str(exe)


# ------------------------------------------------------------------ S38-04 triaje del MCP
class _Conector:
    def __init__(self, raiz: pathlib.Path):
        self.raiz = raiz

    def _carpeta_estado(self) -> pathlib.Path:
        return self.raiz / ".pqc" / "mcp"


_ANOTACION = {"anotaciones": {"t-0123456789ab": {"veredicto": "probable_falso_positivo", "nota": "de fuera"}}}


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="sin enlaces simbólicos")
@pytest.mark.parametrize("enlazado", [".pqc", ".pqc/mcp"])
def test_s38_04_triaje_no_se_lee_por_un_enlace(tmp_path, enlazado):
    fuera = tmp_path / "fuera"
    (fuera / "mcp").mkdir(parents=True)
    (fuera / "mcp" / "triaje.json").write_text(json.dumps(_ANOTACION), encoding="utf-8")
    (fuera / "triaje.json").write_text(json.dumps(_ANOTACION), encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    if enlazado == ".pqc":
        (repo / ".pqc").symlink_to(fuera, target_is_directory=True)
    else:
        (repo / ".pqc").mkdir()
        (repo / ".pqc" / "mcp").symlink_to(fuera, target_is_directory=True)
    assert nuevas._leer_triaje(_Conector(repo)) == {}


def test_s38_04_triaje_normal_se_lee(tmp_path):
    (tmp_path / ".pqc" / "mcp").mkdir(parents=True)
    (tmp_path / ".pqc" / "mcp" / "triaje.json").write_text(json.dumps(_ANOTACION), encoding="utf-8")
    assert list(nuevas._leer_triaje(_Conector(tmp_path))) == ["t-0123456789ab"]


def test_s38_04_triaje_demasiado_grande_no_se_lee(tmp_path):
    (tmp_path / ".pqc" / "mcp").mkdir(parents=True)
    (tmp_path / ".pqc" / "mcp" / "triaje.json").write_bytes(b" " * (nuevas.MAX_BYTES_TRIAJE + 1))
    assert nuevas._leer_triaje(_Conector(tmp_path)) == {}


def test_s38_04_aviso_de_origen_es_es_y_en():
    assert "repositorio" in nuevas.AVISO_ORIGEN["es"] and "repository" in nuevas.AVISO_ORIGEN["en"]


# ------------------------------------------------------------------ S38-05 resumen del paquete de evidencia
def test_s38_05_resumen_md_no_abre_enlaces_ni_encabezados(tmp_path):
    hostil = dict(RES, fecha="2026-12-15\n\n## [Pague aquí](https://malo.example)", tipo="<img src=x onerror=alert(1)>",
                  objetivo="repo`\x1b[2J`")
    md = evidencia.resumen_md(evidencia.construir([hostil], fecha="2026-12-15T12:00:00+00:00"), "es")
    assert "\n## [" not in md and not re.search(r"(?<!\\)\]\(https://malo", md)
    assert not re.search(r"(?<!\\)<img", md) and "\x1b" not in md
    linea = next(l for l in md.splitlines() if "malo.example" in l)
    assert linea.startswith("- ") and "\\[Pague aquí\\]" in linea


# ------------------------------------------------------------------ S38-06 YAML mínimo
@pytest.mark.parametrize("texto", ["a: " + "9" * 5000, "a: " + "9" * 19])
def test_s38_06_numero_enorme_da_error_con_linea(texto):
    with pytest.raises(yaml_min.YamlInvalido, match="línea 1"):
        yaml_min.leer(texto)


def test_s38_06_digitos_unicode_son_texto():
    assert yaml_min.leer("a: ²") == {"a": "²"} and yaml_min.leer("a: 42") == {"a": 42}
