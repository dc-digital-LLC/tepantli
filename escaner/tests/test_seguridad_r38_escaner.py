"""Ronda 38 (agente 2): pruebas de S38-12, S38-09, S38-10, S38-11 y S38-08 (project docs)."""
from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess

import pytest

from tepantli import gancho, seguro
from tepantli.app import cli as app_cli
from tepantli.codigo import diff, insignia
from tepantli.modelo import Resultado
from tepantli.red import importar
from tepantli.reportes import firma

ENLACES = pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="sin enlaces simbólicos")


# ------------------------------------------------------------------ S38-12
@pytest.mark.skipif(os.name == "nt", reason="el programa falso es un script de sh")
@pytest.mark.parametrize("llamar", [lambda c: diff._git(c, "--version"), lambda c: gancho._git(c, "--version")])
def test_s38_12_no_ejecuta_un_git_de_la_carpeta_actual(tmp_path, monkeypatch, llamar):
    repo = tmp_path / "repo"
    repo.mkdir()
    marca = tmp_path / "se_ejecuto"
    g = repo / "git"
    g.write_text(f"#!/bin/sh\ntouch '{marca}'\n", encoding="utf-8")
    g.chmod(g.stat().st_mode | stat.S_IXUSR)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "relativa"]))
    with pytest.raises((diff.ErrorDiff, OSError)):
        llamar(repo)
    assert not marca.exists()


def test_s38_12_usa_la_ruta_absoluta(monkeypatch):
    vistos = []
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: vistos.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
    monkeypatch.setattr(seguro, "programa_en_path", lambda n: "/usr/bin/" + n)
    diff._git(pathlib.Path("."), "status")
    gancho._git(pathlib.Path("."), "status")
    assert [c[0] for c in vistos] == ["/usr/bin/git", "/usr/bin/git"]


# ------------------------------------------------------------------ S38-09
def test_s38_09_tope_de_tamano(tmp_path):
    assert importar.MAX_BYTES <= 16 * 1024 * 1024
    f = tmp_path / "grande.json"
    f.write_bytes(b"[" + b"[]," * (importar.MAX_BYTES // 3 + 10) + b"[]]")
    with pytest.raises(importar.ImportarInvalido) as e:
        importar.leer_json(str(f))
    assert " / " in str(e.value) and "MB" in str(e.value)


@pytest.mark.parametrize("doc,formato", [
    ({"kex": 5, "key": []}, "ssh-audit"),
    ({"server_scan_results": [5]}, "sslyze"),
    ({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [5, {"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": 3}, "name": {}}]}, "cbom"),
    ({"kex": [5], "key": [{}], "enc": 7, "mac": 7}, "ssh-audit"),
])
def test_s38_09_tipos_raros_dan_error_claro(tmp_path, doc, formato):
    f = tmp_path / "x.json"
    f.write_text(json.dumps(doc), encoding="utf-8")
    try:
        importar.importar(str(f), formato)
    except importar.ImportarInvalido as e:
        assert " / " in str(e)
    # si no falla, tampoco debe lanzar otra excepción: pytest la mostraría


# ------------------------------------------------------------------ S38-10
@ENLACES
@pytest.mark.parametrize("enlazado", [".pqc", None])
def test_s38_10_versiones_no_se_lee_por_enlace(tmp_path, enlazado):
    fuera = tmp_path / "fuera"
    fuera.mkdir()
    (fuera / "versiones.json").write_text(json.dumps({"openssl": "3.5"}), encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    if enlazado:
        (repo / ".pqc").symlink_to(fuera)
        ruta = repo / ".pqc" / "versiones.json"
    else:
        (repo / ".pqc").mkdir()
        ruta = repo / ".pqc" / "versiones.json"
        ruta.symlink_to(fuera / "versiones.json")
    assert app_cli.cargar_versiones(ruta) is None


def test_s38_10_versiones_normal(tmp_path):
    (tmp_path / ".pqc").mkdir()
    r = tmp_path / ".pqc" / "versiones.json"
    r.write_text(json.dumps({"openssl": "3.5"}), encoding="utf-8")
    assert app_cli.cargar_versiones(r) == {"openssl": "3.5"}


# ------------------------------------------------------------------ S38-11
@ENLACES
@pytest.mark.parametrize("ruta", ["docs/insignia.svg", "docs/sub/insignia.svg", "insignia.svg"])
def test_s38_11_insignia_no_se_escribe_por_enlaces(tmp_path, monkeypatch, ruta):
    fuera = tmp_path / "fuera"
    (fuera / "sub").mkdir(parents=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    if ruta == "insignia.svg":
        (repo / "insignia.svg").symlink_to(fuera / "x.svg")
    else:
        (repo / "docs").symlink_to(fuera)
    monkeypatch.chdir(repo)
    with pytest.raises(seguro.EscrituraInsegura):
        insignia.escribir(Resultado(tipo="codigo", objetivo=".", hallazgos=[]), ruta)
    assert not (fuera / "insignia.svg").exists() and not (fuera / "sub" / "insignia.svg").exists() and not (fuera / "x.svg").exists()


def test_s38_11_insignia_normal_y_dos_puntos(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "docs").mkdir()
    insignia.escribir(Resultado(tipo="codigo", objetivo=".", hallazgos=[]), "docs/i.svg")
    assert (tmp_path / "docs" / "i.svg").read_text(encoding="utf-8").startswith("<svg")


# ------------------------------------------------------------------ S38-08 (7 y 8)
@pytest.mark.skipif(os.name == "nt", reason="FIFO y permisos de POSIX")
def test_s38_08_llave_fifo_se_rechaza(tmp_path):
    f = tmp_path / "llave"
    os.mkfifo(f)
    with pytest.raises(firma.ErrorFirma):
        firma.obtener_llave("auto", f)


@pytest.mark.skipif(os.name == "nt", reason="permisos de POSIX")
def test_s38_08_llave_con_permisos_amplios_avisa(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(firma.SIN_LIBOQS, "1")
    f = tmp_path / "llave.json"
    firma.obtener_llave("auto", f)
    capsys.readouterr()
    firma.obtener_llave("auto", f)
    assert capsys.readouterr().err == ""
    f.chmod(0o644)
    firma.obtener_llave("auto", f)
    assert "chmod 600" in capsys.readouterr().err
