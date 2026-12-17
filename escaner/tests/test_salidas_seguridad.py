"""R27.10 (informe seguridad semana 51, V-2): las salidas bajo `.pqc/` no siguen enlaces del repo.
Cada caso se reproduce con un enlace hacia una carpeta "de fuera"; nada se escribe fuera ni queda a medias."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tepantli.cli import main
from tepantli.reportes import manifiesto
from tepantli.seguro import EscrituraInsegura, verificar_salida

pytestmark = pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="enlaces simbólicos")


def _res(base: Path) -> str:
    r = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": "x", "fecha": "2026-12-01T00:00:00",
         "hallazgos": [{"regla": "PQC-TLS-002", "nivel": "amarillo", "categoria": "codigo", "algoritmo": "RSA",
                        "explicacion_es": "x", "arreglo_es": "y", "archivo": "a.py", "linea": 1}]}
    p = base / "res.json"
    p.write_text(json.dumps(r))
    return str(p)


@pytest.fixture
def mundo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".pqc").mkdir(parents=True)
    fuera = tmp_path / "fuera"
    fuera.mkdir()
    monkeypatch.chdir(repo)
    return repo, fuera, _res(tmp_path)


def _vacio(fuera: Path) -> bool:
    return not any(fuera.iterdir())


def test_app_enlace_en_el_archivo(mundo):
    repo, fuera, res = mundo
    (repo / ".pqc" / "app").mkdir()
    victima = fuera / "victima.txt"
    victima.write_text("original")
    (repo / ".pqc" / "app" / "index.html").symlink_to(victima)
    assert main(["app", "--resultados", res]) != 0
    assert victima.read_text() == "original"
    assert not (repo / ".pqc" / "app" / "asistente.html").exists()   # nada a medias


def test_app_enlace_en_la_carpeta_app(mundo):
    repo, fuera, res = mundo
    (repo / ".pqc" / "app").symlink_to(fuera, target_is_directory=True)
    assert main(["app", "--resultados", res]) != 0
    assert _vacio(fuera)


def test_app_enlace_en_pqc(mundo):
    repo, fuera, res = mundo
    (repo / ".pqc").rmdir()
    (repo / ".pqc").symlink_to(fuera, target_is_directory=True)
    assert main(["app", "--resultados", res]) != 0
    assert _vacio(fuera)


def test_app_enlace_en_subcarpeta_eua(mundo):
    repo, fuera, res = mundo
    (repo / ".pqc" / "app").mkdir()
    (repo / ".pqc" / "app" / "eua").symlink_to(fuera, target_is_directory=True)
    assert main(["app", "--resultados", res]) != 0
    assert _vacio(fuera)
    assert not (repo / ".pqc" / "app" / "index.html").exists()


def test_junta_enlace_en_el_archivo(mundo):
    repo, fuera, res = mundo
    victima = fuera / "victima.txt"
    victima.write_text("original")
    (repo / ".pqc" / "carta-junta.html").symlink_to(victima)
    assert main(["junta", "--resultados", res]) != 0
    assert victima.read_text() == "original"


def test_junta_enlace_en_pqc(mundo):
    repo, fuera, res = mundo
    (repo / ".pqc").rmdir()
    (repo / ".pqc").symlink_to(fuera, target_is_directory=True)
    assert main(["junta", "--resultados", res]) != 0
    assert _vacio(fuera)


def test_empresa_enlace_en_carpeta(mundo):
    repo, fuera, res = mundo
    proy = repo.parent / "proy"
    (proy / ".pqc" / "historial").mkdir(parents=True)
    (proy / ".pqc" / "historial" / "e1.json").write_text(Path(res).read_text())
    (repo / ".pqc" / "app").symlink_to(fuera, target_is_directory=True)
    assert main(["app", "--proyectos", f"p={proy}", "--salida", str(repo / ".pqc" / "app")]) != 0
    assert _vacio(fuera)


def test_manifiesto_enlace_en_el_archivo(mundo):
    repo, fuera, _ = mundo
    carpeta = repo / ".pqc" / "app"
    carpeta.mkdir()
    (carpeta / "a.html").write_text("<p>x</p>")
    victima = fuera / "victima.txt"
    victima.write_text("original")
    (carpeta / manifiesto.NOMBRE).symlink_to(victima)
    with pytest.raises(EscrituraInsegura):
        manifiesto.escribir(carpeta)
    assert victima.read_text() == "original"


def test_salida_explicita_reemplaza_el_enlace_no_su_destino(mundo, tmp_path):
    repo, fuera, res = mundo
    salida = tmp_path / "mi-salida"
    salida.mkdir()
    victima = fuera / "victima.txt"
    victima.write_text("original")
    (salida / "index.html").symlink_to(victima)
    assert main(["app", "--resultados", res, "--salida", str(salida)]) == 0
    assert victima.read_text() == "original"
    assert not (salida / "index.html").is_symlink()


def test_salida_explicita_subcarpeta_enlace_se_rechaza(mundo, tmp_path):
    repo, fuera, res = mundo
    salida = tmp_path / "mi-salida"
    salida.mkdir()
    (salida / "eua").symlink_to(fuera, target_is_directory=True)
    assert main(["app", "--resultados", res, "--salida", str(salida)]) != 0
    assert _vacio(fuera)


def test_verificar_salida_normal(mundo):
    repo, _, _ = mundo
    assert verificar_salida(repo / ".pqc" / "app").name == "app"


def test_zip_enlace_en_el_tmp_fijo(mundo, tmp_path):
    repo, fuera, _ = mundo
    carpeta = tmp_path / "paquete"
    carpeta.mkdir()
    (carpeta / "a.html").write_text("<p>x</p>")
    manifiesto.escribir(carpeta)
    destino = tmp_path / "salida.zip"
    victima = fuera / "victima.txt"
    victima.write_text("original")
    (tmp_path / "salida.zip.tmp").symlink_to(victima)   # el nombre fijo de antes
    manifiesto.escribir_zip(carpeta, destino)
    assert victima.read_text() == "original"
    assert destino.is_file() and not destino.is_symlink()


def test_zip_enlace_en_el_destino_bajo_pqc(mundo):
    """V-2z: `.pqc/app.zip` enlace => `app --zip` no escribe el archivo de fuera."""
    repo, fuera, res = mundo
    victima = fuera / "v"
    victima.write_text("original")
    (repo / ".pqc" / "app.zip").symlink_to(victima)
    assert main(["app", "--resultados", res, "--zip"]) != 0
    assert victima.read_text() == "original"


def test_zip_enlace_directo_en_escribir_zip(mundo):
    repo, fuera, _ = mundo
    carpeta = repo / ".pqc" / "app"
    carpeta.mkdir()
    (carpeta / "a.html").write_text("<p>x</p>")
    manifiesto.escribir(carpeta)
    victima = fuera / "v"
    victima.write_text("original")
    (repo / ".pqc" / "app.zip").symlink_to(victima)
    with pytest.raises(EscrituraInsegura):
        manifiesto.escribir_zip(carpeta, repo / ".pqc" / "app.zip")
    assert victima.read_text() == "original"
