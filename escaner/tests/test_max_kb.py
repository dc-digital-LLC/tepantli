"""El tope --max-kb se aplica igual en todos los lectores y un archivo saltado deja aviso."""
import json
import os
from pathlib import Path

from tepantli.codigo import escaner

PEM_RSA = "RSA.generate(2048)\n"


def _relleno(n: int) -> str:
    return "x = 1\n" * (n // 6)


def _archivos(d: Path) -> None:
    (d / "a.py").write_text("from Crypto.PublicKey import RSA\n" + PEM_RSA + _relleno(3000))
    (d / "cfg.json").write_text(json.dumps({"alg": "RS256", "relleno": "y" * 3000}))
    (d / "nb.ipynb").write_text(json.dumps({"cells": [{"cell_type": "code", "source": ["RSA.generate(2048)\n"],
                                                       "metadata": {}, "outputs": []}], "metadata": {},
                                            "nbformat": 4, "nbformat_minor": 5, "x": "z" * 3000}))
    (d / "bom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6",
                                                "components": [], "x": "z" * 3000}))
    (d / "cert.p12").write_bytes(os.urandom(3000))
    (d / "main.tf").write_text('resource "x" "y" {}\n' + _relleno(3000))


def _avisos(h):
    return {x.archivo for x in h if x.regla == "PQC-INFO-TAMANO"}


def test_se_saltan_con_aviso_con_tope_chico(tmp_path):
    _archivos(tmp_path)
    h = escaner.escanear_ruta(tmp_path, max_bytes=1024)
    assert _avisos(h) == {"a.py", "cfg.json", "nb.ipynb", "bom.cdx.json", "cert.p12", "main.tf"}
    assert all(x.nivel == "verde" and not x.fragmento for x in h)
    assert escaner.MAX_BYTES == 2 * 1024 * 1024  # se restaura


def test_con_tope_mayor_se_revisan(tmp_path):
    _archivos(tmp_path)
    h = escaner.escanear_ruta(tmp_path, max_bytes=10 * 1024)
    assert _avisos(h) == set()
    assert any(x.archivo == "a.py" and x.nivel != "verde" for x in h)
    assert any(x.archivo == "nb.ipynb" for x in h)


def test_con_varios_procesos_igual(tmp_path):
    _archivos(tmp_path)
    h = escaner.escanear_ruta(tmp_path, max_bytes=1024, procesos=2)
    assert len(_avisos(h)) == 6


def test_no_lee_el_contenido(tmp_path, monkeypatch):
    f = tmp_path / "a.py"
    f.write_text(_relleno(3000))
    leidos = []
    orig = Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda self: leidos.append(self.name) or orig(self))
    escaner.escanear_ruta(tmp_path, max_bytes=1024)
    assert leidos == []


def test_archivo_irrelevante_no_da_aviso(tmp_path):
    (tmp_path / "foto.png").write_bytes(b"\x89PNG" + b"0" * 5000)
    assert escaner.escanear_ruta(tmp_path, max_bytes=1024) == []


def test_aviso_no_cambia_semaforo(tmp_path):
    _archivos(tmp_path)
    from tepantli.modelo import semaforo
    h = [x for x in escaner.escanear_ruta(tmp_path, max_bytes=1024)]
    assert semaforo(h) == "verde"
