"""S52-06 y S52-09: `historial.cargar` no sigue `.pqc` enlace y tiene tope; el manifiesto se lee con tope y sin enlaces."""
import io
import json
import os
import zipfile

import pytest

from tepantli import historial
from tepantli.historial import cargar, guardar
from tepantli.reportes import manifiesto as M
from test_historial import _resultado

sin_enlaces = pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="enlaces simbólicos")


@sin_enlaces
def test_historial_no_sigue_pqc_enlace(tmp_path, capsys):
    fuera = tmp_path / "fuera"
    guardar(_resultado(tmp_path, "2026-12-01T10:00:00+00:00", 1, 0, "a.json"), fuera / "historial")
    proyecto = tmp_path / "proyecto"
    proyecto.mkdir()
    (proyecto / ".pqc").symlink_to(fuera)
    av = {}
    assert cargar(proyecto / ".pqc" / "historial", avisos=av) == []
    assert av["ignorados"] == 1
    assert "enlace" in capsys.readouterr().err
    # sin enlace sí se lee
    assert len(cargar(fuera / "historial")) == 1


def test_historial_tope_de_tamano_con_aviso(tmp_path, monkeypatch, capsys):
    carpeta = tmp_path / "hist"
    guardar(_resultado(tmp_path, "2026-12-01T10:00:00+00:00", 1, 0, "a.json"), carpeta)
    monkeypatch.setattr(historial, "TOPE_ARCHIVO_HISTORIAL", 100)
    av = {}
    assert cargar(carpeta, avisos=av) == []
    err = capsys.readouterr().err
    assert av["ignorados"] == 1 and "MB" in err and "larger than" in err


def test_historial_tope_de_cantidad_con_aviso(tmp_path, monkeypatch, capsys):
    carpeta = tmp_path / "hist"
    for i in range(3):
        guardar(_resultado(tmp_path, f"2026-12-0{i + 1}T10:00:00+00:00", 1, 0, f"{i}.json"), carpeta)
    assert len(cargar(carpeta)) == 3
    monkeypatch.setattr(historial, "TOPE_ARCHIVOS_HISTORIAL", 2)
    assert len(cargar(carpeta)) == 2
    assert "newest 2" in capsys.readouterr().err


def test_manifiesto_grande_se_rechaza_en_es_y_en(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "TOPE_MANIFIESTO", 50)
    (tmp_path / M.NOMBRE).write_text(("a" * 64 + "  x.txt\n") * 20, encoding="utf-8")
    with pytest.raises(ValueError) as e:
        M.leer(tmp_path)
    assert "no lo leo" in str(e.value) and "I do not read it" in str(e.value)
    assert M.huella_manifiesto(tmp_path) is None


@sin_enlaces
def test_manifiesto_enlace_no_se_sigue(tmp_path):
    real = tmp_path / "real.sha256"
    real.write_text("a" * 64 + "  x.txt\n", encoding="utf-8")
    carpeta = tmp_path / "c"
    carpeta.mkdir()
    (carpeta / M.NOMBRE).symlink_to(real)
    with pytest.raises(OSError):
        M.leer(carpeta)
    assert M.huella_manifiesto(carpeta) is None


def test_zip_con_suma_descomprimida_enorme_se_rechaza(tmp_path, monkeypatch):
    z = tmp_path / "r.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr(M.NOMBRE, "a" * 64 + "  x.bin\n")
        f.writestr("x.bin", b"\0" * 5000)
    monkeypatch.setattr(M, "TOPE_ZIP_DESCOMPRIMIDO", 1000)
    with pytest.raises(ValueError) as e:
        M.verificar(z)
    assert "I do not read it" in str(e.value)
