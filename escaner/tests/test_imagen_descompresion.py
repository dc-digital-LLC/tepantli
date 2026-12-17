"""R30.2: el tar de afuera comprimido (gzip, bzip2, xz) tiene tope de bytes descomprimidos y de tiempo."""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import tarfile
import time
import tracemalloc

import pytest

from tepantli.codigo import imagen as I
from tepantli.codigo.imagen import ImagenInvalida, escanear_imagen

MB = 1024 * 1024


def _bomba(ruta, abrir, mb: int) -> None:
    """Un tar con un archivo de `mb` MB de ceros: pesa poco comprimido y se infla al leerlo."""
    info = tarfile.TarInfo("relleno.bin")
    info.size = mb * MB
    with abrir(str(ruta), "wb") as f:
        f.write(info.tobuf(tarfile.GNU_FORMAT))
        trozo = bytes(MB)
        for _ in range(mb):
            f.write(trozo)
        f.write(bytes(1024))


def _bytes_en(carpeta) -> int:
    return sum(os.path.getsize(os.path.join(d, n)) for d, _, ns in os.walk(carpeta) for n in ns)


@pytest.mark.parametrize("abrir", [lambda p, m: gzip.open(p, m, 1), bz2.open, lzma.open], ids=["gzip", "bzip2", "xz"])
def test_bomba_se_corta_con_poca_memoria_y_sin_escribir(tmp_path, monkeypatch, abrir):
    ruta = tmp_path / "bomba.tar.gz"
    _bomba(ruta, abrir, 128)
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    tracemalloc.start()
    t0 = time.monotonic()
    with pytest.raises(ImagenInvalida) as e:
        escanear_imagen(ruta, max_descomp=16 * MB)
    pico = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert time.monotonic() - t0 < 20
    assert pico < 50 * MB
    assert _bytes_en(temp) == 0 and not list(temp.iterdir())
    msg = str(e.value)
    assert "bomba de descompresión" in msg and "decompression bomb" in msg and "16 MB" in msg


def test_tope_de_tiempo_del_tar_de_afuera(tmp_path, monkeypatch):
    ruta = tmp_path / "lento.tar.gz"
    _bomba(ruta, lambda p, m: gzip.open(p, m, 1), 8)
    reloj = iter(range(0, 10_000, 100))
    monkeypatch.setattr(I, "_reloj", lambda: next(reloj))
    with pytest.raises(ImagenInvalida) as e:
        escanear_imagen(ruta, max_segundos=150)
    assert "tope de tiempo" in str(e.value) and "time limit" in str(e.value)


def test_tar_comprimido_normal_no_cambia(tmp_path):
    ruta = tmp_path / "normal.tar.gz"
    with gzip.open(ruta, "wb") as f:
        f.write(b"\0" * 4 * MB)            # no es imagen: debe fallar como siempre, no por el tope
    with pytest.raises(ImagenInvalida) as e:
        escanear_imagen(ruta)
    assert "bomba" not in str(e.value)
