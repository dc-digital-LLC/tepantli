"""R45 (CI de Windows): en Windows no existe `os.O_NOFOLLOW` y `os.open` seguía los enlaces simbólicos.

`seguro.abrir_sin_enlaces` es el único lugar que abre sin seguir enlaces; donde falta `O_NOFOLLOW` revisa con `lstat`
antes de abrir y compara `fstat` contra ese `lstat` después. Aquí se simula Windows en Linux quitando `O_NOFOLLOW`.
"""
from __future__ import annotations

import errno
import os
import pathlib
import re
import stat
import types

import pytest

from tepantli import seguro
from tepantli.app import licencia as L
from tepantli.migracion import simulador as S
from test_licencia import HOY, _emitir, llaves  # noqa: F401

ESCANER = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture
def sin_nofollow(monkeypatch):
    """Como en Windows: el sistema no da O_NOFOLLOW."""
    monkeypatch.setattr(seguro, "_NOFOLLOW", 0)


def _enlace(destino: pathlib.Path, nombre: pathlib.Path) -> pathlib.Path:
    try:
        os.symlink(destino, nombre)
    except OSError:
        pytest.skip("este sistema no deja crear enlaces simbólicos")
    return nombre


def test_lee_normal_y_rechaza_enlace(sin_nofollow, tmp_path):
    real = tmp_path / "real.bin"
    real.write_bytes(b"a\r\nb\x1ac\n")          # CRLF y Ctrl-Z llegan intactos (O_BINARY en Windows)
    assert seguro.leer_sin_enlaces(real) == b"a\r\nb\x1ac\n"
    enlace = _enlace(real, tmp_path / "enlace.bin")
    with pytest.raises(seguro.EscrituraInsegura):
        seguro.leer_sin_enlaces(enlace)
    with pytest.raises(OSError) as e:
        os.close(seguro.abrir_sin_enlaces(enlace, os.O_RDONLY))
    assert e.value.errno == errno.ELOOP
    with pytest.raises(FileNotFoundError):
        seguro.abrir_sin_enlaces(tmp_path / "no-existe", os.O_RDONLY)


def test_licencia_por_enlace_no_vale(sin_nofollow, llaves, tmp_path):  # noqa: F811
    priv, pub = llaves
    real = tmp_path / "real.pqclic"
    real.write_bytes(_emitir(priv))
    assert L.verificar_archivo(real, pub, HOY).estado == L.VALIDA
    enlace = _enlace(real, tmp_path / "enlace.pqclic")
    assert not L.verificar_archivo(enlace, pub, HOY).activa
    assert L.verificar_archivo(tmp_path / "no.pqclic", pub, HOY).estado == L.AUSENTE
    assert L.verificar_archivo(tmp_path, pub, HOY).estado == L.INVALIDA


def test_simulador_no_sigue_enlaces(sin_nofollow, tmp_path):
    real = tmp_path / "clientes.csv"
    real.write_text("nombre,ip\nuno,203.0.113.4\n", encoding="utf-8")
    assert len(S.leer_clientes(real)[0]) == 1
    with pytest.raises(Exception):
        S.leer_clientes(_enlace(real, tmp_path / "enlace.csv"))


def test_carrera_cambio_por_enlace_entre_lstat_y_open(sin_nofollow, tmp_path, monkeypatch):
    """Alguien cambia el archivo por un enlace justo después del `lstat`: el `fstat` ya no coincide y se rechaza,
    y con O_TRUNC el destino del enlace NO se vacía (se trunca solo después de comprobar)."""
    victima = tmp_path / "victima"
    victima.write_bytes(b"no me borres")
    nombre = tmp_path / "estado.json"
    nombre.write_bytes(b"{}")
    abrir = os.open

    def cambiar_y_abrir(ruta, flags, modo=0o777, **kw):
        if os.fspath(ruta) == os.fspath(nombre) and not os.path.islink(nombre):
            os.unlink(nombre)
            _enlace(victima, nombre)
        return abrir(ruta, flags, modo, **kw)
    monkeypatch.setattr(seguro.os, "open", cambiar_y_abrir)
    with pytest.raises(OSError) as e:
        seguro.abrir_sin_enlaces(nombre, os.O_WRONLY | os.O_TRUNC)
    assert e.value.errno == errno.ELOOP
    assert victima.read_bytes() == b"no me borres"


def test_crear_exclusivo_no_pasa_por_enlace_roto(sin_nofollow, tmp_path):
    destino = tmp_path / "fuera"                       # no existe: enlace roto
    enlace = _enlace(destino, tmp_path / "respaldo")
    with pytest.raises(FileExistsError):
        seguro.crear_exclusivo(enlace, b"x")
    assert not destino.exists()


def test_escribir_atomico_sigue_igual_sin_nofollow(sin_nofollow, tmp_path):
    ruta = tmp_path / ".pqc" / "estado.json"
    seguro.escribir_atomico(ruta, b"hola\n")
    assert ruta.read_bytes() == b"hola\n"
    seguro.escribir_atomico(ruta, b"adios\n")
    assert ruta.read_bytes() == b"adios\n" and [p.name for p in ruta.parent.iterdir()] == ["estado.json"]


def test_punto_de_reanalisis_de_windows_cuenta_como_enlace():
    """Una unión de carpetas de Windows no es S_ISLNK, pero lleva FILE_ATTRIBUTE_REPARSE_POINT."""
    st = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0x400)
    assert seguro._es_enlace(st)
    assert not seguro._es_enlace(types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0x20))


def test_nadie_abre_con_o_nofollow_por_su_cuenta():
    """Que nadie vuelva a usar `getattr(os, "O_NOFOLLOW", 0)` suelto: en Windows vale 0 y entonces SÍ sigue enlaces."""
    malos = []
    for p in (ESCANER / "tepantli").rglob("*.py"):
        if p.name == "seguro.py":
            continue
        t = p.read_text(encoding="utf-8")
        if re.search(r"getattr\(\s*os\s*,\s*['\"]O_NOFOLLOW['\"]|os\.O_NOFOLLOW", t):
            malos.append(p.relative_to(ESCANER).as_posix())
    assert not malos, malos
