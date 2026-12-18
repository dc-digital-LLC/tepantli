"""O-085 / R34.1: el zip de escritorio trae el aviso de cada pieza aprobada (cffi MIT-0, zlib, SQLite, bzip2, xz, PSF,
cryptography y sus piezas). Sin red. Usa el armado con archivos falsos de test_zip_windows; si existe un zip real
(variable TEPANTLI_ZIP_REAL con su ruta) también lo revisa; sin él, esa parte se salta.
The desktop zip carries the notice of each approved piece. No network."""
from __future__ import annotations

import os
import pathlib
import sys
import zipfile

import pytest

ESCANER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ESCANER))
sys.path.insert(0, str(ESCANER / "tests"))
import hacer_zip_windows as H   # noqa: E402
from test_zip_windows import armado, _leer, RUEDAS, PSF_FALSA, requiere_py_del_zip   # noqa: E402,F401

def z_nombres(ruta):
    with zipfile.ZipFile(ruta) as z:
        return z.namelist()


REQUERIDOS = {
    "zlib": "Jean-loup Gailly and Mark Adler",
    "SQLite": "May you do good and not evil.",
    "xz": "BSD Zero Clause",
    "cffi (MIT-0)": "MIT No Attribution",
    "cryptography Apache": "Apache License Version 2.0",
    "cryptography BSD": "Copyright (c) Individual contributors.",
    "pycparser": "Eli Bendersky",
    "pieza Rust": "openssl 3.x: Apache-2.0",
    "PSF": "PSF License Version 2",
    # O-092 / R43
    "Unicode-3.0": "UNICODE LICENSE V3",
    "LLVM-exception": "LLVM Exceptions to the Apache 2.0 License",
    "vcruntime": "Microsoft Distributable Code",
    "self_cell": "Se elige la rama Apache-2.0",
    "Tcl/Tk": "Tcl/Tk NO va",
    "Expat": "Expat maintainers",
    "mpdecimal": "Stefan Krah",
}


def test_avisos_requeridos_en_el_zip_armado(armado):
    t = _leer(armado[0], "Tepantli/THIRD_PARTY_NOTICES.txt").decode("utf-8")
    for pieza, marca in REQUERIDOS.items():
        assert marca in t, pieza
    assert PSF_FALSA in t
    assert "bzip2" in t and "libffi" in t


def test_avisos_de_piezas_son_solo_licencias_aprobadas():
    permitidas = ("zlib", "Public Domain", "0BSD", "BSD Zero Clause", "MIT", "BSD-2", "Unicode-3.0", "Apache-2.0", "Microsoft Distributable Code", "Python")
    assert {n.split()[0] for n, _, _ in H.AVISOS_PIEZAS} >= {"zlib", "SQLite", "xz"}
    for _, lic, texto in H.AVISOS_PIEZAS:
        assert any(p in lic for p in permitidas), lic
        assert texto.strip()


@requiere_py_del_zip
def test_nupkg_a_acomodo_embebible_sin_tkinter_ni_pruebas():
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in ("tools/python.exe", "tools/python313.dll", "tools/LICENSE.txt", "tools/vcruntime140.dll", "tools/DLLs/_ssl.pyd",
                  "tools/DLLs/python.cat", "tools/Lib/os.py", "tools/Lib/json/__init__.py", "tools/Lib/tkinter/__init__.py",
                  "tools/Lib/test/test_x.py", "tools/Lib/site-packages/pip/x.py", "include/Python.h"):
            z.writestr(n, b"x")
    res = dict(H._embebido_de_nupkg(H._entradas(buf.getvalue(), "t")))
    assert {"python.exe", "python313.dll", "LICENSE.txt", "vcruntime140.dll", "_ssl.pyd", "python313.zip", "python313._pth"} == set(res)
    assert sorted(zipfile.ZipFile(io.BytesIO(res["python313.zip"])).namelist()) == ["json/__init__.pyc", "os.pyc"]   # R44: solo .pyc


@pytest.mark.skipif(not os.environ.get("TEPANTLI_ZIP_REAL"), reason="sin zip real (TEPANTLI_ZIP_REAL) / no real zip")
def test_zip_real_trae_los_avisos():
    with zipfile.ZipFile(os.environ["TEPANTLI_ZIP_REAL"]) as z:
        t = z.read("Tepantli/THIRD_PARTY_NOTICES.txt").decode("utf-8")
        assert "Tepantli/python/LICENSE.txt" in z.namelist()
    for pieza, marca in REQUERIDOS.items():
        if pieza == "cryptography Apache":
            assert "Apache License" in t and "Version 2.0, January 2004" in t
        elif pieza not in ("PSF", "pieza Rust"):
            assert marca in t, pieza
    assert "Tepantli/python/vcruntime140.dll" in z_nombres(os.environ["TEPANTLI_ZIP_REAL"])
    assert not any(("tkinter" in n or "tcl" in n.lower()) and "/paquetes/" not in n for n in z_nombres(os.environ["TEPANTLI_ZIP_REAL"]))
    for marca in ("zlib", "SQLite", "xz", "bzip2", "Julian R Seward", "PYTHON SOFTWARE FOUNDATION LICENSE"):
        assert marca in t, marca


@pytest.mark.skipif(not os.environ.get("TEPANTLI_ZIP_REAL"), reason="sin zip real (TEPANTLI_ZIP_REAL) / no real zip")
def test_zip_real_biblioteca_estandar_precompilada():
    """R44/O-093: la biblioteca estándar va como .pyc de Python 3.13 (sin .py) dentro de python313.zip."""
    import importlib.util
    import io
    with zipfile.ZipFile(os.environ["TEPANTLI_ZIP_REAL"]) as z:
        interior = zipfile.ZipFile(io.BytesIO(z.read("Tepantli/python/python313.zip")))
        nombres = interior.namelist()
        assert "os.pyc" in nombres and "json/__init__.pyc" in nombres
        assert not [n for n in nombres if n.endswith(".py")]
        assert all(interior.read(n)[:4] == importlib.util.MAGIC_NUMBER for n in nombres if n.endswith(".pyc"))
        assert "Tepantli/python/paquetes/tepantli/__pycache__/cli.cpython-313.pyc" in z.namelist()
