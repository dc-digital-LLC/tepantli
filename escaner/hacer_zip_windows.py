#!/usr/bin/env python3
"""Arma el zip de la app de escritorio para Windows desde Linux (armado cruzado; O-045, prototipo).
Builds the Windows desktop-app zip from Linux (cross build; O-045, prototype).

Contenido / Contents (`Tepantli/`):
- `python/`: el Python embebido oficial de Windows ("embeddable package" de python.org), copiado tal cual,
  salvo `python3XX._pth`, que se reemplaza por uno cerrado (sin `import site`).
- `python/paquetes/`: `tepantli` (este repo), las ruedas win_amd64 de `cryptography` y sus dependencias
  (`cffi`, `pycparser`) y el lanzador `tepantli_escritorio.py`.
- `Tepantli.bat`, `Tepantli-aprobar.bat`, `LEEME.txt`, `README.txt`, `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.txt` (PSF, bzip2, libffi, zlib, SQLite, xz, cffi, cryptography y sus piezas; O-085).

Este script NO abre la red (regla: red solo en `tepantli/red`). Los binarios se bajan a mano con los comandos que
imprime `--lista`; aquí solo se comprueba su SHA-256 contra el valor fijo de `FIJOS` y se falla si no coincide.
This script does NOT use the network. Download the files by hand with the commands `--lista` prints; here their
SHA-256 is checked against the pinned value in `FIJOS`, and the build fails on any mismatch.

No firma ni publica nada. Salida reproducible: orden fijo, fechas fijas (1980-01-01), permisos fijos.

Uso / Usage:
  python3 hacer_zip_windows.py --lista
  python3 hacer_zip_windows.py --descargas CARPETA [-o Tepantli-windows-amd64.zip]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import pathlib
import posixpath
import py_compile
import re
import subprocess
import sys
import tempfile
import zipfile
import zlib

AQUI = pathlib.Path(__file__).resolve().parent
RAIZ = "Tepantli"
PY = f"{RAIZ}/python"
PAQ = f"{PY}/paquetes"
FECHA_ZIP = (1980, 1, 1, 0, 0, 0)

# Versión menor de Python: debe coincidir con la etiqueta cpXY de la rueda de cffi (cp313).
PY_ETIQUETA = "313"

# Binarios con huella fija. `sha256: None` = por confirmar: el armado se niega (nunca se arma sin huella).
# Los hashes de PyPI se leyeron en https://pypi.org/pypi/<paquete>/json el 2026-12-17 y se comprobaron al bajar.
FIJOS: dict[str, dict] = {
    "python": {
        # python.org está bloqueado en esta sesión (Falta acceso, 2026-12-17). O-092/R43: se usa el paquete `python` de
        # nuget.org (publica la PSF; mismos python313.dll, DLLs/*.pyd y LICENSE.txt que el embebible) y el armador lo
        # convierte al acomodo del embebible (ver `_embebido_de_nupkg`). Sin tkinter ni Tcl/Tk (no vienen en el paquete).
        "archivo": "python.3.13.17.nupkg",
        "url": "https://api.nuget.org/v3-flatcontainer/python/3.13.17/python.3.13.17.nupkg",
        "sha256": "dce409744b088f94c6e37ba41f8100c384c27e029e843237364c602d30d475e5",
        # SHA-512 que publica el catálogo de nuget.org (packageHash, base64), https://api.nuget.org/v3/catalog0/data/
        # 2026.10.21.16.02.39/python.3.13.17.json; se compara al armar además del SHA-256 (que calculamos al bajar).
        "sha512_nuget": "DmZ5KLtPGVc8bNiPZRM7LgeyQ6XHFvM1tWqma7nsb4IyglbSLDop4joCdqxcam14YhH+q1JIkK0eVmKRlsaynA==",
        "fuente": "https://www.nuget.org/packages/python/3.13.17",
        "leido": "2026-12-17",
    },
    "cryptography": {
        "archivo": "cryptography-51.0.1-cp39-abi3-win_amd64.whl",
        "url": "https://files.pythonhosted.org/packages/ce/c6/45e5c33ea2d06740f297fb44a351cf9b8d1bc8d633bff45c66716ee7b149/"
               "cryptography-51.0.1-cp39-abi3-win_amd64.whl",
        "sha256": "f2fba05f966c2b3e7f04b7978ffaf79c6c857d1535b8345968bd81958ff3f89b",
        "fuente": "https://pypi.org/pypi/cryptography/json",
        "leido": "2026-12-17",
    },
    "cffi": {
        "archivo": "cffi-2.1.1-cp313-cp313-win_amd64.whl",
        "url": "https://files.pythonhosted.org/packages/60/a6/8b149b2c3f2e11aaa1618ef64500b45f50f22c57a977a4dff1aff1f91042/"
               "cffi-2.1.1-cp313-cp313-win_amd64.whl",
        "sha256": "1aa5645c30469b09530c4ebca77ebf8f17618293c58f8549cb1a543a50236e7d",
        "fuente": "https://pypi.org/pypi/cffi/json",
        "leido": "2026-12-17",
    },
    "pycparser": {
        "archivo": "pycparser-3.12-py3-none-any.whl",
        "url": "https://files.pythonhosted.org/packages/b6/ae/315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd7368d8dadf/"
               "pycparser-3.12-py3-none-any.whl",
        "sha256": "a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e",
        "fuente": "https://pypi.org/pypi/pycparser/json",
        "leido": "2026-12-17",
    },
}
RUEDAS = ("cryptography", "cffi", "pycparser")

# O-085 (el titular del proyecto, 2026-12-17): avisos de las piezas que viajan DENTRO del Python embebido y cuyo texto NO trae su `LICENSE.txt`
# (el de 3.13.17 trae PSF, bzip2, libffi, Apache-2.0 y otros, pero no zlib, SQLite ni xz). Textos del autor, sin cambios (de zlib se omiten solo las dos direcciones de correo de contacto: no son parte de la licencia y la copia pública no admite correos).
# Fuentes: zlib.h v1.3.1 (https://github.com/madler/zlib), LICENSE.md de SQLite (https://github.com/sqlite/sqlite),
# COPYING de xz v5.2.5 y COPYING.0BSD (https://github.com/tukaani-project/xz); leídos el 2026-12-17.
UNICODE = """\
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2023 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder."""
LLVM = """\
--- LLVM Exceptions to the Apache 2.0 License ----

As an exception, if, as a result of your compiling your source code, portions
of this Software are embedded into an Object form of such source code, you
may redistribute such embedded portions in such Object form without complying
with the conditions of Sections 4(a), 4(b) and 4(d) of the License.

In addition, if you combine or link compiled forms of this Software with
software that is licensed under the GPLv2 ("Combined Software") and if a
court of competent jurisdiction determines that the patent provision (Section
3), the indemnity provision (Section 9) or other Section of the License
conflicts with the conditions of the GPLv2, you may retroactively and
prospectively choose to deem waived or otherwise exclude such Section(s) of
the License, but only in their entirety and only with respect to the Combined
Software."""
EXPAT = """\
Copyright (c) 1998-2000 Thai Open Source Software Center Ltd and Clark Cooper
Copyright (c) 2001-2025 Expat maintainers

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be included
in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""
MPDECIMAL = """\
Copyright (c) 2008-2020 Stefan Krah. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
SUCH DAMAGE.
/"""
AVISOS_PIEZAS: list[tuple[str, str, str]] = [
    ("zlib 1.3.1 (en python313.dll)", "zlib License", """\
  Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler

  This software is provided 'as-is', without any express or implied
  warranty.  In no event will the authors be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution."""),
    ("SQLite 3.50.4 (sqlite3.dll, _sqlite3.pyd)", "Public Domain / dominio público", """\
The author disclaims copyright to this source code.  In place of
a legal notice, here is a blessing:

  *   May you do good and not evil.
  *   May you find forgiveness for yourself and forgive others.
  *   May you share freely, never taking more than you give."""),
    ("xz 5.2.5 / liblzma (_lzma.pyd; versión según PCbuild/get_externals.bat de CPython v3.13.17)", "Public Domain (xz 5.2.x) / BSD Zero Clause (0BSD, xz 5.4 y posteriores)", """\
liblzma is in the public domain (xz 5.2.5, COPYING). From xz 5.4 liblzma is under the BSD Zero Clause License:

Permission to use, copy, modify, and/or distribute this
software for any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL
THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE."""),
    ("Expat (pyexpat.pyd, de CPython v3.13.17 Modules/expat/COPYING; R43)", "MIT", EXPAT),
    ("libmpdec / mpdecimal 4.0.0 (_decimal.pyd, encabezado de mpdecimal.h de CPython v3.13.17; R43)", "BSD-2-Clause", MPDECIMAL),
    ("vcruntime140.dll y vcruntime140_1.dll (Microsoft Distributable Code, sin modificar; O-092)", "Microsoft Distributable Code",
     "Redistribuidos sin modificar, como lo permite Microsoft; sus condiciones (no alterar avisos, solo plataformas Microsoft,\n"
     "no usar marcas de Microsoft, no incluirlos en programas maliciosos) están en la sección «Additional Conditions for this\n"
     "Windows binary build» del LICENSE.txt de Python, copiado completo más arriba. / Redistributed unmodified, as Microsoft\n"
     "allows; the conditions are in the «Additional Conditions for this Windows binary build» section of Python's LICENSE.txt above."),
    ("unicode-ident (dentro de cryptography; O-092)", "Unicode-3.0 (y MIT OR Apache-2.0)", UNICODE),
    ("target-lexicon (dentro de cryptography; O-092)", "Apache-2.0 WITH LLVM-exception (texto Apache-2.0 en LICENSE.APACHE de cryptography)", LLVM),
    ("self_cell (dentro de cryptography; O-092)", "Apache-2.0 OR GPL-2.0-only: se usa SOLO bajo Apache-2.0",
     "Se elige la rama Apache-2.0 (texto en LICENSE.APACHE de cryptography). / The Apache-2.0 branch is chosen."),
    ("BeOpen, CNRI y CWI; Tcl/Tk (O-092)", "Parte del texto de la licencia de Python / part of Python's license text",
     "BeOpen, CNRI y CWI son licencias históricas de Python y van dentro de la excepción PSF (LICENSE.txt de arriba). Tcl/Tk NO va\n"
     "en este zip (el paquete no trae tkinter ni Tcl/Tk); su texto solo aparece en el LICENSE.txt de Python. / Not shipped."),
]

# `._pth` cerrado: solo la biblioteca estándar del zip, la carpeta del intérprete (los .pyd) y `paquetes`.
# Sin `import site`: no se agregan site-packages, ni rutas del usuario, ni del sistema, ni PYTHONPATH.
def pth(etiqueta: str = PY_ETIQUETA) -> str:
    return f"python{etiqueta}.zip\r\n.\r\npaquetes\r\n"


# `%~dp0` es la carpeta del .bat en tiempo de ejecución (no hay rutas absolutas dentro del zip).
# -E: ignora variables PYTHON*; -s: sin site del usuario; -B: no escribe .pyc. pythonw: sin consola.
# S52-E1 (REVISOR, ronda 34): la carpeta arrastrada NO pasa por `%*`/`%1`. El Explorador no pone comillas a una ruta sin
# espacios, así que en `C:\x\proyecto&calc` cmd.exe corta en `&` y ejecuta `calc` (y `%VAR%`, `^`, `,`, `;` cambian la
# ruta). Se copia la línea cruda (`!cmdcmdline!`, con expansión retrasada: no se vuelve a interpretar) a una variable que
# lee el lanzador, y `exit` cierra este cmd.exe antes de que corra lo que venga tras un `&`.
_BAT = ("@echo off\r\n"
        "rem Tepantli: {que}. Sin red, sin actualizaciones, sin estadisticas.\r\n"
        "rem Tepantli: {what}. No network, no updates, no telemetry.\r\n"
        "setlocal EnableDelayedExpansion\r\n"
        "set \"TEPANTLI_LINEA=!cmdcmdline!\"\r\n"
        "setlocal DisableDelayedExpansion\r\n"
        "start \"\" \"%~dp0python\\pythonw.exe\" -E -s -B \"%~dp0python\\paquetes\\tepantli_escritorio.py\" {modo} --linea\r\n"
        "exit\r\n")
BATS = {
    "Tepantli.bat": _BAT.format(que="revisa la carpeta que arrastras encima y abre el panel",
                                what="checks the folder you drop on it and opens the dashboard", modo="revisar"),
    "Tepantli-aprobar.bat": _BAT.format(que="abre la pantalla para aprobar arreglos (solo 127.x.x.x)",
                                        what="opens the screen to approve fixes (127.x.x.x only)", modo="aprobar"),
}


class ErrorArmado(Exception):
    pass


def _compilar(nombre: str, fuente: bytes) -> bytes:
    """R44/O-093: `.py` -> `.pyc` con huella de la fuente y sin revisarla al importar (`UNCHECKED_HASH`): no depende de la
    fecha de quien arma (mismo zip = misma huella) y no se vuelve a leer el `.py`. Exige el MISMO Python 3.13 del zip: la
    «magia» del `.pyc` cambia entre versiones menores. `nombre` (ruta relativa) queda como nombre de archivo del código.
    Compiles to hash-based unchecked .pyc (reproducible); needs the same Python minor version as the zip."""
    if sys.version_info[:2] != (3, int(PY_ETIQUETA[1:])):
        raise ErrorArmado(f"para precompilar hace falta Python 3.{PY_ETIQUETA[1:]} (este es {sys.version.split()[0]}) / "
                          f"precompiling needs Python 3.{PY_ETIQUETA[1:]}")
    with tempfile.TemporaryDirectory() as t:
        f, c = pathlib.Path(t, "f.py"), pathlib.Path(t, "f.pyc")
        f.write_bytes(fuente)
        try:
            py_compile.compile(str(f), str(c), dfile=nombre, doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        except py_compile.PyCompileError as e:
            raise ErrorArmado(f"no pude precompilar {nombre}: {e.msg[:200]} / could not precompile {nombre}") from e
        return c.read_bytes()


def _pyc_de(nombre: str, fuente: bytes) -> tuple[str, bytes]:
    """`a/b.py` -> (`a/__pycache__/b.cpython-313.pyc`, bytes). Lo mismo que busca el importador junto al `.py`."""
    carpeta, _, base = nombre.rpartition("/")
    return (f"{carpeta + '/' if carpeta else ''}__pycache__/{base[:-3]}.cpython-{PY_ETIQUETA}.pyc",
            _compilar(nombre, fuente))


def sha256(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def nombre_seguro(n: str) -> bool:
    """Nombre de entrada de zip sin rutas absolutas, sin unidad (C:), sin `..` y sin barras invertidas."""
    if not n or n.startswith(("/", "\\")) or "\\" in n or re.match(r"^[A-Za-z]:", n):
        return False
    return ".." not in n.split("/") and not posixpath.isabs(n)


def _leer_fijo(descargas: pathlib.Path, clave: str, fijos: dict) -> bytes:
    f = fijos[clave]
    if not (f.get("archivo") and f.get("sha256")):
        raise ErrorArmado(f"{clave}: falta fijar archivo y SHA-256 (por confirmar en {f['fuente']}). "
                          f"No se arma sin huella. / {clave}: file and SHA-256 not pinned yet; no build without a pin.")
    ruta = descargas / f["archivo"]
    if ruta.is_symlink() or not ruta.is_file():
        raise ErrorArmado(f"falta {ruta} / missing {ruta}")
    datos = ruta.read_bytes()
    real = sha256(datos)
    if real != f["sha256"]:
        raise ErrorArmado(f"{f['archivo']}: SHA-256 no coincide / mismatch: {real} != {f['sha256']}")
    if f["archivo"].endswith(".nupkg") and not f.get("sha512_nuget"):
        raise ErrorArmado(f"{f['archivo']}: falta fijar el SHA-512 de nuget.org / nuget.org SHA-512 not pinned")
    if f.get("sha512_nuget"):
        r512 = base64.b64encode(hashlib.sha512(datos).digest()).decode()
        if r512 != f["sha512_nuget"]:
            raise ErrorArmado(f"{f['archivo']}: SHA-512 de nuget.org no coincide / mismatch: {r512} != {f['sha512_nuget']}")
    return datos


# Lo que NO se lleva de la biblioteca estándar del paquete de nuget: pruebas, IDLE, tkinter (no hay Tcl/Tk), pip/venv,
# datos de documentación y los paquetes instalados. El embebible oficial tampoco los trae.
_LIB_FUERA = ("site-packages", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip", "venv", "lib2to3",
              "pydoc_data", "__pycache__", "_pyrepl")


def _embebido_de_nupkg(ent: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
    """Paquete `python` de nuget.org -> acomodo plano del embebible: `tools/*` y `tools/DLLs/*` a la raíz y la biblioteca
    estándar (`tools/Lib/**/*.py`) en un `python313.zip` reproducible. Nuget package -> embeddable layout."""
    res: dict[str, bytes] = {}
    lib: dict[str, bytes] = {}
    for n, d in ent:
        if not n.startswith("tools/"):
            continue
        r = n[len("tools/"):]
        if r.startswith("Lib/"):
            partes = r[len("Lib/"):].split("/")
            if r.endswith(".py") and not any(x in _LIB_FUERA for x in partes[:-1]):
                lib["/".join(partes)] = d
        elif r.startswith("DLLs/"):
            if r.count("/") == 1 and not r.endswith(".cat"):
                res[r[len("DLLs/"):]] = d
        elif "/" not in r:
            res[r] = d
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for n in sorted(lib):
            # R44/O-093: solo `.pyc` (sin `.py`), como el embebible oficial: arranca más rápido y pesa menos.
            i = zipfile.ZipInfo(n[:-3] + ".pyc", FECHA_ZIP)
            i.compress_type = zipfile.ZIP_DEFLATED
            i.create_system = 0
            i.external_attr = 0o100644 << 16
            z.writestr(i, _compilar(n, lib[n]))
    res[f"python{PY_ETIQUETA}.zip"] = buf.getvalue()
    res[f"python{PY_ETIQUETA}._pth"] = b""   # se reemplaza por el `._pth` cerrado
    return sorted(res.items())


def _entradas(datos: bytes, origen: str) -> list[tuple[str, bytes]]:
    """Archivos del zip/rueda, validando nombres; los enlaces simbólicos (bit de Unix) se rechazan."""
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        res = []
        for i in z.infolist():
            if i.is_dir():
                continue
            if not nombre_seguro(i.filename):
                raise ErrorArmado(f"{origen}: nombre inseguro {i.filename!r}")
            if (i.external_attr >> 16) & 0o170000 == 0o120000:
                raise ErrorArmado(f"{origen}: enlace simbólico {i.filename!r}")
            res.append((i.filename, z.read(i)))
    return res


def _git(*args: str, entrada: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(AQUI), *args], capture_output=True, check=False, input=entrada)


def _tepantli_git() -> list[tuple[str, bytes]]:
    """S52-E5: `escaner/tepantli` EXACTAMENTE como está en el commit HEAD (los objetos de git de HEAD), no lo que haya en la copia
    de trabajo. Falla si hay cambios sin commitear o archivos sin seguimiento en `escaner/tepantli` (se nombran).
    The package exactly as committed (HEAD's git objects); fails if there are uncommitted or untracked changes there."""
    st = _git("status", "--porcelain", "--untracked-files=all", "--", "tepantli")
    if st.returncode != 0:
        raise ErrorArmado("no pude leer el estado de git (¿es un repositorio?) / could not read git status: "
                          + st.stderr.decode("utf-8", "replace").strip()[:200])
    sucio = st.stdout.decode("utf-8", "replace").strip()
    if sucio:
        raise ErrorArmado("hay cambios sin commitear en escaner/tepantli; haz commit o descártalos / uncommitted changes in "
                          "escaner/tepantli; commit or discard them:\n" + "\n".join(sucio.splitlines()[:10]))
    # R45: se leen los bytes de cada objeto de git tal cual (`ls-tree` + `cat-file --batch`), sin los filtros de salida de
    # `git archive` (core.autocrlf, eol, export-subst). Así el zip es el mismo en Windows (autocrlf=true) y en Linux.
    # R45: raw git object bytes, without `git archive` output filters (autocrlf/eol), so the zip is identical on any OS.
    ls = _git("ls-tree", "-r", "-z", "HEAD", "--", "tepantli")
    if ls.returncode != 0:
        raise ErrorArmado("git ls-tree HEAD falló / git ls-tree HEAD failed: " + ls.stderr.decode("utf-8", "replace").strip()[:200])
    archivos = []
    for linea in ls.stdout.split(b"\0"):
        if not linea:
            continue
        cabeza, _, nombre = linea.partition(b"\t")
        modo, tipo, objeto = cabeza.split(b" ")
        nombre_txt = nombre.decode("utf-8")
        # solo archivos normales (100644/100755): ni enlaces simbólicos (120000) ni submódulos, igual que antes con tar
        if tipo != b"blob" or modo not in (b"100644", b"100755") or _omitir(pathlib.PurePosixPath(nombre_txt)):
            continue
        archivos.append((nombre_txt, objeto))
    archivos.sort()
    cf = _git("cat-file", "--batch", entrada=b"".join(o + b"\n" for _, o in archivos))
    if cf.returncode != 0:
        raise ErrorArmado("git cat-file falló / git cat-file failed: " + cf.stderr.decode("utf-8", "replace").strip()[:200])
    res, pos, salida = [], 0, cf.stdout
    for nombre_txt, objeto in archivos:
        fin = salida.index(b"\n", pos)
        enc = salida[pos:fin].split(b" ")
        if len(enc) != 3 or enc[0] != objeto or enc[1] != b"blob":
            raise ErrorArmado(f"git cat-file no devolvió {nombre_txt} / git cat-file did not return {nombre_txt}")
        largo = int(enc[2])
        res.append((nombre_txt, salida[fin + 1:fin + 1 + largo]))
        pos = fin + 1 + largo + 1   # el contenido termina con un salto de línea extra
    return res


def _omitir(rel: pathlib.PurePosixPath) -> bool:
    return ("__pycache__" in rel.parts or rel.suffix in (".pyc", ".pyo") or rel.name == ".gitignore"
            or any(x.endswith(".egg-info") for x in rel.parts))


def _tepantli() -> list[tuple[str, bytes]]:
    return _tepantli_git()


def _licencias_rueda(entradas: list[tuple[str, bytes]]) -> list[tuple[str, str]]:
    return [(n, d.decode("utf-8", "replace")) for n, d in entradas
            if re.search(r"\.dist-info/licenses/", n)]


def _sbom_rust(entradas: list[tuple[str, bytes]]) -> list[str]:
    """Piezas que cryptography compila dentro de su binario (su propio SBOM CycloneDX), con su licencia."""
    filas = []
    for n, d in entradas:
        if n.endswith("cryptography-rust.cyclonedx.json"):
            for c in json.loads(d).get("components", []):
                lic = " / ".join(x.get("expression") or (x.get("license") or {}).get("id", "?")
                                 for x in c.get("licenses", [])) or "?"
                filas.append(f"- {c.get('name')} {c.get('version', '')}: {lic}")
    return sorted(filas)


def avisos(psf: str, por_rueda: dict[str, list[tuple[str, str]]], rust: list[str], fijos: dict) -> str:
    partes = [
        "Avisos de terceros / Third-party notices (Tepantli, app de escritorio para Windows)",
        "",
        "Tepantli: Apache-2.0 (ver LICENSE y NOTICE).",
        "Este zip lleva piezas ajenas sin cambios. Cada una conserva su licencia y su aviso de autor.",
        "This zip bundles third-party pieces unchanged. Each keeps its license and author notice.",
        "",
        "Python (intérprete embebido / embedded interpreter): PSF License Version 2 (excepción O-022: solo el intérprete).",
        f"Fuente / source: {fijos['python']['fuente']}  SHA-256: {fijos['python']['sha256']}",
        "", "=" * 78, psf.strip(), "=" * 78, "",
        "Piezas dentro del Python embebido: bzip2 y libffi (MIT) y el texto de OpenSSL (Apache-2.0) vienen en el LICENSE.txt de arriba; "
        "zlib, SQLite y xz se agregan aquí (O-085).",
        "Pieces inside the embedded Python: bzip2, libffi (MIT) and the OpenSSL (Apache-2.0) text are in the LICENSE.txt above; "
        "zlib, SQLite and xz are added here (O-085).", "",
    ]
    for nombre, lic, texto in AVISOS_PIEZAS:
        partes += [f"{nombre}: {lic}", "-" * 78, texto, ""]
    for clave in RUEDAS:
        f = fijos[clave]
        partes += [f"{clave}: {f['archivo']}  SHA-256: {f['sha256']}  ({f['fuente']}, {f['leido']})", ""]
        for n, t in por_rueda.get(clave, []):
            partes += [f"--- {n}", t.strip(), ""]
    if rust:
        partes += ["cryptography incluye en su binario estas piezas (su SBOM cryptography-rust.cyclonedx.json):",
                   "cryptography bundles these pieces in its binary (from its SBOM):", *rust, ""]
    return "\n".join(partes).replace("\r\n", "\n").replace("\n", "\r\n")


def contenido(descargas: pathlib.Path, fijos: dict | None = None) -> dict[str, bytes]:
    """Todos los archivos del zip final: {nombre: bytes}. Falla antes de escribir nada si algo no cuadra."""
    fijos = fijos or FIJOS
    archivos: dict[str, bytes] = {}

    def poner(nombre: str, datos: bytes) -> None:
        if not nombre_seguro(nombre) or nombre in archivos:
            raise ErrorArmado(f"entrada repetida o insegura: {nombre!r}")
        archivos[nombre] = datos

    embebido = _entradas(_leer_fijo(descargas, "python", fijos), "python")
    if fijos["python"]["archivo"].endswith(".nupkg"):
        embebido = _embebido_de_nupkg(embebido)
    pths = [n for n, _ in embebido if n.endswith("._pth")]
    if pths != [f"python{PY_ETIQUETA}._pth"]:
        raise ErrorArmado(f"el Python embebido no es 3.{PY_ETIQUETA[1:]} o trae otro ._pth: {pths}")
    nombres_emb = {n for n, _ in embebido}
    for falta in ("python.exe", "pythonw.exe", f"python{PY_ETIQUETA}.zip", "LICENSE.txt"):
        if falta not in nombres_emb:
            raise ErrorArmado(f"el Python embebido no trae {falta}")
    psf = ""
    for n, d in embebido:
        if "/" in n:
            raise ErrorArmado(f"el Python embebido trae subcarpetas inesperadas: {n}")
        if n == "LICENSE.txt":
            psf = d.decode("utf-8", "replace")
        poner(f"{PY}/{n}", pth().encode("ascii") if n.endswith("._pth") else d)

    por_rueda, rust = {}, []
    for clave in RUEDAS:
        ent = _entradas(_leer_fijo(descargas, clave, fijos), clave)
        for n, d in ent:
            if n.startswith("tepantli") or n.split("/")[0].endswith(".data"):
                raise ErrorArmado(f"{clave}: entrada no admitida {n}")
            poner(f"{PAQ}/{n}", d)
        por_rueda[clave] = _licencias_rueda(ent)
        if not por_rueda[clave]:
            raise ErrorArmado(f"{clave}: la rueda no trae su archivo de licencia")
        rust += _sbom_rust(ent)

    for n, d in _tepantli():
        poner(f"{PAQ}/{n}", d)
    # R44/O-093: `.pyc` junto a cada `.py` importable de `paquetes` (la fuente se queda: se puede leer y revisar).
    for n, d in sorted(archivos.items()):
        if n.startswith(f"{PAQ}/") and n.endswith(".py") and n != f"{PAQ}/tepantli_escritorio.py":
            pn, pd = _pyc_de(n[len(PAQ) + 1:], d)
            poner(f"{PAQ}/{pn}", pd)
    poner(f"{PAQ}/tepantli_escritorio.py", (AQUI / "escritorio" / "tepantli_escritorio.py").read_bytes())
    for n, t in BATS.items():
        poner(f"{RAIZ}/{n}", t.encode("ascii"))
    poner(f"{RAIZ}/LEEME.txt", (AQUI / "escritorio" / "LEEME.md").read_bytes())
    poner(f"{RAIZ}/README.txt", (AQUI / "escritorio" / "LEEME.en.md").read_bytes())
    poner(f"{RAIZ}/LICENSE", (AQUI / "LICENSE").read_bytes())
    poner(f"{RAIZ}/NOTICE", (AQUI / "NOTICE").read_bytes())
    poner(f"{RAIZ}/THIRD_PARTY_NOTICES.txt", avisos(psf, por_rueda, rust, fijos).encode("utf-8"))
    return archivos


def escribir_zip(archivos: dict[str, bytes], salida: pathlib.Path) -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for n in sorted(archivos):
            i = zipfile.ZipInfo(n, FECHA_ZIP)
            i.compress_type = zipfile.ZIP_DEFLATED
            i.external_attr = (0o100644 << 16)
            i.create_system = 0   # "MS-DOS": sin permisos de Unix que dependan de quien arma
            z.writestr(i, archivos[n])
    datos = buf.getvalue()
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_bytes(datos)
    return sha256(datos)


def construir(descargas: pathlib.Path, salida: pathlib.Path, fijos: dict | None = None) -> tuple[int, str]:
    archivos = contenido(descargas, fijos)
    return len(archivos), escribir_zip(archivos, salida)


def lista(fijos: dict | None = None) -> str:
    fijos = fijos or FIJOS
    lineas = ["# Baja estos archivos a una carpeta y luego: python3 hacer_zip_windows.py --descargas CARPETA",
              "# Download these files to a folder, then: python3 hacer_zip_windows.py --descargas FOLDER"]
    for clave, f in fijos.items():
        if f.get("url") and f.get("sha256"):
            lineas.append(f"curl -fsSLO '{f['url']}'   # sha256 {f['sha256']} ({f['fuente']}, {f['leido']})")
        else:
            lineas.append(f"# {clave}: POR CONFIRMAR (Falta acceso). Fuente: {f['fuente']}")
    return "\n".join(lineas)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Arma el zip de Windows / Build the Windows zip (sin red / no network)")
    ap.add_argument("--lista", action="store_true", help="imprime qué bajar y su SHA-256 / print what to download")
    ap.add_argument("--descargas", type=pathlib.Path, help="carpeta con los archivos bajados / folder with downloads")
    ap.add_argument("-o", "--salida", type=pathlib.Path, default=pathlib.Path("Tepantli-windows-amd64.zip"))
    a = ap.parse_args(argv)
    if a.lista or not a.descargas:
        print(lista())
        return 0 if a.lista else 2
    try:
        n, huella = construir(a.descargas, a.salida.resolve())
    except ErrorArmado as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    print(f"{a.salida} ({n} archivos / files)\nSHA-256 {huella}\n"
          f"zlib {zlib.ZLIB_VERSION}: la huella puede cambiar con otra versión de zlib / the hash may change with another zlib version")
    return 0


if __name__ == "__main__":
    sys.exit(main())
