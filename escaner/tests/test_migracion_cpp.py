"""R19.13: `arreglar dependencias` (OpenSSL < 3.5 en vcpkg.json, Conan, CMake y Meson) con diff, copia, aplicar y deshacer; pins y SHA solo guía."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.codigo.escaner import escanear_texto
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.plan import texto as plan_texto

VCPKG = """\
{
  "name": "tienda",
  "builtin-baseline": "3426db05b996481ca31e95fff3734cf23e0f51bc",
  "dependencies": [
    "zlib",
    { "name": "openssl", "version>=": "1.1.1n" },
    { "name": "liboqs" }
  ]
}
"""
VCPKG_OVR = """\
{
  "dependencies": ["openssl"],
  "overrides": [ { "name": "openssl", "version": "1.1.1n" } ]
}
"""
CONAN_TXT = """\
[requires]
openssl/1.1.1w   # viejo
zlib/1.3.1
boost/[>=1.70 <2]

[tool_requires]
openssl/1.1.1w
"""
CONAN_PY = """\
from conan import ConanFile

class Tienda(ConanFile):
    requires = "openssl/[>=1.1 <4]", "zlib/1.3.1"
    tool_requires = "openssl/1.0.2u"
"""
CMAKE = """\
cmake_minimum_required(VERSION 3.20)
# find_package(OpenSSL 1.0 REQUIRED)  <- comentado
find_package(OpenSSL 1.1.1 REQUIRED)   # viejo
pkg_check_modules(SSL openssl>=1.1)
include(FetchContent)
FetchContent_Declare(openssl GIT_REPOSITORY https://github.com/openssl/openssl GIT_TAG openssl-1.1.1w)
"""
MESON = """\
project('tienda', 'c')
ssl = dependency('openssl', version: '>=1.1.1')   # viejo
fijo = dependency('openssl', version: '==1.1.1k')
"""


def _h(regla, archivo, linea=1):
    return {"regla": regla, "nivel": "amarillo", "categoria": "dependencia", "algoritmo": "OpenSSL", "archivo": archivo, "linea": linea}


def test_vcpkg_solo_cambia_el_version_de_openssl():
    p = proponer("cpp", VCPKG)
    o, n = VCPKG.splitlines(), p.nuevo.splitlines()
    assert [i for i, (a, b) in enumerate(zip(o, n)) if a != b] == [5]
    assert n[5] == '    { "name": "openssl", "version>=": "3.5.0" },' and "3426db05" in p.nuevo
    assert "puede romper" in " ".join(p.avisos)
    assert not proponer("cpp", p.nuevo).hay_cambios
    assert not [h for h in escanear_texto(p.nuevo, "vcpkg.json") if h.regla == "PQC-DEP-003"]


def test_vcpkg_override_exacto_solo_guia():
    p = proponer("cpp", VCPKG_OVR)
    assert not p.hay_cambios and p.nuevo == VCPKG_OVR and p.a_mano and "solo guía" in " ".join(p.avisos)


def test_conan_txt_y_py():
    p = proponer("cpp", CONAN_TXT)
    n = p.nuevo.splitlines()
    assert n[1] == "openssl/3.5.0   # viejo" and n[2] == "zlib/1.3.1" and n[3] == "boost/[>=1.70 <2]" and n[6] == "openssl/1.1.1w"
    q = proponer("cpp", CONAN_PY)
    assert 'requires = "openssl/[>=3.5 <4]", "zlib/1.3.1"' in q.nuevo and 'tool_requires = "openssl/1.0.2u"' in q.nuevo
    assert "por confirmar" in " ".join(p.avisos)
    assert not proponer("cpp", p.nuevo).hay_cambios and not proponer("cpp", q.nuevo).hay_cambios


def test_cmake_find_package_pkgconfig_y_fetchcontent_guia():
    p = proponer("cpp", CMAKE)
    n = p.nuevo.splitlines()
    assert n[1] == "# find_package(OpenSSL 1.0 REQUIRED)  <- comentado"
    assert n[2] == "find_package(OpenSSL 3.5 REQUIRED)   # viejo" and n[3] == "pkg_check_modules(SSL openssl>=3.5)"
    assert n[5] == CMAKE.splitlines()[5] and p.a_mano and "FetchContent" in " ".join(p.avisos)


def test_fetchcontent_con_sha_nunca_se_toca():
    t = "FetchContent_Declare(openssl\n  GIT_REPOSITORY https://github.com/openssl/openssl\n  GIT_TAG 0123456789abcdef0123456789abcdef01234567)\n"
    p = proponer("cpp", t)
    assert not p.hay_cambios and p.nuevo == t


def test_meson():
    p = proponer("cpp", MESON)
    n = p.nuevo.splitlines()
    assert n[1] == "ssl = dependency('openssl', version: '>=3.5')   # viejo" and n[2] == MESON.splitlines()[2] and p.a_mano
    assert not [h for h in proponer("cpp", p.nuevo).cambios]


def test_crlf_e_idempotencia():
    for t in (VCPKG, CONAN_TXT, CMAKE, MESON):
        c = proponer("cpp", t.replace("\n", "\r\n")).nuevo
        assert "\n" not in c.replace("\r\n", "")


def test_adivina_tipo():
    for nombre, t in (("vcpkg.json", VCPKG), ("conanfile.txt", CONAN_TXT), ("CMakeLists.txt", CMAKE), ("meson.build", MESON), ("x.cmake", CMAKE)):
        assert adivinar_tipo(nombre, t) == "cpp"


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "vcpkg.json").write_text(VCPKG)
    (tmp_path / "Dockerfile").write_text("FROM ubuntu\nRUN apt-get install openssl=1.1.1f\n")
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path),
           "hallazgos": [_h("PQC-DEP-003", "vcpkg.json", 5), _h("PQC-DEP-003", "Dockerfile", 2)]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


def test_flujo_pendientes_solo_manifiestos_cpp(proyecto, capsys):
    f = proyecto / "vcpkg.json"
    antes = f.read_bytes()
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0
    s = capsys.readouterr().out
    assert "[cpp] vcpkg.json" in s and "Dockerfile" not in s
    assert main(base + ["--aplicar", "1"]) == 2 and f.read_bytes() == antes
    assert main(base + ["--uno", "1", "--copia", "prueba"]) in (0, 1)
    assert f.read_bytes() == antes and b'"3.5.0"' in (proyecto / "prueba" / "vcpkg.json").read_bytes()
    assert main(base + ["--aplicar", "1"]) == 0 and f.read_bytes() != antes
    assert main(base + ["--deshacer", "1"]) == 0 and f.read_bytes() == antes


def test_comando_arreglar_dependencias(proyecto, capsys):
    f = proyecto / "vcpkg.json"
    antes = f.read_bytes()
    assert main(["arreglar", "dependencias", "vcpkg.json"]) == 0
    assert "+++" in capsys.readouterr().out and f.read_bytes() == antes
    assert main(["arreglar", "dependencias", "vcpkg.json", "--aplicar"]) == 0 and f.read_bytes() != antes
    assert main(["arreglar", "dependencias", "vcpkg.json", "--deshacer"]) == 0 and f.read_bytes() == antes


def test_plan_incluye_cpp(proyecto):
    md = plan_texto(json.loads((proyecto / "res.json").read_text()), "es", "2026-12-13")
    assert "vcpkg.json" in md and "OpenSSL 3.5" in md and "--deshacer 1" in md
