"""Dependencias de C/C++ (R19.1): CMake, Conan, vcpkg y Meson. Código inventado."""
from __future__ import annotations

import json

from tepantli.codigo.dependencias import escanear_manifiesto, es_manifiesto
from tepantli.codigo.escaner import escanear_archivo


def dep(nombre, texto):
    return [(h.regla, h.nivel, h.linea) for h in escanear_manifiesto(nombre, texto, nombre)]


def test_se_reconocen_los_archivos():
    for n in ("CMakeLists.txt", "conanfile.txt", "vcpkg.json", "meson.build", "FindFoo.cmake"):
        assert es_manifiesto(n), n


# ---------------------------------------------------------------- CMake
def test_cmake_find_package():
    t = "find_package(OpenSSL 1.1.1 REQUIRED)\nfind_package(OpenSSL 3.5 REQUIRED)\nfind_package(OpenSSL REQUIRED)\nfind_package(ZLIB 1.2)\n"
    assert dep("CMakeLists.txt", t) == [("PQC-DEP-003", "amarillo", 1)]


def test_cmake_comentario_no_marca():
    assert not dep("CMakeLists.txt", "# find_package(OpenSSL 1.1.1 REQUIRED)\n")
    assert not dep("CMakeLists.txt", "find_package(OpenSSL 3.5 REQUIRED) # antes era 1.1.1\n")


def test_cmake_fetchcontent_multilinea():
    t = "FetchContent_Declare(\n  ssl\n  URL https://www.openssl.org/source/openssl-3.0.13.tar.gz\n)\n"
    assert dep("CMakeLists.txt", t) == [("PQC-DEP-003", "amarillo", 1)]
    nuevo = t.replace("3.0.13", "3.5.0")
    assert not dep("CMakeLists.txt", nuevo)


def test_cmake_git_tag_de_openssl():
    t = "FetchContent_Declare(ossl GIT_REPOSITORY https://github.com/openssl/openssl.git GIT_TAG OpenSSL_1_1_1w)\n"
    assert dep("CMakeLists.txt", t) == [("PQC-DEP-003", "amarillo", 1)]
    assert not dep("CMakeLists.txt", t.replace("OpenSSL_1_1_1w", "openssl-3.5.0"))
    assert not dep("CMakeLists.txt", t.replace("OpenSSL_1_1_1w", "master"))


def test_cmake_liboqs_verde():
    assert dep("CMakeLists.txt", "find_package(liboqs REQUIRED)\n") == [("PQC-DEP-010", "verde", 1)]
    t = "FetchContent_Declare(oqs GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs.git GIT_TAG 0.12.0)\n"
    assert dep("CMakeLists.txt", t) == [("PQC-DEP-010", "verde", 1)]


def test_cmake_otras_bibliotecas():
    assert dep("CMakeLists.txt", "find_package(MbedTLS)\n") == [("PQC-DEP-020", "amarillo", 1)]
    w = "FetchContent_Declare(w GIT_REPOSITORY https://github.com/wolfSSL/wolfssl.git GIT_TAG v5.7.2-stable)\n"
    assert dep("CMakeLists.txt", w) == [("PQC-DEP-020", "amarillo", 1)]
    assert not dep("CMakeLists.txt", w.replace("v5.7.2-stable", "v5.8.0-stable"))
    assert not dep("CMakeLists.txt", w.replace("v5.7.2-stable", "master"))  # sin versión no se adivina
    l = "ExternalProject_Add(libressl URL https://example.org/libressl-3.9.2.tar.gz)\n"
    assert dep("CMakeLists.txt", l) == [("PQC-DEP-020", "amarillo", 1)]
    assert not dep("CMakeLists.txt", l.replace("3.9.2", "4.2.0"))
    assert not dep("CMakeLists.txt", "find_package(BoringSSL)\n")


def test_pkg_check_modules():
    assert dep("CMakeLists.txt", "pkg_check_modules(SSL REQUIRED openssl>=1.1)\n") == [("PQC-DEP-003", "amarillo", 1)]
    assert not dep("CMakeLists.txt", "pkg_check_modules(SSL REQUIRED openssl>=3.5)\n")


def test_archivo_cmake_suelto():
    assert dep("FindX.cmake", "find_package(OpenSSL 1.0.2)\n") == [("PQC-DEP-003", "amarillo", 1)]


# ---------------------------------------------------------------- Conan
def test_conan_txt():
    t = "[requires]\nopenssl/1.1.1w\nzlib/1.3\nliboqs/0.10.0\n[tool_requires]\nopenssl/1.0.2\n"
    assert dep("conanfile.txt", t) == [("PQC-DEP-003", "amarillo", 2), ("PQC-DEP-010", "verde", 4)]
    assert not dep("conanfile.txt", "[requires]\nopenssl/3.5.1\n")
    assert not dep("conanfile.txt", "[requires]\n# openssl/1.1.1w\n")


def test_conan_rango():
    assert dep("conanfile.txt", "[requires]\nopenssl/[>=1.1 <4]\n") == [("PQC-DEP-003", "amarillo", 2)]
    assert not dep("conanfile.txt", "[requires]\nopenssl/[>=3.5 <4]\n")
    assert not dep("conanfile.txt", "[requires]\nopenssl/[<4]\n")


def test_conan_py(tmp_path):
    p = tmp_path / "conanfile.py"
    p.write_text('from conan import ConanFile\nclass P(ConanFile):\n    def requirements(self):\n'
                 '        self.requires("openssl/1.1.1w")\n        self.requires("openssl/3.5.1")\n'
                 '    def build_requirements(self):\n        self.tool_requires("openssl/1.0.2")\n')
    h = [x for x in escanear_archivo(p, p.name) if x.regla.startswith("PQC-DEP")]
    assert [(x.regla, x.linea) for x in h] == [("PQC-DEP-003", 4)]


# ---------------------------------------------------------------- vcpkg
def test_vcpkg():
    t = json.dumps({"name": "x", "dependencies": ["openssl", "zlib"]}, indent=2)
    assert not dep("vcpkg.json", t)  # sin versión no se adivina
    t = json.dumps({"dependencies": [{"name": "openssl", "version>=": "3.0.0"}, "liboqs"]}, indent=2)
    assert [(r, n) for r, n, _ in dep("vcpkg.json", t)] == [("PQC-DEP-003", "amarillo"), ("PQC-DEP-010", "verde")]
    t = json.dumps({"dependencies": [{"name": "openssl", "version>=": "3.5.0"}]}, indent=2)
    assert not dep("vcpkg.json", t)
    t = json.dumps({"dependencies": ["openssl"], "overrides": [{"name": "openssl", "version": "1.1.1n"}]}, indent=2)
    assert [(r, l) for r, _, l in dep("vcpkg.json", t)] == [("PQC-DEP-003", 7)]


def test_vcpkg_roto_no_falla():
    assert dep("vcpkg.json", "{ no es json") == []


# ---------------------------------------------------------------- Meson
def test_meson():
    t = "ssl = dependency('openssl', version: '>=1.1.1')\nok = dependency('openssl', version : '>=3.5')\n"
    assert dep("meson.build", t) == [("PQC-DEP-003", "amarillo", 1)]
    t = "x = dependency(\n  'openssl',\n  version: ['>=1.1', '<4'])\n"
    assert dep("meson.build", t) == [("PQC-DEP-003", "amarillo", 1)]
    assert not dep("meson.build", "x = dependency('openssl')\n")
    assert not dep("meson.build", "# x = dependency('openssl', version: '>=1.1')\n")
    assert dep("meson.build", "x = dependency('liboqs')\n") == [("PQC-DEP-010", "verde", 1)]


def test_texto_dice_minimo_o_fija():
    h = escanear_manifiesto("CMakeLists.txt", "find_package(OpenSSL 1.1.1)\n", "CMakeLists.txt")[0]
    assert "pide como mínimo" in h.explicacion_es and "requires at least" in h.explicacion_en
    h = escanear_manifiesto("conanfile.txt", "[requires]\nopenssl/1.1.1w\n", "conanfile.txt")[0]
    assert "fija" in h.explicacion_es


def test_mbedtls_texto_menciona_tf_psa_crypto_r19_14():
    h = [x for x in escanear_manifiesto("CMakeLists.txt", "find_package(MbedTLS)\n", "CMakeLists.txt") if x.regla == "PQC-DEP-020"][0]
    assert "TF-PSA-Crypto 1.3.0" in h.explicacion_es and "TF-PSA-Crypto 1.3.0" in h.explicacion_en
