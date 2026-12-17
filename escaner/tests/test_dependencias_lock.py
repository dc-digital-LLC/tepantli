"""R6.1: archivos de bloqueo (lockfiles) y OpenSSL fijado en Dockerfile. Un caso bueno y uno malo por formato."""
import json

from tepantli.codigo.dependencias import escanear_manifiesto, es_manifiesto
from tepantli.codigo.escaner import escanear_ruta


def _por(hs):
    return sorted((h.evidencia["paquete"], h.nivel) for h in hs)


def test_todos_los_lockfiles_son_manifiestos():
    for n in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "go.sum",
              "Cargo.lock", "composer.lock", "Gemfile.lock"):
        assert es_manifiesto(n), n


def test_package_lock():
    malo = json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"}, "node_modules/node-rsa": {"version": "1.1.1"},
        "node_modules/a/node_modules/@noble/post-quantum": {"version": "0.2.0"},
        "node_modules/express": {"version": "4.0.0"}}}, indent=2)
    hs = escanear_manifiesto("package-lock.json", malo, "package-lock.json")
    assert _por(hs) == [("@noble/post-quantum", "verde"), ("node-rsa", "amarillo")]
    assert 'node-rsa' in malo.splitlines()[hs[0].linea - 1]
    assert escanear_manifiesto("package-lock.json", json.dumps({"packages": {"node_modules/express": {"version": "4"}}}), "p") == []
    assert escanear_manifiesto("package-lock.json", "{no es json", "p") == []


def test_yarn_lock():
    malo = ('# yarn lockfile v1\n\n"@noble/curves@^1.0.0", "@noble/curves@^1.2.0":\n  version "1.2.0"\n\n'
            'express@^4.0.0:\n  version "4.18.0"\n\nelliptic@^6.5.4:\n  version "6.5.4"\n')
    hs = escanear_manifiesto("yarn.lock", malo, "yarn.lock")
    assert _por(hs) == [("@noble/curves", "amarillo"), ("elliptic", "amarillo")]
    assert escanear_manifiesto("yarn.lock", 'express@^4.0.0:\n  version "4.18.0"\n', "yarn.lock") == []
    berry = '"elliptic@npm:^6.5.4":\n  version: 6.5.4\n'
    assert _por(escanear_manifiesto("yarn.lock", berry, "yarn.lock")) == [("elliptic", "amarillo")]


def test_pnpm_lock():
    malo = ("lockfileVersion: '9.0'\n\npackages:\n\n  express@4.18.0:\n    resolution: {}\n\n"
            "  node-forge@1.3.1:\n    resolution: {}\n  '@noble/post-quantum@0.2.0':\n    resolution: {}\n")
    hs = escanear_manifiesto("pnpm-lock.yaml", malo, "pnpm-lock.yaml")
    assert _por(hs) == [("@noble/post-quantum", "verde"), ("node-forge", "amarillo")]
    assert escanear_manifiesto("pnpm-lock.yaml", "packages:\n  /express/4.18.0:\n    x: 1\n", "p") == []
    assert _por(escanear_manifiesto("pnpm-lock.yaml", "packages:\n  /elliptic/6.5.4:\n    x: 1\n", "p")) == [("elliptic", "amarillo")]


def test_poetry_lock():
    malo = '[[package]]\nname = "pycryptodome"\nversion = "3.20.0"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n'
    hs = escanear_manifiesto("poetry.lock", malo, "poetry.lock")
    assert _por(hs) == [("pycryptodome", "amarillo")] and hs[0].linea == 2
    assert escanear_manifiesto("poetry.lock", '[[package]]\nname = "requests"\nversion = "2"\n', "poetry.lock") == []


def test_pipfile_lock():
    malo = json.dumps({"default": {"rsa": {"version": "==4.9"}, "requests": {"version": "==2.0"}},
                       "develop": {"liboqs-python": {"version": "==0.10.0"}}}, indent=4)
    assert _por(escanear_manifiesto("Pipfile.lock", malo, "Pipfile.lock")) == [("liboqs-python", "verde"), ("rsa", "amarillo")]
    assert escanear_manifiesto("Pipfile.lock", json.dumps({"default": {"requests": {}}}), "Pipfile.lock") == []


def test_go_sum():
    malo = ("golang.org/x/crypto v0.31.0 h1:abc=\ngolang.org/x/crypto v0.31.0/go.mod h1:def=\n"
            "github.com/cloudflare/circl v1.5.0 h1:xyz=\ngithub.com/pkg/errors v0.9.1 h1:q=\n")
    hs = escanear_manifiesto("go.sum", malo, "go.sum")
    assert _por(hs) == [("github.com/cloudflare/circl", "verde"), ("golang.org/x/crypto", "amarillo")]
    assert escanear_manifiesto("go.sum", "github.com/pkg/errors v0.9.1 h1:q=\n", "go.sum") == []


def test_cargo_lock():
    malo = '[[package]]\nname = "rsa"\nversion = "0.9.6"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
    hs = escanear_manifiesto("Cargo.lock", malo, "Cargo.lock")
    assert _por(hs) == [("rsa", "amarillo")] and hs[0].linea == 2
    assert escanear_manifiesto("Cargo.lock", '[[package]]\nname = "serde"\nversion = "1"\n', "Cargo.lock") == []


def test_composer_lock():
    malo = json.dumps({"packages": [{"name": "firebase/php-jwt", "version": "v6.0.0"}, {"name": "monolog/monolog", "version": "3"}],
                       "packages-dev": [{"name": "phpunit/phpunit", "version": "10"}]}, indent=4)
    hs = escanear_manifiesto("composer.lock", malo, "composer.lock")
    assert _por(hs) == [("firebase/php-jwt", "amarillo")]
    assert escanear_manifiesto("composer.lock", json.dumps({"packages": [{"name": "monolog/monolog", "version": "3"}]}), "c") == []


def test_gemfile_lock():
    malo = "GEM\n  remote: https://rubygems.org/\n  specs:\n    jwt (2.7.0)\n    rails (7.0.0)\n      rack (>= 2)\n\nPLATFORMS\n  ruby\n"
    hs = escanear_manifiesto("Gemfile.lock", malo, "Gemfile.lock")
    assert _por(hs) == [("jwt", "amarillo")] and hs[0].linea == 4
    assert escanear_manifiesto("Gemfile.lock", "GEM\n  specs:\n    rails (7.0.0)\n", "Gemfile.lock") == []


# ---------------------------------------------------------------- Dockerfile
def _docker(tmp_path, texto):
    (tmp_path / "Dockerfile").write_text(texto)
    return [h for h in escanear_ruta(tmp_path) if h.regla == "PQC-DEP-003"]


def test_dockerfile_openssl_viejo(tmp_path):
    hs = _docker(tmp_path, "FROM debian:12\nARG OPENSSL_VERSION=1.1.1w\n"
                           "RUN apk add --no-cache \\\n    curl openssl=3.1.4-r0\n"
                           "RUN apt-get install -y openssl=3.0.2-0ubuntu1\n")
    assert [(h.linea, h.nivel, h.evidencia["version"]) for h in hs] == [
        (2, "amarillo", "1.1.1w"), (3, "amarillo", "3.1.4-r0".split("-")[0]), (5, "amarillo", "3.0.2")]
    assert all(h.evidencia["por_confirmar"] and "por confirmar" in h.algoritmo for h in hs)


def test_dockerfile_openssl_tarball_y_from(tmp_path):
    hs = _docker(tmp_path, "FROM example/openssl:3.0.13\nRUN curl -O https://x/openssl-1.1.1k.tar.gz\n")
    assert [h.linea for h in hs] == [1, 2]


def test_dockerfile_openssl_nuevo_o_sin_version_no_marca(tmp_path):
    assert _docker(tmp_path, "FROM debian:12\nARG OPENSSL_VERSION=3.5.0\nRUN apk add openssl=3.5.1-r0\n"
                             "RUN apt-get install -y openssl\n# openssl=1.0.2\n") == []
