"""R41 (O-079): ataque a los lectores de archivos (fuzzing). Cada falla que encontró el fuzzing exploratorio
(Hypothesis, fuera de la suite; ver project docs) queda aquí como un ejemplo FIJO, sin Hypothesis.
Al final hay unas pocas pruebas con Hypothesis que se saltan si no está instalado (no es dependencia del paquete).

Meta: ningún archivo hostil tumba el escáner (excepción sin atrapar), lo cuelga ni lo hace leer fuera de la carpeta."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
import threading
import time

import pytest

from tepantli import seguro, verificar
from tepantli.codigo import dependencias, escaner
from tepantli.mcp import protocolo
from tepantli.reportes import manifiesto, version_reglas

NUEVE = "9" * 5000   # más de 4300 dígitos: `int()` de Python 3.11+ lanza ValueError


def _escanear(tmp_path, nombre: str, contenido: bytes | str):
    p = tmp_path / nombre
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(contenido.encode() if isinstance(contenido, str) else contenido)
    return escaner.escanear_archivo(p, nombre)


def _con_tope(fn, segundos: float):
    """Corre `fn` en un hilo; falla si no termina a tiempo (una FIFO o una regex cuadrática dejan el hilo colgado)."""
    out: dict = {}

    def correr():
        try:
            out["r"] = fn()
        except BaseException as e:  # noqa: BLE001
            out["e"] = e
    h = threading.Thread(target=correr, daemon=True)
    h.start()
    h.join(segundos)
    assert not h.is_alive(), f"no terminó en {segundos} s"
    if "e" in out:
        raise out["e"]
    return out.get("r")


# ---------------------------------------------------------------- F41-01: FIFO en el repo (colgaba para siempre)
fifo = pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="sin mkfifo (Windows)")


@fifo
@pytest.mark.parametrize("nombre", ["app.py", "Cargo.toml", "cert.pem", "nginx.conf"])
def test_f41_01_fifo_en_el_repo_no_cuelga(tmp_path, nombre):
    (tmp_path / "bueno.py").write_text("from Crypto.PublicKey import RSA\nRSA.generate(1024)\n")
    os.mkfifo(tmp_path / nombre)
    hs = _con_tope(lambda: escaner.escanear_ruta(tmp_path), 20)
    assert {h.archivo for h in hs} == {"bueno.py"}


@fifo
def test_f41_01_leer_sin_enlaces_rechaza_fifo_sin_esperar(tmp_path):
    os.mkfifo(tmp_path / "f")
    with pytest.raises(OSError):
        _con_tope(lambda: seguro.leer_sin_enlaces(tmp_path / "f", 100), 10)


@fifo
def test_f41_01_licencia_fifo_es_invalida_sin_esperar(tmp_path):
    pytest.importorskip("cryptography")
    from tepantli.app import licencia
    os.mkfifo(tmp_path / "licencia.json")
    r = _con_tope(lambda: licencia.verificar_archivo(tmp_path / "licencia.json", b"\x00" * 32), 10)
    assert r.estado == licencia.INVALIDA


# ---------------------------------------------------------------- F41-02: números de miles de dígitos
@pytest.mark.parametrize("nombre,contenido", [
    ("requirements.txt", f"cryptography=={NUEVE}.0\n"),
    ("Cargo.toml", f'[dependencies]\nrsa = "0.{NUEVE}"\n'),
    ("go.mod", f"module x\ngo 1.{NUEVE}\n"),
    ("go.mod", f"module x\ngo 1.22\nrequire golang.org/x/crypto v0.{NUEVE}\n"),
    ("conanfile.txt", f"[requires]\nopenssl/1.{NUEVE}\n"),
    ("vcpkg.json", '{"dependencies": [{"name": "openssl", "version>=": "1.' + NUEVE + '"}]}'),
    ("CMakeLists.txt", f"find_package(OpenSSL {NUEVE}.1 REQUIRED)\n"),
    ("Dockerfile", f"FROM ubuntu:20.04\nRUN openssl req -newkey rsa:{NUEVE} -x509\n"),
    ("x.sh", f"openssl req -newkey rsa:{NUEVE}\nopenssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:{NUEVE}\n"),
    ("bom.cdx.json", '{"bomFormat": "CycloneDX", "specVersion": "1.6", "n": ' + NUEVE + "}"),
])
def test_f41_02_numero_enorme_no_tumba(tmp_path, nombre, contenido):
    _escanear(tmp_path, nombre, contenido)   # antes: ValueError (límite de dígitos de `int()`)


def test_f41_02_versiones_normales_igual_que_antes():
    assert dependencias._triple("v1.2.3") == (1, 2, 3)
    assert dependencias._triple("lib-12.0") == (12, 0, None)
    assert dependencias._triple(NUEVE + ".1")[1] == 1


# ---------------------------------------------------------------- F41-03: búsquedas cuadráticas (cuelgue de horas)
def test_f41_03_triple_lineal():
    t = time.monotonic()
    assert dependencias._triple("9" * 200_000) is None      # antes: ~1 s con 21 KB; 2 MB = horas
    assert time.monotonic() - t < 2


@pytest.mark.parametrize("nombre,base", [
    ("nginx.conf", "server {\n listen 443 ssl;\n ssl_protocols TLSv1.2;\n}\n"),
    ("httpd.conf", "SSLProtocol TLSv1.2\n"),
    ("values.yaml", "tls:\n  minVersion: VersionTLS12\n"),
])
@pytest.mark.parametrize("relleno", [" ", "\t"])
def test_f41_03_renglon_de_espacios_no_cuelga(tmp_path, nombre, base, relleno):
    # antes: 100 000 espacios = 26 s (`^\s*-?\s*name` de malla.py es cuadrático); 2 MB = horas
    _con_tope(lambda: _escanear(tmp_path, nombre, base + relleno * 200_000), 15)


# ---------------------------------------------------------------- F41-04: `.include` con un nombre larguísimo
@pytest.mark.parametrize("destino", ["a" * 5000, "sub/" + "b" * 300, "../" * 2000 + "x.cnf"])
def test_f41_04_include_con_nombre_largo(tmp_path, destino):
    (tmp_path / "sub").mkdir()
    _escanear(tmp_path, "openssl.cnf", f"openssl_conf = d\n.include {destino}\n[d]\nssl_conf = s\n")


# ---------------------------------------------------------------- F41-05: certificado con el sujeto roto
def _der_sujeto_roto() -> bytes:
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "prueba")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(7)
         .not_valid_before(datetime.datetime(2025, 1, 1)).not_valid_after(datetime.datetime(2027, 1, 1))
         .sign(k, hashes.SHA256()))
    der = c.public_bytes(serialization.Encoding.DER)
    i = der.rfind(b"\x0c\x06prueba")              # el sujeto (UTF8String) con un byte que no es UTF-8
    return der[:i] + b"\x0c\x06pr\xffeba" + der[i + 8:]


def test_f41_05_certificado_con_sujeto_roto(tmp_path):
    der = _der_sujeto_roto()
    hs = _escanear(tmp_path, "certs/servidor.der", der)          # antes: ValueError al tocar `cert.subject`
    assert hs and all(h.archivo == "certs/servidor.der" for h in hs)
    import base64
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    assert _escanear(tmp_path, "certs/servidor.pem", pem)


# ---------------------------------------------------------------- F41-06: `.pqcignore` enlazado hacia fuera
@pytest.mark.skipif(not hasattr(os, "symlink") or sys.platform == "win32", reason="enlaces simbólicos")
def test_f41_06_pqcignore_enlazado_no_se_lee(tmp_path):
    fuera, repo = tmp_path / "fuera", tmp_path / "repo"
    fuera.mkdir()
    repo.mkdir()
    (fuera / "patrones").write_text("*\n")
    (repo / "app.py").write_text("from Crypto.PublicKey import RSA\nRSA.generate(1024)\n")
    os.symlink(fuera / "patrones", repo / ".pqcignore")
    assert escaner.leer_patrones_ignorar(repo) == []
    assert any(h.archivo == "app.py" for h in escaner.escanear_ruta(repo))
    (repo / ".pqcignore").unlink()
    (repo / ".pqcignore").write_text("*.py\n")                   # el normal sigue funcionando
    assert escaner.leer_patrones_ignorar(repo) == ["*.py"]


# ---------------------------------------------------------------- F41-07: paquete de evidencia con tipos raros
def _paquete(tmp_path, reporte: dict, cbom: dict):
    c = tmp_path / "paquete"
    c.mkdir()
    (c / "report-data.json").write_text(json.dumps(reporte))
    (c / "cbom.cdx.json").write_text(json.dumps(cbom))
    manifiesto.escribir(c)
    return c


@pytest.mark.parametrize("reporte,cbom", [
    ({"findings": 5, "scan_date": "2026-12-01T00:00:00Z"}, {"bomFormat": "CycloneDX"}),
    ({"findings": True}, {"bomFormat": "CycloneDX", "metadata": {"properties": 5}}),
    ({"findings": [5, "x", {"regla": 7}]}, {"bomFormat": "CycloneDX", "metadata": {"properties": 1.5}}),
])
def test_f41_07_verificar_tipos_raros(tmp_path, reporte, cbom):
    r = verificar.comprobar(_paquete(tmp_path, reporte, cbom))   # antes: TypeError «'int' object is not iterable»
    assert r["error"] is None and r["cambiados"] == [] and r["faltan"] == []
    assert verificar.mensajes(r)


def test_f41_07_de_propiedad_tipos_raros():
    assert version_reglas.de_propiedad(5) is None
    assert version_reglas.de_propiedad(None) is None
    assert version_reglas.de_propiedad([{"name": version_reglas.PROPIEDAD, "value": "sha256:ab"}]) == "ab"


# ---------------------------------------------------------------- F41-08: MCP, número enorme en la petición
def test_f41_08_mcp_numero_enorme_es_error_de_parseo():
    s = protocolo.Servidor.__new__(protocolo.Servidor)
    r = s.atender_linea(b'{"jsonrpc":"2.0","id":' + NUEVE.encode() + b',"method":"ping"}')
    assert r and r[0]["error"]["code"] == protocolo.ERROR_PARSEO   # antes: ValueError que tiraba el servidor


# ---------------------------------------------------------------- red de seguridad: un archivo no tumba el repo
def test_f41_red_un_archivo_que_falla_no_tumba_el_escaneo(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.py").write_text("from Crypto.PublicKey import RSA\nRSA.generate(1024)\n")
    (tmp_path / ("malo.py" if sys.platform == "win32" else "\x1b[31mmalo.py")).write_text("x = 1\n")
    original = escaner.escanear_archivo

    def falso(ruta, rel, *a, **k):
        if "malo" in rel:
            raise ValueError("contenido secreto que no debe imprimirse")
        return original(ruta, rel, *a, **k)
    monkeypatch.setattr(escaner, "escanear_archivo", falso)
    hs = escaner.escanear_ruta(tmp_path)
    # el archivo saltado no se calla: sale como hallazgo amarillo PQC-INFO-NOREVISADO (sin contenido) y no como [] mudo
    saltados = [h for h in hs if h.regla == "PQC-INFO-NOREVISADO"]
    assert len(saltados) == 1 and "malo" in saltados[0].archivo and saltados[0].nivel == "amarillo"
    assert "secreto" not in repr(saltados[0])
    assert [h.archivo for h in hs if h.regla != "PQC-INFO-NOREVISADO"] == ["a.py"]
    err = capsys.readouterr().err
    assert "malo.py" in err and "ValueError" in err and "Warning" in err
    assert "secreto" not in err and "\x1b" not in err


# ---------------------------------------------------------------- Hypothesis (opcional; no es dependencia)
def test_f41_hypothesis_lectores_de_texto():
    hyp = pytest.importorskip("hypothesis")
    from hypothesis import strategies as st

    from tepantli import yaml_min
    from tepantli.migracion import toml_min

    @hyp.settings(max_examples=60, deadline=2000, database=None)
    @hyp.given(st.text(max_size=400), st.binary(max_size=400))
    def caso(texto, crudo):
        try:
            yaml_min.leer(texto)
        except yaml_min.YamlInvalido:
            pass
        try:
            toml_min.cargar(crudo)
        except toml_min.ErrorToml:
            pass
        dependencias._triple(texto)
    caso()


def test_f41_hypothesis_escanear_archivo(tmp_path):
    hyp = pytest.importorskip("hypothesis")
    from hypothesis import strategies as st
    nombres = ["nginx.conf", "sshd_config", "openssl.cnf", "go.mod", "Cargo.toml", "requirements.txt", "cert.pem",
               "cert.der", "bom.cdx.json", "values.yaml", "app.py", "Dockerfile", "jwks.json"]

    @hyp.settings(max_examples=60, deadline=5000, database=None)
    @hyp.given(st.sampled_from(nombres), st.binary(max_size=600))
    def caso(nombre, datos):
        h = hashlib.sha1(datos).hexdigest()[:8]
        _escanear(tmp_path / h, nombre, datos)
    caso()
