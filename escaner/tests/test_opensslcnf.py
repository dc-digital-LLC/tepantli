"""R27.1 (unida en R34): regla para openssl.cnf (openssl_conf -> ssl_conf -> system_default) y `.include` dentro de la raíz."""
from __future__ import annotations

import os

from tepantli.codigo.escaner import escanear_ruta

BASE = """openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
{cuerpo}
"""


def escanea(tmp_path, cuerpo, nombre="openssl.cnf"):
    (tmp_path / nombre).write_text(BASE.format(cuerpo=cuerpo))
    return [(h.regla, h.nivel, h.archivo, h.linea) for h in escanear_ruta(str(tmp_path))
            if h.regla.startswith("PQC-IAC")]


def test_grupos_clasicos_amarillo(tmp_path):
    r = escanea(tmp_path, "Groups = X25519:secp256r1\nMinProtocol = TLSv1.2")
    assert r == [("PQC-IAC-002", "rojo", "openssl.cnf", 10)]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_curves_sinonimo(tmp_path):
    assert escanea(tmp_path, "Curves = P-256")[0][:2] == ("PQC-IAC-002", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_x25519mlkem768_sin_hallazgo(tmp_path):
    assert escanea(tmp_path, "Groups = X25519MLKEM768:X25519\nMinProtocol = TLSv1.2") == []


def test_minprotocol_viejo_rojo(tmp_path):
    for v in ("TLSv1", "TLSv1.1", "SSLv3"):
        assert escanea(tmp_path, f"MinProtocol = {v}")[0][:2] == ("PQC-IAC-001", "rojo")
    assert escanea(tmp_path, "MinProtocol = TLSv1.2\nMinProtocol = DTLSv1.2") == []


def test_cipherstring_malo_rojo_y_prohibido_no(tmp_path):
    assert escanea(tmp_path, "CipherString = RC4:HIGH:!aNULL")[0][:2] == ("PQC-IAC-005", "rojo")
    assert escanea(tmp_path, "CipherString = DEFAULT:!3DES:!RC4:!NULL:!EXPORT") == []


def test_seccion_fuera_del_camino_no_cuenta(tmp_path):
    (tmp_path / "openssl.cnf").write_text("[otra]\nMinProtocol = TLSv1\n")
    assert not [h for h in escanear_ruta(str(tmp_path)) if h.regla.startswith("PQC-IAC")]


def test_comentario_y_ignorar(tmp_path):
    assert escanea(tmp_path, "#MinProtocol = TLSv1") == []
    assert escanea(tmp_path, "MinProtocol = TLSv1  # pqc-scan: ignorar") == []


def test_include_dentro_de_la_raiz_se_lee(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "tls.cnf").write_text("[system_default_sect]\nMinProtocol = TLSv1\n")
    (tmp_path / "openssl.cnf").write_text(BASE.format(cuerpo="") + ".include sub/tls.cnf\n")
    r = [(h.regla, h.archivo) for h in escanear_ruta(str(tmp_path)) if h.regla.startswith("PQC-IAC")]
    assert r == [("PQC-IAC-001", "sub/tls.cnf")]


def test_include_fuera_de_la_raiz_no_se_lee(tmp_path):
    fuera = tmp_path / "fuera"
    fuera.mkdir()
    (fuera / "malo.cnf").write_text("[system_default_sect]\nMinProtocol = TLSv1\n")
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    (raiz / "openssl.cnf").write_text(BASE.format(cuerpo="") + f".include {fuera / 'malo.cnf'}\n"
                                      ".include ../fuera/malo.cnf\n.include = ../fuera\n")
    assert not [h for h in escanear_ruta(str(raiz)) if h.regla.startswith("PQC-IAC")]


def test_include_por_enlace_simbolico_no_se_lee(tmp_path):
    fuera = tmp_path / "fuera.cnf"
    fuera.write_text("[system_default_sect]\nMinProtocol = TLSv1\n")
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    os.symlink(fuera, raiz / "enlace.cnf")
    os.symlink(tmp_path, raiz / "carpeta")
    (raiz / "openssl.cnf").write_text(BASE.format(cuerpo="") + ".include enlace.cnf\n.include carpeta/fuera.cnf\n")
    assert not [h for h in escanear_ruta(str(raiz)) if h.regla.startswith("PQC-IAC")]


def test_include_ciclo_no_se_cuelga(tmp_path):
    (tmp_path / "a.cnf").write_text(".include b.cnf\n")
    (tmp_path / "b.cnf").write_text(".include a.cnf\n")
    (tmp_path / "openssl.cnf").write_text(BASE.format(cuerpo="MinProtocol = TLSv1") + ".include a.cnf\n")
    assert escanear_ruta(str(tmp_path))
