"""R4.4: `arreglar ssh`, Apache y HAProxy con el flujo diff -> copia -> aplicar -> deshacer."""
from __future__ import annotations

import json
import pathlib
import shutil

import pytest

from tepantli.cli import main
from tepantli.migracion import proponer
from tepantli.migracion.ssh import proponer_ssh
from tepantli.migracion.validar import validar_copia

SSHD = """\
# sshd_config de ejemplo
Include /etc/ssh/sshd_config.d/*.conf
Port 22
PermitRootLogin no
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1
HostKeyAlgorithms ssh-ed25519,ssh-rsa,ssh-dss
PubkeyAcceptedAlgorithms +ssh-rsa

Match User respaldo
    KexAlgorithms diffie-hellman-group14-sha1
    PasswordAuthentication no
"""

SSHD_SIN_KEX = "Port 22\nPermitRootLogin no\n\nMatch Address 10.0.0.0/8\n    X11Forwarding no\n"

HAPROXY_SIN_MIN = """\
global
    log /dev/log local0

frontend web
    bind :443 ssl crt /etc/ssl/e.pem
    default_backend app
"""


@pytest.fixture
def en_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_ssh_kex_y_firmas():
    p = proponer_ssh(SSHD)
    lineas = p.nuevo.splitlines()
    assert "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256" in lineas
    assert "HostKeyAlgorithms ssh-ed25519" in lineas
    assert "group14" not in "\n".join(lineas[:8]) and "group1" not in "\n".join(lineas[:8])


def test_ssh_pubkey_con_mas_se_comenta_o_avisa_sin_vaciar():
    p = proponer_ssh(SSHD)
    # "+ssh-rsa" quedaría vacío: no se cambia y se avisa.
    assert "PubkeyAcceptedAlgorithms +ssh-rsa" in p.nuevo
    assert any("vacío" in a for a in p.avisos)


def test_ssh_respeta_match_e_include():
    p = proponer_ssh(SSHD)
    assert "Include /etc/ssh/sshd_config.d/*.conf\n" in p.nuevo
    # El bloque Match queda idéntico y se avisa.
    assert p.nuevo.endswith("Match User respaldo\n    KexAlgorithms diffie-hellman-group14-sha1\n    PasswordAuthentication no\n")
    assert any("Match" in a for a in p.avisos) and any("Include" in a for a in p.avisos)


def test_ssh_sin_kex_agrega_antes_del_match():
    p = proponer_ssh(SSHD_SIN_KEX)
    i_kex = p.nuevo.index("KexAlgorithms mlkem768x25519-sha256")
    assert i_kex < p.nuevo.index("Match Address")
    assert "curve25519-sha256" in p.nuevo


def test_ssh_avisos_de_seguridad_y_version():
    p = proponer_ssh(SSHD_SIN_KEX)
    texto = " ".join(p.avisos)
    assert "OpenSSH 9.9" in texto and "NO cierres la sesión SSH actual" in texto


def test_ssh_idempotente_y_conserva_crlf():
    for t in (SSHD, SSHD_SIN_KEX, SSHD.replace("\n", "\r\n")):
        p1 = proponer_ssh(t)
        p2 = proponer_ssh(p1.nuevo)
        assert not p2.hay_cambios and p2.nuevo.count("KexAlgorithms mlkem") <= 1
    crlf = proponer_ssh(SSHD_SIN_KEX.replace("\n", "\r\n")).nuevo
    assert "\n" not in crlf.replace("\r\n", "")


def test_ssh_ya_moderno_no_cambia():
    assert not proponer_ssh("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
                            "HostKeyAlgorithms ssh-ed25519\n").hay_cambios


def test_ssh_prefijo_caret_antepone():
    p = proponer_ssh("KexAlgorithms ^curve25519-sha256\n")
    assert "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256" in p.nuevo


def test_diff_ssh_no_escribe(en_tmp, capsys):
    f = en_tmp / "sshd_config"
    f.write_text(SSHD)
    assert main(["arreglar", "ssh", str(f)]) == 0
    s = capsys.readouterr().out
    assert "+++" in s and "No cambié nada" in s and "NO cierres" in s
    assert f.read_text() == SSHD and [p.name for p in en_tmp.iterdir()] == ["sshd_config"]


@pytest.mark.parametrize("tipo,nombre,texto", [
    ("ssh", "sshd_config", SSHD),
    ("apache", "ssl.conf", "SSLEngine on\nSSLProtocol all -SSLv3\nSSLCertificateFile /x.crt\n"),
    ("haproxy", "haproxy.cfg", HAPROXY_SIN_MIN),
])
def test_copia_aplicar_deshacer(en_tmp, capsys, tipo, nombre, texto):
    cmd = ["ssh"] if tipo == "ssh" else ["tls", "--tipo", tipo]
    f = en_tmp / nombre
    f.write_bytes(texto.encode())
    antes = f.read_bytes()

    # --copia no toca el original
    assert main(["arreglar", cmd[0], str(f), *cmd[1:], "--copia", str(en_tmp / "prueba")]) in (0, 1)
    assert f.read_bytes() == antes
    assert (en_tmp / "prueba" / nombre).read_bytes() != antes

    # --aplicar: respaldo + registro, y dos veces no duplica
    assert main(["arreglar", cmd[0], str(f), *cmd[1:], "--aplicar"]) == 0
    out = capsys.readouterr().out
    assert "Recarga" in out
    despues = f.read_bytes()
    assert despues != antes
    assert len(list(en_tmp.glob(nombre + ".pqc-respaldo-*"))) == 1
    reg = json.loads((en_tmp / ".pqc" / "arreglos.json").read_text(encoding="utf-8"))
    assert reg[-1]["tipo"] == tipo and reg[-1].get("modo") != "copia" and reg[-1]["deshecho"] is False
    assert main(["arreglar", cmd[0], str(f), *cmd[1:], "--aplicar"]) == 0
    assert f.read_bytes() == despues and len(list(en_tmp.glob(nombre + ".pqc-respaldo-*"))) == 1

    # --deshacer: idéntico byte a byte
    assert main(["arreglar", cmd[0], str(f), "--deshacer"]) == 0
    assert f.read_bytes() == antes


def test_apache_sintaxis_oficial():
    p = proponer("apache", "SSLEngine on\nSSLProtocol all\nSSLCertificateFile /x.crt\n")
    assert "SSLProtocol -all +TLSv1.2 +TLSv1.3" in p.nuevo
    assert "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1" in p.nuevo
    assert any("OpenSSL 3.5" in a for a in p.avisos)


def test_haproxy_min_ver_y_curvas():
    p = proponer("haproxy", HAPROXY_SIN_MIN)
    assert "    ssl-default-bind-options ssl-min-ver TLSv1.2\n" in p.nuevo
    assert "ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1" in p.nuevo
    assert any("OpenSSL 3.5" in a for a in p.avisos)
    viejo = proponer("haproxy", "global\n    ssl-default-bind-options ssl-min-ver TLSv1.0\n")
    assert "ssl-min-ver TLSv1.2" in viejo.nuevo and "TLSv1.0" not in viejo.nuevo
    assert not proponer("haproxy", proponer("haproxy", HAPROXY_SIN_MIN).nuevo).hay_cambios


def test_validar_se_salta_sin_herramienta(tmp_path, monkeypatch):
    # S38-03: validar.py busca con seguro.programa_en_path (no con shutil.which); se tapan los dos
    import tepantli.migracion.validar as _validar
    monkeypatch.setattr(shutil, "which", lambda *_: None)
    monkeypatch.setattr(_validar, "_which", lambda *_: None)
    monkeypatch.setattr(pathlib.Path, "exists", lambda self: False)
    f = tmp_path / "x"
    f.write_text("x")
    assert validar_copia("ssh", f)[0] == "omitido"
    assert validar_copia("haproxy", f)[0] == "omitido"
