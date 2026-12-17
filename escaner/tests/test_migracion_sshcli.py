"""R10.4: `arreglar ssh --cliente` (ssh_config) y guía de llaves de host del servidor."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion import ssh as S
from tepantli.migracion.plan import texto as plan_texto

CLI = """\
# ~/.ssh/config
Include ~/.ssh/config.d/*

Host viejo
    HostName 10.0.0.9
    KexAlgorithms diffie-hellman-group14-sha1
    HostKeyAlgorithms ssh-rsa

Match host seguro exec "true"
    HostKeyAlgorithms ssh-rsa

Host *
    ServerAliveInterval 30
    HostKeyAlgorithms ssh-ed25519,ssh-rsa,ssh-dss
    PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512,ssh-rsa
"""


def _h(regla, archivo, linea=1):
    return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "SSH", "archivo": archivo, "linea": linea}


def test_cliente_kex_y_firmas_solo_en_host_estrella():
    p = S.proponer_ssh_cliente(CLI)
    nuevo = p.nuevo.splitlines()
    assert "    HostKeyAlgorithms ssh-ed25519" in nuevo
    assert "    PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512" in nuevo
    assert any(l.strip() == "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org" for l in nuevo)
    # Host específico y Match intactos, con aviso; Include intacto
    assert "    KexAlgorithms diffie-hellman-group14-sha1" in nuevo and nuevo.count("    HostKeyAlgorithms ssh-rsa") == 2
    assert nuevo[1] == "Include ~/.ssh/config.d/*"
    aviso = " ".join(p.avisos)
    assert "Match" in aviso and "Include" in aviso and "Servidores viejos pueden dejar de conectar" in aviso and "9.9" in aviso
    # KexAlgorithms nuevo dentro de `Host *`, no en la parte global (pisaría a los Host anteriores)
    assert nuevo.index(next(l for l in nuevo if l.strip().startswith("KexAlgorithms mlkem"))) > nuevo.index("Host *")


def test_cliente_sin_host_estrella_crea_el_bloque_al_final():
    p = S.proponer_ssh_cliente("Host a\n    User x\n")
    assert p.nuevo.endswith("Host *\n    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org\n")
    assert p.nuevo.startswith("Host a\n    User x\n")


def test_cliente_solo_global_agrega_al_final():
    p = S.proponer_ssh_cliente("ServerAliveInterval 30")
    assert p.nuevo.splitlines()[0] == "ServerAliveInterval 30" and "KexAlgorithms mlkem768x25519-sha256" in p.nuevo


def test_cliente_idempotente_y_crlf():
    for t in (CLI, "Host a\n User x\n", CLI.replace("\n", "\r\n")):
        p1 = S.proponer_ssh_cliente(t)
        assert not S.proponer_ssh_cliente(p1.nuevo).hay_cambios
    assert "\n" not in S.proponer_ssh_cliente(CLI.replace("\n", "\r\n")).nuevo.replace("\r\n", "")


def test_cliente_ya_moderno():
    t = "Host *\n    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n    HostKeyAlgorithms ssh-ed25519\n"
    assert not S.proponer_ssh_cliente(t).hay_cambios


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ssh_config").write_text(CLI)
    (tmp_path / "sshd_config").write_text("Port 22\nHostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n")
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path),
           "hallazgos": [_h("PQC-IAC-006", "ssh_config", 11), _h("PQC-IAC-006", "sshd_config", 1)]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


def test_flujo_arreglar_ssh_cliente(proyecto, capsys):
    f = proyecto / "ssh_config"
    antes = f.read_bytes()
    assert main(["arreglar", "ssh", "ssh_config", "--cliente"]) == 0
    assert "+++" in capsys.readouterr().out and f.read_bytes() == antes and not (proyecto / ".pqc").exists()
    assert main(["arreglar", "ssh", "ssh_config", "--cliente", "--copia", "prueba"]) in (0, 1)
    assert f.read_bytes() == antes and b"mlkem768x25519-sha256" in (proyecto / "prueba" / "ssh_config").read_bytes()
    assert main(["arreglar", "ssh", "ssh_config", "--cliente", "--aplicar"]) == 0
    despues = f.read_bytes()
    assert despues != antes
    assert main(["arreglar", "ssh", "ssh_config", "--cliente", "--aplicar"]) == 0 and f.read_bytes() == despues
    assert len(list(proyecto.glob("ssh_config.pqc-respaldo-*"))) == 1
    assert main(["arreglar", "ssh", "ssh_config", "--deshacer"]) == 0 and f.read_bytes() == antes


def test_cliente_rechaza_verificar(proyecto):
    assert main(["arreglar", "ssh", "ssh_config", "--cliente", "--copia", "p", "--verificar", "127.0.0.1:22"]) == 2


def test_pendientes_uno_por_uno_con_ssh_config(proyecto, capsys):
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0
    s = capsys.readouterr().out
    assert "[ssh-cliente] ssh_config" in s and "[ssh] sshd_config" in s
    f = proyecto / "ssh_config"
    antes = f.read_bytes()
    n = 1  # ssh_config va antes que sshd_config (orden por nombre)
    assert main(base + ["--aplicar", str(n)]) == 2 and f.read_bytes() == antes
    assert main(base + ["--uno", str(n)]) == 0 and f.read_bytes() == antes
    assert main(base + ["--aplicar", str(n)]) == 0 and f.read_bytes() != antes
    assert (proyecto / "sshd_config").read_text().startswith("Port 22")  # nada en lote
    assert main(base + ["--deshacer", str(n)]) == 0 and f.read_bytes() == antes


def test_guia_llaves_host_no_cambia_nada(proyecto, capsys):
    f = proyecto / "sshd_config"
    antes = f.read_bytes()
    assert main(["arreglar", "ssh", "sshd_config", "--llaves-host"]) == 0
    s = capsys.readouterr().out
    assert "ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key" in s and "ssh_host_rsa_key" in s
    assert "huella" in s and "ssh-keygen -R" in s and "sin cerrar tu sesión" in s.lower() or "SIN cerrar tu sesión" in s
    assert f.read_bytes() == antes and not (proyecto / ".pqc").exists()


def test_plan_incluye_cliente_y_llaves_de_host(proyecto):
    res = json.loads((proyecto / "res.json").read_text())
    for idioma in ("es", "en"):
        md = plan_texto(res, idioma, "2026-12-12")
        assert "ssh_config" in md and "ssh -G" in md and "--llaves-host" in md
        assert "--deshacer 1" in md and "--deshacer 2" in md
