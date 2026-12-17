"""SSH: llave de host híbrida mldsa44-ed25519 (OpenSSH 10.6) en `red`, en archivos y en la guía de `arreglar ssh`."""
import socket

import pytest

from tepantli.cli import main
from tepantli.codigo import iac
from tepantli.red import ssh
from test_red import TIMEOUT_SERVIDOR, HilosServidor, paquete_kexinit

KEX_PQ = ["mlkem768x25519-sha256", "curve25519-sha256"]
KEX_CLASICO = ["curve25519-sha256", "ecdh-sha2-nistp256"]
HK_CLASICAS = ["rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"]
HK_PQ = ["ssh-mldsa44-ed25519-cert", "ssh-ed25519", "ssh-mldsa44-ed25519"]


class SSHFalso(HilosServidor):
    def __init__(self, kex, hostkeys):
        self.kex, self.hostkeys = kex, hostkeys
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.puerto = self.sock.getsockname()[1]
        self._arrancar()

    def _atiende(self, c):
        try:
            c.sendall(b"SSH-2.0-OpenSSH_10.6 Falso\r\n")
            c.sendall(paquete_kexinit(self.kex, self.hostkeys))
            c.settimeout(TIMEOUT_SERVIDOR)
            c.recv(100)
        except Exception:
            pass
        finally:
            c.close()


@pytest.fixture
def falso():
    creados = []

    def crear(kex, hk):
        s = SSHFalso(kex, hk)
        creados.append(s)
        return s
    yield crear
    for s in creados:
        s.cerrar()


def reglas(hs):
    return {h.regla: h for h in hs}


def test_hostkey_hibrida_es_verde(falso):
    s = falso(KEX_PQ, HK_PQ)
    r = reglas(ssh.escanear("127.0.0.1", s.puerto, 5))
    assert r["PQC-SSH-HOSTKEY-002"].nivel == "verde" and "ssh-mldsa44-ed25519" in r["PQC-SSH-HOSTKEY-002"].algoritmo
    assert "PQC-SSH-HOSTKEY-001" not in r and "PQC-SSH-HOSTKEY-003" not in r


def test_nombre_de_ssh_keygen_tambien_se_reconoce(falso):
    s = falso(KEX_PQ, ["mldsa44-ed25519", "ssh-ed25519"])
    assert reglas(ssh.escanear("127.0.0.1", s.puerto, 5))["PQC-SSH-HOSTKEY-002"].nivel == "verde"


def test_kex_hibrido_con_hostkeys_clasicas_es_amarillo(falso):
    s = falso(KEX_PQ, HK_CLASICAS)
    r = reglas(ssh.escanear("127.0.0.1", s.puerto, 5))
    h = r["PQC-SSH-HOSTKEY-003"]
    assert h.nivel == "amarillo" and "autenticación" in h.explicacion_es and "mldsa44-ed25519" in h.arreglo_es
    assert r["PQC-SSH-KEX-001"].nivel == "verde" and "PQC-SSH-HOSTKEY-001" not in r


def test_sin_kex_hibrido_el_intercambio_es_rojo_y_las_hostkeys_amarillas(falso):
    # O-074: el intercambio clásico protege secretos (rojo); la llave de host solo firma (amarillo)
    s = falso(KEX_CLASICO, HK_CLASICAS)
    r = reglas(ssh.escanear("127.0.0.1", s.puerto, 5))
    assert r["PQC-SSH-HOSTKEY-001"].nivel == "amarillo" and "PQC-SSH-HOSTKEY-003" not in r and r["PQC-SSH-KEX-002"].nivel == "rojo"


def test_ssh_rsa_con_kex_hibrido_sigue_rojo(falso):
    s = falso(KEX_PQ, ["ssh-rsa", "ssh-ed25519"])
    r = reglas(ssh.escanear("127.0.0.1", s.puerto, 5))
    assert r["PQC-SSH-HOSTKEY-001"].nivel == "rojo" and "PQC-SSH-HOSTKEY-003" not in r


def test_cli_red_ssh_con_servidor_falso(falso, capsys, tmp_path):
    s = falso(KEX_PQ, HK_CLASICAS)
    main(["red", "--ssh", f"127.0.0.1:{s.puerto}", "--json", str(tmp_path / "o.json")])
    assert "PQC-SSH-HOSTKEY-003" in (tmp_path / "o.json").read_text()


# ------------------------------------------------------------------ archivos
KEX = "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"


def revisar(texto, nombre="sshd_config"):
    hs = iac.revisar(texto, nombre)[0]
    return {h.regla: h for h in hs}


def test_hostkeyalgorithms_con_mldsa_es_verde():
    r = revisar("HostKeyAlgorithms ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519,ssh-ed25519\n")
    assert r["PQC-IAC-017"].nivel == "verde" and r["PQC-IAC-017"].linea == 1 and "PQC-IAC-018" not in r


def test_hostkeyalgorithms_solo_clasicas_es_amarillo():
    r = revisar(KEX + "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n")
    assert r["PQC-IAC-018"].nivel == "amarillo" and "PQC-IAC-017" not in r


def test_hostkey_clasicas_sin_kex_hibrido_no_se_marcan_amarillas():
    """Sin intercambio híbrido en el archivo, la regla que importa es PQC-IAC-006; no se duplica el aviso."""
    assert not {"PQC-IAC-017", "PQC-IAC-018"} & set(revisar("HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\nHostKey /etc/ssh/ssh_host_ed25519_key\n"))


def test_hostkeyalgorithms_con_menos_o_mas_no_se_marca():
    assert not {"PQC-IAC-017", "PQC-IAC-018"} & set(revisar("HostKeyAlgorithms -ssh-dss\n"))
    assert not {"PQC-IAC-018"} & set(revisar("HostKeyAlgorithms +ssh-ed25519\n"))


def test_hostkeyalgorithms_ssh_rsa_queda_en_la_regla_roja():
    r = revisar(KEX + "HostKeyAlgorithms ssh-rsa,ssh-ed25519\n")
    assert r["PQC-IAC-009"].nivel == "rojo" and "PQC-IAC-018" not in r


def test_hostkey_archivos():
    r = revisar(KEX + "HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key\n")
    assert r["PQC-IAC-018"].nivel == "amarillo" and r["PQC-IAC-018"].linea == 2
    r = revisar("# HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\n")
    assert r["PQC-IAC-017"].nivel == "verde" and r["PQC-IAC-017"].linea == 3 and "PQC-IAC-018" not in r


def test_sin_hostkey_no_se_inventa_nada():
    assert not {"PQC-IAC-017", "PQC-IAC-018"} & set(revisar("Port 22\nPermitRootLogin no\n"))


# ------------------------------------------------------------------ arreglar ssh: solo guía
def test_guia_arreglar_ssh_no_genera_la_llave(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "sshd_config"
    f.write_text("HostKey /etc/ssh/ssh_host_ed25519_key\n")
    assert main(["arreglar", "ssh", "sshd_config", "--llaves-host"]) == 0
    g = capsys.readouterr().out
    assert "ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key" in g
    assert "JUNTO" in g and "known_hosts" in g and "NUNCA genera" in g and "V_10_6_P1" in g
    assert [x.name for x in tmp_path.iterdir()] == ["sshd_config"] and f.read_text() == "HostKey /etc/ssh/ssh_host_ed25519_key\n"
