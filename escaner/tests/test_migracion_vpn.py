"""R18.3: `arreglar vpn` (strongSwan swanctl.conf, OpenVPN) con diff, copia, aplicar uno por uno y deshacer; ipsec.conf solo guía."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.plan import texto as plan_texto

SW = """\
# swanctl.conf  (comentarios y orden deben quedar igual)
connections {
    sede {
        version = 2
        proposals = aes256-sha256-x25519, aes128-sha1-modp1024!   # clásico
        children {
            red {
                esp_proposals = aes256gcm16-x25519
            }
        }
    }
    otra {
        proposals = default
    }
}
"""
IPSEC = """\
conn sede
    keyexchange=ikev2
    ike=aes256-sha256-modp2048!
    esp=aes256-sha256!
"""
OV = """\
# cliente
client
remote vpn.ejemplo.test 1194
tls-version-min 1.0 or-highest
tls-groups secp384r1:X25519
cipher BF-CBC
data-ciphers AES-256-GCM:BF-CBC:DES-CBC
data-ciphers-fallback AES-256-GCM
<ca>
cipher BF-CBC
</ca>
"""


def _h(regla, archivo, linea):
    return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "x", "archivo": archivo, "linea": linea}


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "swanctl.conf").write_text(SW)
    (tmp_path / "cliente.ovpn").write_text(OV)
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path),
           "hallazgos": [_h("PQC-VPN-003", "swanctl.conf", 5), _h("PQC-VPN-010", "cliente.ovpn", 5), _h("PQC-VPN-020", "cliente.ovpn", 1)]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


def test_strongswan_agrega_mlkem_sin_quitar_lo_clasico():
    p = proponer("strongswan", SW)
    o, n = SW.splitlines(), p.nuevo.splitlines()
    assert [i for i, (a, b) in enumerate(zip(o, n)) if a != b] == [4]
    assert n[4] == "        proposals = aes256-sha256-x25519-ke1_mlkem768, aes128-sha1-modp1024-ke1_mlkem768!   # clásico"
    assert "esp_proposals = aes256gcm16-x25519" in p.nuevo and "proposals = default" in p.nuevo
    a = " ".join(p.avisos)
    assert "6.0" in a and "AMBOS" in a and "modp de menos de 2048" in a and "default" in a


def test_strongswan_idempotente_crlf_y_ke_existente():
    p = proponer("strongswan", SW)
    assert not proponer("strongswan", p.nuevo).hay_cambios
    assert "\n" not in proponer("strongswan", SW.replace("\n", "\r\n")).nuevo.replace("\r\n", "")
    assert proponer("strongswan", "proposals = aes256-sha256-x25519-ke1_modp3072\n").nuevo == "proposals = aes256-sha256-x25519-ke1_modp3072-ke2_mlkem768\n"


def test_ipsec_conf_solo_guia():
    p = proponer("strongswan", IPSEC)
    assert not p.hay_cambios and p.nuevo == IPSEC and p.a_mano
    assert "por confirmar" in " ".join(p.avisos) and "ke1_mlkem768" in " ".join(p.avisos)


def test_openvpn_cambios_minimos():
    p = proponer("openvpn", OV)
    o, n = OV.splitlines(), p.nuevo.splitlines()
    assert [i for i, (a, b) in enumerate(zip(o, n)) if a != b] == [3, 4, 5, 6]
    assert n[3] == "tls-version-min 1.2 or-highest"
    assert n[4] == "tls-groups X25519MLKEM768:secp384r1:X25519"
    assert n[5] == "cipher AES-256-GCM" and n[6] == "data-ciphers AES-256-GCM"
    assert "cipher BF-CBC" in n[9]                      # dentro de <ca>: no se toca
    a = " ".join(p.avisos)
    assert "OpenSSL 3.5" in a and "V5" in a and "viejos" in a
    assert not proponer("openvpn", p.nuevo).hay_cambios


def test_openvpn_lista_vacia_y_sin_tls_groups():
    assert proponer("openvpn", "data-ciphers BF-CBC\n").nuevo == "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n"
    p = proponer("openvpn", "tls-version-min 1.1\n")
    assert p.nuevo == "tls-version-min 1.2\n" and "tls-groups" in " ".join(p.avisos)
    assert not proponer("openvpn", "tls-version-min 1.2\ntls-groups X25519MLKEM768:X25519\ncipher AES-256-GCM\n").hay_cambios


def test_adivina_tipo():
    assert adivinar_tipo("swanctl.conf", SW) == "strongswan"
    assert adivinar_tipo("ipsec.conf", IPSEC) == "strongswan"
    assert adivinar_tipo("cliente.ovpn", OV) == "openvpn"


def test_flujo_pendientes(proyecto, capsys):
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0
    s = capsys.readouterr().out
    assert "[strongswan] swanctl.conf" in s and "[openvpn] cliente.ovpn" in s and "PQC-VPN-020" not in s
    for n, nombre, buscar in ((1, "cliente.ovpn", b"tls-version-min 1.2"), (2, "swanctl.conf", b"ke1_mlkem768")):
        f = proyecto / nombre
        antes = f.read_bytes()
        assert main(base + ["--aplicar", str(n)]) == 2 and f.read_bytes() == antes
        assert main(base + ["--uno", str(n), "--copia", "prueba"]) in (0, 1)
        assert f.read_bytes() == antes and buscar in (proyecto / "prueba" / nombre).read_bytes()
        assert main(base + ["--aplicar", str(n)]) == 0 and f.read_bytes() != antes
        assert main(base + ["--deshacer", str(n)]) == 0 and f.read_bytes() == antes


def test_comando_arreglar_vpn(proyecto, capsys):
    f = proyecto / "swanctl.conf"
    antes = f.read_bytes()
    assert main(["arreglar", "vpn", "swanctl.conf"]) == 0
    assert "+++" in capsys.readouterr().out and f.read_bytes() == antes
    assert main(["arreglar", "vpn", "swanctl.conf", "--aplicar"]) == 0 and f.read_bytes() != antes
    assert main(["arreglar", "vpn", "swanctl.conf", "--deshacer"]) == 0 and f.read_bytes() == antes
    assert main(["arreglar", "tls", "cliente.ovpn", "--tipo", "openvpn"]) == 0


def test_plan_incluye_vpn(proyecto):
    md = plan_texto(json.loads((proyecto / "res.json").read_text()), "es", "2026-12-13")
    assert "swanctl.conf" in md and "strongSwan 6.0" in md and "cliente.ovpn" in md and "BF-CBC" in md
