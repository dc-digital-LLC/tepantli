"""VPN (PQC-VPN-*): strongSwan, OpenVPN y WireGuard. Al menos 2 malos y 2 buenos por formato."""
from __future__ import annotations

from tepantli.codigo.escaner import escanear_texto


def hs(texto, archivo):
    return [h for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-VPN")]


def tiene(texto, archivo, regla, nivel=None):
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in hs(texto, archivo))


def reglas(texto, archivo):
    return sorted({h.regla for h in hs(texto, archivo)})


SW = "connections {{\n  gw {{\n    version = 2\n    proposals = {p}\n    children {{\n      net {{\n        esp_proposals = {e}\n      }}\n    }}\n  }}\n}}\n"


# ---------------------------------------------------------------- strongSwan, swanctl.conf
def test_swanctl_dh_debil_es_rojo():
    for g in ("modp1024", "modp768", "modp1536", "modp1024s160"):
        assert tiene(SW.format(p=f"aes256-sha256-{g}", e="aes256gcm16"), "swanctl.conf", "PQC-VPN-001", "rojo"), g
    assert tiene(SW.format(p="aes256-sha256-modp2048", e="aes256gcm16-modp1024"), "swanctl.conf", "PQC-VPN-001", "rojo")


def test_swanctl_modp_y_curvas_son_amarillo():
    assert tiene(SW.format(p="aes256-sha256-modp2048", e="aes256gcm16"), "swanctl.conf", "PQC-VPN-002", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene(SW.format(p="aes256-sha256-modp4096", e="aes256gcm16"), "swanctl.conf", "PQC-VPN-002", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    for g in ("x25519", "ecp256", "ecp384", "curve25519", "x448"):
        assert tiene(SW.format(p=f"aes256-sha256-{g}", e="aes256gcm16"), "swanctl.conf", "PQC-VPN-003", "rojo"), g  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_swanctl_mlkem_es_verde_y_no_marca_la_parte_clasica():
    t = SW.format(p="aes256-sha256-x25519-ke1_mlkem768", e="aes256gcm16-x25519-ke1_mlkem1024")
    assert reglas(t, "swanctl.conf") == ["PQC-VPN-004"]
    assert all(h.nivel == "verde" for h in hs(t, "swanctl.conf"))
    # con ML-KEM pero también un modp débil en otra propuesta: el débil sí sale rojo
    t = SW.format(p="aes256-sha256-modp1024,aes256-sha256-x25519-ke1_mlkem768", e="aes256gcm16")
    assert reglas(t, "swanctl.conf") == ["PQC-VPN-001", "PQC-VPN-004"]


def test_swanctl_sin_grupo_default_y_otros_archivos_no_marcan():
    assert not hs(SW.format(p="default", e="default"), "swanctl.conf")
    assert not hs(SW.format(p="aes256-sha256", e="aes256gcm16"), "swanctl.conf")
    assert not hs(SW.format(p="aes256-sha256-modp1024", e="x"), "config.conf")        # no es un archivo de strongSwan
    assert tiene(SW.format(p="aes256-sha256-modp1024", e="x"), "swanctl/conf.d/gw.conf", "PQC-VPN-001")


def test_swanctl_comentario_no_marca():
    assert not hs("connections {\n  # proposals = aes256-sha256-modp1024\n}\n", "swanctl.conf")
    assert not hs("connections {\n  gw {\n    proposals = default # aes256-modp1024\n  }\n}\n", "swanctl.conf")


# ---------------------------------------------------------------- strongSwan, ipsec.conf
IPS = "conn gw\n    keyexchange=ikev2\n    ike={i}\n    esp={e}\n    left=%any\n"


def test_ipsec_conf_malos():
    assert tiene(IPS.format(i="aes256-sha1-modp1024!", e="aes256-sha1"), "ipsec.conf", "PQC-VPN-001", "rojo")
    assert tiene(IPS.format(i="aes256-sha256-modp2048", e="aes256-sha256-modp2048"), "ipsec.conf", "PQC-VPN-002", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene(IPS.format(i="aes256gcm16-prfsha384-ecp384!", e="aes256gcm16"), "ipsec.conf", "PQC-VPN-003", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_ipsec_conf_buenos():
    assert reglas(IPS.format(i="aes256-sha256-x25519-ke1_mlkem768!", e="aes256gcm16"), "ipsec.conf") == ["PQC-VPN-004"]
    assert not hs(IPS.format(i="default", e="aes256gcm16"), "ipsec.conf")
    assert not hs("conn gw\n    # ike=aes256-sha256-modp1024\n    left=1.2.3.4\n", "ipsec.conf")


def test_ipsec_ike_solo_en_ipsec_conf():
    assert not hs("ike=aes256-sha256-modp1024\n", "otra.conf")


# ---------------------------------------------------------------- OpenVPN
OV = "client\ndev tun\nproto udp\nremote vpn.ejemplo.mx 1194\n"


def test_openvpn_malos():
    assert tiene(OV + "tls-version-min 1.0\n", "client.ovpn", "PQC-VPN-010", "rojo")
    assert tiene(OV + "tls-version-min 1.1 or-highest\n", "client.ovpn", "PQC-VPN-010", "rojo")
    assert tiene(OV + "tls-version-max 1.2\n", "client.ovpn", "PQC-VPN-011", "rojo")  # O-077: rojo «alto» (antes amarillo)
    assert tiene(OV + "tls-groups secp256r1:X25519\n", "client.ovpn", "PQC-VPN-012", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene(OV + "cipher BF-CBC\n", "client.ovpn", "PQC-VPN-014", "rojo")
    assert tiene(OV + "cipher DES-CBC\n", "client.ovpn", "PQC-VPN-014", "rojo")
    assert tiene(OV + "data-ciphers AES-256-GCM:BF-CBC\n", "server.conf", "PQC-VPN-014", "rojo")
    assert tiene(OV + "data-ciphers-fallback DES-EDE3-CBC\n", "server.conf", "PQC-VPN-014", "rojo")
    assert tiene(OV + "auth SHA1\n", "client.ovpn", "PQC-VPN-015", "amarillo")


def test_openvpn_buenos():
    t = OV + "tls-version-min 1.2\ntls-version-max 1.3\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\nauth SHA256\n"
    assert not hs(t, "client.ovpn")
    assert reglas(OV + "tls-groups X25519MLKEM768:X25519:secp256r1\n", "client.ovpn") == ["PQC-VPN-013"]
    assert reglas(OV + "tls-groups X25519_ML_KEM_768:P256_ML_KEM_768\n", "client.ovpn") == ["PQC-VPN-013"]
    assert not hs(OV + "tls-version-min 1.3\n", "c.conf")


def test_openvpn_comentarios_y_bloques_no_marcan():
    assert not hs(OV + "# tls-version-min 1.0\n; cipher BF-CBC\n", "client.ovpn")
    t = OV + "<ca>\ncipher BF-CBC\n</ca>\ntls-version-min 1.2\n"
    assert not hs(t, "client.ovpn")


def test_openvpn_solo_en_archivos_de_openvpn():
    assert not hs("cipher BF-CBC\nauth SHA1\n", "otro.conf")                 # sin pistas de OpenVPN
    assert not hs("cipher BF-CBC\n", "app.ini")
    assert tiene("dev tun\ncipher BF-CBC\n", "server.conf", "PQC-VPN-014")


# ---------------------------------------------------------------- WireGuard
WGI = "[Interface]\nPrivateKey = {k}\nAddress = 10.0.0.1/24\n"
WGP = "\n[Peer]\nPublicKey = AAAA\nAllowedIPs = 10.0.0.2/32\n"
CLAVE = "oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM="


def test_wireguard_informativo_sin_psk():
    t = WGI.format(k=CLAVE) + WGP
    assert reglas(t, "wg0.conf") == ["PQC-VPN-020"]
    h = hs(t, "wg0.conf")[0]
    # O-077: WireGuard sin PresharedKey = rojo «alto» (antes amarillo informativo)
    assert h.nivel == "rojo" and h.linea == 1 and "PresharedKey" in h.arreglo_es and "sin una parte postcuántica estándar" not in h.explicacion_es
    assert "no tiene una parte postcuántica estándar" in h.explicacion_es


def test_wireguard_con_psk_en_todos_los_peers():
    t = WGI.format(k=CLAVE) + WGP + "PresharedKey = " + CLAVE + "\n" + WGP + "PresharedKey = " + CLAVE + "\n"
    assert reglas(t, "wg0.conf") == ["PQC-VPN-021"]
    t2 = WGI.format(k=CLAVE) + WGP + "PresharedKey = " + CLAVE + "\n" + WGP       # uno sin PSK
    assert reglas(t2, "wg0.conf") == ["PQC-VPN-020"] and "1 de 2" in hs(t2, "wg0.conf")[0].explicacion_es


def test_wireguard_nunca_guarda_llaves():
    t = WGI.format(k=CLAVE) + WGP + "PresharedKey = " + CLAVE + "\n"
    for h in hs(t, "wg0.conf"):
        assert CLAVE not in (h.fragmento or "") and CLAVE not in str(h.a_dict(incluir_fragmento=True))


def test_wireguard_no_es_wireguard_sin_interface_y_privatekey():
    assert not hs("[Interface]\nAddress = 10.0.0.1/24\n", "wg0.conf")
    assert not hs("[Peer]\nPublicKey = x\n", "wg0.conf")
    assert not hs("# [Interface]\n# PrivateKey = x\n", "wg0.conf")
    assert not hs(WGI.format(k=CLAVE), "wg0.txt")


def test_ignorar_en_la_linea():
    t = SW.format(p="aes256-sha256-modp1024 # pqc-scan: ignorar", e="x")
    assert not tiene(t, "swanctl.conf", "PQC-VPN-001")
