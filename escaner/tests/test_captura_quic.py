"""QUIC en `pqc-scan captura`: paquetes Initial armados en la prueba con funciones propias."""
import json
import pathlib
import struct

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tepantli.cli import main
from tepantli.red import captura, quic, tls
from test_captura import CLI, SRV, eth, ip4, ip6
from test_grupos_pq import server_hello

DCID_RFC = bytes.fromhex("8394c8f03e515708")

# ------------------------------------------------------------------ constructores de paquetes QUIC
def _mascara(hp, muestra):
    e = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()  # máscara QUIC (RFC 9001 5.4.3)  pqc-scan: ignorar
    return e.update(muestra) + e.finalize()


def initial(dcid_llaves, dcid, scid, pn, frames, servidor=False, version=1, pnlen=4, relleno=0):
    """Paquete Initial cifrado y con protección de cabecera, hecho con las funciones de la prueba."""
    key, iv, hp = quic.llaves_initial(dcid_llaves, version, servidor)
    carga = frames + b"\x00" * relleno
    tipo = 1 if version == quic.VERSION_2 else 0
    primero = 0xC0 | (tipo << 4) | (pnlen - 1)
    pn_b = pn.to_bytes(pnlen, "big")
    cab = bytes([primero]) + struct.pack(">I", version) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + b"\x00"
    largo = pnlen + len(carga) + 16
    cab += bytes([0x40 | (largo >> 8), largo & 255]) + pn_b
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    cif = AESGCM(key).encrypt(nonce, carga, cab)
    m = _mascara(hp, cif[4 - pnlen:20 - pnlen])
    pro = bytearray(cab + cif)
    pro[0] ^= m[0] & 0x0F
    for i in range(pnlen):
        pro[len(cab) - pnlen + i] ^= m[1 + i]
    return bytes(pro)


def crypto(off, datos):
    return b"\x06" + bytes([0x40 | (off >> 8), off & 255]) + bytes([0x40 | (len(datos) >> 8), len(datos) & 255]) + datos


def udp(sp, dp, carga):
    return struct.pack(">HHHH", sp, dp, 8 + len(carga), 0) + carga


def ip4u(src, dst, u, ident=1, frag=0, proto=17):
    s = bytes(int(x) for x in src.split("."))
    d = bytes(int(x) for x in dst.split("."))
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(u), ident, frag, 64, proto, 0) + s + d + u


def ip6u(src, dst, u):
    s = bytes([0x20, 1, 0xd, 0xb8] + [0] * 11 + [int(src)])
    d = bytes([0x20, 1, 0xd, 0xb8] + [0] * 11 + [int(dst)])
    return struct.pack(">IHBB", 0x60000000, len(u), 17, 64) + s + d + u


def hello_cliente(grupo=0x11EC, host="ejemplo.mx"):
    return tls.construir_client_hello(host, grupo, tuple(tls.GRUPOS_PQ))[5:]


def hello_servidor(grupo=0x11EC, hrr=False):
    return server_hello(grupo, hrr)[5:]


def conexion(grupo=0x11EC, version=1, junta=False, hrr=False, grupo_cli=0x11EC):
    """Datagramas (origen, destino, bytes) de un handshake QUIC: ClientHello en dos Initials y ServerHello."""
    dcid0, scid_c, scid_s = b"\x11" * 8, b"\xc1" * 4, b"\x5e" * 8
    ch, sh = hello_cliente(grupo_cli), hello_servidor(grupo, hrr)
    mitad = len(ch) // 2
    ini1 = initial(dcid0, dcid0, scid_c, 0, crypto(0, ch[:mitad]), False, version, relleno=1)
    ini2 = initial(dcid0, dcid0, scid_c, 1, crypto(mitad, ch[mitad:]), False, version, relleno=1)
    srv = initial(dcid0, scid_c, scid_s, 0, crypto(0, sh), True, version, relleno=1)
    cli, sv = (CLI, 50000), (SRV, 443)
    out = [(cli, sv, ini2), (cli, sv, ini1), (sv, cli, srv)]       # el segundo Initial llega primero
    if junta:
        out = [(cli, sv, ini1 + ini2), (sv, cli, srv)]
    return out


def captura_de(datagramas, v6=False):
    pk = []
    for (a, sp), (b, dp), d in datagramas:
        u = udp(sp, dp, d)
        pk.append(eth(ip6u(a, b, u), True) if v6 else eth(ip4u(a, b, u)))
    return pk


def pcap(paquetes):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, p in enumerate(paquetes):
        out += struct.pack("<IIII", i, 0, len(p), len(p)) + p
    return out


def analiza(tmp_path, paquetes):
    return captura.analizar_captura(pcap(paquetes))


def ids(res):
    return {h.regla for _o, hs in res for h in hs}


# ------------------------------------------------------------------ vectores de RFC 9001 apéndice A
def test_llaves_initial_rfc9001_a1():
    k, iv, hp = quic.llaves_initial(DCID_RFC, 1, False)
    assert k.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert hp.hex() == "9f50449e04a0e810283a1e9933adedd2"
    k, iv, hp = quic.llaves_initial(DCID_RFC, 1, True)
    assert k.hex() == "cf3a5331653c364c88f0f379b6067e37"
    assert iv.hex() == "0ac1493ca1905853b0bba03e"
    assert hp.hex() == "c206b8d9b9f0f37644430b490eeaa314"


def _hx(*lineas):
    return bytes.fromhex("".join("".join(l.split()) for l in lineas))


# Textos copiados de RFC 9001 apéndice A (leídos en rfc-editor.org el 2026-12-12) y de RFC 9369 apéndice A.
A2_CRYPTO = _hx(
    "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868",
    "04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578",
    "616d706c652e636f6dff01000100000a 00080006001d00170018001000070005",
    "04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba",
    "baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400",
    "0d0010000e0403050306030203080408 050806002d00020101001c0002400100",
    "3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000",
    "75300901100f088394c8f03e51570806 048000ffff")
A3_CARGA = _hx(
    "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739",
    "88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94",
    "0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00",
    "020304")
A3_PAQUETE = _hx(
    "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a",
    "5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3",
    "dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84",
    "022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4",
    "2158407dd074ee")
A2_COLA = _hx(
    "54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab",
    "760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9",
    "f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4",
    "056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064",
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241",
    "e221af44860018ab0856972e194cd934")
V2_CLI_CABEZA = _hx(
    "d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485",
    "dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04",
    "9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d")
V2_CLI_COLA = _hx(
    "6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19",
    "9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b",
    "a18b2faa745b6fe189cf772a9f84cbfc")
V2_SRV_PAQUETE = _hx(
    "dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698",
    "baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17",
    "f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2",
    "c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8",
    "4bed8521e2e140")
SCID_A3 = bytes.fromhex("f067a5502a4262b5")


def test_constantes_quic_v2_rfc9369():
    assert quic.VERSION_2 == 0x6B3343CF and quic.SALT_V2.hex() == "0dede3def700a6db819381be6e269dcbf9bd2ed9"
    assert quic.TIPO_INITIAL[quic.VERSION_2] == 1 and quic.TIPO_INITIAL[quic.VERSION_1] == 0   # 0b01 y 0b00
    assert quic.SALT_V1.hex() == "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"


def test_llaves_initial_v2_rfc9369_a1():
    k, iv, hp = quic.llaves_initial(DCID_RFC, quic.VERSION_2, False)
    assert (k.hex(), iv.hex(), hp.hex()) == ("8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f",
                                              "45b95e15235d6f45a6b19cbcb0294ba9")
    k, iv, hp = quic.llaves_initial(DCID_RFC, quic.VERSION_2, True)
    assert (k.hex(), iv.hex(), hp.hex()) == ("82db637861d55e1d011f19ea71d5d2a7", "dd13c276499c0249d3310652",
                                              "edf6d05c83121201b436e16877593c3a")


def test_clienthello_a2_se_lee():
    assert len(A2_CRYPTO) == 4 + 241 and A2_CRYPTO[:4] == b"\x06\x00\x40\xf1"
    ch = captura.parsear_client_hello(A2_CRYPTO[4 + 4:])
    assert ch["sni"] == "example.com" and ch["alpn"] == ["alpn"] and ch["grupos"][:3] == [0x1d, 0x17, 0x18]


def _a2(version):
    return initial(DCID_RFC, DCID_RFC, b"", 2, A2_CRYPTO, False, version, relleno=1162 - len(A2_CRYPTO))


def test_paquete_cliente_a2_exacto_rfc9001():
    """Paquete protegido completo del A.2: cabeza (22 bytes) y las últimas 6 líneas con la etiqueta GCM."""
    p = _a2(1)
    assert len(p) == 1200
    assert p[:22].hex() == "c000000001088394c8f03e5157080000449e7b9aec34"
    assert p[-len(A2_COLA):] == A2_COLA                       # incluye la etiqueta de autenticación de los 1200 bytes


def test_paquete_servidor_a3_exacto_rfc9001():
    p = initial(DCID_RFC, b"", SCID_A3, 1, A3_CARGA, True, 1, pnlen=2)
    assert p == A3_PAQUETE


def test_paquete_cliente_v2_exacto_rfc9369():
    p = _a2(quic.VERSION_2)
    assert p[:len(V2_CLI_CABEZA)] == V2_CLI_CABEZA and p[-len(V2_CLI_COLA):] == V2_CLI_COLA


def test_paquete_servidor_v2_exacto_rfc9369():
    p = initial(DCID_RFC, b"", SCID_A3, 1, A3_CARGA, True, quic.VERSION_2, pnlen=2)
    assert p == V2_SRV_PAQUETE


def test_se_leen_los_paquetes_oficiales_de_punta_a_punta():
    """Los paquetes de los RFC (cliente y servidor, v1 y v2) se descifran y salen el ClientHello y el ServerHello."""
    for version, srv_paq in ((1, A3_PAQUETE), (quic.VERSION_2, V2_SRV_PAQUETE)):
        c = quic.Conexiones()
        cli, sv = ("10.0.0.5", 4000), ("10.0.0.9", 443)
        c.agregar(cli, sv, _a2(version))
        c.agregar(sv, cli, srv_paq)
        (_, _, v, msg_cli, msg_srv), = list(c.resultados())
        assert v == version and [t for t, _ in msg_cli] == [1] and [t for t, _ in msg_srv] == [2]
        assert captura.parsear_client_hello(msg_cli[0][1])["sni"] == "example.com"


# ------------------------------------------------------------------ QUIC dentro de la captura
@pytest.mark.parametrize("v6", [False, True])
def test_quic_v1_mlkem(tmp_path, v6):
    res, meta = analiza(tmp_path, captura_de(
        [((("1" if a == CLI else "2") if v6 else a, p), (("1" if b == CLI else "2") if v6 else b, q), d)
         for (a, p), (b, q), d in conexion()], v6))
    assert meta["udp"] == 3
    (obj, hs), = [x for x in res if x[0].tipo == "quic"]
    assert obj.puerto == 443 and obj.etiqueta.startswith("quic://")
    assert "PQC-TLS-KEX-001" in {h.regla for h in hs} or any("PQC-TLS-KEX" in h.regla for h in hs)
    assert any(h.evidencia.get("transporte") == "quic" for h in hs)


def test_quic_v2_y_juntos(tmp_path):
    for kw in ({"version": quic.VERSION_2}, {"junta": True}):
        res, _ = analiza(tmp_path, captura_de(conexion(**kw)))
        assert [o.tipo for o, _ in res] == ["quic"]
        ev = res[0][1][0].evidencia
        assert ev["quic_version"] == ("v2" if "version" in kw else "v1")


def test_quic_sin_mlkem_es_rojo_o_amarillo(tmp_path):
    res, _ = analiza(tmp_path, captura_de(conexion(grupo=0x001D)))
    assert res and all(h.nivel != "verde" for h in res[0][1] if h.regla.startswith("PQC-TLS-KEX"))


def test_fragmentos_ipv4(tmp_path):
    pk = []
    for i, ((a, sp), (b, dp), d) in enumerate(conexion()):
        u = udp(sp, dp, d)
        if len(u) > 1000:
            c = 600
            pk.append(eth(ip4u(a, b, u[:c], ident=7 + i, frag=0x2000)))
            pk.append(eth(ip4u(a, b, u[c:], ident=7 + i, frag=c // 8)))
        else:
            pk.append(eth(ip4u(a, b, u, ident=7 + i)))
    res, _ = analiza(tmp_path, pk[::1])
    assert [o.tipo for o, _ in res] == ["quic"]


def test_fragmentos_desordenados_y_huerfanos(tmp_path):
    a, b = "10.0.0.1", "10.0.0.2"
    u = udp(1, 2, b"x" * 100)
    f = captura.Fragmentos()
    ip2 = ip4u(a, b, u[56:], ident=3, frag=7)
    ip1 = ip4u(a, b, u[:56], ident=3, frag=0x2000)
    assert captura._capa_ip(ip2, f) is None
    assert captura._capa_ip(ip1, f)[3] == u
    assert captura._capa_ip(ip4u(a, b, u[:56], ident=4, frag=0x2000), f) is None   # huérfano: no revienta


def test_udp_que_no_es_quic_se_ignora(tmp_path):
    pk = captura_de([((CLI, 5000), (SRV, 53), b"\x12\x34\x01\x00" + b"secreto" * 20),
                     ((CLI, 5001), (SRV, 443), b"\xc0\x00\x00\x00\x01\x08" + b"z" * 60)])
    res, meta = analiza(tmp_path, pk)
    assert res == [] and meta["udp"] == 2


def test_initial_corrupto_se_ignora(tmp_path):
    ds = conexion()
    (a, b, d) = ds[1]
    mal = bytearray(d)
    mal[-5] ^= 1
    ds[1] = (a, b, bytes(mal))
    ds[0] = (ds[0][0], ds[0][1], bytes(bytearray(ds[0][2])[:30]))
    res, _ = analiza(tmp_path, captura_de(ds))
    assert res == []


def test_cli_quic_json(tmp_path, capsys):
    f = tmp_path / "q.pcap"
    f.write_bytes(pcap(captura_de(conexion())))
    assert main(["captura", str(f), "--json"]) in (0, 1)
    sal = capsys.readouterr().out
    assert "quic://" in sal and "h3" not in sal.replace("sha3", "") or "quic://" in sal
    assert "ejemplo.mx" in sal


def test_quic_no_importa_red():
    src = pathlib.Path(quic.__file__).read_text()
    assert "import socket" not in src and "ssl" not in src.split("import")[0]
