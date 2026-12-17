"""`pqc-scan captura`: capturas armadas en bytes dentro de la prueba (nada de archivos reales)."""
import ast
import json
import pathlib
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tepantli.cli import main
from tepantli.red import captura, tls
from test_grupos_pq import server_hello
from test_red import hacer_cert, paquete_kexinit
from cryptography.hazmat.primitives import serialization

CLI, SRV = "10.0.0.5", "10.0.0.9"


# ------------------------------------------------------------------ constructores de capturas
def ip4(src, dst, tcp):
    s = bytes(int(x) for x in src.split("."))
    d = bytes(int(x) for x in dst.split("."))
    cab = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + s + d
    return cab + tcp


def ip6(src, dst, tcp):
    s = bytes([0x20, 1, 0xd, 0xb8] + [0] * 11 + [int(src)])
    d = bytes([0x20, 1, 0xd, 0xb8] + [0] * 11 + [int(dst)])
    return struct.pack(">IHBB", 0x60000000, len(tcp), 6, 64) + s + d + tcp


def tcp(sp, dp, seq, flags, carga=b""):
    return struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 5 << 4, flags, 65535, 0, 0) + carga


def eth(ip, v6=False, vlan=False):
    et = b"\x86\xdd" if v6 else b"\x08\x00"
    return b"\x00" * 6 + b"\x01" * 6 + ((b"\x81\x00\x00\x05" + et) if vlan else et) + ip


def flujo(carga_cli, carga_srv, v6=False, vlan=False, puerto=443, trocear=0, desordenar=False):
    """Paquetes Ethernet de una conexión: SYN, SYN-ACK, ACK, datos del cliente y del servidor."""
    mk = ip6 if v6 else ip4
    a, b = (("1", "2") if v6 else (CLI, SRV))
    cp = 40000

    def pkt(src, dst, sp, dp, seq, fl, c=b""):
        return eth(mk(src, dst, tcp(sp, dp, seq, fl, c)), v6, vlan)
    out = [pkt(a, b, cp, puerto, 1000, 0x02), pkt(b, a, puerto, cp, 5000, 0x12), pkt(a, b, cp, puerto, 1001, 0x10)]

    def datos(src, dst, sp, dp, base, c):
        n = trocear or len(c)
        trozos = [(base + i, c[i:i + n]) for i in range(0, len(c), n)]
        if desordenar:
            trozos.reverse()
        return [pkt(src, dst, sp, dp, s, 0x18, t) for s, t in trozos]
    out += datos(a, b, cp, puerto, 1001, carga_cli)
    out += datos(b, a, puerto, cp, 5001, carga_srv)
    return out


def pcap(paquetes, fin="<", nano=False, link=1):
    magic = {("<", False): b"\xd4\xc3\xb2\xa1", (">", False): b"\xa1\xb2\xc3\xd4",
             ("<", True): b"\x4d\x3c\xb2\xa1", (">", True): b"\xa1\xb2\x3c\x4d"}[(fin, nano)]
    out = magic + struct.pack(fin + "HHiIII", 2, 4, 0, 0, 65535, link)
    for i, p in enumerate(paquetes):
        out += struct.pack(fin + "IIII", 1700000000 + i, 5, len(p), len(p)) + p
    return out


def bloque(tipo, cuerpo, fin="<"):
    cuerpo += b"\x00" * (-len(cuerpo) % 4)
    total = 12 + len(cuerpo)
    return struct.pack(fin + "II", tipo, total) + cuerpo + struct.pack(fin + "I", total)


def pcapng(paquetes, fin="<", link=1):
    bom = struct.pack(fin + "I", 0x1A2B3C4D)
    shb = bloque(0x0A0D0D0A, bom + struct.pack(fin + "HHq", 1, 0, -1), fin)
    idb = bloque(1, struct.pack(fin + "HHI", link, 0, 65535), fin)
    out = shb + idb
    for p in paquetes:
        out += bloque(6, struct.pack(fin + "IIIII", 0, 0, 1, len(p), len(p)) + p, fin)
    return out


# ------------------------------------------------------------------ mensajes TLS
def registro(tipo, cuerpo, ver=b"\x03\x03"):
    return bytes([tipo]) + ver + struct.pack(">H", len(cuerpo)) + cuerpo


def client_hello(grupos, firmas=(0x0804, 0x0403, 0x0904), sni="ejemplo.mx", versiones=(0x0304, 0x0303)):
    def ext(t, c):
        return struct.pack(">HH", t, len(c)) + c
    n = sni.encode()
    exts = ext(0, struct.pack(">H", len(n) + 3) + b"\x00" + struct.pack(">H", len(n)) + n)
    exts += ext(43, bytes([2 * len(versiones)]) + b"".join(struct.pack(">H", v) for v in versiones))
    exts += ext(10, struct.pack(">H", 2 * len(grupos)) + b"".join(struct.pack(">H", g) for g in grupos))
    exts += ext(13, struct.pack(">H", 2 * len(firmas)) + b"".join(struct.pack(">H", f) for f in firmas))
    cuerpo = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack(">H", 4) + b"\x13\x01\xc0\x2f" + b"\x01\x00"
              + struct.pack(">H", len(exts)) + exts)
    return registro(22, b"\x01" + len(cuerpo).to_bytes(3, "big") + cuerpo, b"\x03\x01")


def server_hello12(cert_der):
    exts = b""
    cuerpo = b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\xc0\x2f" + b"\x00" + struct.pack(">H", len(exts)) + exts
    sh = b"\x02" + len(cuerpo).to_bytes(3, "big") + cuerpo
    lista = len(cert_der).to_bytes(3, "big") + cert_der
    cert = b"\x0b" + (len(lista) + 3).to_bytes(3, "big") + len(lista).to_bytes(3, "big") + lista
    return registro(22, sh) + registro(22, cert)


GRUPOS_CLASICOS = [0x001D, 0x0017, 0x0018]
GRUPOS_CON_PQ = [0x11EC, 0x001D, 0x0017]


def analizar(datos):
    return captura.analizar_captura(datos)


def reglas(hs):
    return {h.regla: h for h in hs}


# ------------------------------------------------------------------ TLS
def test_tls13_con_x25519mlkem768_es_verde_con_metadatos():
    paq = flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC))
    srv, meta = analizar(pcap(paq))
    assert len(srv) == 1 and srv[0][0].tipo == "tls" and (srv[0][0].host, srv[0][0].puerto) == (SRV, 443)
    r = reglas(srv[0][1])
    k = r["PQC-TLS-KEX-001"]
    assert k.nivel == "verde" and k.algoritmo == "X25519MLKEM768"
    assert k.evidencia["sni"] == "ejemplo.mx" and k.evidencia["version"] == "TLSv1.3"
    assert k.evidencia["grupos_ofrecidos"][:2] == ["X25519MLKEM768", "0x001d"]
    assert k.evidencia["grupo_elegido"] == "X25519MLKEM768"
    assert k.evidencia["firmas_ofrecidas"] == ["rsa_pss_rsae_sha256", "ecdsa_secp256r1_sha256", "mldsa44"]
    assert meta["tcp"] == 5 and not meta["cortada"]


@pytest.mark.parametrize("grupo,nombre", [(0x11EB, "SecP256r1MLKEM768"), (0x11ED, "SecP384r1MLKEM1024"),
                                          (0x0201, "MLKEM768")])
def test_otros_grupos_pq_elegidos(grupo, nombre):
    srv, _ = analizar(pcap(flujo(client_hello([grupo, 0x001D]), server_hello(grupo))))
    assert reglas(srv[0][1])["PQC-TLS-KEX-001"].algoritmo == nombre


def test_tls13_servidor_elige_clasico_aunque_cliente_ofrecia_mlkem_es_rojo():
    # O-074: intercambio de llaves clásico (protege secretos) -> rojo
    srv, _ = analizar(pcap(flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x001D))))
    k = reglas(srv[0][1])["PQC-TLS-KEX-002"]
    assert k.nivel == "rojo" and "ofrecía ML-KEM" in k.explicacion_es


def test_tls13_cliente_sin_mlkem_no_se_puede_saber():
    srv, _ = analizar(pcap(flujo(client_hello(GRUPOS_CLASICOS), server_hello(0x001D))))
    k = reglas(srv[0][1])["PQC-TLS-KEX-003"]
    assert k.nivel == "amarillo" and "no ofrecía" in k.explicacion_es


def test_tls12_clasico_lee_version_y_certificado():
    llave = rsa.generate_private_key(65537, 2048)
    der = hacer_cert(llave).public_bytes(serialization.Encoding.DER)
    paq = flujo(client_hello(GRUPOS_CLASICOS, versiones=(0x0303,)), server_hello12(der))
    srv, _ = analizar(pcap(paq))
    r = reglas(srv[0][1])
    # O-074: TLS 1.2 intercambia llaves clásicas (rojo); la llave del certificado firma (amarillo)
    assert r["PQC-TLS-VER-002"].nivel == "rojo" and r["PQC-TLS-VER-002"].evidencia["sni"] == "ejemplo.mx"
    assert r["PQC-CERT-RSA-001"].nivel == "amarillo" and r["PQC-CERT-RSA-001"].algoritmo == "RSA-2048"


def test_hello_retry_request_usa_el_server_hello_definitivo():
    srv_stream = server_hello(0x11EC, hrr=True) + server_hello(0x11EC)
    srv, _ = analizar(pcap(flujo(client_hello(GRUPOS_CON_PQ), srv_stream)))
    assert reglas(srv[0][1])["PQC-TLS-KEX-001"].nivel == "verde"


# ------------------------------------------------------------------ formatos y capas
@pytest.mark.parametrize("nombre,construir", [
    ("pcap-le", lambda p: pcap(p)), ("pcap-be", lambda p: pcap(p, ">")),
    ("pcap-nano-le", lambda p: pcap(p, "<", True)), ("pcap-nano-be", lambda p: pcap(p, ">", True)),
    ("pcapng-le", lambda p: pcapng(p)), ("pcapng-be", lambda p: pcapng(p, ">")),
])
def test_formatos(nombre, construir):
    paq = flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC))
    srv, meta = analizar(construir(paq))
    assert reglas(srv[0][1])["PQC-TLS-KEX-001"].nivel == "verde" and meta["paquetes"] == len(paq)


def test_ipv6_vlan_y_reensamble_desordenado():
    paq = flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC), v6=True, vlan=True, trocear=40, desordenar=True)
    srv, _ = analizar(pcap(paq))
    assert reglas(srv[0][1])["PQC-TLS-KEX-001"].evidencia["sni"] == "ejemplo.mx"
    assert srv[0][0].host.startswith("2001:db8:")


def test_linux_cooked_e_ip_crudo():
    paq = flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC))
    crudo = [p[14:] for p in paq]                                            # sin Ethernet
    assert analizar(pcap(crudo, link=101))[0]
    sll = [b"\x00" * 14 + b"\x08\x00" + p for p in crudo]
    assert analizar(pcap(sll, link=113))[0]


def test_retransmisiones_y_trafico_de_otro_tipo_se_ignoran():
    paq = flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC))
    secreto = b"GET /cuenta?token=SECRETO_DE_APLICACION HTTP/1.1\r\n\r\n"
    http = flujo(secreto, b"HTTP/1.1 200 OK\r\n\r\nDATOS_PRIVADOS", puerto=80)
    srv, meta = analizar(pcap(paq + paq[3:5] + http))
    assert len(srv) == 1 and srv[0][0].puerto == 443
    volcado = json.dumps([[h.a_dict() for h in hs] for _, hs in srv])
    assert "SECRETO" not in volcado and "DATOS_PRIVADOS" not in volcado


def test_flujo_de_aplicacion_se_descarta_de_inmediato():
    d = captura.Direccion()
    d.agregar(1, b"POST /login HTTP/1.1 password=1234")
    assert d.tipo == "otro" and not d.segs and d.guardado == 0
    d.agregar(40, b"mas datos")
    assert not d.segs


def test_tope_de_bytes_por_flujo():
    d = captura.Direccion()
    d.agregar(1, b"\x16\x03\x01" + b"\x00" * (captura.MAX_FLUJO + 500))
    assert d.guardado <= captura.MAX_FLUJO


# ------------------------------------------------------------------ SSH
def ssh_flujo(kex, hk):
    kx = b"SSH-2.0-OpenSSH_9.9\r\n" + paquete_kexinit(kex, hk)
    cli = b"SSH-2.0-OpenSSH_9.6\r\n" + paquete_kexinit(["curve25519-sha256"], ["ssh-ed25519"])
    return flujo(cli, kx, puerto=22)


def test_ssh_con_mlkem_es_verde_y_el_servidor_es_quien_contesta_el_syn():
    srv, _ = analizar(pcap(ssh_flujo(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"])))
    assert len(srv) == 1 and srv[0][0].tipo == "ssh" and srv[0][0].host == SRV
    r = reglas(srv[0][1])
    assert r["PQC-SSH-KEX-001"].nivel == "verde" and r["PQC-SSH-KEX-001"].evidencia["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert r["PQC-SSH-HOSTKEY-003"].nivel == "amarillo" and "PQC-SSH-HOSTKEY-001" not in r   # KEX híbrido + llave de host solo clásica


def test_ssh_clasico_es_rojo():
    srv, _ = analizar(pcap(ssh_flujo(["curve25519-sha256", "ecdh-sha2-nistp256"], ["rsa-sha2-512"])))
    assert reglas(srv[0][1])["PQC-SSH-KEX-002"].nivel == "rojo"


def test_ssh_sin_syn_usa_el_puerto_mas_bajo():
    paq = ssh_flujo(["mlkem768x25519-sha256"], ["ssh-ed25519"])[3:]        # sin el arranque TCP
    srv, _ = analizar(pcap(paq))
    assert [(o.host, o.puerto) for o, _ in srv] == [(SRV, 22)]


# ------------------------------------------------------------------ archivos malos y CLI
def test_archivo_corrupto_o_ajeno_da_error(tmp_path, capsys):
    for contenido in (b"esto no es una captura de red, es texto", b"\x00" * 4, b""):
        f = tmp_path / "x.pcap"
        f.write_bytes(contenido)
        assert main(["captura", str(f)]) == 2
        assert "Error" in capsys.readouterr().err
    assert main(["captura", str(tmp_path / "noexiste.pcap")]) == 2


def test_captura_cortada_avisa_y_conserva_lo_leido():
    datos = pcap(flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC)))
    srv, meta = analizar(datos[:-7])                                          # se corta el último paquete
    assert meta["cortada"]
    hs = captura.hallazgos_de_captura(meta, bool(srv))
    assert hs[0].regla == "PQC-CAP-001" and hs[0].nivel == "amarillo"


def test_pcapng_con_bloque_dañado():
    datos = pcapng(flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC)))
    srv, meta = analizar(datos[:-30])
    assert meta["cortada"]


def test_captura_sin_tls_ni_ssh(tmp_path, capsys):
    f = tmp_path / "vacia.pcap"
    f.write_bytes(pcap(flujo(b"hola", b"mundo", puerto=80)))
    assert main(["captura", str(f), "--json"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert [h["regla"] for h in d["hallazgos"]] == ["PQC-CAP-002"] and d["servidores"] == []


def test_cli_texto_json_y_cbom(tmp_path, capsys):
    f = tmp_path / "c.pcapng"
    f.write_bytes(pcapng(flujo(client_hello(GRUPOS_CON_PQ), server_hello(0x11EC))
                         + ssh_flujo(["mlkem768x25519-sha256"], ["ssh-ed25519"])))
    cb = tmp_path / "c.cdx.json"
    rc = main(["captura", str(f), "--cbom", str(cb)])
    out = capsys.readouterr().out
    assert rc == 0 and "TLS 10.0.0.9:443" in out and "SSH 10.0.0.9:22" in out and "ejemplo.mx" in out
    doc = json.loads(cb.read_text())
    assert doc["specVersion"] == "1.7" and len(doc["services"]) == 2
    assert "X25519MLKEM768" in {c["name"] for c in doc["components"]}
    rc = main(["captura", str(f), "--json", "--idioma", "en"])
    d = json.loads(capsys.readouterr().out)
    assert d["tipo"] == "red" and {s["protocolo"] for s in d["servidores"]} == {"tls", "ssh"}


def test_el_modulo_no_importa_socket():
    src = pathlib.Path(captura.__file__).read_text(encoding="utf-8")
    nombres = {n.split(".")[0] for x in ast.walk(ast.parse(src)) if isinstance(x, ast.Import) for n in [a.name for a in x.names]}
    nombres |= {x.module.split(".")[0] for x in ast.walk(ast.parse(src)) if isinstance(x, ast.ImportFrom) and x.module and x.level == 0}
    assert not nombres & {"socket", "ssl", "http", "urllib", "requests", "asyncio"}
