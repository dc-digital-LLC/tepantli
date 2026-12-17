"""RDP (X.224 + RDP_NEG_REQ), FTP con AUTH TLS y FTPS implícito, con servidores falsos en 127.0.0.1 (R15.2).

Cada servidor falso habla solo el arranque mínimo (MS-RDPBCGR 2.2.1.1/2.2.1.2 y RFC 4217) y luego TLS real
(ssl del lado servidor), o un ServerHello armado a mano para la sonda ML-KEM. Sin red externa.
"""
import json
import socket
import ssl
import struct
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tepantli.cli import main
from tepantli.red import inventario, starttls, tls
from test_red import HilosServidor, TIMEOUT_SERVIDOR, hacer_cert, pem, pem_llave

PETICION_RDP = bytes.fromhex("030000130ee000000000000100080003000000")   # TPKT + X.224 CR + RDP_NEG_REQ(SSL|HYBRID)


def confirmacion_rdp(neg: bytes = b"") -> bytes:
    """TPKT + X.224 Connection Confirm (LI, 0xD0, DST-REF, SRC-REF, clase) + negociación opcional."""
    tpdu = bytes([6 + len(neg)]) + b"\xd0\x00\x00\x12\x34\x00" + neg
    return b"\x03\x00" + struct.pack(">H", 4 + len(tpdu)) + tpdu


def neg_rsp(protocolo: int) -> bytes:
    return b"\x02\x00\x08\x00" + struct.pack("<I", protocolo)


def neg_falla(codigo: int) -> bytes:
    return b"\x03\x00\x08\x00" + struct.pack("<I", codigo)


def server_hello(grupo: int) -> bytes:
    ks = struct.pack(">H", grupo) + b"\x01" * 8
    exts = struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HH", 51, len(ks)) + ks
    cuerpo = b"\x03\x03" + b"\x07" * 32 + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + len(cuerpo).to_bytes(3, "big") + cuerpo
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


@pytest.fixture
def ctx(tmp_path):
    k = rsa.generate_private_key(65537, 2048)
    c, kk = tmp_path / "c.pem", tmp_path / "k.pem"
    c.write_bytes(pem(hacer_cert(k)))
    kk.write_bytes(pem_llave(k))
    x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    x.load_cert_chain(c, kk)
    return x


class Falso(HilosServidor):
    """proto: 'rdp', 'ftp' o 'directo' (FTPS implícito). `respuesta`: lo que contesta al arranque.
    `tls`: True = sigue con TLS real; bytes = contesta esos bytes al ClientHello (sonda); False = cierra."""

    def __init__(self, proto, ctx, respuesta=b"", tls=True):
        self.proto, self.ctx, self.respuesta, self.tls = proto, ctx, respuesta, tls
        self.recibido = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.puerto = self.sock.getsockname()[1]
        self._arrancar()

    def _atiende(self, c):
        try:
            c.settimeout(TIMEOUT_SERVIDOR)
            getattr(self, "_" + self.proto)(c)
            if self.tls is True:
                with self.ctx.wrap_socket(c, server_side=True) as t:
                    t.recv(1)
            elif self.tls:
                c.recv(8192)
                c.sendall(self.tls)
        except Exception:
            pass
        finally:
            c.close()

    def _rdp(self, c):
        m = b""
        while len(m) < 19:
            parte = c.recv(19 - len(m))
            if not parte:
                break
            m += parte
        self.recibido.append(m)
        c.sendall(self.respuesta)

    def _ftp(self, c):
        c.sendall(b"220-Bienvenido al FTP falso\r\n texto libre en medio\r\n220 Listo\r\n")
        linea = b""
        while not linea.endswith(b"\n"):
            parte = c.recv(1)
            if not parte:
                break
            linea += parte
        self.recibido.append(linea)
        c.sendall(self.respuesta)

    def _directo(self, c):
        pass



@pytest.fixture
def falso(ctx):
    creados = []

    def crear(proto, respuesta=b"", tls=True):
        f = Falso(proto, ctx, respuesta, tls)
        creados.append(f)
        return f
    yield crear
    for f in creados:
        f.cerrar()


def por(h, **kw):
    return [x for x in h if all(getattr(x, k) == v for k, v in kw.items())]


# ------------------------------------------------------------------ RDP
def test_peticion_rdp_es_la_de_ms_rdpbcgr():
    assert starttls.RDP_CONNECTION_REQUEST == PETICION_RDP
    assert len(PETICION_RDP) == 19 and PETICION_RDP[5] == 0xE0                    # X.224 Connection Request
    assert struct.unpack("<I", PETICION_RDP[-4:])[0] == starttls.PROTOCOL_SSL | starttls.PROTOCOL_HYBRID


@pytest.mark.parametrize("protocolo", [starttls.PROTOCOL_SSL, starttls.PROTOCOL_HYBRID])
def test_rdp_con_tls_revisa_version_y_certificado(falso, protocolo):
    f = falso("rdp", confirmacion_rdp(neg_rsp(protocolo)))
    h = tls.escanear("127.0.0.1", f.puerto, 5, starttls="rdp")
    assert not por(h, regla="PQC-RED-CONN-001") and not por(h, regla="PQC-TLS-RDP-001"), [x.regla for x in h]
    assert por(h, categoria="certificado")                 # RSA-2048 de la prueba
    assert por(h, categoria="tls")
    assert f.recibido[0] == PETICION_RDP                   # solo la petición: sin cookie ni usuario


def test_rdp_sonda_detecta_mlkem_tras_la_negociacion(falso):
    f = falso("rdp", confirmacion_rdp(neg_rsp(starttls.PROTOCOL_HYBRID)), tls=server_hello(0x11EC))
    r = tls.sonda_hibrido("127.0.0.1", f.puerto, 5, starttls="rdp")
    assert r["resultado"] == "si" and r["grupo_nombre"] == "X25519MLKEM768"


@pytest.mark.parametrize("respuesta", [
    confirmacion_rdp(neg_falla(2)),                        # SSL_NOT_ALLOWED_BY_SERVER
    confirmacion_rdp(neg_falla(3)),                        # SSL_CERT_NOT_ON_SERVER
    confirmacion_rdp(neg_rsp(starttls.PROTOCOL_RDP)),      # eligió Standard RDP Security
    confirmacion_rdp(),                                    # servidor viejo: sin negociación
], ids=["no-permite-ssl", "sin-certificado", "eligio-rdp", "sin-negociacion"])
def test_rdp_solo_seguridad_estandar_es_rojo(falso, respuesta):
    f = falso("rdp", respuesta, tls=False)
    h = tls.escanear("127.0.0.1", f.puerto, 5, starttls="rdp")
    assert [x.regla for x in h] == ["PQC-TLS-RDP-001"]
    assert h[0].nivel == "rojo" and "Standard RDP Security" in h[0].explicacion_es
    assert "NLA" in h[0].arreglo_es and h[0].evidencia["protocolo"] == "rdp"


@pytest.mark.parametrize("respuesta", [
    confirmacion_rdp(neg_falla(5)),                        # HYBRID_REQUIRED_BY_SERVER: no dice que falte TLS
    b"HTTP/1.1 400 Bad Request\r\n\r\n",                   # no es RDP
], ids=["otra-falla", "no-es-rdp"])
def test_rdp_respuesta_rara_no_es_rojo(falso, respuesta):
    f = falso("rdp", respuesta, tls=False)
    h = tls.escanear("127.0.0.1", f.puerto, 3, starttls="rdp")
    assert [x.regla for x in h] == ["PQC-RED-CONN-001"] and h[0].nivel == "amarillo"


# ------------------------------------------------------------------ FTP (AUTH TLS) y FTPS implícito
def test_ftp_auth_tls_revisa_certificado(falso):
    f = falso("ftp", b"234 AUTH TLS OK.\r\n")
    h = tls.escanear("127.0.0.1", f.puerto, 5, starttls="ftp")
    assert not por(h, regla="PQC-RED-CONN-001") and not por(h, regla="PQC-TLS-FTP-001"), [x.regla for x in h]
    assert por(h, categoria="certificado") and por(h, categoria="tls")
    assert f.recibido[0] == b"AUTH TLS\r\n"                # nada de USER ni PASS


def test_ftp_sonda_mlkem(falso):
    f = falso("ftp", b"234 AUTH TLS OK.\r\n", tls=server_hello(0x11EC))
    r = tls.sonda_hibrido("127.0.0.1", f.puerto, 5, starttls="ftp")
    assert r["resultado"] == "si"


@pytest.mark.parametrize("respuesta", [b"504 Security mechanism not understood\r\n", b"500 Unknown command\r\n",
                                       b"534 Request denied for policy reasons\r\n"])
def test_ftp_sin_auth_tls_es_rojo(falso, respuesta):
    f = falso("ftp", respuesta, tls=False)
    h = tls.escanear("127.0.0.1", f.puerto, 5, starttls="ftp")
    assert [x.regla for x in h] == ["PQC-TLS-FTP-001"]
    assert h[0].nivel == "rojo" and "texto plano" in h[0].explicacion_es


def test_ftp_respuesta_rara_no_es_rojo(falso):
    f = falso("ftp", b"421 Service not available\r\n", tls=False)
    h = tls.escanear("127.0.0.1", f.puerto, 3, starttls="ftp")
    assert [x.regla for x in h] == ["PQC-RED-CONN-001"]


def test_ftps_implicito_es_tls_directo(falso):
    f = falso("directo")
    h = tls.escanear("127.0.0.1", f.puerto, 5)
    assert por(h, categoria="certificado") and not por(h, regla="PQC-RED-CONN-001")


# ------------------------------------------------------------------ detección por puerto, CLI y lista
def test_lista_detecta_tipo_por_puerto(tmp_path):
    lst = tmp_path / "h.txt"
    lst.write_text("escritorio.ejemplo.mx:3389\narchivos.ejemplo.mx:21\narchivos.ejemplo.mx:990\n"
                   "web.ejemplo.mx:3389 tls\nrd.ejemplo.mx rdp\nf.ejemplo.mx ftp\ng.ejemplo.mx ftps\nweb.ejemplo.mx\n")
    o = inventario.leer_lista(str(lst))
    assert [(x.tipo, x.puerto) for x in o] == [("rdp", 3389), ("ftp", 21), ("ftps", 990), ("tls", 3389),
                                               ("rdp", 3389), ("ftp", 21), ("ftps", 990), ("tls", 443)]
    assert [x.etiqueta for x in o[:3]] == ["rdp://escritorio.ejemplo.mx:3389", "ftp+authtls://archivos.ejemplo.mx:21",
                                           "ftps://archivos.ejemplo.mx:990"]


def test_csv_detecta_tipo_por_puerto(tmp_path):
    lst = tmp_path / "h.csv"
    lst.write_text("host,puerto,tipo\nescritorio.ejemplo.mx,3389,\narchivos.ejemplo.mx,21,\n")
    assert [x.tipo for x in inventario.leer_lista(str(lst))] == ["rdp", "ftp"]


def test_cli_starttls_rdp(falso, tmp_path, capsys):
    f = falso("rdp", confirmacion_rdp(neg_rsp(starttls.PROTOCOL_SSL)))
    sal = tmp_path / "o.json"
    rc = main(["red", "--starttls", "rdp", f"127.0.0.1:{f.puerto}", "--json", str(sal)])
    d = json.loads(sal.read_text())
    # O-074: el cert RSA-2048 firma (amarillo); rojo solo si el intercambio es clásico
    assert rc == (1 if any(h["nivel"] == "rojo" for h in d["hallazgos"]) else 0)
    assert any(h["categoria"] == "certificado" for h in json.loads(sal.read_text())["hallazgos"])


def test_cli_host_con_puerto_rdp_se_revisa_como_rdp(falso, tmp_path, capsys, monkeypatch):
    f = falso("rdp", confirmacion_rdp(neg_falla(2)), tls=False)
    monkeypatch.setitem(inventario.TIPO_POR_PUERTO, f.puerto, "rdp")   # el falso no puede usar el 3389 real
    sal = tmp_path / "o.json"
    rc = main(["red", f"127.0.0.1:{f.puerto}", "--json", str(sal)])
    assert rc == 1
    assert [h["regla"] for h in json.loads(sal.read_text())["hallazgos"]] == ["PQC-TLS-RDP-001"]
    assert "como rdp" in capsys.readouterr().err


def test_lista_con_rdp_ftp_y_ftps(falso, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(inventario.time, "sleep", lambda s: None)
    a = falso("rdp", confirmacion_rdp(neg_rsp(starttls.PROTOCOL_HYBRID)))
    b = falso("ftp", b"504 no\r\n", tls=False)
    c = falso("directo")
    lst = tmp_path / "h.txt"
    lst.write_text(f"127.0.0.1:{a.puerto} rdp\n127.0.0.1:{b.puerto} ftp\n127.0.0.1:{c.puerto} ftps\n")
    sal, cb = tmp_path / "o.json", tmp_path / "c.json"
    main(["red", "--lista", str(lst), "--confirmar-objetivos", "--json", str(sal), "--cbom", str(cb)])
    hs = json.loads(sal.read_text())["hallazgos"]
    assert {h["objetivo"] for h in hs if h["regla"] == "PQC-TLS-FTP-001"} == {f"127.0.0.1:{b.puerto}"}
    assert len({h["objetivo"] for h in hs if h["categoria"] == "certificado"}) == 2
    servicios = json.loads(cb.read_text())["services"]
    assert len(servicios) == 3
    assert any(f"rdp://127.0.0.1:{a.puerto}" in json.dumps(s) for s in servicios)


def test_protocolo_desconocido_en_cli_es_error(capsys):
    assert main(["red", "--starttls", "telnet", "127.0.0.1:23"]) == 2
