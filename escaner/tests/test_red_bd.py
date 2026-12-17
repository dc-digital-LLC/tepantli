"""PostgreSQL, MySQL/MariaDB, LDAP (StartTLS) y LDAPS con servidores falsos en 127.0.0.1.

Cada servidor habla solo el arranque mínimo de su protocolo y luego TLS real (ssl del lado servidor).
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
    """modo: 'ok' (acepta TLS) o 'plano' (dice que no)."""

    def __init__(self, proto, ctx, modo="ok"):
        self.proto, self.ctx, self.modo = proto, ctx, modo
        self.recibido = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.puerto = self.sock.getsockname()[1]
        self._arrancar()

    def _tls(self, c):
        with self.ctx.wrap_socket(c, server_side=True) as t:
            t.recv(1)

    def _atiende(self, c):
        try:
            c.settimeout(TIMEOUT_SERVIDOR)
            getattr(self, "_" + self.proto)(c)
        except Exception:
            pass
        finally:
            c.close()

    def _directo(self, c):          # ldaps
        self._tls(c)

    def _postgres(self, c):
        m = c.recv(8)
        self.recibido.append(m)
        if self.modo == "plano":
            c.sendall(b"N")
            return
        c.sendall(b"S")
        self._tls(c)

    def _mysql(self, c):
        caps = 0xFFFF if self.modo == "ok" else 0xF7FF
        cuerpo = (b"\x0a" + b"8.0.36-falso\x00" + struct.pack("<I", 7) + b"A" * 8 + b"\x00"
                  + struct.pack("<H", caps) + b"\x21" + struct.pack("<H", 2) + struct.pack("<H", 0xC1FF)
                  + b"\x15" + b"\x00" * 10 + b"B" * 12 + b"\x00" + b"mysql_native_password\x00")
        c.sendall(len(cuerpo).to_bytes(3, "little") + b"\x00" + cuerpo)
        if self.modo == "plano":
            return
        cab = c.recv(4)
        pet = c.recv(32)
        self.recibido.append((cab, pet))
        self._tls(c)

    def _ldap(self, c):
        m = c.recv(64)
        self.recibido.append(m)
        codigo = 0 if self.modo == "ok" else 2
        resp = b"\x0a\x01" + bytes([codigo]) + b"\x04\x00\x04\x00"          # resultCode, matchedDN, diag
        cuerpo = b"\x02\x01\x01" + b"\x78" + bytes([len(resp)]) + resp
        c.sendall(b"\x30" + bytes([len(cuerpo)]) + cuerpo)
        if self.modo == "ok":
            self._tls(c)



@pytest.fixture
def falso(ctx):
    creados = []

    def crear(proto, modo="ok"):
        f = Falso(proto, ctx, modo)
        creados.append(f)
        return f
    yield crear
    for f in creados:
        f.cerrar()


def por(h, **kw):
    return [x for x in h if all(getattr(x, k) == v for k, v in kw.items())]


@pytest.mark.parametrize("proto", ["postgres", "mysql", "ldap"])
def test_arranque_y_luego_revision_tls_normal(falso, proto):
    f = falso(proto)
    h = tls.escanear("127.0.0.1", f.puerto, 5, starttls=proto)
    assert not por(h, regla="PQC-RED-CONN-001") and not por(h, regla="PQC-TLS-PLANO-001"), [x.regla for x in h]
    assert por(h, categoria="certificado")                # RSA-2048 de la prueba
    assert por(h, categoria="tls")                        # versión / intercambio
    assert f.recibido                                     # sí se habló el arranque


def test_postgres_manda_sslrequest_de_8_bytes(falso):
    f = falso("postgres")
    tls.escanear("127.0.0.1", f.puerto, 5, starttls="postgres")
    assert f.recibido[0] == struct.pack(">II", 8, 80877103)


def test_mysql_manda_sslrequest_con_client_ssl(falso):
    f = falso("mysql")
    tls.escanear("127.0.0.1", f.puerto, 5, starttls="mysql")
    cab, pet = f.recibido[0]
    assert cab[:3] == (32).to_bytes(3, "little") and cab[3] == 1
    assert struct.unpack("<I", pet[:4])[0] & starttls.CLIENT_SSL and pet[9:] == b"\x00" * 23


def test_ldap_manda_extended_request_starttls(falso):
    f = falso("ldap")
    tls.escanear("127.0.0.1", f.puerto, 5, starttls="ldap")
    assert f.recibido[0] == b"\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + b"1.3.6.1.4.1.1466.20037"


def test_ldaps_es_tls_directo(falso):
    f = falso("directo")
    h = tls.escanear("127.0.0.1", f.puerto, 5)
    assert por(h, categoria="certificado") and not por(h, regla="PQC-RED-CONN-001")


@pytest.mark.parametrize("proto", ["postgres", "mysql", "ldap"])
def test_sin_tls_es_rojo_texto_plano(falso, proto):
    f = falso(proto, "plano")
    h = tls.escanear("127.0.0.1", f.puerto, 5, starttls=proto)
    p = por(h, regla="PQC-TLS-PLANO-001")
    assert len(p) == 1 and p[0].nivel == "rojo" and "texto plano" in p[0].explicacion_es
    assert not por(h, categoria="certificado")


def test_respuesta_rara_no_es_texto_plano():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(2)

    def loop():
        c, _ = s.accept()
        c.recv(8)
        c.sendall(b"E")
        c.close()
    threading.Thread(target=loop, daemon=True).start()
    h = tls.escanear("127.0.0.1", s.getsockname()[1], 2, starttls="postgres")
    s.close()
    assert [x.regla for x in h] == ["PQC-RED-CONN-001"]   # no se afirma "texto plano" sin que el servidor lo diga


def test_cli_starttls_postgres(falso, tmp_path, capsys):
    f = falso("postgres")
    sal = tmp_path / "o.json"
    rc = main(["red", "--starttls", "postgres", f"127.0.0.1:{f.puerto}", "--json", str(sal)])
    d = json.loads(sal.read_text())
    # O-074: el cert RSA-2048 firma (amarillo); rojo solo si el intercambio es clásico
    assert rc == (1 if any(h["nivel"] == "rojo" for h in d["hallazgos"]) else 0)
    assert any(h["categoria"] == "certificado" for h in json.loads(sal.read_text())["hallazgos"])


def test_lista_con_los_cuatro_tipos(falso, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(inventario.time, "sleep", lambda s: None)
    a, b, c, d = falso("postgres"), falso("mysql", "plano"), falso("ldap"), falso("directo")
    lst = tmp_path / "h.txt"
    lst.write_text(f"# bases\n127.0.0.1:{a.puerto} postgres\n127.0.0.1:{b.puerto} mysql\n"
                   f"127.0.0.1:{c.puerto} ldap\n127.0.0.1:{d.puerto} ldaps\n")
    sal, cb = tmp_path / "o.json", tmp_path / "c.json"
    main(["red", "--lista", str(lst), "--confirmar-objetivos", "--json", str(sal), "--cbom", str(cb)])
    hs = json.loads(sal.read_text())["hallazgos"]
    assert {h["objetivo"] for h in hs if h["regla"] == "PQC-TLS-PLANO-001"} == {f"127.0.0.1:{b.puerto}"}
    assert len({h["objetivo"] for h in hs if h["categoria"] == "certificado"}) == 3
    assert len(json.loads(cb.read_text())["services"]) == 4


def test_lista_sin_confirmar_con_varios_es_error(tmp_path, capsys):
    lst = tmp_path / "h.txt"
    lst.write_text("127.0.0.1:1 postgres\n127.0.0.1:2 mysql\n")
    assert main(["red", "--lista", str(lst)]) == 2


def test_tipo_ldaps_usa_puerto_636_y_etiqueta(tmp_path):
    lst = tmp_path / "h.txt"
    lst.write_text("ldap.ejemplo.mx ldaps\nbd.ejemplo.mx postgres\nm.ejemplo.mx mysql\nd.ejemplo.mx ldap\n")
    o = inventario.leer_lista(str(lst))
    assert [(x.tipo, x.puerto) for x in o] == [("ldaps", 636), ("postgres", 5432), ("mysql", 3306), ("ldap", 389)]
    assert o[0].etiqueta == "ldaps://ldap.ejemplo.mx:636"
