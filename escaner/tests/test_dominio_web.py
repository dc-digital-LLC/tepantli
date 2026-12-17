"""`pqc-scan dominio --web`: una petición HEAD a un servidor HTTPS local (127.0.0.1)."""
import json

import pytest

from tepantli.cli import main
from tepantli.red import web
from test_red import TIMEOUT_SERVIDOR, ServidorTLS  # noqa: F401


class ServidorWeb(ServidorTLS):
    """HTTPS que contesta lo que se le diga según la ruta y guarda las peticiones recibidas."""

    def __init__(self, tmp_path, rutas):
        self.rutas, self.peticiones = rutas, []
        super().__init__(tmp_path)

    def _atiende(self, c):
        try:
            c.settimeout(TIMEOUT_SERVIDOR)
            with self.ctx.wrap_socket(c, server_side=True) as s:
                datos = b""
                while b"\r\n\r\n" not in datos:
                    p = s.recv(4096)
                    if not p:
                        break
                    datos += p
                if not datos.strip():
                    return   # conexión TLS que abre y cierra sin mandar HTTP (OpenSSL 1.1.1 la deja leer como vacía): no es petición
                self.peticiones.append(datos.decode("latin-1"))
                ruta = datos.split(b" ", 2)[1].decode()
                estado, cab = self.rutas.get(ruta, (404, []))
                s.sendall((f"HTTP/1.1 {estado} X\r\n" + "".join(f"{k}: {v}\r\n" for k, v in cab) +
                           "Content-Length: 9999\r\nConnection: close\r\n\r\n").encode())   # HEAD: sin cuerpo
        except Exception:
            pass
        finally:
            c.close()


@pytest.fixture
def web_srv(tmp_path):
    creados = []

    def crear(rutas):
        s = ServidorWeb(tmp_path, rutas)
        creados.append(s)
        return s
    yield crear
    for s in creados:
        s.cerrar()


def ids(hs):
    return {h.regla: h.nivel for h in hs}


def test_con_hsts_y_h3(web_srv):
    s = web_srv({"/": (200, [("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                             ("Alt-Svc", 'h3=":443"; ma=86400, h2=":443"')])})
    hs, r = web.revisar("127.0.0.1", s.puerto, 3)
    assert ids(hs) == {"PQC-WEB-003": "verde", "PQC-WEB-004": "verde"}
    assert r["hsts"] == 31536000 and r["h3"]
    assert len(s.peticiones) == 1 and s.peticiones[0].startswith("HEAD / HTTP/1.1")


def test_sin_hsts_amarillo_y_sin_cookies(web_srv):
    s = web_srv({"/": (200, [("Set-Cookie", "a=b")])})
    hs, r = web.revisar("127.0.0.1", s.puerto, 3)
    assert ids(hs) == {"PQC-WEB-001": "amarillo"} and not r["h3"]
    p = s.peticiones[0].lower()
    assert "cookie" not in p and "authorization" not in p


@pytest.mark.parametrize("valor,regla", [("max-age=300", "PQC-WEB-002"), ("max-age=0", "PQC-WEB-002"),
                                         ("includeSubDomains", "PQC-WEB-002"), ("max-age=abc", "PQC-WEB-002"),
                                         ("max-age=15552000", "PQC-WEB-003")])
def test_max_age(web_srv, valor, regla):
    s = web_srv({"/": (200, [("Strict-Transport-Security", valor)])})
    assert list(ids(web.revisar("127.0.0.1", s.puerto, 3)[0])) == [regla]


def test_redireccion_al_mismo_dominio_se_sigue_una_vez(web_srv):
    s = web_srv({"/": (301, [("Location", "/es/")]),
                 "/es/": (200, [("Strict-Transport-Security", "max-age=31536000")])})
    hs, _ = web.revisar("127.0.0.1", s.puerto, 3)
    assert ids(hs) == {"PQC-WEB-003": "verde"} and len(s.peticiones) == 2
    # una segunda redirección ya no se sigue
    s2 = web_srv({"/": (301, [("Location", "/a")]), "/a": (301, [("Location", "/b")]), "/b": (200, [])})
    web.revisar("127.0.0.1", s2.puerto, 3)
    assert len(s2.peticiones) == 2


@pytest.mark.parametrize("destino", ["https://otro.example.org/", "http://127.0.0.1/x", "//otro.example.org/x",
                                     "https://127.0.0.1:1/"])
def test_redireccion_a_otro_dominio_se_rechaza(web_srv, destino):
    s = web_srv({"/": (302, [("Location", destino), ("Strict-Transport-Security", "max-age=31536000")])})
    hs, r = web.revisar("127.0.0.1", s.puerto, 3)
    assert len(s.peticiones) == 1                       # no se conectó a nada más
    assert ids(hs)["PQC-WEB-006"] == "amarillo" and r["redireccion"]
    assert ids(hs)["PQC-WEB-003"] == "verde"            # cabeceras de la primera respuesta


def test_parsers():
    assert web.protocolos_alt_svc('h3=":443"; ma=1, h3-29=":443"') == ["h3", "h3-29"]
    assert web.protocolos_alt_svc("clear") == []
    assert web.max_age('max-age="600"') == 600
    assert web.destino_redireccion("/x?y=1", "a.com", 443)[0] == "/x?y=1"
    assert web.destino_redireccion("https://A.com/z", "a.com", 443)[0] == "/z"
    assert web.destino_redireccion("https://a.com:8443/z", "a.com", 443)[0] is None


def test_errores_son_amarillos(tmp_path):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    libre = s.getsockname()[1]
    s.close()
    hs, r = web.revisar("127.0.0.1", libre, 1)
    assert ids(hs) == {"PQC-WEB-007": "amarillo"} and r["estado"] is None


def test_no_http_es_error(tmp_path):
    class Basura(ServidorWeb):
        def _atiende(self, c):
            try:
                with self.ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(100)
                    s.sendall(b"SSH-2.0-x\r\n\r\n")
            except Exception:
                pass
    srv = Basura(tmp_path, {})
    try:
        assert ids(web.revisar("127.0.0.1", srv.puerto, 3)[0]) == {"PQC-WEB-007": "amarillo"}
    finally:
        srv.cerrar()


def test_cli_web(web_srv, capsys):
    s = web_srv({"/": (200, [("Alt-Svc", 'h3=":443"')])})
    rc = main(["dominio", "127.0.0.1", "--puerto", str(s.puerto), "--web"])
    out = capsys.readouterr().out
    assert "HSTS: no; HTTP/3 (Alt-Svc): anunciado" in out and rc in (0, 1)
    main(["dominio", "127.0.0.1", "--puerto", str(s.puerto), "--web", "--json"])
    d = json.loads(capsys.readouterr().out)
    assert {"PQC-WEB-001", "PQC-WEB-004"} <= {h["regla"] for h in d["hallazgos"]}


def test_sin_web_no_hay_peticion_http(web_srv):
    s = web_srv({"/": (200, [])})
    main(["dominio", "127.0.0.1", "--puerto", str(s.puerto)])
    assert s.peticiones == []
