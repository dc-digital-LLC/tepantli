"""`red` con TLS directo de MQTT, AMQP, Kafka y gRPC: servidores TLS locales (con y sin ALPN h2)."""
import json
import socket
import ssl
import struct

import pytest

from tepantli.cli import main
from tepantli.red import cbom_red, inventario, tls
from test_red import TIMEOUT_SERVIDOR, ServidorTLS, srv  # noqa: F401  (fixture `srv`)


class ServidorALPN(ServidorTLS):
    """TLS local que anuncia `h2` (o nada) y anota si el cliente llegó a mandar datos de aplicación."""

    def __init__(self, tmp_path, alpn=("h2",), **kw):
        super().__init__(tmp_path, **kw)
        if alpn:
            self.ctx.set_alpn_protocols(list(alpn))
        self.alpn_elegido, self.recibido = [], []

    def _atiende(self, c):
        try:
            c.settimeout(TIMEOUT_SERVIDOR)
            with self.ctx.wrap_socket(c, server_side=True, do_handshake_on_connect=False) as s:
                try:
                    s.do_handshake()
                except (OSError, ssl.SSLError):
                    # Windows: el escáner cierra apenas termina de leer y el sistema manda RST (Linux manda FIN), así que el
                    # servidor puede no ver el final del apretón. El ALPN ya se eligió con el ClientHello: se anota igual.
                    self.alpn_elegido.append(s.selected_alpn_protocol())
                    return
                self.alpn_elegido.append(s.selected_alpn_protocol())
                self.recibido.append(s.recv(1))
        except Exception:
            pass
        finally:
            c.close()


class ServidorRechazaALPN(ServidorALPN):
    """La primera conexión (con ALPN) recibe la alerta fatal no_application_protocol; las demás, TLS normal."""

    def __init__(self, tmp_path):
        super().__init__(tmp_path, alpn=None)
        self.n = 0

    def _atiende(self, c):
        self.n += 1
        if self.n == 1:
            try:
                c.settimeout(TIMEOUT_SERVIDOR)
                c.recv(4096)
                c.sendall(b"\x15\x03\x03\x00\x02\x02\x78")      # alerta fatal 120 = no_application_protocol
                # cierre ordenado: sin leer lo que el cliente aún mande, Windows responde con RST y descarta la alerta antes
                # de que el cliente la lea (Linux la conserva). Se avisa que ya no se escribe y se espera a que el cliente cierre.
                c.shutdown(socket.SHUT_WR)
                while c.recv(4096):
                    pass
            except OSError:
                pass
            finally:
                c.close()
            return
        super()._atiende(c)


@pytest.fixture
def alpn_srv(tmp_path):
    creados = []

    def crear(clase=ServidorALPN, **kw):
        s = clase(tmp_path, **kw)
        creados.append(s)
        return s
    yield crear
    for s in creados:
        s.cerrar()


def reglas(hs):
    return {h.regla for h in hs}


# ------------------------------------------------------------------ tipos, puertos y etiquetas
def test_tipos_y_puertos_por_defecto():
    assert inventario.PUERTOS["mqtts"] == 8883 and inventario.PUERTOS["amqps"] == 5671
    assert inventario.PUERTOS["kafka"] == 9093 and inventario.PUERTOS["grpc"] == 443
    assert {"mqtts", "amqps", "kafka", "grpc"} <= set(inventario.TIPOS)
    assert [inventario.tipo_por_puerto(p) for p in (8883, 5671, 9093, 443, 50051)] == ["mqtts", "amqps", "kafka", "tls", "tls"]
    assert inventario.Objetivo("mqtts", "h", 8883).etiqueta == "mqtts://h:8883"
    assert inventario.Objetivo("grpc", "h", 443).endpoint == "grpc://h:443"


def test_client_hello_con_alpn_h2():
    ch = tls.construir_client_hello("ejemplo.mx", alpn=("h2",))
    assert b"\x00\x10\x00\x05\x00\x03\x02h2" in ch
    assert b"\x00\x10\x00\x05" not in tls.construir_client_hello("ejemplo.mx")


# ------------------------------------------------------------------ revisión TLS directa
@pytest.mark.parametrize("tipo,nombre", [("mqtts", "MQTT"), ("amqps", "AMQP"), ("kafka", "Kafka")])
def test_mqtt_amqp_kafka_reusan_la_revision_tls(alpn_srv, tipo, nombre):
    s = alpn_srv()
    o = inventario.Objetivo(tipo, "127.0.0.1", s.puerto)
    hs = inventario.escanear_objetivo(o, 5)
    assert any(h.categoria == "certificado" for h in hs) and any(h.categoria == "tls" for h in hs)
    assert {h.evidencia["servicio"] for h in hs} == {nombre}
    assert all(h.objetivo.startswith(f"{tipo}://") for h in hs if h.categoria == "tls")
    assert not any("alpn" in h.evidencia for h in hs)            # no se ofrece ALPN
    s.esperar()
    assert set(s.alpn_elegido) == {None}
    assert all(r == b"" for r in s.recibido)                     # ningún mensaje del protocolo ni login


def test_grpc_con_h2_aceptado(alpn_srv):
    s = alpn_srv()
    hs = inventario.escanear_objetivo(inventario.Objetivo("grpc", "127.0.0.1", s.puerto), 5)
    assert "PQC-TLS-ALPN-001" not in reglas(hs)
    assert any(h.evidencia.get("alpn") == "h2" for h in hs if h.categoria == "tls")
    assert {h.evidencia["servicio"] for h in hs} == {"gRPC"}
    s.esperar()
    assert "h2" in s.alpn_elegido and all(r == b"" for r in s.recibido)


def test_grpc_sin_alpn_es_amarillo_y_se_revisa_igual(alpn_srv):
    s = alpn_srv(alpn=None)
    hs = inventario.escanear_objetivo(inventario.Objetivo("grpc", "127.0.0.1", s.puerto), 5)
    a = [h for h in hs if h.regla == "PQC-TLS-ALPN-001"]
    assert len(a) == 1 and a[0].nivel == "amarillo" and "h2" in a[0].explicacion_es
    assert any(h.categoria == "certificado" for h in hs) and any(h.regla.startswith("PQC-TLS-") and h.regla != "PQC-TLS-ALPN-001" for h in hs)


def test_grpc_con_alerta_no_application_protocol(alpn_srv):
    s = alpn_srv(ServidorRechazaALPN)
    hs = inventario.escanear_objetivo(inventario.Objetivo("grpc", "127.0.0.1", s.puerto), 5)
    assert "PQC-TLS-ALPN-001" in reglas(hs) and "rechazó" in next(h for h in hs if h.regla == "PQC-TLS-ALPN-001").explicacion_es
    assert any(h.categoria == "certificado" for h in hs)          # el TLS se revisó en la segunda conexión
    assert "PQC-RED-CONN-001" not in reglas(hs)


def test_grpc_openssl_viejo_error_desconocido_reintenta_sin_alpn(alpn_srv, monkeypatch):
    """OpenSSL 1.1.1 (Python 3.10 de python.org) da "[SSL] unknown error" en vez de la alerta de ALPN: un solo
    reintento sin ALPN; si conecta, sale PQC-TLS-ALPN-001 (una vez) y no PQC-RED-CONN-001."""
    s = alpn_srv()   # acepta TLS normal; el error del primer intento (con ALPN) lo simula conectar
    real, llamadas = tls.conectar, []

    def conectar(host, puerto, timeout, starttls=None, alpn=None):
        llamadas.append(alpn)
        if alpn:
            raise ssl.SSLError(1, "[SSL] unknown error (_ssl.c:1007)")
        return real(host, puerto, timeout, starttls, alpn)
    monkeypatch.setattr(tls, "conectar", conectar)
    hs = tls.escanear("127.0.0.1", s.puerto, 5, alpn=("h2",))
    assert [h.regla for h in hs].count("PQC-TLS-ALPN-001") == 1 and "PQC-RED-CONN-001" not in reglas(hs)
    assert llamadas[:2] == [("h2",), None]


def test_grpc_error_ssl_que_tampoco_conecta_sin_alpn_es_conn(monkeypatch):
    def conectar(*a, **k):
        raise ssl.SSLError(1, "[SSL] unknown error (_ssl.c:1007)")
    monkeypatch.setattr(tls, "conectar", conectar)
    hs = tls.escanear("127.0.0.1", 1, 5, alpn=("h2",))
    assert reglas(hs) == {"PQC-RED-CONN-001"}


def test_s52_08_error_tls_que_no_es_de_alpn_no_reintenta(monkeypatch):
    """S52-08: un error con motivo propio (versión, certificado...) no dispara la segunda conexión sin ALPN."""
    llamadas = []

    def conectar(host, puerto, timeout, starttls=None, alpn=None):
        llamadas.append(alpn)
        e = ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1007)")
        e.reason = "WRONG_VERSION_NUMBER"
        raise e
    monkeypatch.setattr(tls, "conectar", conectar)
    hs = tls.escanear("127.0.0.1", 1, 5, alpn=("h2",))
    assert reglas(hs) == {"PQC-RED-CONN-001"} and llamadas == [("h2",)]


def test_s52_08_servidor_local_no_tls_una_sola_conexion():
    """Servidor local que contesta basura (no TLS): el motivo real se reporta y llega UNA sola conexión."""
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(3)
    cuenta = []

    def atender():
        try:
            while True:
                c, _ = srv.accept()
                cuenta.append(1)
                try:
                    c.recv(4096)
                    c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
                finally:
                    c.close()
        except OSError:
            pass
    t = threading.Thread(target=atender, daemon=True)
    t.start()
    try:
        hs = tls.escanear("127.0.0.1", srv.getsockname()[1], 3, alpn=("h2",))
    finally:
        srv.close()
        t.join(5)
    assert reglas(hs) == {"PQC-RED-CONN-001"} and len(cuenta) == 1


def test_s52_08_reintento_por_unknown_error_dice_probablemente(alpn_srv, monkeypatch):
    s = alpn_srv()
    real = tls.conectar

    def conectar(host, puerto, timeout, starttls=None, alpn=None):
        if alpn:
            raise ssl.SSLError(1, "[SSL] unknown error (_ssl.c:1007)")
        return real(host, puerto, timeout, starttls, alpn)
    monkeypatch.setattr(tls, "conectar", conectar)
    hs = tls.escanear("127.0.0.1", s.puerto, 5, alpn=("h2",))
    a = [h for h in hs if h.regla == "PQC-TLS-ALPN-001"]
    assert len(a) == 1 and "probablemente" in a[0].explicacion_es


def test_sonda_con_alpn_llega_a_hablar_tls(alpn_srv):
    s = alpn_srv()
    r = tls.sonda_hibrido("127.0.0.1", s.puerto, 5, alpn=("h2",))
    assert r["resultado"] in ("si", "no")


# ------------------------------------------------------------------ CLI, lista y CBOM
def test_cli_servicio_json_y_cbom(alpn_srv, tmp_path, capsys):
    a, b = alpn_srv(), alpn_srv()
    out, cb = tmp_path / "r.json", tmp_path / "c.cdx.json"
    main(["red", "--servicio", "grpc", f"127.0.0.1:{a.puerto}", "--servicio", "mqtts", f"127.0.0.1:{b.puerto}",
          "--json", str(out), "--cbom", str(cb), "--confirmar-objetivos"])
    d = json.loads(out.read_text())
    assert f"grpc://127.0.0.1:{a.puerto}" in d["objetivo"] and f"mqtts://127.0.0.1:{b.puerto}" in d["objetivo"]
    c = json.loads(cb.read_text())
    props = {sv["name"]: {p["name"]: p["value"] for p in sv["properties"]} for sv in c["services"]}
    g = props[f"grpc://127.0.0.1:{a.puerto}"]
    assert g["pqc-scan:servicio"] == "gRPC" and g["pqc-scan:alpn"] == "h2" and g["pqc-scan:tipo"] == "grpc"
    m = props[f"mqtts://127.0.0.1:{b.puerto}"]
    assert m["pqc-scan:servicio"] == "MQTT" and "pqc-scan:alpn" not in m


def test_cli_servicio_tipo_no_valido(capsys):
    assert main(["red", "--servicio", "ftp", "127.0.0.1:1"]) == 2
    assert "no soportado" in capsys.readouterr().err


def test_cli_puerto_8883_se_revisa_como_mqtts(alpn_srv, capsys, monkeypatch):
    vistos = []
    monkeypatch.setattr(inventario, "escanear_objetivo", lambda o, t, versiones=False, pausa=0.0: vistos.append(o) or [])
    main(["red", "127.0.0.1:8883", "127.0.0.1:9093"])
    assert [(o.tipo, o.puerto) for o in vistos] == [("mqtts", 8883), ("kafka", 9093)]
    assert "se revisa como mqtts" in capsys.readouterr().err


def test_lista_texto_y_csv_con_tipos_nuevos(tmp_path):
    f = tmp_path / "h.txt"
    f.write_text("a.mx grpc\nb.mx mqtts\nc.mx:7000 amqps\nd.mx kafka\n")
    assert [(o.tipo, o.puerto) for o in inventario.leer_lista(str(f))] == [("grpc", 443), ("mqtts", 8883), ("amqps", 7000), ("kafka", 9093)]
    c = tmp_path / "h.csv"
    c.write_text("host,puerto,tipo,grupo\nbroker.mx,,mqtts,iot\nrpc.mx,50051,grpc,prod\nk.mx,,,prod\nq.mx,5671,,iot\n")
    objs = inventario.leer_lista(str(c))
    assert [(o.tipo, o.puerto, o.grupo) for o in objs] == [("mqtts", 8883, "iot"), ("grpc", 50051, "prod"),
                                                            ("tls", 443, "prod"), ("amqps", 5671, "iot")]


def test_lista_con_mismas_protecciones(alpn_srv, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(inventario.time, "sleep", lambda s: None)
    a, b = alpn_srv(), alpn_srv()
    f = tmp_path / "h.txt"
    f.write_text(f"127.0.0.1:{a.puerto} grpc\n127.0.0.1:{b.puerto} mqtts\n")
    assert main(["red", "--lista", str(f)]) == 2 and "--confirmar-objetivos" in capsys.readouterr().err
    assert main(["red", "--lista", str(f), "--confirmar-objetivos", "--max-objetivos", "1"]) == 2
    assert main(["red", "--lista", str(f), "--confirmar-objetivos", "--json", str(tmp_path / "o.json")]) in (0, 1)
    d = json.loads((tmp_path / "o.json").read_text())
    assert {h["evidencia"].get("servicio") for h in d["hallazgos"] if h.get("categoria") == "tls"} == {"gRPC", "MQTT"}
