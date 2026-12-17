"""`pqc-scan dominio --correo`: DNS UDP falso y SMTP falso, todo en 127.0.0.1."""
import json
import socket
import struct
import threading

import pytest

from tepantli.cli import main
from tepantli.red import correo, dns
from test_dominio_dns import respuesta
from test_red import correo as correo_fx, ServidorTLS  # noqa: F401  (fixture del SMTP falso)


def mx(pref, nombre):
    n = b"".join(bytes([len(e)]) + e.encode() for e in nombre.split(".")) + b"\x00"
    return struct.pack(">H", pref) + n


def txt(*partes):
    return b"".join(bytes([len(p)]) + p.encode() for p in partes)


class DNSFalso:
    def __init__(self, datos, rcode=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.puerto = self.sock.getsockname()[1]
        self.datos, self.rcode, self.preguntas = datos, rcode, []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                m, d = self.sock.recvfrom(1024)
            except OSError:
                return
            id_ = struct.unpack(">H", m[:2])[0]
            i, et = 12, []
            while m[i]:
                et.append(m[i + 1:i + 1 + m[i]].decode())
                i += 1 + m[i]
            nombre, tipo = ".".join(et), struct.unpack(">H", m[i + 1:i + 3])[0]
            self.preguntas.append((nombre, tipo))
            self.sock.sendto(respuesta(id_, nombre, tipo, self.datos.get((nombre, tipo), []), self.rcode), d)

    def cerrar(self):
        self.sock.close()


@pytest.fixture
def dns_falso():
    creados = []

    def crear(datos, **kw):
        s = DNSFalso(datos, **kw)
        creados.append(s)
        return s
    yield crear
    for s in creados:
        s.cerrar()


def ids(hs):
    return {h.regla: h.nivel for h in hs}


def completo(host="localhost"):
    return {("ejemplo.com", 15): [mx(10, host)],
            ("_mta-sts.ejemplo.com", 16): [txt("v=STSv1; id=2026", "01")],
            ("_smtp._tls.ejemplo.com", 16): [txt("v=TLSRPTv1; rua=mailto:r@example.com")]}


def test_mx_con_compresion_y_txt_partido():
    m = respuesta(1, "ejemplo.com", 15, [b""])  # solo para el armado de la cabecera
    # MX cuyo destino apunta (compresión) al nombre de la pregunta: "mx1" + puntero a ejemplo.com
    rd = struct.pack(">H", 20) + b"\x03mx1\xc0\x0c"
    r = dns.leer_respuesta(respuesta(1, "ejemplo.com", 15, [rd, mx(5, "otro.net")]), 1)
    assert correo.leer_mx(r) == [(5, "otro.net"), (20, "mx1.ejemplo.com")]
    r = dns.leer_respuesta(respuesta(2, "x.com", 16, [txt("v=STSv1; id=", "abc")]), 2)
    assert correo.leer_txt(r) == ["v=STSv1; id=abc"] and m


def test_todo_bien_menos_mlkem_es_amarillo(dns_falso, correo_fx):
    smtp, d = correo_fx("smtp"), None
    d = dns_falso(completo())
    hs, r = correo.revisar("ejemplo.com", "127.0.0.1", 5, d.puerto, smtp.puerto)
    assert r["mta_sts"] and r["tls_rpt"] and r["revisados"] == ["localhost"]
    n = ids(hs)
    assert n["PQC-CORREO-007"] == "verde"
    assert "PQC-CORREO-002" not in n and "PQC-CORREO-004" not in n
    assert any(k.startswith("PQC-TLS-") for k in n)          # versión y ML-KEM del MX, de tls.py
    assert [q for q in d.preguntas] == [("ejemplo.com", 15), ("_mta-sts.ejemplo.com", 16), ("_smtp._tls.ejemplo.com", 16)]
    prohibidos = ("AUTH", "MAIL", "RCPT", "DATA", "VRFY")
    assert not any(c.upper().startswith(prohibidos) for c in smtp.comandos)   # solo EHLO y STARTTLS


def test_mx_sin_starttls_es_rojo(dns_falso, correo_fx):
    smtp = correo_fx("smtp", ofrece=False)
    hs, _ = correo.revisar("ejemplo.com", "127.0.0.1", 5, dns_falso(completo()).puerto, smtp.puerto)
    assert ids(hs)["PQC-CORREO-002"] == "rojo"
    assert "STARTTLS" in next(h for h in hs if h.regla == "PQC-CORREO-002").explicacion_es


def test_sin_mta_sts_ni_tls_rpt_es_amarillo_informativo(dns_falso, correo_fx):
    smtp = correo_fx("smtp")
    d = dns_falso({("ejemplo.com", 15): [mx(10, "localhost")],
                   ("_mta-sts.ejemplo.com", 16): [txt("otra cosa v=spf1")]})
    hs, r = correo.revisar("ejemplo.com", "127.0.0.1", 5, d.puerto, smtp.puerto)
    n = ids(hs)
    assert n["PQC-CORREO-004"] == n["PQC-CORREO-005"] == "amarillo" and "PQC-CORREO-007" not in n
    assert not r["mta_sts"] and not r["tls_rpt"]


def test_maximo_3_mx_y_orden_por_preferencia(dns_falso, correo_fx):
    smtp = correo_fx("smtp")
    datos = completo()
    datos[("ejemplo.com", 15)] = [mx(50, "localhost"), mx(10, "localhost."), mx(30, "LocalHost"), mx(40, "localhost"),
                                  mx(60, "127.0.0.1")]
    n = []
    import socket as so
    orig = so.create_connection
    so.create_connection = lambda *a, **k: (n.append(a[0][0]), orig(*a, **k))[1]
    try:
        hs, r = correo.revisar("ejemplo.com", "127.0.0.1", 5, dns_falso(datos).puerto, smtp.puerto)
    finally:
        so.create_connection = orig
    assert len(r["revisados"]) == 3 and len(r["omitidos"]) == 2 and len(r["mx"]) == 5
    assert 3 <= len(n) <= 9                      # 3 MX; cada uno con la normal y la sonda como mucho


def test_mx_inalcanzable_no_es_rojo(dns_falso):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    libre = s.getsockname()[1]
    s.close()
    hs, _ = correo.revisar("ejemplo.com", "127.0.0.1", 1, dns_falso(completo()).puerto, libre)
    assert ids(hs)["PQC-CORREO-003"] == "amarillo" and "PQC-CORREO-002" not in ids(hs)


def test_sin_mx_y_mx_nulo(dns_falso):
    d = dns_falso({})
    hs, _ = correo.revisar("ejemplo.com", "127.0.0.1", 2, d.puerto)
    assert ids(hs)["PQC-CORREO-001"] == "amarillo"
    d2 = dns_falso({("ejemplo.com", 15): [struct.pack(">H", 0) + b"\x00"]})
    hs, _ = correo.revisar("ejemplo.com", "127.0.0.1", 2, d2.puerto)
    assert "MX nulo" in next(h for h in hs if h.regla == "PQC-CORREO-001").explicacion_es


def test_dns_caido_o_servfail(dns_falso):
    hs, _ = correo.revisar("ejemplo.com", "127.0.0.1", 2, dns_falso({}, rcode=2).puerto)
    assert [h.regla for h in hs] == ["PQC-CORREO-006"]
    mudo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mudo.bind(("127.0.0.1", 0))
    try:
        hs, _ = correo.revisar("ejemplo.com", "127.0.0.1", 0.3, mudo.getsockname()[1])
    finally:
        mudo.close()
    assert [h.regla for h in hs] == ["PQC-CORREO-006"]


def test_cli_correo_json_y_texto(dns_falso, correo_fx, capsys, monkeypatch):
    smtp = correo_fx("smtp", ofrece=False)
    d = dns_falso(completo())
    # la parte web no existe: sale el aviso, pero el correo se revisa
    web = socket.socket()
    web.bind(("127.0.0.1", 0))
    pw = web.getsockname()[1]
    web.close()
    args = ["dominio", "ejemplo.com", "--correo", "--puerto-smtp", str(smtp.puerto), "--resolvedor", "127.0.0.1",
            "--puerto", str(pw), "--timeout", "3"]
    monkeypatch.setattr(dns, "consultar", lambda n, t, r, to=3.0, puerto=53, _o=dns.consultar: _o(n, t, r, to, d.puerto))
    rc = main(args)
    out = capsys.readouterr()
    assert rc == 1 and "SIN STARTTLS: localhost" in out.out and "MTA-STS: sí; TLS-RPT: sí" in out.out
    assert "El correo sí se revisa" in out.err
    rc = main(args + ["--json", "--idioma", "en"])
    d_json = json.loads(capsys.readouterr().out)
    assert any(h["regla"] == "PQC-CORREO-002" for h in d_json["hallazgos"])


def test_cli_correo_rechaza_ip(capsys):
    assert main(["dominio", "127.0.0.1", "--correo", "--puerto", "9"]) == 2


def test_sin_correo_no_hay_consultas_ni_puerto_25(monkeypatch):
    llamadas = []
    monkeypatch.setattr(correo, "revisar", lambda *a, **k: llamadas.append(1))
    main(["dominio", "127.0.0.1", "--puerto", "9"])
    assert not llamadas


def test_tls_viejo_en_mx_es_rojo_como_en_red(monkeypatch):
    from tepantli.red import tls
    info = {"version": "TLSv1", "cifrado": "x", "bits_cifrado": 128, "cadena": []}
    monkeypatch.setattr(tls, "conectar", lambda *a, **k: info)
    hs = correo.revisar_mx("mx.ejemplo.com", 25, 1)
    assert ids(hs)["PQC-TLS-VER-001"] == "rojo"
    info["version"] = "TLSv1.2"
    assert ids(correo.revisar_mx("mx.ejemplo.com", 25, 1))["PQC-TLS-VER-002"] == "rojo"  # O-074: intercambio clásico
