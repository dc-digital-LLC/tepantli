"""DNSSEC a mano e historial de `pqc-scan dominio`. Sin red: bytes de ejemplo y servidor UDP en 127.0.0.1."""
import json
import socket
import struct
import threading

from cryptography.hazmat.primitives.asymmetric import ec

from tepantli.cli import main
from tepantli.modelo import Hallazgo, Resultado
from tepantli.red import dns, hist_dominio
from test_red import srv  # noqa: F401


def rr_dnskey(alg, llave):
    return struct.pack(">HBB", 257, 3, alg) + llave


def rsa_llave(bits):
    return b"\x03\x01\x00\x01" + b"\xff" * (bits // 8)


def respuesta(id_, nombre_pregunta, tipo, rdatas, rcode=0, ad=False, tc=False):
    q = b"".join(bytes([len(e)]) + e.encode() for e in nombre_pregunta.split(".")) + b"\x00"
    flags = 0x8180 | rcode | (0x20 if ad else 0) | (0x200 if tc else 0)
    m = struct.pack(">HHHHHH", id_, flags, 1, len(rdatas), 0, 0) + q + struct.pack(">HH", tipo, 1)
    for r in rdatas:  # nombre comprimido -> apunta a la pregunta (offset 12)
        m += b"\xc0\x0c" + struct.pack(">HHIH", tipo, 1, 300, len(r)) + r
    return m


def test_consulta_bien_armada():
    m = dns.construir_consulta("ejemplo.com", dns.TIPO_DNSKEY, 0x1234)
    id_, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
    assert (id_, qd, an, ns, ar) == (0x1234, 1, 0, 0, 1) and flags & 0x0100
    assert m[12:25] == b"\x07ejemplo\x03com\x00"
    assert struct.unpack(">HH", m[25:29]) == (48, 1)
    opt = m[29:]
    assert opt[0] == 0 and struct.unpack(">HHIH", opt[1:]) == (41, 4096, 0x8000, 0)  # EDNS0 con DO


def test_parser_y_tamano_rsa():
    r = dns.leer_respuesta(respuesta(7, "ejemplo.com", 48, [rr_dnskey(8, rsa_llave(2048)),
                                                          rr_dnskey(13, b"x" * 64)], ad=True), 7)
    assert r["ad"] and len(r["respuestas"]) == 2
    info = dns.interpretar(r["respuestas"])
    assert [(k["alg"], k["bits"]) for k in info["dnskey"]] == [(8, 2048), (13, None)]
    assert dns.tamano_rsa(rsa_llave(1024)) == 1024


def test_parser_rechaza_basura():
    import pytest
    for malo in (b"", b"\x00" * 5, respuesta(1, "a.com", 48, [b"x"])[:-3]):
        with pytest.raises(dns.ErrorDNS):
            dns.leer_respuesta(malo)
    with pytest.raises(dns.ErrorDNS):
        dns.leer_respuesta(respuesta(1, "a.com", 48, []), id_esperado=2)


def niveles(hs):
    return {h.regla: h.nivel for h in hs}


def test_algoritmos_y_semaforo():
    def info(*algs):
        return {"dnskey": [{"alg": a, "bits": b, "ksk": True} for a, b in algs], "ds": []}
    assert niveles(dns.hallazgos_dnssec("e.com", info((13, None)))) == {"PQC-DNS-003": "amarillo"}
    assert niveles(dns.hallazgos_dnssec("e.com", info((15, None), (8, 2048)))) == {"PQC-DNS-003": "amarillo"}
    assert niveles(dns.hallazgos_dnssec("e.com", info((5, 2048)))) == {"PQC-DNS-002": "rojo"}
    assert niveles(dns.hallazgos_dnssec("e.com", info((7, 2048)))) == {"PQC-DNS-002": "rojo"}
    assert niveles(dns.hallazgos_dnssec("e.com", info((8, 1024)))) == {"PQC-DNS-002": "rojo"}
    sin = dns.hallazgos_dnssec("e.com", info())
    assert sin[0].nivel == "amarillo" and sin[0].regla == "PQC-DNS-001"
    assert "esperar el estándar del ietf" in dns.hallazgos_dnssec("e.com", info((13, None)))[0].explicacion_es.lower()


class ServidorDNS:
    def __init__(self, dnskey, ds=(), rcode=0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.puerto = self.sock.getsockname()[1]
        self.tipos = []
        self.datos = {48: list(dnskey), 43: list(ds)}
        self.rcode = rcode
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                m, d = self.sock.recvfrom(1024)
            except OSError:
                return
            id_ = struct.unpack(">H", m[:2])[0]
            i = 12
            etiquetas = []
            while m[i]:
                etiquetas.append(m[i + 1:i + 1 + m[i]].decode())
                i += 1 + m[i]
            tipo = struct.unpack(">H", m[i + 1:i + 3])[0]
            self.tipos.append(tipo)
            self.sock.sendto(respuesta(id_, ".".join(etiquetas), tipo, self.datos.get(tipo, []), self.rcode), d)

    def cerrar(self):
        self.sock.close()


def test_consulta_por_udp_local():
    s = ServidorDNS([rr_dnskey(13, b"k" * 64)], [struct.pack(">HBB", 1, 13, 2) + b"d" * 32])
    try:
        hs = dns.revisar("ejemplo.com", "127.0.0.1", 2, puerto=s.puerto)
    finally:
        s.cerrar()
    assert s.tipos == [48, 43]  # solo 2 consultas
    assert niveles(hs) == {"PQC-DNS-003": "amarillo"}


def test_sin_dnssec_y_errores():
    s = ServidorDNS([])
    try:
        assert dns.revisar("ejemplo.com", "127.0.0.1", 2, puerto=s.puerto)[0].regla == "PQC-DNS-001"
    finally:
        s.cerrar()
    s = ServidorDNS([], rcode=2)  # SERVFAIL
    try:
        assert dns.revisar("ejemplo.com", "127.0.0.1", 2, puerto=s.puerto)[0].regla == "PQC-DNS-005"
    finally:
        s.cerrar()
    mudo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mudo.bind(("127.0.0.1", 0))
    try:
        assert dns.revisar("ejemplo.com", "127.0.0.1", 0.3, puerto=mudo.getsockname()[1])[0].regla == "PQC-DNS-005"
    finally:
        mudo.close()


def test_resolvedor_del_sistema(tmp_path):
    f = tmp_path / "resolv.conf"
    f.write_text("# x\nsearch lan\nnameserver ::1\nnameserver 10.1.2.3\n")
    assert dns.resolvedor_del_sistema(str(f)) == "10.1.2.3"


# ---------- historial ----------

def firma(mlkem=True, version="TLSv1.3", llave="ECDSA P-256", dias=200, sem="verde"):
    return {"semaforo": sem, "version": version, "llave": llave, "mlkem": mlkem, "dias": dias}


def test_comparar_estados():
    base = firma()
    assert hist_dominio.comparar(None, base, "d")[0] == "primera"
    assert hist_dominio.comparar(base, firma(), "d")[0] == "igual"
    est, al = hist_dominio.comparar(base, firma(mlkem=False, sem="amarillo"), "d")
    assert est == "empeoro" and al[0].regla == "PQC-HIST-001"
    est, al = hist_dominio.comparar(base, firma(version="TLSv1.2"), "d")
    assert est == "empeoro" and "PQC-HIST-002" in {a.regla for a in al}
    est, al = hist_dominio.comparar(firma(llave="RSA-3072"), firma(llave="RSA-2048"), "d")
    assert est == "empeoro" and "PQC-HIST-003" in {a.regla for a in al}
    assert hist_dominio.comparar(firma(mlkem=False, sem="amarillo"), base, "d")[0] == "mejoro"
    est, al = hist_dominio.comparar(base, firma(dias=10), "d")
    assert est == "igual" and al[0].regla == "PQC-HIST-VENCE" and al[0].nivel == "amarillo"
    assert hist_dominio.comparar(base, firma(dias=-3), "d")[1][0].nivel == "rojo"


def test_historial_cli_guarda_y_compara(srv, tmp_path, capsys):
    s = srv(llave=ec.generate_private_key(ec.SECP256R1()))
    carpeta = tmp_path / "h"
    for _ in range(2):
        main(["dominio", "127.0.0.1", "--puerto", str(s.puerto), "--historial", str(carpeta)])
    out = capsys.readouterr().out
    assert "primera revisión guardada" in out and "igual que la revisión anterior" in out
    archivos = list(carpeta.glob("127.0.0.1_*/*.json"))
    assert len(archivos) == 2
    assert json.loads(archivos[0].read_text())["tipo"] == "red"


def test_historial_detecta_empeoro_guardado(tmp_path, capsys):
    carpeta = tmp_path / "h"
    d = carpeta / "127.0.0.1_9"
    d.mkdir(parents=True)
    h = Hallazgo(regla="PQC-TLS-KEX-001", nivel="verde", categoria="tls", algoritmo="X25519MLKEM768",
                 explicacion_es="", arreglo_es="", objetivo="127.0.0.1:9", evidencia={"version": "TLSv1.3"})
    (d / "20200101T000000000000Z.json").write_text(Resultado("red", "127.0.0.1:9", [h]).a_json())
    nuevo = Resultado("red", "127.0.0.1:9", [Hallazgo(
        regla="PQC-TLS-KEX-002", nivel="amarillo", categoria="tls", algoritmo="x", explicacion_es="", arreglo_es="",
        evidencia={"version": "TLSv1.3"})])
    est, al = hist_dominio.registrar_y_comparar(nuevo, "127.0.0.1:9", str(carpeta))
    assert est == "empeoro" and al[0].regla == "PQC-HIST-001"


def test_cli_dns_con_resolvedor_local(srv, capsys):
    s = srv(llave=ec.generate_private_key(ec.SECP256R1()))
    d = ServidorDNS([rr_dnskey(5, rsa_llave(2048))])
    try:
        # el host es IP: --dns se omite sin consultar
        rc = main(["dominio", "127.0.0.1", "--puerto", str(s.puerto), "--dns", "--resolvedor", "127.0.0.1"])
        assert d.tipos == [] and rc in (0, 1)
        # con nombre: localhost -> consulta al servidor local de prueba
        dns_h = dns.revisar("localhost", "127.0.0.1", 2, puerto=d.puerto)
        assert dns_h[0].nivel == "rojo" and "SHA-1" in dns_h[0].explicacion_es
    finally:
        d.cerrar()
