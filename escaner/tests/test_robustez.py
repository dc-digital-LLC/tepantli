"""R13.2: entradas rotas o maliciosas para todos los lectores.

Cada lector recibe, con semilla fija: archivos truncados, bytes aleatorios, bytes cambiados, longitudes falsas
enormes, anidamiento profundo y XML con entidades. Se exige: ninguna excepción sin controlar (solo las propias
del lector), menos de 2 s por entrada y memoria acotada (no se reserva según una longitud declarada sin tope).
Sin red; todo en memoria o en una carpeta temporal.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import random
import struct
import time
import tracemalloc

import pytest

from tepantli.codigo import almacenes, jwtcfg, sbom
from tepantli.codigo.escaner import escanear_archivo
from tepantli.mcp import crear_servidor
from tepantli.migracion.k8s import proponer_kubernetes
from tepantli.migracion.ssh import proponer_ssh, proponer_ssh_cliente
from tepantli.migracion.tomcat import proponer_tomcat
from tepantli.red import captura, dns, quic

SEMILLA = 20261213
# Tiempo de CPU del proceso (no de reloj de pared): no cambia cuando la máquina está cargada por otros programas.
# PQC_TOPE_TIEMPO sube el tope en máquinas muy lentas. Un caso cuadrático sigue pasándose por mucho (ver el último test).
# Tope de CPU por entrada. 2 s en esta máquina; en CI (variable CI, runners compartidos y más lentos: en Linux 3.13 una
# entrada medida en 2.25 s) 8 s. Sigue atrapando una explosión de tiempo (cuadrática o peor tarda minutos).
MAX_SEGUNDOS = float(os.environ.get("PQC_TOPE_TIEMPO", "8.0" if os.environ.get("CI") else "2.0"))
_reloj = time.process_time
MAX_MEMORIA = 64 * 1024 * 1024  # pico de reserva por entrada
AHORA = dt.datetime(2026, 12, 13, tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------- generador de entradas rotas
def _rotas_bytes(base: bytes, semilla: int = SEMILLA) -> list[bytes]:
    r = random.Random(semilla)
    out = [b"", b"\x00", b"\xff" * 64, base[:1], base[: len(base) // 2], base[:-1] if base else b""]
    n = len(base)
    for corte in sorted({r.randrange(0, n + 1) for _ in range(12)} if n else set()):
        out.append(base[:corte])
    for _ in range(10):  # bytes cambiados
        b = bytearray(base)
        for _ in range(max(1, n // 20)):
            if b:
                b[r.randrange(len(b))] = r.randrange(256)
        out.append(bytes(b))
    for _ in range(10):  # longitudes falsas: 2 o 4 bytes seguidos puestos al máximo
        b = bytearray(base)
        if len(b) >= 4:
            p = r.randrange(len(b) - 3)
            tam = r.choice([2, 4])
            b[p:p + tam] = b"\xff" * tam
        out.append(bytes(b))
    for _ in range(8):  # aleatorios puros
        out.append(bytes(r.randrange(256) for _ in range(r.choice([1, 12, 40, 200, 3000]))))
    for _ in range(5):  # cabecera buena y cola aleatoria
        out.append(base[:r.randrange(0, min(n, 48) + 1)] + bytes(r.randrange(256) for _ in range(300)))
    return out


def _rotas_texto(base: str, semilla: int = SEMILLA) -> list[str]:
    r = random.Random(semilla)
    out = [x.decode("utf-8", "replace") for x in _rotas_bytes(base.encode(), semilla)]
    out += [base * 40, "\n".join([base] * 300)]
    out += ["[" * 50000, "{\"a\":" * 50000, "<a>" * 50000, "(" * 50000, "- " * 50000,
            "\n".join(" " * i + "a:" for i in range(0, 3000, 2)), "\n".join("- " * i + "x" for i in range(300)),
            "\x00" * 5000, "é" * 100000]
    return out


XML_ENTIDADES = [
    '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
    '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">'
    '<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;"><!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">'
    '<!ENTITY g "&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;"><!ENTITY h "&g;&g;&g;&g;&g;&g;&g;&g;&g;&g;">]>'
    '<bom><components><component><name>&h;</name></component></components></bom>',
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY y SYSTEM "file:///etc/passwd">]>'
    '<bom><components><component><name>&y;</name></component></components></bom>',
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY y SYSTEM "http://127.0.0.1:1/x">]><Server>&y;</Server>',
    '<!DOCTYPE x [<!ENTITY % p SYSTEM "http://127.0.0.1:1/x.dtd">%p;]><Server><Connector port="8443"/></Server>',
]


def _anidado_json(n: int = 200000) -> str:
    return "[" * n + "]" * n


def _verificar(fun, entradas, permitidas=(), nombre="", tope=None):
    """Llama fun(entrada) para cada una: sin excepción ajena, <2 s y memoria acotada."""
    for i, e in enumerate(entradas):
        t0 = _reloj()
        try:
            fun(e)
        except permitidas:
            pass
        except BaseException as ex:  # noqa: BLE001  (justo lo que buscamos)
            pytest.fail(f"{nombre}: entrada #{i} ({len(e)} bytes/caracteres) lanzó {type(ex).__name__}: {str(ex)[:120]}")
        dt_ = _reloj() - t0
        assert dt_ < (tope or MAX_SEGUNDOS), f"{nombre}: entrada #{i} tardó {dt_:.2f} s"
    # memoria: se repiten las más grandes bajo tracemalloc
    tracemalloc.start()
    try:
        for e in entradas:
            tracemalloc.reset_peak()
            try:
                fun(e)
            except BaseException:  # noqa: BLE001  (la excepción ya se juzgó arriba)
                pass
            pico = tracemalloc.get_traced_memory()[1]
            assert pico < MAX_MEMORIA, f"{nombre}: pico de memoria {pico // 1024 // 1024} MiB con una entrada de {len(e)}"
    finally:
        tracemalloc.stop()


# ---------------------------------------------------------------- muestras buenas
def _pcap(paquetes: list[bytes], link: int = 1) -> bytes:
    cab = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    return cab + b"".join(struct.pack("<IIII", 1, 0, len(p), len(p)) + p for p in paquetes)


def _eth_ip_tcp(carga: bytes, sport: int = 50000, dport: int = 443) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + carga
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return b"\x00" * 12 + b"\x08\x00" + ip + tcp


def _eth_ip_udp(carga: bytes, sport: int = 50000, dport: int = 443) -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(carga), 0) + carga
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    return b"\x00" * 12 + b"\x08\x00" + ip + udp


def _client_hello() -> bytes:
    cuerpo = b"\x03\x03" + b"\x11" * 32 + b"\x00"
    cuerpo += struct.pack(">H", 4) + b"\x13\x01\x13\x02" + b"\x01\x00"
    ext = struct.pack(">HH", 0x002B, 3) + b"\x02\x03\x04"
    ext += struct.pack(">HH", 0x000A, 4) + struct.pack(">HH", 2, 0x11EC)
    cuerpo += struct.pack(">H", len(ext)) + ext
    return cuerpo


def _server_hello() -> bytes:
    cuerpo = b"\x03\x03" + b"\x22" * 32 + b"\x00" + b"\x13\x01" + b"\x00"
    ext = struct.pack(">HH", 0x002B, 2) + b"\x03\x04"
    return cuerpo + struct.pack(">H", len(ext)) + ext


def _registro_tls(tipo_hs: int, cuerpo: bytes) -> bytes:
    hs = bytes([tipo_hs]) + len(cuerpo).to_bytes(3, "big") + cuerpo
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def _pcapng() -> bytes:
    def bloque(tipo: int, cuerpo: bytes) -> bytes:
        cuerpo += b"\x00" * (-len(cuerpo) % 4)
        total = 12 + len(cuerpo)
        return struct.pack("<II", tipo, total) + cuerpo + struct.pack("<I", total)
    shb = bloque(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = bloque(1, struct.pack("<HHI", 1, 0, 65535))
    pkt = _eth_ip_tcp(_registro_tls(1, _client_hello()))
    epb = bloque(6, struct.pack("<IIIII", 0, 0, 0, len(pkt), len(pkt)) + pkt)
    return shb + idb + epb


def _dns_respuesta() -> bytes:
    cab = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    q = b"\x07example\x03com\x00" + struct.pack(">HH", 48, 1)
    rd = struct.pack(">HBB", 257, 3, 8) + b"\x03\x01\x00\x01" + b"\x01" * 130
    rr = b"\xc0\x0c" + struct.pack(">HHIH", 48, 1, 300, len(rd)) + rd
    return cab + q + rr


# ---------------------------------------------------------------- pcap / pcapng / QUIC / hello
def test_pcap_roto():
    base = _pcap([_eth_ip_tcp(_registro_tls(1, _client_hello())), _eth_ip_tcp(_registro_tls(2, _server_hello()), 443, 50000)])
    entradas = _rotas_bytes(base)
    # longitudes falsas de verdad en la cabecera del paquete (incl_len = 4 GiB)
    mal = bytearray(base)
    mal[32:36] = b"\xff\xff\xff\xff"
    entradas += [bytes(mal), _pcap([b""] * 5)[:-3]]
    _verificar(lambda d: captura.analizar_captura(d), entradas, (captura.CapturaInvalida,), "pcap")


def test_pcapng_roto():
    base = _pcapng()
    entradas = _rotas_bytes(base)
    for p in (4, 20, 28, 32, 36):  # longitud del bloque falsa (enorme) en varios sitios
        b = bytearray(base)
        b[p:p + 4] = b"\xff\xff\xff\x7f"
        entradas.append(bytes(b))
    _verificar(lambda d: captura.analizar_captura(d), entradas, (captura.CapturaInvalida,), "pcapng")


def test_pcap_con_ip_fragmentada_y_udp_roto():
    base = _pcap([_eth_ip_udp(b"\xc0" + b"\x00" * 60), _eth_ip_tcp(b"\x16\x03\x01\xff\xff" + b"A" * 50)])
    _verificar(lambda d: captura.analizar_captura(d), _rotas_bytes(base, SEMILLA + 1), (captura.CapturaInvalida,), "pcap2")


def test_quic_datagramas_rotos():
    rs = random.Random(SEMILLA)
    inicial = b"\xc0" + struct.pack(">I", 1) + b"\x08" + b"\xaa" * 8 + b"\x08" + b"\xbb" * 8 + b"\x00" + b"\x44\x00" + b"\x00" * 1200
    entradas = _rotas_bytes(inicial)
    # varint enorme y longitudes falsas (DCID de 255 bytes, token de 2^62)
    entradas.append(b"\xc0" + struct.pack(">I", 1) + b"\xff" + b"\xaa" * 8)
    entradas.append(b"\xc0" + struct.pack(">I", 1) + b"\x00\x00" + b"\xff" * 8 + b"\xff" * 20)
    entradas += [bytes([0xC0 | rs.randrange(16)]) + bytes(rs.randrange(256) for _ in range(rs.randrange(1, 1300))) for _ in range(30)]

    def f(d):
        c = quic.Conexiones()
        c.agregar(("10.0.0.1", 50000), ("10.0.0.2", 443), d)
        c.agregar(("10.0.0.2", 443), ("10.0.0.1", 50000), d)
    _verificar(f, entradas, (), "quic")
    _verificar(lambda d: quic.frames_crypto(d), _rotas_bytes(b"\x06\x00\x40\x80" + b"A" * 100), (quic.QuicInvalido,), "quic-frames")
    _verificar(lambda d: quic.cabecera_larga(d, 0), entradas, (quic.QuicInvalido,), "quic-cabecera")
    _verificar(lambda d: quic.mensajes(d), _rotas_bytes(b"\x01\x00\x00\x10" + b"A" * 16) + [b"\x01\xff\xff\xff" + b"A" * 10],
               (quic.QuicInvalido,), "quic-mensajes")


def test_client_y_server_hello_rotos():
    ch, sh = _client_hello(), _server_hello()
    ok = (ValueError, IndexError, struct.error)  # lectores de bajo nivel: el llamador (analizar_captura) los captura
    _verificar(lambda d: captura.parsear_client_hello(d), _rotas_bytes(ch), ok, "client_hello")
    _verificar(lambda d: captura.parsear_server_hello(d), _rotas_bytes(sh), ok, "server_hello")
    # y de punta a punta dentro de una captura, sin ninguna excepción permitida
    for tipo, cuerpo in ((1, ch), (2, sh)):
        for rota in _rotas_bytes(cuerpo, SEMILLA + 2)[:40]:
            hs_len = len(rota)
            reg = b"\x16\x03\x01" + struct.pack(">H", min(hs_len + 4, 65535)) + bytes([tipo]) + hs_len.to_bytes(3, "big") + rota
            try:
                captura.analizar_captura(_pcap([_eth_ip_tcp(reg), _eth_ip_tcp(reg, 443, 50000)]))
            except captura.CapturaInvalida:
                pass


# ---------------------------------------------------------------- SBOM
SBOM_JSON = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"type": "library", "name": "cryptography", "version": "41.0.0", "purl": "pkg:pypi/cryptography@41.0.0"}]})
SBOM_SPDX = json.dumps({"spdxVersion": "SPDX-2.3", "packages": [
    {"name": "openssl", "versionInfo": "1.1.1", "externalRefs": [
        {"referenceType": "purl", "referenceLocator": "pkg:generic/openssl@1.1.1"}]}]})
SBOM_XML = ('<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.4"><components><component type="library">'
            '<name>bcprov</name><version>1.70</version><purl>pkg:maven/org.bouncycastle/bcprov-jdk18on@1.70</purl>'
            '</component></components></bom>')
SBOM_TV = "SPDXVersion: SPDX-2.3\nPackageName: openssl\nPackageVersion: 1.1.1\nExternalRef: PACKAGE-MANAGER purl pkg:generic/openssl@1.1.1\n"


@pytest.mark.parametrize("nombre,base", [("bom.json", SBOM_JSON), ("x.spdx.json", SBOM_SPDX), ("bom.xml", SBOM_XML), ("x.spdx", SBOM_TV)])
def test_sbom_roto(nombre, base):
    entradas = _rotas_texto(base) + XML_ENTIDADES + [_anidado_json(), json.dumps({"components": [{"purl": "pkg:" + "a" * 100000}]}),
                                                     json.dumps({"components": [None, 1, "x", [], {"name": None}]}),
                                                     json.dumps({"packages": "x"}), json.dumps([[[]]])]
    _verificar(lambda t: sbom.leer(t), entradas, (sbom.SbomMalFormado,), "sbom.leer " + nombre)
    _verificar(lambda t: sbom.escanear(t, nombre), entradas, (sbom.SbomMalFormado,), "sbom.escanear " + nombre)


def test_sbom_como_archivo_en_disco(tmp_path):
    for i, t in enumerate(XML_ENTIDADES + [SBOM_XML[:70], SBOM_JSON[:40]]):
        p = tmp_path / f"bom{i}.xml"
        p.write_text(t, encoding="utf-8")
        t0 = _reloj()
        escanear_archivo(p, p.name)
        assert _reloj() - t0 < MAX_SEGUNDOS


# ---------------------------------------------------------------- DNS
def test_dns_respuestas_rotas():
    base = _dns_respuesta()
    entradas = _rotas_bytes(base)
    # puntero de compresión que se apunta a sí mismo, cuentas falsas enormes
    entradas.append(struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c" + b"\x00" * 10)
    entradas.append(struct.pack(">HHHHHH", 1, 0x8180, 65535, 65535, 65535, 65535) + b"\x00" * 40)
    entradas.append(struct.pack(">HHHHHH", 1, 0x8180, 0, 1, 0, 0) + b"\xc0\x0c" + struct.pack(">HHIH", 48, 1, 0, 65535))
    entradas.append(struct.pack(">HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\x3f" + b"a" * 63 + b"\x3f" + b"a" * 63 + b"\x00" * 10)

    def f(d):
        r = dns.leer_respuesta(d)
        dns.interpretar(r["respuestas"])
    _verificar(f, entradas, (dns.ErrorDNS,), "dns")
    _verificar(lambda d: dns.tamano_rsa(d), _rotas_bytes(b"\x03\x01\x00\x01" + b"\x01" * 130), (), "dns.tamano_rsa")


# ---------------------------------------------------------------- JWKS / JSON / notebooks / YAML / XML / sshd
JWKS = json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "n": "AQAB", "e": "AQAB", "kid": "x"}]})
CUADERNO = json.dumps({"cells": [{"cell_type": "code", "source": ["from Crypto.PublicKey import RSA\n", "k = RSA.generate(2048)\n"],
                                  "outputs": []}], "metadata": {}, "nbformat": 4, "nbformat_minor": 5})
K8S = ("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: x\n  annotations:\n"
       "    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1 TLSv1.1\"\n---\napiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\n"
       "data:\n  tls.crt: AAAA\n")
SERVER_XML = ('<Server port="8005"><Service name="C"><Connector port="8443" protocol="HTTP/1.1" SSLEnabled="true">'
              '<SSLHostConfig protocols="TLSv1,TLSv1.1,TLSv1.2" ciphers="AES128-SHA"><Certificate certificateKeystoreFile="k.jks"/>'
              '</SSLHostConfig></Connector></Service></Server>')
SSHD = "Port 22\nKexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256\nHostKeyAlgorithms ssh-rsa,ssh-ed25519\nCiphers aes128-cbc\n"


def test_jwks_y_json_rotos():
    entradas = _rotas_texto(JWKS) + [_anidado_json(), json.dumps({"keys": "x"}), json.dumps({"keys": [None, 1, [], {"kty": 5}]}),
                                      json.dumps({"keys": [{"kty": "RSA", "n": "A" * 2_000_000}]})]
    _verificar(lambda t: jwtcfg.revisar(t, "jwks.json"), entradas, (), "jwks")
    _verificar(lambda t: jwtcfg.revisar(t, "application.yml"), _rotas_texto("jwt:\n  algorithm: RS256\n  secret: x\n"), (), "jwt-yaml")


@pytest.mark.parametrize("nombre,base", [("jwks.json", JWKS), ("n.ipynb", CUADERNO), ("k8s.yaml", K8S),
                                         ("server.xml", SERVER_XML), ("sshd_config", SSHD), ("config.json", JWKS)])
def test_archivos_rotos_de_punta_a_punta(tmp_path, nombre, base):
    """Pasa por escanear_archivo: el tope de tamaño, la lectura y el lector que toque."""
    entradas = _rotas_texto(base)[:60] + XML_ENTIDADES + [_anidado_json()]
    for i, t in enumerate(entradas):
        p = tmp_path / nombre
        p.write_bytes(t.encode("utf-8", "surrogatepass") if isinstance(t, str) else t)
        t0 = _reloj()
        try:
            escanear_archivo(p, nombre)
        except BaseException as ex:  # noqa: BLE001
            pytest.fail(f"{nombre}: entrada #{i} lanzó {type(ex).__name__}: {str(ex)[:120]}")
        assert _reloj() - t0 < MAX_SEGUNDOS, f"{nombre}: entrada #{i} tardó demasiado"


def test_notebooks_rotos_en_memoria():
    cuaderno_profundo = json.dumps({"cells": [{"cell_type": "code", "source": "x"}]})[:-3] + "[" * 100000
    entradas = [CUADERNO[:n] for n in range(0, len(CUADERNO), 17)] + [cuaderno_profundo, json.dumps({"cells": "x"}),
                                                                    json.dumps({"cells": [None, 1, {"source": 5}, {"source": [1, 2]}]})]
    from tepantli.codigo.scripts import escanear_cuaderno
    _verificar(lambda t: escanear_cuaderno(t, "n.ipynb"), entradas + _rotas_texto(CUADERNO), (), "cuaderno")


def test_yaml_k8s_roto():
    _verificar(lambda t: proponer_kubernetes(t), _rotas_texto(K8S), (), "k8s-proponer")
    _verificar(lambda t: almacenes.escanear_k8s(t, "k.yaml", AHORA), _rotas_texto(K8S), (), "k8s-almacenes")


def test_server_xml_roto():
    _verificar(lambda t: proponer_tomcat(t), _rotas_texto(SERVER_XML) + XML_ENTIDADES, (), "tomcat")


def test_sshd_config_roto():
    entradas = _rotas_texto(SSHD) + ["KexAlgorithms " + "a," * 200000, "Ciphers " + "+" * 100000, "Match " * 50000]
    _verificar(lambda t: proponer_ssh(t), entradas, (), "sshd")
    _verificar(lambda t: proponer_ssh_cliente(t), entradas, (), "ssh_config")


# ---------------------------------------------------------------- .p12 / .jks / .der
def _der_cert() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2027, 1, 1)).sign(k, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def _p12() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2027, 1, 1)).sign(k, hashes.SHA256()))
    return pkcs12.serialize_key_and_certificates(b"t", k, c, None, serialization.NoEncryption())


def _jks() -> bytes:
    cert = _der_cert()
    return (struct.pack(">IIi", 0xFEEDFEED, 2, 1) + struct.pack(">i", 2) + struct.pack(">H", 1) + b"a"
            + struct.pack(">q", 0) + struct.pack(">i", 1) + struct.pack(">H", 5) + b"X.509" + struct.pack(">i", len(cert)) + cert + b"\x00" * 20)


def test_almacenes_binarios_rotos(tmp_path):
    muestras = {"a.der": _der_cert(), "a.p12": _p12(), "a.jks": _jks()}
    _verificar(lambda d: almacenes.escanear_der(d, "a.der", AHORA), _rotas_bytes(muestras["a.der"]), (), "der")
    _verificar(lambda d: almacenes.escanear_p12(d, "a.p12", None, AHORA), _rotas_bytes(muestras["a.p12"]), (), "p12")
    _verificar(lambda d: almacenes.escanear_java(d, "a.jks", AHORA), _rotas_bytes(muestras["a.jks"]), (), "jks")
    # y por el camino real de archivo
    for nombre, base in muestras.items():
        for i, d in enumerate(_rotas_bytes(base)[:40]):
            p = tmp_path / nombre
            p.write_bytes(d)
            t0 = _reloj()
            try:
                escanear_archivo(p, nombre)
            except BaseException as ex:  # noqa: BLE001
                pytest.fail(f"{nombre} #{i}: {type(ex).__name__}: {str(ex)[:120]}")
            assert _reloj() - t0 < MAX_SEGUNDOS


def test_pem_roto():
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    _verificar(lambda t: almacenes.escanear_pem(t, "a.pem", AHORA), _rotas_texto(pem), (), "pem")


# ---------------------------------------------------------------- MCP JSON-RPC
def test_mcp_json_rpc_roto(tmp_path):
    srv = crear_servidor(str(tmp_path))
    validos = [json.dumps(m) for m in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "escanear", "arguments": {"ruta": "."}}},
        {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "pqc://reglas"}},
        {"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {"name": "migrar-proyecto", "arguments": {}}})]
    entradas: list[bytes] = []
    for v in validos:
        entradas += [t.encode("utf-8", "replace") for t in _rotas_texto(v)[:40]]
    extra = [
        _anidado_json().encode(), b'{"jsonrpc":"2.0","id":' + b"[" * 100000 + b"}",
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"escanear","arguments":' + b"{\"a\":" * 50000 + b"}}",
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "escanear", "arguments": {"ruta": "A" * 1_000_000}}}).encode(),
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "escanear", "arguments": {"max_hallazgos": 10 ** 30}}}).encode(),
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5, "arguments": []}}).encode(),
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": [1, 2]}).encode(),
        json.dumps([{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(20000)]).encode(),
        json.dumps([[], [[]], {}, None, 1]).encode(), b"\xff\xfe\x00", b"null", b"1", b'"x"', b"[]",
        json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progressToken": {"a": 1}}}).encode(),
    ]
    _verificar(lambda b: srv.atender_linea(b), entradas + extra, (), "mcp")


def test_un_caso_cuadratico_a_proposito_si_falla():
    """El detector sigue vivo: lo cuadrático falla y lo lineal pasa, con el mismo tope y sin depender de la carga."""
    def cuadratico(n):
        return sum(1 for _ in range(n) for _ in range(n))

    def lineal(n):
        return sum(1 for _ in range(n))
    _verificar(lineal, [3000, 6000], nombre="lineal", tope=0.05)
    with pytest.raises(AssertionError, match="tardó"):
        _verificar(cuadratico, [3000], nombre="cuadratico", tope=0.05)
