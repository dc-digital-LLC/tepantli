"""Grupos TLS postcuánticos (IANA TLS Supported Groups): sonda y reglas de configuración.

Códigos confirmados en el CSV de IANA (R7.5): híbridos RFC 10024 (0x11EB SecP256r1MLKEM768, 0x11EC X25519MLKEM768,
0x11ED SecP384r1MLKEM1024) y ML-KEM puro draft-ietf-tls-mlkem (0x0200-0x0202).
"""
import socket
import struct
import threading

import pytest

from tepantli.codigo.escaner import escanear_texto
from tepantli.red import cbom_red, tls

GRUPOS = [
    (0x11EC, "X25519MLKEM768", 1216), (0x11EB, "SecP256r1MLKEM768", 1249), (0x11ED, "SecP384r1MLKEM1024", 1665),
    (0x0200, "MLKEM512", 800), (0x0201, "MLKEM768", 1184), (0x0202, "MLKEM1024", 1568),
]
IDS = [g[1] for g in GRUPOS]
# Registrados en IANA solo por borradores individuales (R7.5)
BORRADORES = [(0x11E9, "SecP256r1MLKEM512", 0), (0x11EA, "MLKEM512X25519", 0),
              (0x11EE, "curveSM2MLKEM768", 0), (0x11EF, "MLKEM1024X448", 0)]
TODOS = GRUPOS + BORRADORES


def extensiones_client_hello(reg: bytes) -> dict:
    assert reg[0] == 22
    hs = reg[5:]
    assert hs[0] == 1
    p = 4 + 2 + 32
    p += 1 + hs[p]
    p += 2 + struct.unpack(">H", hs[p:p + 2])[0]
    p += 1 + hs[p]
    n = struct.unpack(">H", hs[p:p + 2])[0]
    p += 2
    out = {}
    while p < 2 + (p - p) + len(hs) and n > 0:
        t, ln = struct.unpack(">HH", hs[p:p + 4])
        out[t] = hs[p + 4:p + 4 + ln]
        p += 4 + ln
        n -= 4 + ln
    return out


def test_tabla_de_codigos():
    assert {k: v[0] for k, v in tls.GRUPOS_PQ.items()} == {g[0]: g[1] for g in TODOS}
    assert tls.BORRADOR == {g[0] for g in BORRADORES}
    assert tls.OBSOLETOS == {0x6399: "X25519Kyber768Draft00", 0x639A: "SecP256r1Kyber768Draft00"}
    assert not set(tls.OBSOLETOS) & set(tls.GRUPOS_PQ)   # los obsoletos no se ofrecen
    assert tls.nombre_grupo(0x001D) == "0x001d"


@pytest.mark.parametrize("codigo,nombre,tam", GRUPOS, ids=IDS)
def test_client_hello_por_grupo(codigo, nombre, tam):
    e = extensiones_client_hello(tls.construir_client_hello("ejemplo.mx", codigo))
    assert e[10] == struct.pack(">HH", 2, codigo)           # supported_groups: solo ese
    ks = e[51]
    assert struct.unpack(">H", ks[:2])[0] == len(ks) - 2
    g, ln = struct.unpack(">HH", ks[2:6])
    assert (g, ln) == (codigo, tam) and len(ks) == 6 + tam


def test_client_hello_ofrece_varios():
    e = extensiones_client_hello(tls.construir_client_hello("x.mx", 0x11EC, tuple(tls.GRUPOS_PQ)))
    n = struct.unpack(">H", e[10][:2])[0]
    assert [struct.unpack(">H", e[10][2 + i:4 + i])[0] for i in range(0, n, 2)] == list(tls.GRUPOS_PQ)
    assert struct.unpack(">H", e[51][2:4])[0] == 0x11EC


def test_ek_mlkem_formato():
    for k, n in ((2, 800), (3, 1184), (4, 1568)):
        ek = tls._clave_mlkem_formato_valido(k)
        assert len(ek) == n
        for i in range(0, 384 * k, 3):  # coeficientes de 12 bits menores que q
            a = ek[i] | ((ek[i + 1] & 0x0F) << 8)
            b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
            assert a < 3329 and b < 3329


def server_hello(grupo: int, hrr: bool = False) -> bytes:
    rnd = tls.HRR_RANDOM if hrr else b"\x07" * 32
    ks = struct.pack(">H", grupo) + (b"" if hrr else b"\x01" * 8)
    exts = (struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HH", 51, len(ks)) + ks)
    cuerpo = b"\x03\x03" + rnd + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + len(cuerpo).to_bytes(3, "big") + cuerpo
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def servidor_falso(respuesta: bytes):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    visto = []

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                c.settimeout(2)
                visto.append(c.recv(8192))
                c.sendall(respuesta)
            except OSError:
                pass
            finally:
                c.close()
    threading.Thread(target=loop, daemon=True).start()
    return s, visto


@pytest.mark.parametrize("hrr", [False, True], ids=["ServerHello", "HelloRetryRequest"])
@pytest.mark.parametrize("codigo,nombre,tam", TODOS, ids=[g[1] for g in TODOS])
def test_sonda_reconoce_cada_grupo(codigo, nombre, tam, hrr):
    s, visto = servidor_falso(server_hello(codigo, hrr))
    try:
        r = tls.sonda_hibrido("127.0.0.1", s.getsockname()[1], 3)
    finally:
        s.close()
    assert r["resultado"] == "si" and r["grupo"] == codigo and r["grupo_nombre"] == nombre, r
    e = extensiones_client_hello(visto[0])      # una sola conexión ofreciendo todos
    assert len(e[10]) == 2 + 2 * len(TODOS)


def test_sonda_grupo_clasico_o_alerta_es_no():
    for resp in (server_hello(0x001D), b"\x15\x03\x03\x00\x02\x02\x28"):
        s, _ = servidor_falso(resp)
        try:
            assert tls.sonda_hibrido("127.0.0.1", s.getsockname()[1], 3)["resultado"] == "no"
        finally:
            s.close()


def test_cbom_usa_el_grupo_aceptado():
    from tepantli.modelo import Hallazgo, Resultado
    from tepantli.red.inventario import Objetivo
    for codigo, nombre, _ in TODOS:
        h = Hallazgo(regla="PQC-TLS-KEX-001", nivel="verde", categoria="tls", algoritmo=nombre,
                     explicacion_es="", arreglo_es="", objetivo="x:1",
                     evidencia={"version": "TLSv1.3", "grupo_tipo": tls.GRUPOS_PQ[codigo][1]})
        doc = cbom_red.cbom_red(Resultado("red", "x", [h]), [(Objetivo("tls", "x", 1), [h])])
        assert nombre in {c["name"] for c in doc["components"]}


@pytest.mark.parametrize("nombre", [g[1] for g in TODOS])
@pytest.mark.parametrize("plantilla,archivo", [
    ("ssl_protocols TLSv1.3;\nssl_ecdh_curve {g}:X25519;\n", "nginx.conf"),
    ("SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups {g}:X25519\n", "apache.conf"),
    ("global\n  ssl-default-bind-curves {g}:X25519\n", "haproxy.cfg"),
])
def test_config_reconoce_cada_grupo_como_verde(plantilla, archivo, nombre):
    hs = escanear_texto(plantilla.format(g=nombre), archivo)
    verdes = [h for h in hs if h.regla == "PQC-IAC-004"]
    assert verdes and verdes[0].algoritmo == nombre and verdes[0].nivel == "verde"
    assert not [h for h in hs if h.regla in ("PQC-IAC-002", "PQC-IAC-003")]


def test_obsoletos_no_son_grupo_pq_de_la_sonda():
    """X25519Kyber768Draft00 (0x6399) está OBSOLETE en IANA: si un servidor lo elige, la sonda no lo da por bueno."""
    s, _ = servidor_falso(server_hello(0x6399))
    try:
        assert tls.sonda_hibrido("127.0.0.1", s.getsockname()[1], 3)["resultado"] == "no"
    finally:
        s.close()


def test_hallazgo_de_grupo_borrador_lo_avisa(monkeypatch):
    monkeypatch.setattr(tls, "conectar", lambda *a, **k: {"version": "TLSv1.3", "cifrado": "x", "bits_cifrado": 256, "cadena": []})
    monkeypatch.setattr(tls, "sonda_hibrido", lambda *a, **k: {"resultado": "si", "motivo": "m", "grupo": 0x11EF,
                                                               "grupo_nombre": "MLKEM1024X448"})
    h = tls.escanear("ejemplo.mx", 443, 1)[0]
    assert h.regla == "PQC-TLS-KEX-001" and h.nivel == "verde" and h.algoritmo == "MLKEM1024X448"
    assert "borrador" in h.explicacion_es and h.evidencia["grupo_borrador"] is True


# ---------------------------------------------------------------- R20.6: grupos aceptados, preferido y HRR
def servidor_por_grupo(acepta: set, hrr_para: set = frozenset(), basura_para: set = frozenset()):
    """Servidor falso con HilosServidor: lee el ClientHello, mira los grupos ofrecidos y contesta según `acepta`."""
    from test_red import HilosServidor

    class S(HilosServidor):
        def __init__(self):
            self.sock = socket.socket()
            self.sock.bind(("127.0.0.1", 0))
            self.sock.listen(8)
            self.puerto = self.sock.getsockname()[1]
            self.ofrecidos = []
            self._arrancar()

        def _atiende(self, c):
            try:
                c.settimeout(3)
                reg = c.recv(16384)
                e = extensiones_client_hello(reg)
                n = struct.unpack(">H", e[10][:2])[0]
                ofr = [struct.unpack(">H", e[10][2 + i:4 + i])[0] for i in range(0, n, 2)]
                self.ofrecidos.append(ofr)
                prim = struct.unpack(">H", e[51][2:4])[0]
                elegido = next((g for g in ofr if g in acepta), None)
                if elegido is None:
                    c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                elif elegido in basura_para:
                    c.sendall(b"\xde\xad\xbe\xef" * 4)
                else:
                    c.sendall(server_hello(elegido, hrr=(elegido != prim) or elegido in hrr_para))
            except OSError:
                pass
            finally:
                c.close()

        def cerrar(self):
            self.vivo = False
            self.sock.close()
    return S()


def test_sondear_grupos_acepta_rechaza_y_distingue_hrr():
    s = servidor_por_grupo({0x11EC, 0x0201}, hrr_para={0x0201})
    try:
        d = tls.sondear_grupos("127.0.0.1", s.puerto, 3)
    finally:
        s.cerrar()
    assert d["aceptados"] == ["X25519MLKEM768", "MLKEM768"]
    assert d["rechazados"] == ["SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM1024"]
    assert d["detalle"]["MLKEM768"]["hrr"] is True and d["detalle"]["X25519MLKEM768"]["hrr"] is False
    assert all(len(o) == 1 for o in s.ofrecidos)          # una sonda por grupo, ofreciendo solo ese


def test_sondear_grupos_basura_es_incierto_y_no_rechazo():
    s = servidor_por_grupo({0x11EC}, basura_para={0x11EC})
    try:
        d = tls.sondear_grupos("127.0.0.1", s.puerto, 3, grupos=(0x11EC,))
    finally:
        s.cerrar()
    assert d["inciertos"] == ["X25519MLKEM768"] and not d["aceptados"] and not d["rechazados"]


def test_hrr_se_distingue_de_un_rechazo():
    s1, _ = servidor_falso(server_hello(0x11EB, hrr=True))        # HRR a un grupo PQ ofrecido: acepta, con reintento
    s2, _ = servidor_falso(server_hello(0x001D, hrr=True))        # HRR a un grupo clásico: no
    s3, _ = servidor_falso(b"\x15\x03\x03\x00\x02\x02\x28")       # alerta: no, sin HRR
    try:
        r1, r2, r3 = (tls.sonda_hibrido("127.0.0.1", x.getsockname()[1], 3) for x in (s1, s2, s3))
    finally:
        for x in (s1, s2, s3):
            x.close()
    assert (r1["resultado"], r1["hrr"]) == ("si", True)
    assert (r2["resultado"], r2["hrr"]) == ("no", True) and "HelloRetryRequest" in r2["motivo"]
    assert (r3["resultado"], r3["hrr"]) == ("no", False) and r3["alerta"] == 40


def test_escanear_trae_evidencia_por_servidor(monkeypatch):
    monkeypatch.setattr(tls, "conectar", lambda *a, **k: {"version": "TLSv1.3", "cifrado": "x", "bits_cifrado": 256, "cadena": []})
    s = servidor_por_grupo({0x11EB, 0x0201})            # prefiere SecP256r1MLKEM768 (no es el del key_share): HRR
    try:
        h = tls.escanear("127.0.0.1", s.puerto, 3, por_grupo=True)[0]
    finally:
        s.cerrar()
    ev = h.evidencia
    assert h.regla == "PQC-TLS-KEX-001" and ev["grupo_preferido"] == "SecP256r1MLKEM768" and ev["hrr"] is True
    assert ev["grupos_aceptados"] == ["SecP256r1MLKEM768", "MLKEM768"] and "X25519MLKEM768" in ev["grupos_rechazados"]


def test_sin_por_grupo_no_hay_conexiones_extra(monkeypatch):
    monkeypatch.setattr(tls, "conectar", lambda *a, **k: {"version": "TLSv1.3", "cifrado": "x", "bits_cifrado": 256, "cadena": []})
    s = servidor_por_grupo({0x11EC})
    try:
        h = tls.escanear("127.0.0.1", s.puerto, 3)[0]
    finally:
        s.cerrar()
    assert len(s.ofrecidos) == 1 and "grupos_aceptados" not in h.evidencia


def test_ml_kem_puro_se_marca_como_borrador():
    s, _ = servidor_falso(server_hello(0x0201))
    try:
        r = tls.sonda_hibrido("127.0.0.1", s.getsockname()[1], 3)
    finally:
        s.close()
    h = tls.analizar_tls("x:1", {"version": "TLSv1.3", "cifrado": "x", "bits_cifrado": 256}, r)[0]
    assert h.evidencia["grupo_en_borrador"] is True and "draft-ietf-tls-mlkem" in h.explicacion_es


def test_el_sondeo_por_grupo_respeta_la_pausa_y_el_aviso_dice_cuantas_conexiones(monkeypatch):
    from tepantli.red import tls as T
    dormidas = []
    monkeypatch.setattr(T.time, "sleep", lambda s: dormidas.append(s))
    monkeypatch.setattr(T, "sonda_hibrido", lambda *a, **k: {"resultado": "no", "motivo": "x", "hrr": False})
    d = T.sondear_grupos("h", 443, 1.0, pausa=0.5)
    assert len(dormidas) == len(T.GRUPOS_SONDEO) - 1 and set(dormidas) == {0.5}
    assert len(d["rechazados"]) == len(T.GRUPOS_SONDEO)
