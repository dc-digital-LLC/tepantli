"""OpenPGP en el repositorio (R19.44): llaves armadas en la prueba, basura, longitudes falsas y S/MIME. Sin red."""
import base64
import os
import random
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from tepantli.codigo import almacenes, escaner, openpgp
from test_red import hacer_cert


# ------------------------------------------------------------------ armado de paquetes (formato RFC 9580)
def nuevo(tag, cuerpo):
    n = len(cuerpo)
    ln = bytes([n]) if n < 192 else (bytes([((n - 192) >> 8) + 192, (n - 192) & 255]) if n < 8384 else b"\xff" + n.to_bytes(4, "big"))
    return bytes([0xC0 | tag]) + ln + cuerpo


def viejo(tag, cuerpo):
    n = len(cuerpo)
    if n < 256:
        return bytes([0x80 | (tag << 2)]) + bytes([n]) + cuerpo
    return bytes([0x80 | (tag << 2) | 1]) + n.to_bytes(2, "big") + cuerpo


def mpi(bits):
    largo = (bits + 7) // 8
    return bits.to_bytes(2, "big") + (b"\x80" + b"\x01" * (largo - 1))[:largo]


def v4(algo, material):
    return b"\x04" + b"\x5f\x00\x00\x00" + bytes([algo]) + material


def v6(algo, material):
    return b"\x06" + b"\x5f\x00\x00\x00" + bytes([algo]) + len(material).to_bytes(4, "big") + material


OID_P256, OID_ED25519 = bytes.fromhex("2A8648CE3D030107"), bytes.fromhex("2B06010401DA470F01")


def rsa_pk(bits):
    return v4(1, mpi(bits) + mpi(17))


def crc24(datos):
    c = 0xB704CE
    for b in datos:
        c ^= b << 16
        for _ in range(8):
            c <<= 1
            if c & 0x1000000:
                c ^= 0x1864CFB
    return (c & 0xFFFFFF).to_bytes(3, "big")


def armar(datos, privada=False, cabeceras=True):
    tipo = "PRIVATE" if privada else "PUBLIC"
    b64 = base64.b64encode(datos).decode()
    cuerpo = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    cab = "Version: Prueba 1.0\n\n" if cabeceras else "\n"
    return (f"-----BEGIN PGP {tipo} KEY BLOCK-----\n{cab}{cuerpo}\n={base64.b64encode(crc24(datos)).decode()}\n"
            f"-----END PGP {tipo} KEY BLOCK-----\n").encode()


def rev(datos, rel="clave.asc"):
    return openpgp.escanear(datos, rel)


def un(datos):
    hs = rev(datos)
    assert len(hs) == 1, [(h.regla, h.algoritmo) for h in hs]
    return hs[0]


# ------------------------------------------------------------------ algoritmos y niveles
# O-074: el algoritmo 1 (RSA «cifrar o firmar») no dice el uso -> rojo; el 3 (solo firmar) es amarillo (abajo)
@pytest.mark.parametrize("bits,regla,nivel", [(1024, "PQC-PGP-001", "rojo"), (2047, "PQC-PGP-001", "rojo"),
                                               (2048, "PQC-PGP-003", "rojo"), (4096, "PQC-PGP-003", "rojo")])
def test_rsa_por_tamano(bits, regla, nivel):
    for datos in (armar(nuevo(6, rsa_pk(bits))), nuevo(6, rsa_pk(bits)), viejo(6, rsa_pk(bits))):
        h = un(datos)
        assert (h.regla, h.nivel, h.evidencia["tamano"]) == (regla, nivel, bits) and h.algoritmo == f"RSA-{bits}"


def test_uso_por_numero_de_algoritmo():
    # O-074: criterio único por uso. 3 = RSA solo firmar (amarillo); 2 = RSA solo cifrar y 18 = ECDH (rojo).
    assert un(nuevo(6, v4(3, mpi(3072) + mpi(17)))).nivel == "amarillo"
    assert un(nuevo(6, v4(2, mpi(3072) + mpi(17)))).nivel == "rojo"
    assert un(nuevo(6, v6(25, b"\x42" * 32))).nivel == "rojo"     # X25519: intercambio de llaves


def test_dsa_y_elgamal_son_rojos():
    dsa = v4(17, mpi(2048) + mpi(256) + mpi(2048) + mpi(2048))
    elg = v4(16, mpi(3072) + mpi(2) + mpi(3072))
    assert (un(nuevo(6, dsa)).regla, un(nuevo(6, dsa)).nivel) == ("PQC-PGP-002", "rojo")
    assert (un(nuevo(14, elg)).regla, un(nuevo(14, elg)).nivel) == ("PQC-PGP-002", "rojo")


def test_ecc_amarillo_con_curva():
    ecdsa = v4(19, bytes([len(OID_P256)]) + OID_P256 + mpi(515))
    h = un(nuevo(6, ecdsa))
    assert (h.regla, h.nivel, h.evidencia["curva"]) == ("PQC-PGP-004", "amarillo", "P-256") and "P-256" in h.algoritmo
    eddsa = v4(22, bytes([len(OID_ED25519)]) + OID_ED25519 + mpi(263))
    assert un(nuevo(6, eddsa)).evidencia["curva"] == "Ed25519"
    for algo in (27,):                       # Ed25519 firma; X25519 (25) intercambia llaves: rojo (O-074, arriba)
        h = un(nuevo(6, v6(algo, b"\x42" * 32)))
        assert (h.regla, h.nivel, h.evidencia["version"]) == ("PQC-PGP-004", "amarillo", 6)
    assert un(nuevo(6, v6(28, b"\x42" * 57))).evidencia["tamano"] == 448


@pytest.mark.parametrize("n,nombre", [(30, "ML-DSA-65+Ed25519"), (31, "ML-DSA-87+Ed448"), (32, "SLH-DSA-SHAKE-128s"),
                                      (35, "ML-KEM-768+X25519"), (36, "ML-KEM-1024+X448")])
def test_pq_no_confirmado_es_por_confirmar_nunca_verde(n, nombre, monkeypatch):
    monkeypatch.setattr(openpgp, "PQ_CONFIRMADOS", set())
    h = un(armar(nuevo(6, v6(n, b"\x42" * 100))))
    assert (h.regla, h.nivel, h.algoritmo) == ("PQC-PGP-005", "amarillo", nombre)
    assert "por confirmar" in h.explicacion_es and "RFC 9980" in h.explicacion_es


@pytest.mark.parametrize("n,nombre", [(30, "ML-DSA-65+Ed25519"), (31, "ML-DSA-87+Ed448"), (32, "SLH-DSA-SHAKE-128s"),
                                      (33, "SLH-DSA-SHAKE-128f"), (34, "SLH-DSA-SHAKE-256s"),
                                      (35, "ML-KEM-768+X25519"), (36, "ML-KEM-1024+X448")])
def test_pq_confirmado_en_rfc_9980_es_postcuantico_verde(n, nombre):
    assert openpgp.PQ_CONFIRMADOS == set(range(30, 37))
    h = un(armar(nuevo(6, v6(n, b"\x42" * 100))))
    assert (h.regla, h.nivel, h.algoritmo) == ("PQC-PGP-006", "verde", nombre)


def test_pq_no_confirmado_sigue_amarillo(monkeypatch):
    monkeypatch.setattr(openpgp, "PQ_CONFIRMADOS", {30})
    assert un(nuevo(6, v6(30, b"\x42" * 100))).nivel == "verde"
    assert un(nuevo(6, v6(31, b"\x42" * 100))).nivel == "amarillo"
    assert un(nuevo(6, v6(37, b"\x42" * 100))).regla == "PQC-PGP-007"


def test_numero_desconocido_por_confirmar():
    h = un(nuevo(6, v4(77, b"\x01" * 20)))
    assert (h.regla, h.nivel) == ("PQC-PGP-007", "amarillo") and "77" in h.explicacion_es


def test_llave_y_subllaves_varias_y_version_3():
    datos = nuevo(6, rsa_pk(2048)) + nuevo(13, b"Alicia <a@example.com>") + nuevo(14, rsa_pk(1024))
    assert [(h.regla, h.evidencia["paquete"]) for h in rev(datos)] == [("PQC-PGP-003", "llave pública"), ("PQC-PGP-001", "subllave pública")]
    v3 = b"\x03" + b"\x00" * 4 + b"\x00\x00" + b"\x01" + mpi(1024) + mpi(17)
    assert un(viejo(6, v3)).regla == "PQC-PGP-001"


def test_formato_nuevo_con_longitud_de_tres_octetos_y_de_cinco():
    grande = v4(1, mpi(4096) + mpi(17)) + b"\x00" * 300
    assert un(nuevo(6, grande)).evidencia["tamano"] == 4096
    huge = v4(1, mpi(4096) + mpi(17)) + b"\x00" * 9000
    assert un(nuevo(6, huge)).evidencia["tamano"] == 4096


def test_longitud_parcial_se_junta():
    cuerpo = rsa_pk(2048)
    # tag 6 con partial body: bloque de 16 octetos (0xE4 = 224 + 4) y el resto con longitud normal
    primer = cuerpo[:16]
    resto = cuerpo[16:]
    n = len(resto)
    datos = bytes([0xC6, 0xE4]) + primer + bytes([((n - 192) >> 8) + 192, (n - 192) & 255]) + resto
    assert un(datos).regla == "PQC-PGP-003"


# ------------------------------------------------------------------ llaves privadas
def test_llave_privada_armada_y_binaria_es_roja_sin_guardar_nada():
    secreto = rsa_pk(2048) + b"\x00" + b"SECRETO-DE-PRUEBA-" * 8
    for datos in (armar(nuevo(5, secreto), privada=True), nuevo(5, secreto), nuevo(7, secreto)):
        hs = rev(datos)
        assert [(h.regla, h.nivel) for h in hs] == [("PQC-PGP-010", "rojo")]
        texto = repr(hs[0].a_dict(incluir_fragmento=True))
        assert "SECRETO-DE-PRUEBA" not in texto and base64.b64encode(secreto[:30]).decode() not in texto
        assert hs[0].fragmento in ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "paquete de llave secreta OpenPGP")


def test_privada_en_cualquier_archivo_de_texto():
    hs, cub = openpgp.revisar_texto("# claves\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQ...\n-----END PGP PRIVATE KEY BLOCK-----\n", "notas.txt")
    assert [(h.regla, h.linea) for h in hs] == [("PQC-PGP-010", 2)] and cub == {2}
    assert openpgp.revisar_texto("-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "x.txt") == ([], set())
    hs, _ = openpgp.revisar_texto("-----BEGIN PGP PRIVATE KEY BLOCK-----  # pqc-scan: ignorar\n", "x.txt")
    assert hs == []


# ------------------------------------------------------------------ basura y longitudes falsas
@pytest.mark.parametrize("datos", [
    b"", b"\x00", b"\x99", b"\xc6", b"\xc6\xff", b"\xc6\xff\xff\xff\xff\xff", b"\x99\x7f", b"\x99\xff\xff",
    b"\xc6\x05\x04", b"\xc6\xe4" + b"\x00" * 3, b"\xc6\xe4" + b"\x00" * 16,      # partial sin fin
    nuevo(6, b"\x04"), nuevo(6, b"\x04\x00\x00\x00\x00\x01\xff\xff"),             # MPI de 65535 bits en un paquete corto
    nuevo(6, b"\x09" + b"\x00" * 10), nuevo(6, v4(19, b"\xff" + OID_P256)),       # versión rara, OID más largo que el paquete
    nuevo(6, v4(19, b"\x00")), nuevo(6, v4(19, b"")),
])
def test_basura_no_revienta(datos):
    hs = rev(datos)
    assert all(h.regla.startswith("PQC-PGP-") for h in hs)


def test_longitud_falsa_en_una_llave_valida_a_medias():
    buena = nuevo(6, rsa_pk(2048))
    mala = b"\xc6\xff\x7f\xff\xff\xff" + b"\x00" * 10
    hs = rev(buena + mala)
    assert [h.regla for h in hs] == ["PQC-PGP-003"]       # lo que sí se pudo leer se reporta


def test_armado_roto_se_avisa_ilegible():
    h = un(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n@@@@@@@@@\n-----END PGP PUBLIC KEY BLOCK-----\n")
    assert h.regla == "PQC-PGP-011" and h.nivel == "amarillo"
    h = un(armar(nuevo(6, rsa_pk(2048))[:-5]))
    assert h.regla == "PQC-PGP-011"


def test_otros_binarios_y_textos_no_se_marcan():
    assert rev(b"hola mundo\n") == [] and rev(b"-----BEGIN PGP MESSAGE-----\n\nabc\n-----END PGP MESSAGE-----\n") == []
    assert rev(nuevo(1, b"\x03" * 40) + nuevo(18, b"\x01" * 40)) == []           # mensaje cifrado: no es una llave
    assert rev(b"\x89PNG\r\n\x1a\n" + os.urandom(64)) == []


def test_fuzz_aleatorio_no_se_cuelga_ni_lanza():
    azar = random.Random(7)
    base = nuevo(6, rsa_pk(2048)) + nuevo(14, v6(30, b"\x42" * 80))
    t0 = time.monotonic()
    for _ in range(3000):
        b = bytearray(base)
        for _ in range(azar.randint(1, 6)):
            b[azar.randrange(len(b))] = azar.randrange(256)
        if azar.random() < 0.3:
            b = b[:azar.randrange(len(b) + 1)]
        rev(bytes(b))
        rev(bytes(azar.randrange(256) for _ in range(azar.randint(0, 64))))
    assert time.monotonic() - t0 < 20


def test_muchos_paquetes_tienen_tope():
    datos = nuevo(13, b"x") * (openpgp.MAX_PAQUETES + 50)
    t0 = time.monotonic()
    rev(datos)
    assert time.monotonic() - t0 < 5


# ------------------------------------------------------------------ el motor completo y S/MIME
def test_el_escaner_de_carpetas_ve_asc_gpg_pgp(tmp_path):
    (tmp_path / "pub.asc").write_bytes(armar(nuevo(6, rsa_pk(1024))))
    (tmp_path / "pub.gpg").write_bytes(nuevo(6, rsa_pk(2048)))
    (tmp_path / "priv.pgp").write_bytes(armar(nuevo(5, rsa_pk(2048) + b"\x00" * 40), privada=True))
    (tmp_path / "notas.key").write_text("-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n")
    hs = []
    for p in sorted(tmp_path.iterdir()):
        hs += escaner.escanear_archivo(p, p.name)
    por = {(h.archivo, h.regla) for h in hs if h.regla.startswith("PQC-PGP")}
    assert por == {("pub.asc", "PQC-PGP-001"), ("pub.gpg", "PQC-PGP-003"), ("priv.pgp", "PQC-PGP-010"), ("notas.key", "PQC-PGP-010")}


def test_smime_p7b_reusa_el_escaner_de_certificados(tmp_path):
    cert = hacer_cert(rsa.generate_private_key(65537, 2048))
    for ext, enc in ((".p7b", serialization.Encoding.DER), (".p7c", serialization.Encoding.PEM)):
        f = tmp_path / ("correo" + ext)
        f.write_bytes(pkcs7.serialize_certificates([cert], enc))
        hs = escaner.escanear_archivo(f, f.name)
        assert any(h.regla == "PQC-CERT-RSA-001" and h.nivel == "amarillo" for h in hs), ext  # O-074: firma
        assert all(h.archivo == f.name for h in hs)
    (tmp_path / "roto.p7s").write_bytes(b"\x30\x82\xff\xff basura")
    assert escaner.escanear_archivo(tmp_path / "roto.p7s", "roto.p7s") == []
    assert almacenes.es_almacen_binario("firma.p7s")
