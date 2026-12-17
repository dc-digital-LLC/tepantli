"""Pruebas de `pqc-scan dominio` con servidores locales 127.0.0.1."""
import json
import socket
import ssl

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tepantli.cli import main
from test_red import ServidorTLS, srv  # noqa: F401


def correr(capsys, *args):
    rc = main(["dominio", *args])
    o = capsys.readouterr()
    return rc, o.out, o.err


_CON_MLKEM = any(v in ssl.OPENSSL_VERSION for v in ("OpenSSL 3.5", "OpenSSL 3.6", "OpenSSL 4"))


def test_rsa2048_con_resumen(srv, capsys):
    # O-074: el certificado RSA-2048 firma (amarillo); el intercambio sin ML-KEM protege secretos (rojo).
    s = srv()
    rc, out, err = correr(capsys, "127.0.0.1", "--puerto", str(s.puerto))
    assert rc == (0 if _CON_MLKEM else 1)
    assert ("AMARILLO" if _CON_MLKEM else "ROJO") in out and "RSA-2048" in out
    assert "Versión de TLS" in out and "Días para que venza" in out and "Qué hacer" in out
    if any(v in ssl.OPENSSL_VERSION for v in ("OpenSSL 3.5", "OpenSSL 3.6", "OpenSSL 4")):
        assert "ML-KEM postcuántico (" in out          # el servidor de prueba (OpenSSL de Python) ofrece ML-KEM híbrido
    else:                                              # p. ej. Python 3.10 de Windows, con OpenSSL anterior a 3.5: no hay grupo híbrido
        assert "ML-KEM híbrido (X25519MLKEM768): NO." in out
    assert "tuyos o con permiso" in err


def test_ec_no_es_verde(srv, capsys):
    s = srv(llave=ec.generate_private_key(ec.SECP256R1()))
    rc, out, _ = correr(capsys, f"127.0.0.1:{s.puerto}")
    assert rc in (0, 1)
    assert "VERDE" not in out and "P-256" in out


def test_tls12_en_ingles(srv, capsys):
    s = srv(llave=ec.generate_private_key(ec.SECP256R1()), max_version=ssl.TLSVersion.TLSv1_2)
    _, out, err = correr(capsys, "127.0.0.1", "--puerto", str(s.puerto), "--idioma", "en")
    assert "TLS version: TLSv1.2" in out and "What to do" in out
    assert "only check domains" in err


def test_json_usa_modelo(srv, capsys):
    s = srv()
    rc, out, _ = correr(capsys, "127.0.0.1", "--puerto", str(s.puerto), "--json")
    d = json.loads(out)
    assert d["herramienta"] == "pqc-scan" and d["resumen"]["semaforo"] == ("amarillo" if _CON_MLKEM else "rojo")  # O-074
    assert any(h["categoria"] == "certificado" for h in d["hallazgos"])


def test_puerto_cerrado_mensaje_claro(capsys):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    puerto = s.getsockname()[1]
    s.close()
    rc, out, err = correr(capsys, "127.0.0.1", "--puerto", str(puerto), "--timeout", "1")
    assert rc == 2
    assert "No se pudo conectar" in err and "ROJO" not in out


def test_varios_sin_confirmar_es_error(srv, capsys):
    s = srv()
    rc = main(["dominio", f"127.0.0.1:{s.puerto}", f"localhost:{s.puerto}"])
    assert rc == 2
    assert "--confirmar-objetivos" in capsys.readouterr().err


def test_varios_confirmados(srv, capsys):
    s = srv()
    rc, out, _ = correr(capsys, f"127.0.0.1:{s.puerto}", f"localhost:{s.puerto}", "--confirmar-objetivos")
    assert rc in ((0, 2) if _CON_MLKEM else (1, 2)) and out.count("===") >= 2  # O-074: RSA-2048 amarillo


def test_maximo_dos_o_tres_conexiones(srv, monkeypatch):
    s = srv()
    n = []
    orig = socket.create_connection
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (n.append(1), orig(*a, **k))[1])
    main(["dominio", "127.0.0.1", "--puerto", str(s.puerto)])
    assert 1 <= len(n) <= 3
