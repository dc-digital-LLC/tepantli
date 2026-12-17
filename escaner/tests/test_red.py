"""Pruebas del escáner de red con servidores locales (sin internet)."""
import datetime as dt
import json
import os
import socket
import ssl
import struct
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from tepantli.cli import main
from tepantli.red import alertas, certificados, ssh, tls


def hacer_cert(llave, dias=365, hash_=hashes.SHA256(), cn="localhost"):
    nombre = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    ahora = dt.datetime.now(dt.timezone.utc)
    return (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre)
            .public_key(llave.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(ahora - dt.timedelta(days=max(1, -dias + 10)))
            .not_valid_after(ahora + dt.timedelta(days=dias))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(llave, hash_))


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def pem_llave(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())


# Espera del lado servidor de las pruebas (no toca los tiempos de producción). Con carga en la máquina
# 3 s se quedaba corto; se puede subir con PQC_PRUEBA_TIMEOUT.
TIMEOUT_SERVIDOR = float(os.environ.get("PQC_PRUEBA_TIMEOUT", "15"))


class HilosServidor:
    """Base de los servidores falsos: hilo de aceptación con evento `listo`, cuenta de conexiones ya
    atendidas (`esperar`) y cierre limpio (`cerrar` espera a los hilos)."""

    def _arrancar(self):
        self.vivo = True
        self.listo = threading.Event()
        self.hilos = []
        self.atendidas = 0
        self._cerrojo = threading.Lock()
        self._hilo = threading.Thread(target=self._loop, daemon=True)
        self._hilo.start()
        assert self.listo.wait(TIMEOUT_SERVIDOR), "el servidor de prueba no arrancó"

    def _loop(self):
        self.listo.set()
        while self.vivo:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            h = threading.Thread(target=self._envuelve, args=(c,), daemon=True)
            with self._cerrojo:
                self.hilos.append(h)
            h.start()

    def _envuelve(self, c):
        try:
            self._atiende(c)
        finally:
            with self._cerrojo:
                self.atendidas += 1

    def esperar(self, minimo=1, t=None):
        """Espera a que el servidor termine de atender al menos `minimo` conexiones (y a las que sigan en curso)."""
        limite = time.monotonic() + (t or TIMEOUT_SERVIDOR)
        while time.monotonic() < limite:
            with self._cerrojo:
                en_curso = [h for h in self.hilos if h.is_alive()]
                if self.atendidas >= minimo and not en_curso:
                    return
            time.sleep(0.01)
        raise AssertionError(f"el servidor de prueba solo atendió {self.atendidas} de {minimo} conexiones")

    def cerrar(self):
        self.vivo = False
        try:
            self.sock.close()
        except OSError:
            pass
        self._hilo.join(1)
        for h in list(self.hilos):
            h.join(2)


class ServidorTLS(HilosServidor):
    def __init__(self, tmp_path, llave=None, dias=365, max_version=None, grupos=None):
        llave = llave or rsa.generate_private_key(65537, 2048)
        self.cert = hacer_cert(llave, dias)
        n = len(list(tmp_path.glob("c*.pem")))
        c, k = tmp_path / f"c{n}.pem", tmp_path / f"k{n}.pem"
        c.write_bytes(pem(self.cert))
        k.write_bytes(pem_llave(llave))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(c, k)
        if max_version:
            ctx.maximum_version = max_version
        if grupos:
            ctx.set_ecdh_curve(grupos)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.puerto = self.sock.getsockname()[1]
        self.ctx = ctx
        self._arrancar()

    def _atiende(self, c):
        try:
            c.settimeout(TIMEOUT_SERVIDOR)
            with self.ctx.wrap_socket(c, server_side=True) as s:
                s.recv(1)
        except Exception:
            pass
        finally:
            c.close()


@pytest.fixture
def srv(tmp_path):
    creados = []

    def crear(**kw):
        s = ServidorTLS(tmp_path, **kw)
        creados.append(s)
        return s
    yield crear
    for s in creados:
        s.cerrar()


def por(h, **kw):
    return [x for x in h if all(getattr(x, k) == v for k, v in kw.items())]


def test_rsa2048_es_amarillo(srv):
    # O-074: la llave de un certificado firma -> amarillo (rojo solo si ya es débil hoy)
    s = srv()
    h = tls.escanear("127.0.0.1", s.puerto, 5)
    cert = por(h, categoria="certificado")
    assert cert and cert[0].nivel == "amarillo" and cert[0].algoritmo == "RSA-2048"


def test_tls13_hibrido_detectado_o_no(srv):
    """Servidor OpenSSL 3.5 de serie ofrece X25519MLKEM768; uno limitado a P-256 no."""
    sin = srv(grupos="prime256v1")
    r = tls.sonda_hibrido("127.0.0.1", sin.puerto, 5)
    assert r["resultado"] == "no", r
    h = tls.escanear("127.0.0.1", sin.puerto, 5)
    assert por(h, regla="PQC-TLS-KEX-002")[0].nivel == "rojo"  # O-074: intercambio clásico protege secretos
    if any(v in ssl.OPENSSL_VERSION for v in ("OpenSSL 3.5", "OpenSSL 3.6", "OpenSSL 4")):
        con = srv()
        assert tls.sonda_hibrido("127.0.0.1", con.puerto, 5)["resultado"] == "si"
        assert por(tls.escanear("127.0.0.1", con.puerto, 5), regla="PQC-TLS-KEX-001")[0].nivel == "verde"


def test_tls12_forzado_rojo(srv):
    # O-074: TLS 1.2 solo intercambia llaves clásicas -> rojo
    s = srv(max_version=ssl.TLSVersion.TLSv1_2)
    h = tls.escanear("127.0.0.1", s.puerto, 5)
    v = por(h, regla="PQC-TLS-VER-002")
    assert v and v[0].nivel == "rojo" and "TLS 1.2" in v[0].algoritmo


def test_no_conecta_es_amarillo():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    puerto = s.getsockname()[1]
    s.close()
    h = tls.escanear("127.0.0.1", puerto, 1)
    assert len(h) == 1 and h[0].nivel == "amarillo" and "No se pudo conectar" in h[0].explicacion_es


def test_cert_por_vencer_alerta_roja(srv):
    s = srv(dias=10)
    h = tls.escanear("127.0.0.1", s.puerto, 5)
    a = alertas.alertas_vencimiento(h)
    assert a and a[0].categoria == "alerta" and a[0].nivel == "rojo"
    s2 = srv(dias=45)
    a2 = alertas.alertas_vencimiento(tls.escanear("127.0.0.1", s2.puerto, 5))
    assert a2[0].nivel == "amarillo"


def test_cert_vencido():
    k = ec.generate_private_key(ec.SECP256R1())
    c = hacer_cert(k, dias=-5)
    h = certificados.analizar_certificado(c, "x")
    a = alertas.alertas_vencimiento(h)
    assert a[0].regla == "PQC-ALERTA-VENCIDO" and a[0].nivel == "rojo"


def test_archivo_pem_ec_p256(tmp_path):
    k = ec.generate_private_key(ec.SECP256R1())
    f = tmp_path / "ec.pem"
    f.write_bytes(pem(hacer_cert(k)))
    h = certificados.analizar_archivo(str(f))
    assert h[0].nivel == "amarillo" and h[0].algoritmo == "ECDSA P-256"  # O-074: firma


def test_firma_sha1_y_rsa_corta(tmp_path, monkeypatch):
    # cryptography ya no permite FIRMAR con SHA-1, así que simulamos que el
    # certificado leído trae esa firma (la lectura real sí soporta SHA-1).
    monkeypatch.setattr(certificados, "_hash_firma", lambda c: "SHA-1")
    k = rsa.generate_private_key(65537, 1024)
    f = tmp_path / "v.pem"
    f.write_bytes(pem(hacer_cert(k)))
    h = certificados.analizar_archivo(str(f))
    assert any(x.regla == "PQC-CERT-HASH-001" and x.nivel == "rojo" for x in h)
    assert "débil hoy" in h[0].explicacion_es


# ---------- SSH falso ----------
def paquete_kexinit(kex, hostkeys):
    def nl(l):
        b = ",".join(l).encode()
        return struct.pack(">I", len(b)) + b
    payload = (b"\x14" + b"\x00" * 16 + nl(kex) + nl(hostkeys) + nl(["aes256-ctr"]) * 2
               + nl(["hmac-sha2-256"]) * 2 + nl(["none"]) * 2 + nl([]) * 2 + b"\x00" + b"\x00" * 4)
    relleno = 8 - ((len(payload) + 5) % 8)
    relleno = relleno + 8 if relleno < 4 else relleno
    cuerpo = bytes([relleno]) + payload + b"\x00" * relleno
    return struct.pack(">I", len(cuerpo)) + cuerpo


@pytest.fixture
def ssh_falso():
    socks = []

    def crear(kex, hostkeys):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(4)
        socks.append(s)

        def loop():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                try:
                    c.sendall(b"SSH-2.0-OpenSSH_9.9 Falso\r\n")
                    c.sendall(paquete_kexinit(kex, hostkeys))
                    c.settimeout(TIMEOUT_SERVIDOR)
                    c.recv(100)
                except Exception:
                    pass
                finally:
                    c.close()
        threading.Thread(target=loop, daemon=True).start()
        return s.getsockname()[1]
    yield crear
    for s in socks:
        s.close()


def test_ssh_solo_clasico_rojo(ssh_falso):
    p = ssh_falso(["curve25519-sha256", "ecdh-sha2-nistp256"], ["ssh-ed25519", "rsa-sha2-512"])
    h = ssh.escanear("127.0.0.1", p, 5)
    assert por(h, regla="PQC-SSH-KEX-002")[0].nivel == "rojo"
    assert por(h, regla="PQC-SSH-HOSTKEY-001")[0].nivel == "amarillo"  # O-074: la llave de host firma
    assert h[0].evidencia["banner"].startswith("SSH-2.0-OpenSSH_9.9")


def test_ssh_mlkem_verde(ssh_falso):
    p = ssh_falso(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"])
    h = ssh.escanear("127.0.0.1", p, 5)
    assert por(h, categoria="ssh", regla="PQC-SSH-KEX-001")[0].nivel == "verde"
    assert not por(h, regla="PQC-SSH-KEX-002")


# ---------- comparación con el anterior ----------
def test_algoritmo_nuevo_vs_anterior(tmp_path):
    ant = tmp_path / "ant.json"
    f = tmp_path / "a.pem"
    f.write_bytes(pem(hacer_cert(ec.generate_private_key(ec.SECP256R1()))))
    assert main(["red", "--archivo-cert", str(f), "--json", str(ant)]) == 0  # O-074: credencial EC firma -> amarillo
    # Hoy el mismo archivo trae RSA-1024 (algoritmo nuevo y rojo: ya es débil hoy; RSA-2048 sería amarillo, O-074)
    f.write_bytes(pem(hacer_cert(rsa.generate_private_key(65537, 1024))))
    sal = tmp_path / "hoy.json"
    main(["red", "--archivo-cert", str(f), "--anterior", str(ant), "--json", str(sal)])
    nuevos = [h for h in json.loads(sal.read_text())["hallazgos"] if h["regla"] == "PQC-ALERTA-NUEVO"]
    assert nuevos and nuevos[0]["algoritmo"] == "RSA-1024"
    # Sin cambios: no hay alerta nueva
    sal2 = tmp_path / "hoy2.json"
    main(["red", "--archivo-cert", str(f), "--anterior", str(sal), "--json", str(sal2)])
    assert not [h for h in json.loads(sal2.read_text())["hallazgos"] if h["regla"] == "PQC-ALERTA-NUEVO"]


def test_cli_red_tls_json(srv, tmp_path):
    s = srv()
    sal = tmp_path / "o.json"
    rc = main(["red", f"127.0.0.1:{s.puerto}", "--json", str(sal)])
    datos = json.loads(sal.read_text())
    assert datos["tipo"] == "red"
    # O-074: el certificado RSA-2048 es amarillo; rojo solo si este OpenSSL no ofrece ML-KEM (intercambio clásico)
    assert rc == (1 if any(h["nivel"] == "rojo" for h in datos["hallazgos"]) else 0)


# ---------- STARTTLS (SMTP / IMAP / POP3) con servidores falsos locales ----------

class ServidorCorreoFalso:
    """Habla un poco de SMTP/IMAP/POP3 en claro y pasa a TLS tras STARTTLS.
    Guarda los comandos recibidos para comprobar que no hay nada más."""

    def __init__(self, tmp_path, proto, ofrece=True, tls_srv=None):
        self.proto, self.ofrece, self.comandos = proto, ofrece, []
        self.tls = tls_srv or ServidorTLS(tmp_path)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.puerto = self.sock.getsockname()[1]
        self.vivo = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while self.vivo:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._atiende, args=(c,), daemon=True).start()

    def _lee(self, f):
        l = f.readline().decode().strip()
        self.comandos.append(l)
        return l

    def _atiende(self, c):
        try:
            c.settimeout(TIMEOUT_SERVIDOR)
            f = c.makefile("rb")
            ok = getattr(self, "_" + self.proto)(c, f)
            if ok:
                with self.tls.ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1)
        except Exception:
            pass
        finally:
            c.close()

    def _smtp(self, c, f):
        c.sendall(b"220 falso ESMTP\r\n")
        assert self._lee(f).upper().startswith("EHLO")
        c.sendall(b"250-falso\r\n" + (b"250-STARTTLS\r\n" if self.ofrece else b"") + b"250 8BITMIME\r\n")
        if not self.ofrece:
            return False
        assert self._lee(f).upper() == "STARTTLS"
        c.sendall(b"220 listo\r\n")
        return True

    def _imap(self, c, f):
        c.sendall(b"* OK IMAP falso\r\n")
        assert self._lee(f).upper().endswith("CAPABILITY")
        c.sendall(b"* CAPABILITY IMAP4rev1 " + (b"STARTTLS " if self.ofrece else b"") + b"LOGINDISABLED\r\na1 OK listo\r\n")
        if not self.ofrece:
            return False
        assert self._lee(f).upper().endswith("STARTTLS")
        c.sendall(b"a2 OK empieza TLS\r\n")
        return True

    def _pop3(self, c, f):
        c.sendall(b"+OK POP3 falso\r\n")
        assert self._lee(f).upper() == "CAPA"
        c.sendall(b"+OK\r\nUSER\r\n" + (b"STLS\r\n" if self.ofrece else b"") + b".\r\n")
        if not self.ofrece:
            return False
        assert self._lee(f).upper() == "STLS"
        c.sendall(b"+OK adelante\r\n")
        return True

    def cerrar(self):
        self.vivo = False
        self.sock.close()
        self.tls.cerrar()


@pytest.fixture
def correo(tmp_path):
    creados = []

    def crear(proto, **kw):
        s = ServidorCorreoFalso(tmp_path, proto, **kw)
        creados.append(s)
        return s
    yield crear
    for s in creados:
        s.cerrar()


@pytest.mark.parametrize("proto", ["smtp", "imap", "pop3"])
def test_starttls_lee_certificado_y_version(correo, proto):
    s = correo(proto)
    h = tls.escanear("127.0.0.1", s.puerto, 5, starttls=proto)
    assert not por(h, regla="PQC-RED-CONN-001")
    assert por(h, categoria="certificado")  # RSA-2048 del cert de prueba
    assert por(h, categoria="tls")
    # solo comandos de descubrimiento y STARTTLS: nada de AUTH/LOGIN/MAIL/USER
    prohibidos = ("AUTH", "LOGIN", "MAIL", "USER", "PASS", "RCPT", "DATA")
    assert not any(c.upper().split(" ")[-1 if proto == "imap" else 0].startswith(prohibidos)
                   for c in s.comandos)


def test_starttls_sonda_hibrido_despues_del_starttls(correo, tmp_path):
    con = ServidorTLS(tmp_path)
    s = correo("smtp", tls_srv=con)
    r = tls.sonda_hibrido("127.0.0.1", s.puerto, 5, starttls="smtp")
    assert r["resultado"] in ("si", "no")  # llegó a hablar TLS; no es "desconocido"
    assert "STARTTLS" not in r["motivo"]
    # sin starttls, el ClientHello llegaría a un servidor en claro y no sería TLS
    r2 = tls.sonda_hibrido("127.0.0.1", s.puerto, 5)
    assert r2["resultado"] != "si"


def test_starttls_servidor_sin_starttls(correo):
    s = correo("smtp", ofrece=False)
    h = tls.escanear("127.0.0.1", s.puerto, 5, starttls="smtp")
    c = por(h, regla="PQC-RED-CONN-001")
    assert c and c[0].nivel == "amarillo" and "STARTTLS" in c[0].explicacion_es


def test_cli_starttls_smtp_e_imap(correo, tmp_path, capsys):
    a, b = correo("smtp"), correo("imap")
    salida = tmp_path / "r.json"
    main(["red", "--starttls", "smtp", f"127.0.0.1:{a.puerto}",
          "--starttls", "imap", f"127.0.0.1:{b.puerto}", "--json", str(salida)])
    d = json.loads(salida.read_text())
    assert f"smtp+starttls://127.0.0.1:{a.puerto}" in d["objetivo"]
    assert f"imap+starttls://127.0.0.1:{b.puerto}" in d["objetivo"]


def test_cli_starttls_protocolo_invalido(capsys):
    assert main(["red", "--starttls", "telnet", "127.0.0.1:1"]) == 2
    assert "no soportado" in capsys.readouterr().err


# ---------- límite de objetivos y texto de --help ----------

def test_limite_objetivos_pide_confirmacion(capsys):
    hosts = [f"127.0.0.1:{p}" for p in range(2, 23)]  # 21 > 20
    assert main(["red", *hosts]) == 2
    err = capsys.readouterr().err
    assert "--confirmar-objetivos" in err and "21" in err


def test_confirmar_permite_mas_de_20(capsys, tmp_path):
    hosts = [f"127.0.0.1:{p}" for p in range(2, 23)]
    assert main(["red", *hosts, "--confirmar-objetivos", "--timeout", "0.2"]) == 3  # R35 #9: todo sin conexión = no se pudo confirmar (gris)


def test_tope_por_defecto_50_y_max_objetivos(capsys):
    hosts = [f"127.0.0.1:{p}" for p in range(2, 54)]  # 52 > 50
    assert main(["red", *hosts, "--confirmar-objetivos"]) == 2
    assert "--max-objetivos" in capsys.readouterr().err
    assert main(["red", *hosts, "--confirmar-objetivos", "--max-objetivos", "60", "--timeout", "0.2"]) == 3  # R35 #9: todo sin conexión = no se pudo confirmar (gris)


def test_limite_cuenta_ssh_y_starttls(capsys):
    args = ["red"] + sum([["--ssh", f"127.0.0.1:{p}"] for p in range(2, 12)], []) \
        + sum([["--starttls", "smtp", f"127.0.0.1:{p}"] for p in range(12, 23)], [])
    assert main(args) == 2  # 21 objetivos


def test_help_dice_que_solo_se_conecta_a_lo_escrito(capsys):
    with pytest.raises(SystemExit):
        main(["red", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    for frase in ("SOLO se conecta a los servidores que tú escribes", "sin terceros", "sin estadísticas de uso",
                  "--starttls", "--max-objetivos", "--confirmar-objetivos"):
        assert frase in out


def test_leeme_dice_lo_mismo():
    import pathlib
    txt = " ".join((pathlib.Path(tls.__file__).parent / "LEEME.md").read_text(encoding="utf-8").split())
    assert "Solo se conecta a los servidores que tú escribes" in txt
    assert "--confirmar-objetivos" in txt and "--max-objetivos" in txt


# ---------- R3.2: versiones TLS, cadenas de varios certificados, OID ML-DSA ----------

class ServidorVersion(ServidorTLS):
    """Servidor local que acepta solo un rango de versiones TLS (y opcionalmente una cadena PEM)."""

    def __init__(self, tmp_path, minimo, maximo, cadena_pem=None, llave=None):
        super().__init__(tmp_path, llave=llave)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = minimo
        ctx.maximum_version = maximo
        if cadena_pem:
            ctx.load_cert_chain(cadena_pem[0], cadena_pem[1])
        else:
            n = len(list(tmp_path.glob("c*.pem"))) - 1
            ctx.load_cert_chain(tmp_path / f"c{n}.pem", tmp_path / f"k{n}.pem")
        self.ctx = ctx


def _local_puede(v):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        c.minimum_version = c.maximum_version = v
        c.set_ciphers("ALL:@SECLEVEL=0")
        return True
    except (ssl.SSLError, ValueError):
        return False


def test_versiones_solo_12_y_13_no_es_rojo(tmp_path):
    s = ServidorVersion(tmp_path, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    try:
        h = tls.escanear("127.0.0.1", s.puerto, versiones=True)
    finally:
        s.cerrar()
    assert not por(h, regla="PQC-TLS-VER-003")
    ev = por(h, regla="PQC-TLS-VER-005") or por(h, regla="PQC-TLS-VER-004")
    assert ev  # verde si pudo comprobar 1.0/1.1, o amarillo "no comprobado"; nunca silencio
    for x in por(h, regla="PQC-TLS-VER-005"):
        assert x.evidencia["versiones"]["1.2"] == "si" and x.evidencia["versiones"]["1.3"] == "si"


# Python 3.14 marca ssl.TLSVersion.TLSv1 como obsoleto; aquí se usa a propósito para probar un servidor TLS 1.0.
@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1 is deprecated:DeprecationWarning")
def test_versiones_acepta_tls10_rojo_aunque_cliente_negocie_13(tmp_path):
    if not _local_puede(ssl.TLSVersion.TLSv1):
        pytest.skip("el OpenSSL local no puede ofrecer TLS 1.0")
    try:
        s = ServidorVersion(tmp_path, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_3)
    except (ssl.SSLError, ValueError):
        pytest.skip("el OpenSSL local no puede servir TLS 1.0")
    try:
        normal = tls.conectar("127.0.0.1", s.puerto)
        h = tls.escanear("127.0.0.1", s.puerto, versiones=True)
    finally:
        s.cerrar()
    if normal["version"] != "TLSv1.3":
        pytest.skip("el cliente local no negoció 1.3")
    rojo = por(h, regla="PQC-TLS-VER-003", nivel="rojo")
    if not rojo:
        pytest.skip("el servidor local no sirvió TLS 1.0 en este OpenSSL")
    assert rojo[0].evidencia["versiones"]["1.0"] == "si"
    assert rojo[0].evidencia["versiones"]["1.3"] == "si"


def test_versiones_no_se_inventa_si_el_openssl_local_no_puede(tmp_path, monkeypatch):
    s = ServidorVersion(tmp_path, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    orig = ssl.SSLContext.set_ciphers

    def falla(self, *a, **k):
        raise ssl.SSLError("simulado: sin soporte local")
    monkeypatch.setattr(ssl.SSLContext, "set_ciphers", falla)
    try:
        r = tls_versiones().enumerar("127.0.0.1", s.puerto)
    finally:
        monkeypatch.setattr(ssl.SSLContext, "set_ciphers", orig)
        s.cerrar()
    assert all(x["estado"] == "no_comprobado" for x in r.values())
    h = tls_versiones().hallazgos("127.0.0.1", s.puerto)
    assert not por(h, regla="PQC-TLS-VER-003") and not por(h, regla="PQC-TLS-VER-005")


def tls_versiones():
    from tepantli.red import versiones
    return versiones


def test_versiones_servidor_cerrado_no_comprobado():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    r = tls_versiones().enumerar("127.0.0.1", p, timeout=1)
    assert all(x["estado"] == "no_comprobado" for x in r.values())


def test_cli_versiones_y_help(srv, tmp_path, capsys):
    s = srv(max_version=ssl.TLSVersion.TLSv1_2)
    salida = tmp_path / "o.json"
    main(["red", f"127.0.0.1:{s.puerto}", "--versiones", "--json", str(salida)])
    datos = json.loads(salida.read_text())
    assert any(h["regla"] in ("PQC-TLS-VER-005", "PQC-TLS-VER-004", "PQC-TLS-VER-003")
               for h in datos["hallazgos"])
    with pytest.raises(SystemExit):
        main(["red", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "--versiones" in out and "no se pudo comprobar" in out
    leeme = " ".join((__import__("pathlib").Path(tls.__file__).parent / "LEEME.md").read_text(
        encoding="utf-8").split())
    assert "--versiones" in leeme and "no se pudo comprobar" in leeme


def test_versiones_respeta_limite_de_objetivos(capsys):
    assert main(["red", "--versiones", "--max-objetivos", "1", "127.0.0.1:2", "127.0.0.1:3"]) == 2


# --- cadenas con varios certificados ---

def _cadena_mixta():
    """Hoja RSA-2048 + intermedio EC P-256 + raíz EC P-384 (el intermedio firma la hoja)."""
    ahora = dt.datetime.now(dt.timezone.utc)

    def nom(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def emitir(sujeto, llave_pub, emisor, llave_emisor, ca):
        return (x509.CertificateBuilder().subject_name(nom(sujeto)).issuer_name(nom(emisor))
                .public_key(llave_pub).serial_number(x509.random_serial_number())
                .not_valid_before(ahora - dt.timedelta(days=1)).not_valid_after(ahora + dt.timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
                .sign(llave_emisor, hashes.SHA256()))
    k_raiz = ec.generate_private_key(ec.SECP384R1())
    k_int = ec.generate_private_key(ec.SECP256R1())
    k_hoja = rsa.generate_private_key(65537, 2048)
    raiz = emitir("Raiz EC", k_raiz.public_key(), "Raiz EC", k_raiz, True)
    inter = emitir("Intermedio EC", k_int.public_key(), "Raiz EC", k_raiz, True)
    hoja = emitir("localhost", k_hoja.public_key(), "Intermedio EC", k_int, False)
    return k_hoja, hoja, inter, raiz


def test_cadena_varios_certificados_desde_archivo(tmp_path):
    _, hoja, inter, raiz = _cadena_mixta()
    f = tmp_path / "cadena.pem"
    f.write_bytes(pem(hoja) + pem(inter) + pem(raiz))
    h = certificados.analizar_archivo(str(f))
    assert len(por(h, regla="PQC-CERT-RSA-001")) == 1
    assert len(por(h, regla="PQC-CERT-EC-001")) == 2
    algos = sorted(x.algoritmo for x in h)
    assert algos == ["ECDSA P-256", "ECDSA P-384", "RSA-2048"]
    assert all(x.nivel == "amarillo" for x in h)  # O-074: credenciales que firman
    pos = [x.evidencia["posicion"] for x in h]
    assert pos == ["archivo", "cadena[1]", "cadena[2]"]


def test_cadena_varios_certificados_desde_servidor_local(tmp_path):
    k_hoja, hoja, inter, raiz = _cadena_mixta()
    c, k = tmp_path / "c0.pem", tmp_path / "k0.pem"
    c.write_bytes(pem(hoja) + pem(inter) + pem(raiz))
    k.write_bytes(pem_llave(k_hoja))
    s = ServidorVersion(tmp_path, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3, cadena_pem=(c, k))
    try:
        h = tls.escanear("127.0.0.1", s.puerto)
    finally:
        s.cerrar()
    certs = por(h, categoria="certificado")
    posiciones = {x.evidencia["posicion"]: x.algoritmo for x in certs if x.regla.startswith("PQC-CERT-") and
                  x.regla != "PQC-CERT-HASH-001"}
    assert posiciones.get("hoja") == "RSA-2048"
    assert posiciones.get("intermedio") == "ECDSA P-256"
    assert posiciones.get("raiz") == "ECDSA P-384"


# --- OID ML-DSA / SLH-DSA ---

def _tlv(tag, cuerpo):
    n = len(cuerpo)
    if n < 128:
        ln = bytes([n])
    elif n < 256:
        ln = b"\x81" + bytes([n])
    else:
        ln = b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + ln + cuerpo


def _oid_der(punteado):
    p = [int(x) for x in punteado.split(".")]
    cuerpo = bytes([40 * p[0] + p[1]])
    for n in p[2:]:
        trozo = [n & 0x7F]
        n >>= 7
        while n:
            trozo.append(0x80 | (n & 0x7F))
            n >>= 7
        cuerpo += bytes(reversed(trozo))
    return _tlv(0x06, cuerpo)


def cert_der_pq(oid="2.16.840.1.101.3.4.3.18", largo_llave=1952):
    """Certificado DER mínimo con el OID PQ en la llave pública y en la firma.
    No es válido criptográficamente (llave y firma son bytes de relleno)."""
    alg = _tlv(0x30, _oid_der(oid))
    nombre = _tlv(0x30, _tlv(0x31, _tlv(0x30, _oid_der("2.5.4.3") + _tlv(0x0C, b"prueba-pq"))))
    validez = _tlv(0x30, _tlv(0x17, b"260101000000Z") + _tlv(0x17, b"360101000000Z"))
    spki = _tlv(0x30, alg + _tlv(0x03, b"\x00" + b"\x42" * largo_llave))
    tbs = _tlv(0x30, _tlv(0xA0, _tlv(0x02, b"\x02")) + _tlv(0x02, b"\x01") + alg + nombre + validez + nombre + spki)
    return _tlv(0x30, tbs + alg + _tlv(0x03, b"\x00" + b"\x24" * 64))


def test_oid_mldsa65_en_certificado_der_sale_verde(tmp_path):
    der = cert_der_pq()
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        cert = None
    if cert is None:  # la librería no lo carga: se prueba la clasificación por OID directamente
        assert certificados.OID_PQ["2.16.840.1.101.3.4.3.18"] == "ML-DSA-65"
        pytest.skip("cryptography no carga este DER de prueba")
    h = certificados.analizar_certificado(cert, objetivo="prueba")
    assert [x.nivel for x in h] == ["verde"]
    assert h[0].regla == "PQC-CERT-PQ-001" and h[0].algoritmo == "ML-DSA-65"
    f = tmp_path / "pq.der"
    f.write_bytes(der)
    h2 = certificados.analizar_archivo(str(f))
    assert [x.nivel for x in h2] == ["verde"]


@pytest.mark.parametrize("oid,nombre", [("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
                                        ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
                                        ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
                                        ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f")])
def test_oid_pq_clasifica_por_oid_directo(oid, nombre):
    assert certificados.OID_PQ[oid] == nombre
    try:
        cert = x509.load_der_x509_certificate(cert_der_pq(oid))
    except Exception:
        pytest.skip("cryptography no carga este DER de prueba")
    assert certificados._algoritmo_llave(cert)[:2] == ("pq", nombre)
