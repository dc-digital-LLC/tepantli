"""Pruebas de `pqc-scan arreglar tls` (Fase 4, MIGRACIÓN)."""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest

from tepantli.cli import main
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.tls import GRUPOS

DATOS = pathlib.Path(__file__).parent / "datos"

NGINX = """\
# Sitio principal
server {
    listen 443 ssl;
    server_name ejemplo.mx;
    ssl_certificate     /etc/ssl/ejemplo.crt;
    ssl_certificate_key /etc/ssl/ejemplo.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;  # heredado
    ssl_ciphers HIGH:!aNULL;
}
"""

APACHE = """\
<VirtualHost *:443>
    ServerName ejemplo.mx
    SSLEngine on
    SSLCertificateFile /etc/ssl/ejemplo.crt
    SSLCertificateKeyFile /etc/ssl/ejemplo.key
    # Protocolos permitidos
    SSLProtocol all -SSLv3
</VirtualHost>
"""

CADDY = """\
ejemplo.mx {
\ttls {
\t\tcurves x25519 secp256r1
\t}
\treverse_proxy localhost:8080
}
"""

HAPROXY = """\
global
    log /dev/log local0
    ssl-default-bind-options ssl-min-ver TLSv1.2

frontend web
    bind :443 ssl crt /etc/ssl/ejemplo.pem curves prime256v1
    default_backend app

backend app
    server a1 127.0.0.1:8080
"""

CASOS = {
    "nginx": ("nginx.conf", NGINX),
    "apache": ("ssl.conf", APACHE),
    "caddy": ("Caddyfile", CADDY),
    "haproxy": ("haproxy.cfg", HAPROXY),
    "terraform-aws": ("alb.tf", (DATOS / "alb.tf").read_text(encoding="utf-8")),
}


@pytest.fixture
def en_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _archivo(tmp: pathlib.Path, tipo: str) -> pathlib.Path:
    nombre, texto = CASOS[tipo]
    f = tmp / nombre
    f.write_bytes(texto.encode("utf-8"))
    return f


# ---------------------------------------------------------------- un caso por tipo

def test_nginx():
    p = proponer("nginx", NGINX)
    assert "    ssl_protocols TLSv1.2 TLSv1.3;  # heredado\n" in p.nuevo
    assert f"    ssl_ecdh_curve {GRUPOS};\n" in p.nuevo
    assert "OpenSSL 3.5+" in p.nuevo
    assert "# Sitio principal" in p.nuevo and "ssl_ciphers HIGH:!aNULL;" in p.nuevo


def test_nginx_sin_ssl_protocols_agrega_junto_a_la_llave():
    texto = "server {\n  listen 443 ssl;\n  ssl_certificate_key /k.key;\n}\n"
    p = proponer("nginx", texto)
    assert "  ssl_certificate_key /k.key;\n  ssl_protocols TLSv1.2 TLSv1.3;\n" in p.nuevo
    assert f"  ssl_ecdh_curve {GRUPOS};\n}}\n" in p.nuevo


def test_nginx_reemplaza_curva_forzada():
    texto = "http {\n\tssl_protocols TLSv1.2 TLSv1.3;\n\tssl_ecdh_curve prime256v1;\n}\n"
    p = proponer("nginx", texto)
    assert f"\tssl_ecdh_curve {GRUPOS};\n" in p.nuevo
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in p.nuevo
    assert p.nuevo.count("ssl_ecdh_curve") == 1


def test_apache():
    p = proponer("apache", APACHE)
    assert "    SSLProtocol -all +TLSv1.2 +TLSv1.3\n" in p.nuevo
    assert f"    SSLOpenSSLConfCmd Groups {GRUPOS}\n" in p.nuevo
    assert "    # Protocolos permitidos\n" in p.nuevo


def test_apache_ya_moderno_no_cambia_protocolo():
    texto = "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n"
    assert not proponer("apache", texto).hay_cambios


def test_caddy_quita_curvas_forzadas():
    p = proponer("caddy", CADDY)
    assert not any(l.strip().startswith("curves") for l in p.nuevo.splitlines())
    assert "\t\t# Postcuántica: se quitó «curves x25519 secp256r1»" in p.nuevo
    assert "reverse_proxy localhost:8080" in p.nuevo


def test_caddy_sin_curvas_no_cambia():
    p = proponer("caddy", "ejemplo.mx {\n\treverse_proxy :8080\n}\n")
    assert not p.hay_cambios and any("por defecto" in a for a in p.avisos)


def test_haproxy_curvas_y_versiones_confirmadas():
    p = proponer("haproxy", HAPROXY)
    assert f"    ssl-default-bind-curves {GRUPOS}\n" in p.nuevo
    assert f"curves {GRUPOS}\n" in p.nuevo
    # Se inserta en global, justo después de ssl-default-bind-options.
    lineas = p.nuevo.splitlines()
    i = lineas.index("    ssl-default-bind-options ssl-min-ver TLSv1.2")
    assert "HAProxy 2.2+" in lineas[i + 1]
    aviso = " ".join(p.avisos)
    assert "desde 2.2" in aviso and "desde 1.8" in aviso and "2.8+" not in aviso
    assert "POR CONFIRMAR" not in aviso and "EXPERIMENTAL" not in aviso


def test_terraform_clienteprueba():
    """La política de ClientePrueba (ejemplo inventado) pasa a su equivalente -PQ-."""
    p = proponer("terraform-aws", CASOS["terraform-aws"][1])
    assert '  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" # la de hoy\n' in p.nuevo
    assert len(p.nuevo.splitlines()) == len(p.original.splitlines())
    assert any("describe-ssl-policies" in a for a in p.avisos)


def test_terraform_politica_vieja_solo_avisa():
    texto = 'resource "aws_lb_listener" "x" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
    p = proponer("terraform-aws", texto)
    assert not p.hay_cambios and any("no tiene equivalente" in a for a in p.avisos)


@pytest.mark.parametrize("tipo", list(CASOS))
def test_adivina_tipo(tipo):
    nombre, texto = CASOS[tipo]
    assert adivinar_tipo(nombre, texto) == tipo


# ---------------------------------------------------------------- idempotencia y formato

@pytest.mark.parametrize("tipo", list(CASOS))
def test_idempotente(tipo):
    p1 = proponer(tipo, CASOS[tipo][1])
    assert p1.hay_cambios
    p2 = proponer(tipo, p1.nuevo)
    assert not p2.hay_cambios, p2.cambios


@pytest.mark.parametrize("tipo", list(CASOS))
def test_conserva_crlf(tipo):
    texto = CASOS[tipo][1].replace("\n", "\r\n")
    nuevo = proponer(tipo, texto).nuevo
    assert "\n" not in nuevo.replace("\r\n", "")


# ---------------------------------------------------------------- CLI: mostrar, aplicar, deshacer

@pytest.mark.parametrize("tipo", list(CASOS))
def test_sin_aplicar_no_toca_nada(en_tmp, tipo, capsys):
    f = _archivo(en_tmp, tipo)
    antes = f.read_bytes()
    assert main(["arreglar", "tls", str(f), "--tipo", tipo]) == 0
    salida = capsys.readouterr().out
    assert "+++" in salida and "No cambié nada" in salida
    assert f.read_bytes() == antes
    assert sorted(p.name for p in en_tmp.iterdir()) == [f.name]  # ni respaldo ni registro


@pytest.mark.parametrize("tipo", list(CASOS))
def test_aplicar_y_deshacer_byte_por_byte(en_tmp, tipo, capsys):
    f = _archivo(en_tmp, tipo)
    antes = f.read_bytes()
    assert main(["arreglar", "tls", str(f), "--tipo", tipo, "--aplicar"]) == 0
    salida = capsys.readouterr().out
    assert "pqc-scan red DOMINIO" in salida
    assert f.read_bytes() != antes
    respaldos = list(en_tmp.glob(f.name + ".pqc-respaldo-*"))
    assert len(respaldos) == 1 and respaldos[0].read_bytes() == antes
    reg = json.loads((en_tmp / ".pqc" / "arreglos.json").read_text(encoding="utf-8"))
    assert reg[-1]["tipo"] == tipo and reg[-1]["deshecho"] is False and reg[-1]["cambios"]

    # Aplicar dos veces no duplica ni crea otro respaldo.
    despues = f.read_bytes()
    assert main(["arreglar", "tls", str(f), "--tipo", tipo, "--aplicar"]) == 0
    assert f.read_bytes() == despues
    assert len(list(en_tmp.glob(f.name + ".pqc-respaldo-*"))) == 1

    assert main(["arreglar", "tls", str(f), "--deshacer"]) == 0
    assert f.read_bytes() == antes
    reg = json.loads((en_tmp / ".pqc" / "arreglos.json").read_text(encoding="utf-8"))
    assert reg[-1]["deshecho"] is True


def test_deshacer_no_pisa_cambios_posteriores(en_tmp):
    f = _archivo(en_tmp, "nginx")
    assert main(["arreglar", "tls", str(f), "--aplicar"]) == 0
    f.write_text(f.read_text() + "# cambio a mano\n")
    editado = f.read_bytes()
    assert main(["arreglar", "tls", str(f), "--deshacer"]) == 2
    assert f.read_bytes() == editado
    assert main(["arreglar", "tls", str(f), "--deshacer", "--forzar"]) == 0
    assert f.read_bytes() == NGINX.encode()


def test_deshacer_sin_respaldo_es_error(en_tmp):
    f = _archivo(en_tmp, "nginx")
    assert main(["arreglar", "tls", str(f), "--deshacer"]) == 2
    assert f.read_bytes() == NGINX.encode()


def test_archivo_al_dia(en_tmp, capsys):
    f = en_tmp / "alb.tf"
    f.write_text('ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n')
    assert main(["arreglar", "tls", str(f)]) == 0
    assert "Nada que cambiar" in capsys.readouterr().out


# ---------------------------------------------------------------- validación real con nginx (si existe)

@pytest.mark.skipif(shutil.which("nginx") is None, reason="nginx no está instalado en este entorno")
def test_nginx_t_valida_la_propuesta(tmp_path):
    nuevo = proponer("nginx", "http {\n  server {\n    listen 8443 ssl;\n"
                              "    ssl_certificate_key /tmp/x.key;\n  }\n}\n").nuevo
    conf = tmp_path / "nginx.conf"
    conf.write_text(f"pid {tmp_path}/n.pid;\nerror_log {tmp_path}/e.log;\nevents {{}}\n" + nuevo)
    r = subprocess.run(["nginx", "-t", "-c", str(conf), "-p", str(tmp_path)], capture_output=True, text=True, encoding="utf-8")
    # Sin certificado real nginx se queja del archivo, pero no debe quejarse de la sintaxis de las directivas.
    assert "unknown directive" not in r.stderr and "invalid" not in r.stderr.lower(), r.stderr


# ---------------------------------------------------------------- R3.4: verificar, copia, certificados

import ssl as _ssl
import sys as _sys

sys_path = str(pathlib.Path(__file__).parent)
if sys_path not in _sys.path:
    _sys.path.insert(0, sys_path)
from test_red import ServidorTLS, hacer_cert, pem  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa  # noqa: E402

_OPENSSL35 = any(v in _ssl.OPENSSL_VERSION for v in ("OpenSSL 3.5", "OpenSSL 3.6", "OpenSSL 4"))


def _registro(tmp):
    return json.loads((tmp / ".pqc" / "arreglos.json").read_text(encoding="utf-8"))


def test_verificar_no_negocia_se_anota(en_tmp, tmp_path, capsys):
    f = _archivo(en_tmp, "nginx")
    s = ServidorTLS(tmp_path, grupos="prime256v1")
    try:
        rc = main(["arreglar", "tls", str(f), "--aplicar", "--verificar", f"127.0.0.1:{s.puerto}"])
    finally:
        s.cerrar()
    out = capsys.readouterr().out
    assert rc == 1 and "NO verificado" in out and "Recarga tú el servidor" in out
    e = _registro(en_tmp)[-1]
    assert e["verificacion"]["resultado"] == "no" and e["verificacion"]["grupo"] == "X25519MLKEM768"


@pytest.mark.skipif(not _OPENSSL35, reason="requiere OpenSSL 3.5+ para X25519MLKEM768")
def test_verificar_si_negocia(en_tmp, tmp_path, capsys):
    f = _archivo(en_tmp, "nginx")
    s = ServidorTLS(tmp_path)
    try:
        rc = main(["arreglar", "tls", str(f), "--aplicar", "--verificar", f"127.0.0.1:{s.puerto}"])
    finally:
        s.cerrar()
    assert rc == 0 and "Verificado" in capsys.readouterr().out
    assert _registro(en_tmp)[-1]["verificacion"]["resultado"] == "si"


def test_verificar_servidor_caido_es_desconocido(en_tmp, capsys):
    f = _archivo(en_tmp, "caddy")
    assert main(["arreglar", "tls", str(f), "--aplicar", "--verificar", "127.0.0.1:1"]) == 1
    assert _registro(en_tmp)[-1]["verificacion"]["resultado"] == "desconocido"


def test_sin_verificar_no_hay_red(en_tmp, monkeypatch):
    import socket
    def prohibido(*a, **k):
        raise AssertionError("se intentó usar la red")
    monkeypatch.setattr(socket, "socket", prohibido)
    monkeypatch.setattr(socket, "create_connection", prohibido)
    f = _archivo(en_tmp, "nginx")
    assert main(["arreglar", "tls", str(f), "--aplicar"]) == 0
    assert "verificacion" not in _registro(en_tmp)[-1]


def test_verificar_solo_con_aplicar_o_copia(en_tmp):
    f = _archivo(en_tmp, "nginx")
    assert main(["arreglar", "tls", str(f), "--verificar", "127.0.0.1:1"]) != 0


def test_copia_no_toca_el_original(en_tmp, capsys):
    f = _archivo(en_tmp, "nginx")
    antes = f.read_bytes()
    assert main(["arreglar", "tls", str(f), "--copia", str(en_tmp / "prueba")]) == 0
    assert f.read_bytes() == antes
    c = en_tmp / "prueba" / f.name
    assert GRUPOS in c.read_text() and c.read_bytes() != antes
    assert not list(en_tmp.glob("*.pqc-respaldo-*"))
    e = _registro(en_tmp)[-1]
    assert e["modo"] == "copia" and e["copia"] == str(c.resolve())
    assert "original no se tocó" in capsys.readouterr().out


def test_copia_con_verificar(en_tmp, tmp_path):
    f = _archivo(en_tmp, "nginx")
    s = ServidorTLS(tmp_path, grupos="prime256v1")
    try:
        main(["arreglar", "tls", str(f), "--copia", "prueba", "--verificar", f"127.0.0.1:{s.puerto}"])
    finally:
        s.cerrar()
    assert _registro(en_tmp)[-1]["verificacion"]["resultado"] == "no"


def _pem_cert(tmp, bits=2048):
    llave = _rsa.generate_private_key(65537, bits)
    f = tmp / "cert.pem"
    f.write_bytes(pem(hacer_cert(llave, 100)))
    return f


def test_certificado_rsa2048_guia(en_tmp, capsys):
    f = _pem_cert(en_tmp)
    antes = f.read_bytes()
    assert main(["arreglar", "certificado", str(f)]) == 0
    out = capsys.readouterr().out
    assert "RSA-2048" in out and "RSA 3072" in out and "ECDSA P-256" in out
    assert "openssl req -new -newkey rsa:3072" in out and "subjectAltName=DNS:localhost" in out
    assert "ec_paramgen_curve:prime256v1" in out and "ML-DSA" in out and "autoridad certificadora" in out
    assert f.read_bytes() == antes
    assert not (en_tmp / ".pqc").exists() and not list(en_tmp.glob("*.key"))


def test_certificado_rsa3072_no_dice_corta(en_tmp, capsys):
    f = _pem_cert(en_tmp, 3072)
    assert main(["arreglar", "certificado", str(f)]) == 0
    assert "es corta" not in capsys.readouterr().out


def test_certificado_no_usa_subprocess():
    import ast
    src = (pathlib.Path(__file__).parents[1] / "tepantli" / "migracion" / "certificado.py").read_text()
    mods = {n.names[0].name for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Import)}
    assert not mods & {"subprocess", "os", "socket", "ssl"}


def test_apache_aviso_con_versiones_confirmadas():
    aviso = " ".join(proponer("apache", "SSLEngine on\nSSLProtocol all\nSSLCertificateFile /x.crt\n").avisos)
    assert "2.4.8" in aviso and "OpenSSL 3.5" in aviso and "1.1.1" in aviso
    assert "POR CONFIRMAR" not in aviso and "mod_ssl.html" in aviso
