"""O-062 #10: simulador de impacto antes de aprobar un arreglo TLS (`pqc-scan arreglar simular` y `arreglar tls --clientes`).

Todo local: solo lee la configuración y la lista de clientes. Se prueba completo (no necesita OpenSSL ni red)."""
from __future__ import annotations

import json
import os
import socket

import pytest

from tepantli.cli import main
from tepantli.migracion import simulador as S

NGINX = """server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/a.pem;
    ssl_certificate_key /etc/ssl/a.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
}
"""
APACHE = """<VirtualHost *:443>
    SSLEngine on
    SSLCertificateFile /etc/ssl/a.pem
    SSLProtocol all -SSLv3
    SSLOpenSSLConfCmd Curves X25519:secp384r1
</VirtualHost>
"""
CSV = """# lista escrita a mano
nombre,ip,sni,versiones,grupos,firmas
terminal-caja,10.0.0.5,pagos.ejemplo.mx,TLSv1.0,prime256v1,
navegador,10.0.0.9,www.ejemplo.mx,TLSv1.2:TLSv1.3,X25519MLKEM768:x25519,mldsa65:ecdsa_secp256r1_sha256
app-vieja,10.0.0.7,api.ejemplo.mx,TLSv1.2,secp384r1,
"""
LOG = """ip=203.0.113.4 sni=www.ejemplo.mx proto=TLSv1.3 curves=0x11ecd:X25519:prime256v1 sigalgs=-
ip=203.0.113.5 sni=www.ejemplo.mx proto=TLSv1.1 curves=prime256v1 sigalgs=-
ip=203.0.113.6 sni=- proto=TLSv1.2 curves=X25519:prime256v1 sigalgs=-
ip=203.0.113.4 sni=www.ejemplo.mx proto=TLSv1.3 curves=0x11ecd:X25519:prime256v1 sigalgs=-
basura sin pares
"""


@pytest.fixture
def archivos(tmp_path):
    (tmp_path / "nginx.conf").write_text(NGINX, encoding="utf-8")
    (tmp_path / "httpd-ssl.conf").write_text(APACHE, encoding="utf-8")
    (tmp_path / "clientes.csv").write_text(CSV, encoding="utf-8")
    (tmp_path / "acceso.log").write_text(LOG, encoding="utf-8")
    return tmp_path


def _fila(sim, ip):
    return next(f for f in sim["filas"] if f["ip"] == ip)


# ------------------------------------------------------------------ lectura

def test_normaliza_nombres_y_codigos_de_nginx():
    assert S.norm_grupo("0x11ecd") == "x25519mlkem768"       # así escribe nginx un grupo que OpenSSL no nombra
    assert S.norm_grupo("prime256v1") == S.norm_grupo("P-256") == "secp256r1"
    assert S.norm_grupo("X25519MLKEM768") == "x25519mlkem768"
    assert S.norm_firma("mldsa65") == S.norm_firma("ML-DSA-65") == S.norm_firma("0x0905") == "ml-dsa-65"
    assert S.norm_version("TLSv1") == "1.0" and S.norm_version("TLSv1.3") == "1.3" and S.norm_version("x") is None


def test_perfil_de_nginx_y_de_la_propuesta(archivos):
    antes, despues, tipo, avisos = S.perfiles_desde_archivo(archivos / "nginx.conf", None)
    assert tipo == "nginx" and not avisos
    assert antes.versiones == {"1.0", "1.1", "1.2", "1.3"} and antes.grupos == ["x25519", "secp256r1"]
    assert despues.versiones == {"1.2", "1.3"}
    assert despues.grupos[0] == "x25519mlkem768" and "x25519" in despues.grupos


def test_perfil_de_apache(archivos):
    antes, despues, tipo, _ = S.perfiles_desde_archivo(archivos / "httpd-ssl.conf", "apache")
    assert tipo == "apache"
    assert antes.versiones == {"1.0", "1.1", "1.2", "1.3"} and antes.grupos == ["x25519", "secp384r1"]
    assert despues.versiones == {"1.2", "1.3"} and "x25519mlkem768" in despues.grupos


def test_perfil_escrito_a_mano():
    p = S.perfil_de_texto("versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65")
    assert p.versiones == {"1.2", "1.3"} and p.grupos == ["x25519mlkem768", "x25519"] and p.firma == "ml-dsa-65"
    with pytest.raises(ValueError):
        S.perfil_de_texto("versiones=9.9")
    with pytest.raises(ValueError):
        S.perfil_de_texto("colores=rojo")


def test_otro_tipo_pide_perfil(tmp_path):
    f = tmp_path / "Caddyfile"
    f.write_text("ejemplo.mx {\n  tls {\n  }\n}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="--perfil"):
        S.perfiles_desde_archivo(f, None)


def test_lee_csv_y_registro(archivos):
    cs, meta = S.leer_clientes(archivos / "clientes.csv")
    assert meta["formato"] == "csv" and len(cs) == 3 and all(c.versiones_completas for c in cs)
    nav = next(c for c in cs if c.nombre == "navegador")
    assert nav.grupos == ["x25519mlkem768", "x25519"] and "ml-dsa-65" in nav.firmas
    rs, meta = S.leer_clientes(archivos / "acceso.log")
    assert meta["formato"] == "registro" and meta["ignoradas"] == 1
    assert len(rs) == 3                                   # la línea repetida se junta
    uno = next(c for c in rs if c.ip == "203.0.113.4")
    assert uno.vistas == 2 and not uno.versiones_completas and uno.grupos[0] == "x25519mlkem768"
    assert next(c for c in rs if c.ip == "203.0.113.6").sni == ""   # «-» de nginx = vacío


def test_no_sigue_enlaces(archivos):
    enlace = archivos / "enlace.csv"
    try:
        os.symlink(archivos / "clientes.csv", enlace)
    except OSError:
        pytest.skip("este sistema no deja crear enlaces simbólicos")
    with pytest.raises(Exception):
        S.leer_clientes(enlace)


# ------------------------------------------------------------------ evaluación

def test_tabla_csv_quien_se_rompe(archivos):
    antes, despues, _, _ = S.perfiles_desde_archivo(archivos / "nginx.conf", None)
    cs, _ = S.leer_clientes(archivos / "clientes.csv")
    sim = S.simular(cs, despues, antes)
    caja, nav, vieja = _fila(sim, "10.0.0.5"), _fila(sim, "10.0.0.9"), _fila(sim, "10.0.0.7")
    assert caja["antes"]["estado"] == "pasa" and caja["despues"]["estado"] == "falla" and caja["se_rompe"]
    assert nav["despues"] == {"estado": "pasa", "pq": True, "es": [], "en": []}
    # sin grupo en común en TLS 1.2: dudoso (podría seguir con RSA), nunca «pasa»
    assert vieja["despues"]["estado"] == "dudoso" and vieja["despues"]["pq"] is False
    assert sim["filas"][0]["ip"] == "10.0.0.5"            # lo que se rompe va primero
    assert sim["resumen"] == {"clientes": 3, "pasa": 1, "dudoso": 1, "falla": 1, "se_rompen": 1,
                              "postcuanticos": 1, "pasan_hoy": 2}


def test_registro_usa_el_techo_de_version(archivos):
    """Hoy el servidor permite TLS 1.3 y el cliente negoció TLS 1.1: no habla 1.2 ni 1.3, se rompe (no es dudoso)."""
    antes, despues, _, _ = S.perfiles_desde_archivo(archivos / "nginx.conf", None)
    rs, _ = S.leer_clientes(archivos / "acceso.log")
    sim = S.simular(rs, despues, antes)
    viejo = _fila(sim, "203.0.113.5")
    assert viejo["se_rompe"] and viejo["despues"]["estado"] == "falla"
    assert _fila(sim, "203.0.113.4")["despues"]["pq"] is True
    assert _fila(sim, "203.0.113.6")["despues"] == {"estado": "pasa", "pq": False, "es": [], "en": []}


def test_sin_perfil_de_hoy_lo_desconocido_es_dudoso(archivos):
    rs, _ = S.leer_clientes(archivos / "acceso.log")
    sim = S.simular(rs, S.perfil_de_texto("versiones=1.3"))
    assert _fila(sim, "203.0.113.5")["despues"]["estado"] == "dudoso"     # el registro no dice si habla 1.3
    assert _fila(sim, "203.0.113.4")["despues"]["estado"] == "pasa"


def test_firma_ml_dsa():
    p = S.perfil_de_texto("versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65")
    sabe = S.Cliente("a", "1.1.1.1", "", {"1.3"}, True, ["x25519"], ["ml-dsa-65"])
    no_sabe = S.Cliente("b", "1.1.1.2", "", {"1.3"}, True, ["x25519"], None)
    no_acepta = S.Cliente("c", "1.1.1.3", "", {"1.3"}, True, ["x25519"], ["ecdsa_secp256r1_sha256"])
    solo12 = S.Cliente("d", "1.1.1.4", "", {"1.2"}, True, ["x25519"], ["ml-dsa-65"])
    assert S.evaluar(sabe, p)["estado"] == "pasa" and S.evaluar(sabe, p)["pq"] is False   # x25519 solo: no PQ
    assert S.evaluar(no_sabe, p)["estado"] == "dudoso"
    assert S.evaluar(no_acepta, p)["estado"] == "falla"
    assert S.evaluar(solo12, p)["estado"] == "falla"       # ML-DSA solo va en TLS 1.3


def test_solo_grupos_pq_y_cliente_sin_dato():
    p = S.perfil_de_texto("grupos=X25519MLKEM768")
    c = S.Cliente("", "1.1.1.1", "", {"1.3"}, False, None, None)
    assert S.evaluar(c, p)["estado"] == "dudoso"


# ------------------------------------------------------------------ CLI

def test_cli_simular_es_en_y_json(archivos, capsys, monkeypatch):
    monkeypatch.delenv("PQC_IDIOMA", raising=False)
    rc = main(["arreglar", "simular", str(archivos / "nginx.conf"), "--clientes", str(archivos / "clientes.csv")])
    out = capsys.readouterr().out
    assert rc == 1 and "FALLA (se rompe)" in out and "Se romperían: 1" in out and "terminal-caja" in out
    rc = main(["--idioma", "en", "arreglar", "simular", str(archivos / "nginx.conf"), "--clientes", str(archivos / "acceso.log")])
    out = capsys.readouterr().out
    assert rc == 1 and "FAILS (breaks)" in out and "Would break: 1" in out
    assert "dudoso" not in out and "pasa " not in out and "Simulación" not in out
    rc = main(["arreglar", "simular", "--perfil", "versiones=1.2,1.3 grupos=X25519MLKEM768:X25519", "--clientes",
               str(archivos / "acceso.log"), "--json"])
    d = json.loads(capsys.readouterr().out)
    assert rc == 1 and d["simulacion"]["resumen"]["falla"] == 1 and d["lista"]["formato"] == "registro"


def test_cli_errores(archivos, capsys):
    assert main(["arreglar", "simular", "--clientes", str(archivos / "clientes.csv")]) == 2
    vacia = archivos / "vacia.csv"
    vacia.write_text("# nada\n", encoding="utf-8")
    assert main(["arreglar", "simular", "--perfil", "versiones=1.3", "--clientes", str(vacia)]) == 2
    assert "no encontré clientes" in capsys.readouterr().err


def test_arreglar_tls_con_clientes_muestra_la_tabla_y_no_cambia_nada(archivos, capsys):
    rc = main(["arreglar", "tls", str(archivos / "nginx.conf"), "--clientes", str(archivos / "acceso.log")])
    out = capsys.readouterr().out
    assert rc == 0 and "Simulación de impacto" in out and "FALLA (se rompe)" in out and "No cambié nada" in out
    assert (archivos / "nginx.conf").read_text(encoding="utf-8") == NGINX


def test_simulador_no_usa_la_red(archivos, monkeypatch, capsys):
    def prohibido(*a, **k):
        raise AssertionError("el simulador no debe usar la red")
    monkeypatch.setattr(socket, "socket", prohibido)
    monkeypatch.setattr(socket, "create_connection", prohibido)
    monkeypatch.setattr(socket, "getaddrinfo", prohibido)
    main(["arreglar", "simular", str(archivos / "nginx.conf"), "--clientes", str(archivos / "clientes.csv")])
    assert "Simulación de impacto" in capsys.readouterr().out
