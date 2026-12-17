"""R11.3: Tomcat server.xml (SSLHostConfig protocols) con diff, copia, aplicar uno por uno y deshacer; IIS solo guía."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.codigo.iac import revisar
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.plan import texto as plan_texto

XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<Server port="8005" shutdown="SHUTDOWN">
  <!-- <SSLHostConfig protocols="TLSv1"> comentado: no se toca -->
  <Service name="Catalina">
    <Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">
      <SSLHostConfig hostName="tienda.ejemplo.test"
                     protocols='TLSv1+TLSv1.1+TLSv1.2'
                     certificateVerification="none">   <!-- heredado -->
        <Certificate certificateKeystoreFile="conf/k.p12" type="RSA"/>
      </SSLHostConfig>
      <SSLHostConfig hostName="otro.ejemplo.test" protocols="TLSv1.2+TLSv1.3"/>
      <SSLHostConfig hostName="vacio.ejemplo.test"/>
    </Connector>
  </Service>
</Server>
"""


def _h(regla, linea):
    return {"regla": regla, "nivel": "rojo", "categoria": "codigo", "algoritmo": "TLS", "archivo": "server.xml", "linea": linea}


@pytest.fixture
def proyecto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "server.xml").write_text(XML)
    res = {"herramienta": "pqc-scan", "objetivo": str(tmp_path), "hallazgos": [_h("PQC-IAC-001", 7)]}
    (tmp_path / "res.json").write_text(json.dumps(res))
    return tmp_path


def test_edicion_minima_solo_el_valor():
    p = proponer("tomcat", XML)
    o, n = XML.splitlines(), p.nuevo.splitlines()
    assert [i for i, (a, b) in enumerate(zip(o, n)) if a != b] == [5, 6, 10, 11] and len(o) == len(n)
    assert n[6] == "                     protocols='TLSv1.2+TLSv1.3'"
    assert n[5].startswith('      <SSLHostConfig groups="X25519MLKEM768,x25519,secp256r1" hostName="tienda')
    assert "<!-- heredado -->" in p.nuevo and '<!-- <SSLHostConfig protocols="TLSv1"> comentado' in p.nuevo
    assert n[10] == '      <SSLHostConfig groups="X25519MLKEM768,x25519,secp256r1" hostName="otro.ejemplo.test" protocols="TLSv1.2+TLSv1.3"/>'


def test_groups_confirmado_y_avisos():
    p = proponer("tomcat", XML)
    a = " ".join(p.avisos)
    assert "9.0.110" in a and "JDK 27" in a and "OpenSSL 3.5" in a and "sin `protocols`" in a
    assert p.nuevo.count("X25519MLKEM768") == 3


def test_groups_existente_se_antepone_y_no_se_duplica():
    t = '<SSLHostConfig protocols="TLSv1.3" groups="x25519,secp256r1"/>'
    n = proponer("tomcat", t).nuevo
    assert n == '<SSLHostConfig protocols="TLSv1.3" groups="X25519MLKEM768,x25519,secp256r1"/>'
    assert not proponer("tomcat", n).hay_cambios


def test_idempotente_crlf_y_all():
    p = proponer("tomcat", XML)
    q = proponer("tomcat", p.nuevo)
    assert not q.hay_cambios and q.a_mano          # queda un SSLHostConfig sin protocols: decide la persona
    crlf = proponer("tomcat", XML.replace("\n", "\r\n")).nuevo
    assert "\n" not in crlf.replace("\r\n", "") and "TLSv1.2+TLSv1.3'" in crlf
    assert "protocols=\"TLSv1.2+TLSv1.3\"" in proponer("tomcat", '<SSLHostConfig protocols="all"/>').nuevo


def test_adivina_tipo():
    assert adivinar_tipo("server.xml", XML) == "tomcat"
    assert adivinar_tipo("conf/otro.xml", XML) == "tomcat"


def test_deteccion_en_codigo():
    hs = revisar(XML, "conf/server.xml")[0]
    r = {(h.regla, h.linea) for h in hs}
    assert ("PQC-IAC-001", 7) in r and any(x[0] == "PQC-IAC-003" for x in r)
    assert not any(h.linea == 3 for h in hs)       # comentario ignorado
    assert revisar("<Server/>", "pom.xml")[0] == []


def test_flujo_diff_copia_aplicar_deshacer(proyecto, capsys):
    f = proyecto / "server.xml"
    antes = f.read_bytes()
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    assert main(base) == 0 and "[tomcat] server.xml" in capsys.readouterr().out
    assert main(base + ["--aplicar", "1"]) == 2 and f.read_bytes() == antes
    assert main(base + ["--uno", "1", "--copia", "prueba"]) in (0, 1)
    assert f.read_bytes() == antes and b"TLSv1.2+TLSv1.3" in (proyecto / "prueba" / "server.xml").read_bytes()
    assert main(base + ["--aplicar", "1"]) == 0 and f.read_bytes() != antes
    assert main(base + ["--deshacer", "1"]) == 0 and f.read_bytes() == antes


def test_arreglar_tls_tomcat_no_escribe(proyecto, capsys):
    assert main(["arreglar", "tls", "server.xml", "--tipo", "tomcat"]) == 0
    assert "+++" in capsys.readouterr().out and (proyecto / "server.xml").read_text() == XML


def test_plan_incluye_tomcat(proyecto):
    md = plan_texto(json.loads((proyecto / "res.json").read_text()), "es", "2026-12-12")
    assert "server.xml" in md and "Reinicia Tomcat" in md


def test_iis_solo_guia(capsys):
    assert main(["arreglar", "iis"]) == 0
    s = capsys.readouterr().out
    assert "Schannel" in s and "POR CONFIRMAR" in s and "no toca el registro" in s
