"""R23.7: herramienta MCP `inventario_sin_red` (equivale a `pqc-scan red --desde`): sin red, sin secretos, solo dentro de la raíz."""
import base64
import datetime as dt
import json
import os
import re

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from test_mcp_cliente import ESCANER, ClienteMCP, _iniciar

SECRETOS = ["SECRETO-LLAVE-CLIENTE-XYZ", "SECRETO-TOKEN-ABC", "SECRETO-CLAVE-PASS", "SECRETO-ANSIBLE-PW"]
KEY = "AAAAB3NzaC1yc2EAAAADAQABAAABAQC7" + "A" * 40
PROHIBIDAS = r"\bcertificado\b|\bcumple\b|\bgarantizado\b|\bcertified\b|\bcompliant\b|\bguaranteed\b"
BLOQUEO = """\
import socket


def _no(*a, **k):
    raise AssertionError("el servidor MCP no debe abrir conexiones")


socket.socket.connect = _no
socket.socket.connect_ex = _no
socket.create_connection = _no
socket.getaddrinfo = _no
"""


@pytest.fixture
def sin_red(tmp_path_factory, monkeypatch):
    """El servidor (subproceso) arranca con `socket` bloqueado: cualquier intento de conexión es un error."""
    d = tmp_path_factory.mktemp("bloqueo")
    (d / "sitecustomize.py").write_text(BLOQUEO, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", f"{d}{os.pathsep}{ESCANER}")


def _cert_b64():
    llave = rsa.generate_private_key(65537, 2048)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca-rsa")])
    ahora = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(llave.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(ahora - dt.timedelta(days=1))
         .not_valid_after(ahora + dt.timedelta(days=365)).sign(llave, hashes.SHA256()))
    return base64.b64encode(c.public_bytes(serialization.Encoding.PEM)).decode()


def _archivos(raiz):
    (raiz / "inv").mkdir()
    (raiz / "inv" / "hosts.ini").write_text(
        f"[web]\nweb1.ejemplo.mx ansible_port=2222 ansible_ssh_pass={SECRETOS[3]}\nweb2.ejemplo.mx\n", encoding="utf-8")
    (raiz / "inv" / "known_hosts").write_text(
        f"srv1.ejemplo.mx ssh-rsa {KEY}\nsrv2.ejemplo.mx ecdsa-sha2-nistp256 {KEY}\n", encoding="utf-8")
    (raiz / "inv" / "config").write_text(
        f"apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: {_cert_b64()}\n"
        f"    server: https://k8s.ejemplo.mx:6443\n  name: prod\nusers:\n- name: bot\n  user:\n"
        f"    token: {SECRETOS[1]}\n    password: {SECRETOS[2]}\n    client-key-data: {SECRETOS[0]}\n", encoding="utf-8")


def _con(raiz, f, extra=()):
    c = ClienteMCP(raiz, extra)
    try:
        _iniciar(c)
        return f(c)
    finally:
        c.cerrar()


def test_aparece_en_tools_list_tambien_en_solo_lectura(tmp_path, sin_red):
    for extra in ((), ("--solo-lectura",)):
        tools = _con(tmp_path, lambda c: c.pedir("tools/list")["result"]["tools"], extra)
        t = next(x for x in tools if x["name"] == "inventario_sin_red")
        assert t["inputSchema"]["required"] == ["archivos"] and t["inputSchema"]["additionalProperties"] is False
        assert set(t["inputSchema"]["properties"]) == {"archivos", "idioma", "limite", "cursor"}


def test_inventario_sin_red_ni_secretos(tmp_path, sin_red):
    _archivos(tmp_path)
    antes = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))

    def f(c):
        return (c.llamar("inventario_sin_red", archivos=["inv/hosts.ini", "inv/known_hosts", "inv/config"]),
                c.llamar("inventario_sin_red", archivos=["inv/known_hosts"], idioma="en"),
                c.llamar("inventario_sin_red", archivos=["inv/hosts.ini", "inv/known_hosts", "inv/config"], limite=1),
                c.llamar("inventario_sin_red", archivos=["inv/known_hosts"], idioma="fr"),
                c.llamar("inventario_sin_red"))
    es, en, pag, malo_i, sin = _con(tmp_path, f)
    d = es["datos"]
    assert es["isError"] is False and d["se_conecto_a_la_red"] is False and d["incluye_codigo"] is False
    hosts = {s["host"] for s in d["servidores"]}
    assert {"web1.ejemplo.mx", "web2.ejemplo.mx", "k8s.ejemplo.mx"} <= hosts
    assert {s["puerto"] for s in d["servidores"] if s["host"] == "web1.ejemplo.mx"} == {2222}
    assert d["resumen"]["rojo"] >= 1 and d["hallazgos"][0]["nivel"] == "rojo"      # rojos primero
    assert any(h["regla"].startswith("PQC-SSH-HOSTKEY") for h in d["hallazgos"])
    assert all(h["archivo"].startswith("inv/") for h in d["hallazgos"])             # rutas relativas, no la absoluta
    assert [a["formato"] for a in d["archivos"]] == ["ansible-ini", "known_hosts", "kubeconfig"]
    texto = json.dumps(d, ensure_ascii=False)
    for s in SECRETOS + [KEY, str(tmp_path)]:
        assert s not in texto
    assert "aviso_datos" in d
    assert not re.search(PROHIBIDAS, json.dumps(d["nota"], ensure_ascii=False), re.I)   # nuestros textos; el «certificado» de un hallazgo describe un certificado X.509 del archivo
    assert all("fragmento" not in h for h in d["hallazgos"])
    assert "known_hosts" in en["datos"]["hallazgos"][0]["explicacion"] and "server key" in en["datos"]["hallazgos"][0]["explicacion"]
    assert pag["datos"]["pagina_hallazgos"]["devueltos"] == 1 and pag["datos"]["pagina_servidores"]["devueltos"] == 1
    assert pag["datos"]["pagina_servidores"]["siguiente_cursor"] == "o1"
    assert malo_i["isError"] is True and sin["isError"] is True
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")) == antes   # no escribe nada (ni el CSV)


def test_rutas_fuera_de_la_raiz_y_enlaces_rechazadas(tmp_path, sin_red):
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    _archivos(raiz)
    fuera = tmp_path / "fuera"
    fuera.write_text(f"x.ejemplo.mx ssh-rsa {KEY}\n", encoding="utf-8")
    (raiz / "enlace").symlink_to(fuera)

    def f(c):
        return [c.llamar("inventario_sin_red", archivos=[a]) for a in
                ["../fuera", str(fuera), "/etc/passwd", "enlace", "inv", "no_existe", "inv/hosts.ini\nx"]] + \
               [c.llamar("inventario_sin_red", archivos=["inv/known_hosts", "../fuera"])]
    for r in _con(raiz, f):
        assert r["isError"] is True and "x.ejemplo.mx" not in json.dumps(r["datos"])


def test_archivo_grande_o_que_no_es_inventario_da_error_claro(tmp_path, sin_red):
    (tmp_path / "grande.ini").write_bytes(b"a.ejemplo.mx\n" * 200_000)
    (tmp_path / "nada.txt").write_text("hola, esto no es un inventario\n", encoding="utf-8")

    def f(c):
        return c.llamar("inventario_sin_red", archivos=["grande.ini"]), c.llamar("inventario_sin_red", archivos=["nada.txt"])
    g, n = _con(tmp_path, f)
    assert g["isError"] is True and "grande" in g["datos"]["mensaje"]
    assert n["isError"] is True and str(tmp_path) not in n["datos"]["mensaje"]
