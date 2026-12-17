"""`pqc-scan red --desde`: archivos inventados; nunca se abre un socket."""
import json
import socket

import pytest

from tepantli.cli import main
from tepantli.red import desde, inventario

KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

INI = """\
# inventario inventado
[web]
web[01:03].ejemplo.mx
app1 ansible_host=10.0.0.5 ansible_port=2222

[db]
db1.ejemplo.mx ansible_user=root
local1 ansible_connection=local
win1 ansible_connection=winrm

[db:vars]
ansible_port=2200

[produccion:children]
web
db
"""

YAML = """\
---
all:
  hosts:
    jump.ejemplo.mx:
  children:
    web:
      hosts:
        w1.ejemplo.mx:
          ansible_host: 192.168.1.10
          ansible_port: 2022
        w2.ejemplo.mx: {}
      vars:
        ansible_port: 2200
    db:
      hosts:
        d1.ejemplo.mx:
          ansible_connection: local
"""

SSHCFG = """\
Host *
    KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
Host bastion
    HostName bastion.ejemplo.mx
    Port 2222
Host app-* nube?
    User x
Host a.ejemplo.mx b.ejemplo.mx
    HostKeyAlgorithms ssh-rsa,ssh-ed25519
Host !malo
Match host x
    HostName no.ejemplo.mx
"""

KNOWN = f"""\
web1.ejemplo.mx,10.0.0.1 ssh-ed25519 {KEY}
[web2.ejemplo.mx]:2222 ssh-rsa {KEY}
|1|c2FsdHNhbHRzYWx0c2FsdA==|aGFzaGhhc2hoYXNoaGFzaA== ssh-rsa {KEY}
@cert-authority *.ejemplo.mx ecdsa-sha2-nistp256 {KEY}
old.ejemplo.mx ssh-dss {KEY}
pq.ejemplo.mx ssh-mldsa44-ed25519 {KEY}
"""


@pytest.fixture(autouse=True)
def sin_red(monkeypatch):
    def no(*a, **k):
        raise AssertionError("--desde no debe abrir conexiones")
    monkeypatch.setattr(socket, "create_connection", no)
    monkeypatch.setattr(socket.socket, "connect", no)


def arch(tmp_path, nombre, texto):
    f = tmp_path / nombre
    f.write_text(texto)
    return str(f)


def tuplas(lec):
    return [(o.host, o.puerto, o.grupo) for o in lec.objetivos]


def test_ansible_ini(tmp_path):
    lec = desde.leer(arch(tmp_path, "hosts", INI))
    assert lec.formato == "ansible-ini"
    assert tuplas(lec) == [("web01.ejemplo.mx", 22, "web"), ("web02.ejemplo.mx", 22, "web"), ("web03.ejemplo.mx", 22, "web"),
                           ("10.0.0.5", 2222, "web"), ("db1.ejemplo.mx", 2200, "db")]
    assert lec.saltados == 2


def test_ansible_yaml(tmp_path):
    lec = desde.leer(arch(tmp_path, "inv.yml", YAML))
    assert lec.formato == "ansible-yaml"
    assert tuplas(lec) == [("jump.ejemplo.mx", 22, "all"), ("192.168.1.10", 2022, "web"), ("w2.ejemplo.mx", 2200, "web")]
    assert lec.saltados == 1


def test_ssh_config_sin_comodines_y_con_hallazgos(tmp_path):
    lec = desde.leer(arch(tmp_path, "config", SSHCFG))
    assert lec.formato == "ssh_config"
    assert tuplas(lec) == [("bastion.ejemplo.mx", 2222, "ssh_config"), ("a.ejemplo.mx", 22, "ssh_config"),
                           ("b.ejemplo.mx", 22, "ssh_config")]
    assert lec.saltados == 4
    reglas = {h.regla: h for h in lec.hallazgos}
    assert reglas["PQC-IAC-007"].nivel == "rojo"          # diffie-hellman-group14-sha1
    assert reglas["PQC-IAC-009"].nivel == "rojo"          # ssh-rsa en HostKeyAlgorithms
    assert "PQC-IAC-006" not in reglas or reglas["PQC-IAC-006"].nivel == "rojo"   # O-076: antes amarillo


def test_known_hosts(tmp_path):
    lec = desde.leer(arch(tmp_path, "known_hosts", KNOWN))
    assert lec.formato == "known_hosts"
    assert tuplas(lec) == [("web1.ejemplo.mx", 22, "known_hosts"), ("10.0.0.1", 22, "known_hosts"),
                           ("web2.ejemplo.mx", 2222, "known_hosts"), ("old.ejemplo.mx", 22, "known_hosts"),
                           ("pq.ejemplo.mx", 22, "known_hosts")]
    assert lec.hashed == 1 and lec.saltados == 1
    por = {h.algoritmo: h for h in lec.hallazgos}
    assert por["ssh-rsa"].nivel == "rojo" and por["ssh-rsa"].evidencia["lineas"] == 2
    assert por["ssh-dss"].nivel == "rojo"
    assert por["ssh-ed25519"].nivel == "amarillo" and por["ecdsa-sha2-nistp256"].nivel == "amarillo"
    assert por["ssh-mldsa44-ed25519"].nivel == "verde"
    assert [h.nivel for h in lec.hallazgos] == sorted((h.nivel for h in lec.hallazgos), key=["rojo", "amarillo", "verde"].index)
    assert KEY not in json.dumps([h.a_dict() for h in lec.hallazgos])      # nunca la llave


def test_cli_escribe_csv_que_lista_acepta_y_no_se_conecta(tmp_path, capsys):
    a = arch(tmp_path, "hosts", INI)
    k = arch(tmp_path, "known_hosts", KNOWN)
    salida = tmp_path / "lista.csv"
    out = tmp_path / "r.json"
    rc = main(["red", "--desde", a, "--desde", k, "--salida-lista", str(salida), "--json", str(out)])
    assert rc in (0, 1)
    err = capsys.readouterr().err
    assert "no se conectó a nadie" in err and "1 nombres hasheados" in err
    objs = inventario.leer_lista(str(salida))              # el mismo CSV que `red --lista` lee
    assert all(o.tipo == "ssh" for o in objs) and ("10.0.0.5", 2222) in {(o.host, o.puerto) for o in objs}
    assert len(objs) == len(set((o.host, o.puerto) for o in objs))
    assert {h["regla"] for h in json.loads(out.read_text())["hallazgos"]} >= {"PQC-SSH-HOSTKEY-004", "PQC-SSH-HOSTKEY-005"}


def test_cli_no_sobrescribe_ni_se_junta(tmp_path, capsys):
    a = arch(tmp_path, "hosts", INI)
    s = tmp_path / "l.csv"
    s.write_text("x")
    assert main(["red", "--desde", a, "--salida-lista", str(s)]) == 2
    assert s.read_text() == "x"
    assert main(["red", "--desde", a, "--salida-lista", str(s), "--sobrescribir"]) in (0, 1)
    assert s.read_text().startswith("host,puerto,tipo,grupo")
    assert main(["red", "--desde", a, "otro.ejemplo.mx", "--salida-lista", str(tmp_path / "z.csv")]) == 2


def test_archivo_vacio_o_inexistente(tmp_path):
    with pytest.raises(desde.DesdeInvalido):
        desde.leer(arch(tmp_path, "vacio", "# nada\n"))
    with pytest.raises(desde.DesdeInvalido):
        desde.leer(str(tmp_path / "no-existe"))


def test_rango_enorme_se_salta(tmp_path):
    lec = desde.leer(arch(tmp_path, "h", "[g]\nweb[1:99999].ejemplo.mx\nok.ejemplo.mx\n"))
    assert tuplas(lec) == [("ok.ejemplo.mx", 22, "g")] and lec.saltados == 1


def _sin_red(monkeypatch):
    def no(*a, **k):
        raise AssertionError("la prueba intentó usar la red")
    monkeypatch.setattr(socket.socket, "connect", no)
    monkeypatch.setattr(socket, "create_connection", no)
    monkeypatch.setattr(socket, "getaddrinfo", no)


def _correr(tmp_path, extra, idioma=None):
    a = arch(tmp_path, "hosts", INI)
    out = tmp_path / "r.json"
    csv = tmp_path / "l.csv"
    args = (["--idioma", idioma] if idioma else []) + ["red", "--desde", a, "--salida-lista", str(csv), "--json", str(out)] + extra
    rc = main(args)
    return rc, out.read_text(), csv.read_text()


def test_desde_con_permitidos_avisa_y_no_cambia_la_salida(tmp_path, monkeypatch, capsys):
    _sin_red(monkeypatch)
    base = tmp_path / "b"; base.mkdir()
    rc0, j0, c0 = _correr(base, [])
    err0 = capsys.readouterr().err
    assert "no aplica" not in err0 and "does not apply" not in err0
    perm = tmp_path / "perm.txt"; perm.write_text("*.ejemplo.invalid\n", encoding="utf-8")
    con = tmp_path / "c"; con.mkdir()
    rc1, j1, c1 = _correr(con, ["--permitidos", str(perm)])
    err = capsys.readouterr().err
    assert "--permitidos no aplica con --desde: no se conecta a ningún servidor" in err
    assert "no están en la lista de permitidos" in err
    assert (rc1, c1) == (rc0, c0)
    assert json.loads(j1)["hallazgos"] == json.loads(j0)["hallazgos"]


def test_desde_con_permitidos_en_ingles(tmp_path, monkeypatch, capsys):
    _sin_red(monkeypatch)
    perm = tmp_path / "perm.txt"; perm.write_text("*.ejemplo.invalid\n", encoding="utf-8")
    _correr(tmp_path, ["--permitidos", str(perm)], idioma="en")
    err = capsys.readouterr().err
    assert "does not apply with --desde: it does not connect to any server" in err
    assert "inventory server(s) are not in the allow list" in err and "no aplica" not in err


def test_desde_con_permitidos_ilegible_da_error(tmp_path, monkeypatch, capsys):
    _sin_red(monkeypatch)
    a = arch(tmp_path, "hosts", INI)
    assert main(["red", "--desde", a, "--permitidos", str(tmp_path / "no-existe.txt"),
                 "--salida-lista", str(tmp_path / "l.csv")]) == 2
