"""`pqc-scan red --desde-nmap`: XML de nmap armado en la prueba; nunca se corre nmap."""
import json

import pytest

from tepantli.cli import main
from tepantli.red import inventario, nmap
from test_red import srv  # noqa: F401


def puerto(n, estado="open", servicio=None, tunel=None, proto="tcp"):
    sv = ""
    if servicio is not None:
        sv = f'<service name="{servicio}"' + (f' tunnel="{tunel}"' if tunel else "") + "/>"
    return f'<port protocol="{proto}" portid="{n}"><state state="{estado}"/>{sv}</port>'


def host(ip, puertos, nombre=None, tipo="PTR", estado="up"):
    hn = f'<hostnames><hostname name="{nombre}" type="{tipo}"/></hostnames>' if nombre else "<hostnames/>"
    return (f'<host><status state="{estado}"/><address addr="{ip}" addrtype="ipv4"/>{hn}'
            f'<ports>{"".join(puertos)}</ports></host>')


def xml(*hosts):
    return '<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="nmap -sV 10.0.0.0/24" version="7.94">' + "".join(hosts) + "</nmaprun>"


def archivo(tmp_path, texto, nombre="n.xml"):
    f = tmp_path / nombre
    f.write_text(texto)
    return str(f)


NORMAL = xml(
    host("10.0.0.5", [puerto(22, servicio="ssh"), puerto(443, servicio="https", tunel="ssl"), puerto(80, servicio="http"),
                     puerto(25, servicio="smtp"), puerto(465, servicio="smtps", tunel="ssl")], nombre="web.ejemplo.mx", tipo="user"),
    host("10.0.0.6", [puerto(5432, servicio="postgresql"), puerto(3306, servicio="mysql"), puerto(389, servicio="ldap"),
                     puerto(636, servicio="ldapssl", tunel="ssl"), puerto(3389, servicio="ms-wbt-server")], nombre="bd.ejemplo.mx"),
    host("10.0.0.7", [puerto(8883, servicio="secure-mqtt"), puerto(5671, servicio="amqps"), puerto(9093, servicio="tcpwrapped"),
                     puerto(21, servicio="ftp"), puerto(993, servicio="imaps", tunel="ssl"), puerto(143, servicio="imap")]),
)


def tipos(objs):
    return sorted((o.host, o.puerto, o.tipo) for o in objs)


# ------------------------------------------------------------------ lectura
def test_xml_normal(tmp_path):
    objs, notas = nmap.leer(archivo(tmp_path, NORMAL))
    t = {(o.host, o.puerto): o.tipo for o in objs}
    assert t[("web.ejemplo.mx", 22)] == "ssh" and t[("web.ejemplo.mx", 443)] == "tls" and t[("web.ejemplo.mx", 25)] == "smtp"
    assert t[("web.ejemplo.mx", 465)] == "tls" and ("web.ejemplo.mx", 80) not in t       # http en claro: no se revisa
    assert [t[("bd.ejemplo.mx", p)] for p in (5432, 3306, 389, 636, 3389)] == ["postgres", "mysql", "ldap", "ldaps", "rdp"]
    assert [t[("10.0.0.7", p)] for p in (8883, 5671, 9093, 21, 993, 143)] == ["mqtts", "amqps", "kafka", "ftp", "tls", "imap"]
    assert notas == {"hosts": 3, "abiertos": 16, "sin_reconocer": 1, "omitidos_tope": 0}


def test_sin_puertos_abiertos_o_hosts_caidos(tmp_path):
    t = xml(host("10.0.0.9", [puerto(22, estado="closed", servicio="ssh"), puerto(443, estado="filtered", servicio="https")]),
            host("10.0.0.10", [puerto(22, servicio="ssh")], estado="down"),
            host("10.0.0.11", [puerto(53, servicio="domain", proto="udp"), puerto(161, proto="udp")]),
            host("10.0.0.12", [puerto(4444, servicio="unknown")]))
    objs, notas = nmap.leer(archivo(tmp_path, t))
    assert objs == [] and notas["sin_reconocer"] == 1 and notas["hosts"] == 3
    assert nmap.leer(archivo(tmp_path, xml()))[0] == []


def test_nombre_del_host_user_ptr_ip(tmp_path):
    t = xml(host("10.0.0.1", [puerto(22)], nombre="ptr.mx", tipo="PTR"), host("10.0.0.2", [puerto(22)]),
            host("10.0.0.3", [puerto(22)], nombre="usuario.mx", tipo="user"))
    assert [o.host for o in nmap.leer(archivo(tmp_path, t))[0]] == ["ptr.mx", "10.0.0.2", "usuario.mx"]


def test_puerto_sin_servicio_usa_el_numero_y_duplicados_una_vez(tmp_path):
    t = xml(host("10.0.0.1", [puerto(443), puerto(443, servicio="https"), puerto(22), puerto(12345)]))
    objs, notas = nmap.leer(archivo(tmp_path, t))
    assert tipos(objs) == [("10.0.0.1", 22, "ssh"), ("10.0.0.1", 443, "tls")] and notas["sin_reconocer"] == 1


def test_ipv6(tmp_path):
    t = ('<nmaprun><host><status state="up"/><address addr="2001:db8::1" addrtype="ipv6"/>'
         f'<ports>{puerto(443, servicio="https", tunel="ssl")}</ports></host></nmaprun>')
    assert tipos(nmap.leer(archivo(tmp_path, t))[0]) == [("2001:db8::1", 443, "tls")]


# ------------------------------------------------------------------ archivos peligrosos o malos
@pytest.mark.parametrize("malo", [
    '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>',
    '<!DOCTYPE lolz [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>',
    '<!doctype nmaprun><nmaprun/>',
    '<nmaprun><!ENTITY x "y"></nmaprun>',
])
def test_xml_malicioso_se_rechaza(tmp_path, malo):
    with pytest.raises(nmap.NmapInvalido, match="DOCTYPE/ENTITY"):
        nmap.leer(archivo(tmp_path, malo))


def test_xml_enorme_se_rechaza_sin_leerlo(tmp_path, monkeypatch):
    monkeypatch.setattr(nmap, "MAX_BYTES", 2000)
    with pytest.raises(nmap.NmapInvalido, match="máximo"):
        nmap.leer(archivo(tmp_path, xml(*[host(f"10.0.{i // 250}.{i % 250}", [puerto(22)]) for i in range(60)])))


def test_tope_de_objetivos(tmp_path, monkeypatch):
    monkeypatch.setattr(nmap, "MAX_OBJETIVOS", 5)
    objs, notas = nmap.leer(archivo(tmp_path, xml(*[host(f"10.0.0.{i}", [puerto(22)]) for i in range(1, 9)])))
    assert len(objs) == 5 and notas["omitidos_tope"] == 3


@pytest.mark.parametrize("texto", ["no es xml", "<otra><cosa/></otra>", "<nmaprun><host>", ""])
def test_no_es_nmap_o_esta_roto(tmp_path, texto):
    with pytest.raises(nmap.NmapInvalido):
        nmap.leer(archivo(tmp_path, texto))
    with pytest.raises(nmap.NmapInvalido, match="no pude abrir"):
        nmap.leer(str(tmp_path / "no-existe.xml"))


def test_valores_raros_no_revientan(tmp_path):
    t = ('<nmaprun><host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/><ports>'
         '<port protocol="tcp" portid="abc"><state state="open"/></port><port protocol="tcp" portid="99999"><state state="open"/></port>'
         '<port protocol="tcp"><state state="open"/></port><port protocol="tcp" portid="22"/></ports></host>'
         '<host><address addr="x y" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>')
    assert nmap.leer(archivo(tmp_path, t))[0] == []


# ------------------------------------------------------------------ CLI: mismas protecciones y nunca corre nmap
def test_cli_pide_confirmar_y_respeta_maximo(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(inventario.time, "sleep", lambda s: None)
    f = archivo(tmp_path, NORMAL)
    assert main(["red", "--desde-nmap", f]) == 2 and "--confirmar-objetivos" in capsys.readouterr().err
    assert main(["red", "--desde-nmap", f, "--confirmar-objetivos", "--max-objetivos", "3"]) == 2
    assert "máximo es 3" in capsys.readouterr().err


def test_cli_xml_malo_y_sin_objetivos(tmp_path, capsys):
    assert main(["red", "--desde-nmap", archivo(tmp_path, '<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>')]) == 2
    assert "DOCTYPE/ENTITY" in capsys.readouterr().err
    assert main(["red", "--desde-nmap", archivo(tmp_path, xml(host("10.0.0.1", [puerto(80, servicio="http")])))]) == 2
    assert "no hay puertos abiertos" in capsys.readouterr().err


def test_cli_revisa_con_pausa_y_sin_correr_nmap(srv, tmp_path, capsys, monkeypatch):
    import subprocess
    pausas = []
    monkeypatch.setattr(inventario.time, "sleep", lambda s: pausas.append(s))
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no debe correr nada")))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no debe correr nada")))
    a, b = srv(), srv()
    f = archivo(tmp_path, xml(host("127.0.0.1", [puerto(a.puerto, servicio="https", tunel="ssl"), puerto(b.puerto, servicio="ssl")])))
    rc = main(["red", "--desde-nmap", f, "--confirmar-objetivos", "--json", str(tmp_path / "o.json")])
    assert rc in (0, 1) and pausas[:1] == [1.0] and set(pausas) == {1.0}   # R20.6: tambien se pausa entre los saludos por grupo                
    d = json.loads((tmp_path / "o.json").read_text())
    assert f"127.0.0.1:{a.puerto}" in d["objetivo"] and f"127.0.0.1:{b.puerto}" in d["objetivo"]
    assert "No se corrió nmap" in capsys.readouterr().err


def test_cli_se_junta_con_lista_y_reanuda(srv, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(inventario.time, "sleep", lambda s: None)
    a, b = srv(), srv()
    lista = tmp_path / "h.txt"
    lista.write_text(f"127.0.0.1:{a.puerto}\n")
    f = archivo(tmp_path, xml(host("127.0.0.1", [puerto(b.puerto, servicio="https", tunel="ssl")])))
    carpeta = str(tmp_path / "avance")
    main(["red", "--lista", str(lista), "--desde-nmap", f, "--confirmar-objetivos", "--reanudar", carpeta, "--json", str(tmp_path / "o.json")])
    d = json.loads((tmp_path / "o.json").read_text())
    assert f"127.0.0.1:{a.puerto}" in d["objetivo"] and f"127.0.0.1:{b.puerto}" in d["objetivo"]
    assert main(["red", "127.0.0.1:1", "--reanudar", carpeta]) == 2
