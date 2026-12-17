"""`--permitidos` en `red` y `dominio`: sin red (el socket está bloqueado) y con el escaneo reemplazado por un registro."""
import socket

import pytest

from tepantli.cli import main
from tepantli.red import correo, dominio, inventario, permitidos, tls


@pytest.fixture(autouse=True)
def sin_internet(monkeypatch):
    def bloqueado(*a, **k):
        raise AssertionError("la prueba intentó usar la red")
    monkeypatch.setattr(socket.socket, "connect", bloqueado)
    monkeypatch.setattr(socket, "create_connection", bloqueado)
    monkeypatch.setattr(socket, "getaddrinfo", bloqueado)


@pytest.fixture
def vistos(monkeypatch):
    v = []
    monkeypatch.setattr(inventario, "escanear_objetivo", lambda o, *a, **k: v.append((o.host, o.puerto)) or [])
    monkeypatch.setattr(tls, "escanear", lambda host, puerto, *a, **k: v.append((host, puerto)) or [])
    monkeypatch.setattr(inventario.time, "sleep", lambda s: None)
    return v


def arch(tmp_path, texto, nombre="permitidos.txt"):
    f = tmp_path / nombre
    f.write_text(texto, encoding="utf-8")
    return str(f)


LISTA = "# servidores propios\n\nweb.ejemplo.com\n*.interno.ejemplo.com\n10.0.0.5\n192.168.1.0/24\n  \n2001:db8::/32  # v6\n"


# ------------------------------------------------------------------ comparación
@pytest.mark.parametrize("host,ok", [
    ("web.ejemplo.com", True), ("WEB.Ejemplo.COM", True), ("web.ejemplo.com.", True),
    ("api.interno.ejemplo.com", True), ("a.b.interno.ejemplo.com", True), ("API.INTERNO.EJEMPLO.COM", True),
    ("interno.ejemplo.com", False),                       # el comodín es solo de subdominios
    ("interno.ejemplo.com.evil.com", False), ("evilinterno.ejemplo.com", False), ("web.ejemplo.com.evil.com", False),
    ("xweb.ejemplo.com", False), ("otro.ejemplo.com", False), (".interno.ejemplo.com", False), ("", False),
    ("10.0.0.5", True), ("10.0.0.6", False), ("192.168.1.77", True), ("192.168.2.1", False),
    ("2001:db8::1", True), ("2001:dead::1", False), ("::ffff:192.168.1.7", False),
    ("010.0.0.5", False),
])
def test_permite(tmp_path, host, ok):
    assert permitidos.cargar(arch(tmp_path, LISTA)).permite(host) is ok


def test_nombre_no_pasa_por_cidr_ni_ip_por_nombre(tmp_path):
    p = permitidos.cargar(arch(tmp_path, "10.0.0.0/8\nweb.ejemplo.com\n"))
    assert not p.permite("localhost") and not p.permite("web.ejemplo.com.10.0.0.1")


@pytest.mark.parametrize("linea", ["*", "*.com", "web.*.com", "host:443", "10.0.0.0/33", "a b", "http://x.com", "-x.com"])
def test_entradas_invalidas(tmp_path, linea):
    with pytest.raises(permitidos.PermitidosInvalido):
        permitidos.cargar(arch(tmp_path, f"web.ejemplo.com\n{linea}\n"))


# ------------------------------------------------------------------ red
def test_red_dentro_sin_confirmar(tmp_path, vistos, capsys):
    a = arch(tmp_path, LISTA)
    objs = ["web.ejemplo.com", "api.interno.ejemplo.com:8443", "10.0.0.5", "192.168.1.9"]
    assert main(["red", *objs, "--permitidos", a, "--timeout", "1"]) in (0, 1)
    assert sorted(vistos) == sorted([("web.ejemplo.com", 443), ("api.interno.ejemplo.com", 8443), ("10.0.0.5", 443), ("192.168.1.9", 443)])


def test_red_reemplaza_confirmar_con_mas_de_20(tmp_path, vistos):
    a = arch(tmp_path, "*.ejemplo.com\n")
    objs = [f"h{i}.ejemplo.com" for i in range(25)]
    assert main(["red", *objs, "--permitidos", a, "--max-objetivos", "30"]) in (0, 1)
    assert len(vistos) == 25
    assert main(["red", *objs, "--max-objetivos", "30"]) == 2     # sin la opción, todo sigue igual


def test_red_conserva_el_maximo(tmp_path, vistos, capsys):
    a = arch(tmp_path, "*.ejemplo.com\n")
    objs = [f"h{i}.ejemplo.com" for i in range(4)]
    assert main(["red", *objs, "--permitidos", a, "--max-objetivos", "3"]) == 2
    assert "el máximo es 3" in capsys.readouterr().err and vistos == []


def test_red_rechaza_fuera_y_no_conecta_a_nadie(tmp_path, vistos, capsys):
    a = arch(tmp_path, LISTA)
    rc = main(["red", "web.ejemplo.com", "interno.ejemplo.com.evil.com", "evilinterno.ejemplo.com", "8.8.8.8", "--permitidos", a])
    err = capsys.readouterr().err
    assert rc == 2 and vistos == []
    for malo in ("interno.ejemplo.com.evil.com", "evilinterno.ejemplo.com", "8.8.8.8"):
        assert malo in err
    assert "3 objetivo(s) fuera de la lista" in err and "sin resolver DNS" in err


def test_red_rechazo_en_ingles(tmp_path, vistos, capsys):
    a = arch(tmp_path, LISTA)
    assert main(["--idioma", "en", "red", "8.8.8.8", "--permitidos", a]) == 2
    err = capsys.readouterr().err
    assert "outside the allow list" in err and "8.8.8.8" in err and "nothing was scanned" in err and "fuera de la lista" not in err


def test_red_rechaza_tambien_ssh_starttls_y_lista(tmp_path, vistos, capsys):
    a = arch(tmp_path, "web.ejemplo.com\n")
    lst = arch(tmp_path, "web.ejemplo.com\nmalo.com ssh\n", "inv.txt")
    assert main(["red", "--ssh", "malo1.com", "--permitidos", a]) == 2
    assert main(["red", "--starttls", "smtp", "malo2.com", "--permitidos", a]) == 2
    assert main(["red", "--lista", lst, "--permitidos", a]) == 2
    assert "malo.com" in capsys.readouterr().err and vistos == []


def test_red_lista_dentro_sin_confirmar(tmp_path, vistos):
    a = arch(tmp_path, "*.ejemplo.com\n10.0.0.0/24\n")
    lst = arch(tmp_path, "a.ejemplo.com\nb.ejemplo.com ssh\n10.0.0.4:8443\n", "inv.txt")
    assert main(["red", "--lista", lst, "--permitidos", a]) in (0, 1)
    assert len(vistos) == 3
    assert main(["red", "--lista", lst]) == 2                    # sin la opción pide --confirmar-objetivos


@pytest.mark.parametrize("contenido", [None, "", "\n# solo comentarios\n   \n"])
def test_red_archivo_ausente_o_vacio(tmp_path, vistos, capsys, contenido):
    ruta = str(tmp_path / "no-existe.txt") if contenido is None else arch(tmp_path, contenido)
    assert main(["red", "web.ejemplo.com", "--permitidos", ruta]) == 2
    err = capsys.readouterr().err
    assert "No se escaneó nada" in err and vistos == []


def test_red_archivo_ilegible(tmp_path, vistos, capsys):
    f = tmp_path / "bin.txt"
    f.write_bytes(b"\xff\xfe\x00\x80")
    assert main(["red", "web.ejemplo.com", "--permitidos", str(f)]) == 2
    assert main(["red", "web.ejemplo.com", "--permitidos", str(tmp_path)]) == 2   # una carpeta
    assert vistos == []


def test_red_sin_la_opcion_igual_que_antes(tmp_path, vistos):
    assert main(["red", "cualquiera.com", "otro.org"]) in (0, 1)
    assert sorted(vistos) == [("cualquiera.com", 443), ("otro.org", 443)]


# ------------------------------------------------------------------ dominio
def test_dominio_dentro_fuera(tmp_path, vistos, capsys):
    a = arch(tmp_path, "ejemplo.com\n*.ejemplo.com\n")
    assert main(["dominio", "ejemplo.com", "www.ejemplo.com", "--permitidos", a]) in (0, 1)
    assert sorted(h for h, _ in vistos) == ["ejemplo.com", "www.ejemplo.com"]
    vistos.clear()
    assert main(["dominio", "ejemplo.com", "ejemplo.com.evil.com", "--permitidos", a]) == 2
    assert vistos == [] and "ejemplo.com.evil.com" in capsys.readouterr().err


def test_dominio_sin_opcion_pide_confirmar(vistos):
    assert main(["dominio", "a.com", "b.com"]) == 2 and vistos == []


def test_dominio_archivo_ausente(tmp_path, vistos):
    assert main(["dominio", "a.com", "--permitidos", str(tmp_path / "x")]) == 2 and vistos == []


def test_correo_mx_fuera_de_la_lista_no_se_conecta(tmp_path, monkeypatch, capsys):
    # el MX viene del DNS: sin estar en la lista no se abre ninguna conexión SMTP
    monkeypatch.setattr(correo, "_consulta", lambda *a, **k: {})
    monkeypatch.setattr(correo, "leer_mx", lambda r: [(10, "mx.otro.com"), (20, "mx.ejemplo.com")])
    monkeypatch.setattr(correo, "leer_txt", lambda r: [])
    monkeypatch.setattr(correo.dns, "resolvedor_del_sistema", lambda: "127.0.0.1")
    conectados = []
    monkeypatch.setattr(correo, "revisar_mx", lambda host, *a, **k: conectados.append(host) or [])
    p = permitidos.cargar(arch(tmp_path, "*.ejemplo.com\n"))
    _hs, resumen = correo.revisar("ejemplo.com", permitido=p.permite)
    assert conectados == ["mx.ejemplo.com"] and resumen["fuera_lista"] == ["mx.otro.com"]
    assert "mx.otro.com" in capsys.readouterr().err
    conectados.clear()
    correo.revisar("ejemplo.com")
    assert conectados == ["mx.otro.com", "mx.ejemplo.com"]
