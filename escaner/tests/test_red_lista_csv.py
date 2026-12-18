"""`pqc-scan red --lista` con CSV, `--reanudar` y resumen por grupo. Solo servidores locales 127.0.0.1."""
import json
import os
import stat
import sys

import pytest

from tepantli.cli import main
from tepantli.red import inventario
from test_inventario import lista, sin_pausa  # noqa: F401
from test_red import srv  # noqa: F401


def csv(tmp_path, texto, nombre="hosts.csv"):
    f = tmp_path / nombre
    f.write_text(texto, encoding="utf-8")
    return str(f)


# ------------------------------------------------------------------ lectura del CSV
def test_csv_con_encabezado_y_grupos(tmp_path):
    f = csv(tmp_path, "host,puerto,tipo,grupo\nweb.mx,8443,tls,producción\nbastion.mx,2222,ssh,oficina\n"
                      "mail.mx,,smtp,producción\n# comentario\n\nbd.mx,,,\n")
    objs = inventario.leer_lista(f)
    assert [(o.tipo, o.host, o.puerto, o.grupo) for o in objs] == [
        ("tls", "web.mx", 8443, "producción"), ("ssh", "bastion.mx", 2222, "oficina"),
        ("smtp", "mail.mx", 25, "producción"), ("tls", "bd.mx", 443, "")]


def test_csv_sin_encabezado_columnas_en_orden_y_bom(tmp_path):
    f = tmp_path / "x.csv"
    f.write_bytes("﻿a.mx,444,tls,uno\nb.mx\n".encode())
    objs = inventario.leer_lista(str(f))
    assert [(o.host, o.puerto, o.grupo) for o in objs] == [("a.mx", 444, "uno"), ("b.mx", 443, "")]


def test_csv_encabezado_en_otro_orden_y_coma_en_txt(tmp_path):
    objs = inventario.leer_lista(csv(tmp_path, "grupo,host\noficina,a.mx\n"))
    assert (objs[0].host, objs[0].grupo) == ("a.mx", "oficina")
    objs = inventario.leer_lista(lista(tmp_path, "a.mx,8443,tls,x\n"))        # .txt con comas: también se lee como CSV
    assert objs[0].puerto == 8443


def test_csv_con_errores_explica_todo_y_no_revisa_nada(tmp_path, capsys):
    f = csv(tmp_path, "host,puerto,tipo,grupo\nok.mx,443,tls,a\nmal.mx,abc,tls,a\nx.mx,1,telnet,a\n,443,tls,a\n"
                      "y.mx,99999,tls,a\nz.mx,1,tls,a,sobra\nw.mx,1,tls," + "g" * 50 + "\n")
    with pytest.raises(ValueError) as e:
        inventario.leer_lista(f)
    t = str(e.value)
    assert "6 línea(s) con error" in t and "línea 3" in t and "línea 4" in t and "línea 5" in t
    assert "no se revisó nada" in t
    assert main(["red", "--lista", f, "--confirmar-objetivos"]) == 2
    assert "línea 3" in capsys.readouterr().err


def test_csv_encabezado_raro_o_vacio(tmp_path):
    with pytest.raises(ValueError, match="encabezado"):
        inventario.leer_lista(csv(tmp_path, "host,color\na.mx,rojo\n"))
    with pytest.raises(ValueError, match="ningún objetivo"):
        inventario.leer_lista(csv(tmp_path, "host,puerto\n"))


def test_duplicados_se_quedan_una_vez(tmp_path):
    objs = inventario.leer_lista(csv(tmp_path, "a.mx,443,tls,uno\na.mx,443,tls,dos\n"))
    assert len(objs) == 1 and objs[0].grupo == "uno"


# ------------------------------------------------------------------ resumen por grupo
def test_resumen_por_grupo(srv, tmp_path, capsys, sin_pausa):
    import socket
    a = srv()                                              # RSA-2048: amarillo (firma, O-074)
    libre = socket.socket()
    libre.bind(("127.0.0.1", 0))
    cerrado = libre.getsockname()[1]
    libre.close()                                          # sin servidor: amarillo ("no se pudo conectar")
    f = csv(tmp_path, f"host,puerto,tipo,grupo\n127.0.0.1,{a.puerto},tls,producción\n"
                      f"127.0.0.1,{cerrado},tls,oficina\n")
    rc = main(["red", "--lista", f, "--confirmar-objetivos", "--json", str(tmp_path / "o.json")])
    out = capsys.readouterr().out
    assert "Resumen por grupo" in out
    lp = next(l for l in out.splitlines() if "producción:" in l)
    lo = next(l for l in out.splitlines() if "oficina:" in l)
    # O-074: el certificado RSA-2048 firma (amarillo); rojo solo si este OpenSSL no ofrece ML-KEM (intercambio clásico)
    rojo = any(h["nivel"] == "rojo" for h in json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["hallazgos"])
    assert lp.strip().startswith("ROJO" if rojo else "AMARILLO") and lo.strip().startswith("AMARILLO") and "1 servidor(es)" in lp
    assert rc == (1 if rojo else 3)
    d = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))
    assert {h["evidencia"]["grupo"] for h in d["hallazgos"] if h.get("evidencia", {}).get("grupo")} == {"producción", "oficina"}


def test_sin_grupos_no_hay_resumen(srv, tmp_path, capsys, sin_pausa):
    a = srv()
    main(["red", "--lista", lista(tmp_path, f"127.0.0.1:{a.puerto}\n")])
    assert "Resumen por grupo" not in capsys.readouterr().out


def test_resumen_grupos_funcion():
    from tepantli.modelo import Hallazgo
    h = lambda n: Hallazgo(regla="X", nivel=n, categoria="tls", algoritmo="a", explicacion_es="e", arreglo_es="a")  # noqa: E731
    o = lambda g, p: inventario.Objetivo("tls", "h", p, g)  # noqa: E731
    r = inventario.resumen_grupos([(o("p", 1), [h("verde")]), (o("p", 2), [h("amarillo")]), (o("", 3), [h("verde")])])
    assert [(x["grupo"], x["semaforo"], x["servidores"]) for x in r] == [("p", "amarillo", 2), ("(sin grupo)", "verde", 1)]
    assert r[0]["peores"] == ["h:2"]


# ------------------------------------------------------------------ protecciones
def test_mismas_protecciones_con_csv(srv, tmp_path, capsys, sin_pausa):
    a, b = srv(), srv()
    f = csv(tmp_path, f"127.0.0.1,{a.puerto}\n127.0.0.1,{b.puerto}\n")
    assert main(["red", "--lista", f]) == 2 and "--confirmar-objetivos" in capsys.readouterr().err
    assert main(["red", "--lista", f, "--confirmar-objetivos", "--max-objetivos", "1"]) == 2
    main(["red", "--lista", f, "--confirmar-objetivos"])
    assert sin_pausa[:1] == [1.0] and set(sin_pausa) == {1.0}   # R20.6: tambien entre saludos por grupo


def test_reanudar_sin_lista_es_error(capsys):
    assert main(["red", "127.0.0.1:1", "--reanudar"]) == 2
    assert "--reanudar solo sirve con --lista" in capsys.readouterr().err


# ------------------------------------------------------------------ cortar a la mitad y reanudar
@pytest.fixture
def tres(srv, tmp_path):
    ss = [srv(), srv(), srv()]
    f = csv(tmp_path, "host,puerto,tipo,grupo\n" + "".join(f"127.0.0.1,{s.puerto},tls,g{i % 2}\n" for i, s in enumerate(ss)))
    return f, ss, str(tmp_path / "avance")


ORIGINAL = inventario.escanear_objetivo


def contar(monkeypatch, corta_en=None, error=KeyboardInterrupt):
    llamadas = []
    orig = ORIGINAL

    def falso(o, timeout, versiones=False, pausa=0.0):
        if corta_en is not None and len(llamadas) == corta_en:
            raise error()
        llamadas.append(o.puerto)
        return orig(o, timeout, versiones=versiones, pausa=pausa)
    monkeypatch.setattr(inventario, "escanear_objetivo", falso)
    return llamadas


@pytest.mark.parametrize("error", [KeyboardInterrupt, RuntimeError])
def test_cortar_y_reanudar(tres, tmp_path, capsys, sin_pausa, monkeypatch, error):
    f, ss, carpeta = tres
    llam = contar(monkeypatch, corta_en=2, error=error)
    args = ["red", "--lista", f, "--confirmar-objetivos", "--reanudar", carpeta, "--json", str(tmp_path / "o.json")]
    if error is KeyboardInterrupt:
        assert main(args) == 130
        assert "--reanudar" in capsys.readouterr().err
    else:
        assert main(args) == 2
    assert len(llam) == 2
    arch = list((tmp_path / "avance").glob("*.json"))
    assert len(arch) == 1 and len(json.loads(arch[0].read_text(encoding="utf-8"))["hechos"]) == 2
    # segunda corrida: solo falta el tercero, y el resultado final trae los 3
    llam2 = contar(monkeypatch)
    main(args)
    assert llam2 == [ss[2].puerto]
    assert "Reanudando: 2 de 3" in capsys.readouterr().err
    d = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))
    assert {h["objetivo"] for h in d["hallazgos"] if h.get("categoria") == "certificado"} >= \
        {f"127.0.0.1:{s.puerto}" for s in ss}
    assert not list((tmp_path / "avance").glob("*.json"))       # terminó: no queda avance


@pytest.mark.skipif(sys.platform == "win32", reason="los permisos 0600/0700 son de POSIX; en Windows os.stat no los refleja (R33, O-035)")
def test_el_avance_es_privado_y_sin_datos_sensibles(tres, tmp_path, capsys, sin_pausa, monkeypatch):
    f, ss, carpeta = tres
    contar(monkeypatch, corta_en=1)
    main(["red", "--lista", f, "--confirmar-objetivos", "--reanudar", carpeta])
    arch = next((tmp_path / "avance").glob("*.json"))
    assert stat.S_IMODE(os.stat(arch).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / "avance").st_mode) == 0o700
    t = arch.read_text(encoding="utf-8")
    assert "PRIVATE" not in t and "fragmento" not in t
    assert set(json.loads(t)) == {"version", "versiones", "hechos"}


def test_avance_roto_o_de_otra_opcion_se_ignora(tres, tmp_path, capsys, sin_pausa, monkeypatch):
    f, ss, carpeta = tres
    contar(monkeypatch, corta_en=1)
    main(["red", "--lista", f, "--confirmar-objetivos", "--reanudar", carpeta])
    arch = next((tmp_path / "avance").glob("*.json"))
    # otra opción (--versiones): no se reutiliza lo anterior
    assert inventario.cargar_avance(str(arch), True) == {}
    arch.write_text("{esto no es json")
    llam = contar(monkeypatch)
    main(["red", "--lista", f, "--confirmar-objetivos", "--reanudar", carpeta])
    assert len(llam) == 3


def test_sin_reanudar_no_se_guarda_nada(tres, tmp_path, capsys, sin_pausa, monkeypatch):
    f, ss, carpeta = tres
    monkeypatch.chdir(tmp_path)
    main(["red", "--lista", f, "--confirmar-objetivos"])
    assert not (tmp_path / ".pqc").exists()


def test_lista_editada_solo_reusa_lo_que_sigue_en_la_lista(tres, tmp_path, capsys, sin_pausa, monkeypatch):
    f, ss, carpeta = tres
    contar(monkeypatch, corta_en=2)
    main(["red", "--lista", f, "--confirmar-objetivos", "--reanudar", carpeta])
    (tmp_path / "hosts.csv").write_text(f"host,puerto\n127.0.0.1,{ss[1].puerto}\n127.0.0.1,{ss[2].puerto}\n", encoding="utf-8")
    llam = contar(monkeypatch)
    main(["red", "--lista", f, "--confirmar-objetivos", "--reanudar", carpeta])
    assert llam == [ss[2].puerto]


# ------------------------------------------------------------------ R45: --reanudar con hallazgos rojos y grises
def test_avance_con_rojo_y_gris_se_reusa(tmp_path):
    """R45 (CI de Windows): con un OpenSSL sin ML-KEM el servidor de prueba da un ROJO; `a_dict` le agrega `gravedad`
    (y a un gris `estado`) y `Hallazgo(**d)` fallaba, así que `--reanudar` volvía a revisar todo. Ahora se reusa."""
    from tepantli.modelo import Hallazgo
    rojo = Hallazgo(regla="PQC-TLS-KEX-002", nivel="rojo", categoria="tls", algoritmo="X25519",
                    explicacion_es="e", arreglo_es="a", objetivo="h:1")
    gris = Hallazgo(regla="PQC-RED-CONN-001", nivel="amarillo", categoria="tls", algoritmo="?",
                    explicacion_es="e", arreglo_es="a", objetivo="h:2")
    assert "gravedad" in rojo.a_dict() and gris.a_dict().get("estado") == "no_confirmado"
    o1, o2 = inventario.Objetivo("tls", "h", 1, "g"), inventario.Objetivo("tls", "h", 2, "")
    ruta = str(tmp_path / "avance" / "x.json")
    inventario.guardar_avance(ruta, [(o1, [rojo]), (o2, [gris])], False)
    previos = inventario.cargar_avance(ruta, False)
    assert previos == {("tls", "h", 1): [rojo], ("tls", "h", 2): [gris]}
    assert previos[("tls", "h", 2)][0].es_gris and previos[("tls", "h", 1)][0].a_dict() == rojo.a_dict()
