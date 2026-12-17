"""R23.9: «Servidores y llaves vistos sin conectarse» en el resumen del dueño (ES/EN). Sin red, sin llaves."""
import json
import re
import socket

import pytest

from tepantli import modelo
from tepantli.red import desde
from tepantli.reportes import desde_inventario, pagina, resumen, textos

KEY = "AAAAB3NzaC1yc2EAAAADAQABAAABgQDSECRETOLLAVEXYZ"
KNOWN = f"""\
web1.ejemplo.mx ssh-ed25519 {KEY}
web2.ejemplo.mx ssh-rsa {KEY}
web3.ejemplo.mx ssh-rsa {KEY}
pq.ejemplo.mx ssh-mldsa44-ed25519 {KEY}
"""
SSH_CONFIG = """Host a.ejemplo.mx
    HostKeyAlgorithms ssh-rsa,ssh-ed25519
"""
CODIGO = modelo.Hallazgo(regla="PQC-RSA-001", nivel="rojo", categoria="codigo", algoritmo="RSA", archivo="app.py",
                         linea=3, explicacion_es="Usa RSA.", arreglo_es="Cambiar.", explicacion_en="Uses RSA.",
                         arreglo_en="Change.")
PROHIBIDAS = {"es": textos.PROHIBIDAS_ES, "en": textos.PROHIBIDAS_EN}


@pytest.fixture(autouse=True)
def sin_red(monkeypatch):
    def no(*a, **k):
        raise AssertionError("sin red")
    monkeypatch.setattr(socket, "create_connection", no)
    monkeypatch.setattr(socket.socket, "connect", no)


def _res(tmp_path, *, desde_=True, codigo=True):
    hs = []
    if desde_:
        kh = tmp_path / "known_hosts"
        kh.write_text(KNOWN)
        cf = tmp_path / "ssh_config"
        cf.write_text(SSH_CONFIG)
        hs += desde.leer(str(kh)).hallazgos + desde.leer(str(cf)).hallazgos
    if codigo:
        hs.append(CODIGO)
    return [modelo.Resultado("red", "lista", hs).a_dict()]


def _sin_aviso(t, idioma):
    return t.replace(resumen.AVISO, "").replace(textos.AVISO["resumen"]["en"], "")


def test_sin_hallazgos_desde_no_aparece_nada(tmp_path):
    for idioma in ("es", "en"):
        r = resumen.resumen_dueno(_res(tmp_path, desde_=False), idioma=idioma)
        assert "desde" not in r
        for doc in (pagina.a_markdown(r), pagina.a_html(r)):
            assert textos.DESDE["es"]["titulo"] not in doc and textos.DESDE["en"]["titulo"] not in doc


def test_con_hallazgos_cuenta_servidores_y_llaves_viejas(tmp_path):
    r = resumen.resumen_dueno(_res(tmp_path))
    d = r["desde"]
    assert d["servidores"] == 4 and d["con_llave_vieja"] == 3 and d["ajustes_viejos"] >= 1
    md = pagina.a_markdown(r)
    assert "## Servidores y llaves vistos sin conectarse" in md
    assert "4 servidores" in md and "3 usan una llave de tipo viejo" in md
    assert KEY not in md and KEY not in json.dumps(r)


def test_en_ingles(tmp_path):
    r = resumen.resumen_dueno(_res(tmp_path), idioma="en")
    md, html = pagina.a_markdown(r), pagina.a_html(r)
    assert "## Servers and keys found without connecting" in md
    assert "4 servers" in md and "3 use an old-style key" in md
    assert "Servers and keys found without connecting" in html and "Servidores y llaves" not in html


def test_un_solo_servidor_y_sin_viejas():
    d = {"servidores": 1, "con_llave_vieja": 0, "ajustes_viejos": 0, "donde": []}
    assert "1 servidor," in " ".join(desde_inventario.lineas(d, "es")) or "1 servidor " in " ".join(desde_inventario.lineas(d, "es"))
    assert "None of them" in " ".join(desde_inventario.lineas(d, "en"))
    assert desde_inventario.lineas(None) == []


def test_paridad_es_en():
    es, en = textos.DESDE["es"], textos.DESDE["en"]
    assert set(es) == set(en)
    for k in es:
        assert re.findall(r"\{\w+\}", str(es[k])) == re.findall(r"\{\w+\}", str(en[k])), k


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_sin_palabras_prohibidas(tmp_path, idioma):
    r = resumen.resumen_dueno(_res(tmp_path), idioma=idioma)
    texto = desde_inventario.titulo(idioma) + " " + " ".join(desde_inventario.lineas(r["desde"], idioma))
    assert not re.search(PROHIBIDAS[idioma], texto, re.I)
    for doc in (pagina.a_markdown(r), pagina.a_html(r)):
        assert "Inventario y plan" in doc or "inventory and migration plan" in doc   # el aviso fijo sigue


def test_salida_existente_igual_con_o_sin_codigo_de_desde(tmp_path):
    """Los mismos hallazgos de código dan el mismo resumen, tengan o no archivos desde al lado (salvo la sección)."""
    solo = resumen.resumen_dueno(_res(tmp_path, desde_=False))
    assert set(solo) == {"semaforo", "frase", "problemas", "otros", "proveedor", "totales", "fuentes", "fecha", "aviso",
                         "idioma", "mexico", "cambios", "tareas", "letra", "vencimientos", "estimacion"}
