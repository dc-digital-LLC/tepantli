"""R35 / O-065 #16: el estado «desconocido» cuenta. Nunca «todo verde» con activos sin clasificar."""
import json

import pytest

from tepantli import desconocido as d
from tepantli.modelo import Hallazgo, Resultado, semaforo
from tepantli.reportes.resumen import resumen_dueno
from tepantli.recursos import paquete


def _h(nivel="verde", estado=None, alg="X"):
    ev = {"estado": estado} if estado else {}
    return Hallazgo(regla="PQC-CODE-900", nivel=nivel, categoria="codigo", algoritmo=alg, explicacion_es="e",
                    arreglo_es="a", archivo="a.py", linea=1, evidencia=ev)


def test_desconocido_verde_sube_a_amarillo():
    assert _h("verde", "desconocido").nivel == "amarillo"
    assert _h("verde").nivel == "verde"
    assert _h("rojo", "desconocido").nivel == "rojo"


def test_semaforo_nunca_verde_con_desconocidos():
    assert semaforo([_h("verde"), _h("verde", "desconocido")]) == "amarillo"
    r = Resultado("codigo", ".", [_h("verde"), _h("verde", "desconocido")]).a_dict()
    assert r["resumen"]["semaforo"] != "verde"


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_resumen_dueno_no_dice_todo_verde(idioma):
    """FALLA si el resumen da «verde» (o su frase de «todo bien») con un activo desconocido, aunque llegue como verde."""
    res = Resultado("codigo", ".", [_h("verde")]).a_dict()
    res["hallazgos"].append({**_h("verde").a_dict(), "linea": 2, "evidencia": {"estado": "desconocido"}})   # JSON viejo: verde crudo
    s = resumen_dueno([res], idioma=idioma)
    assert s["semaforo"] != "verde"
    assert s["desconocidos"] == 1
    assert "bien por ahora" not in s["frase"] and "fine for now" not in s["frase"]
    sin = resumen_dueno([Resultado("codigo", ".", [_h("verde")]).a_dict()], idioma=idioma)
    assert sin["semaforo"] == "verde" and "desconocidos" not in sin


def test_nombres_por_igualdad_no_por_subcadena():
    assert d.nombre_conocido("ML-KEM") and d.nombre_conocido("ml_kem") and d.nombre_conocido("AES")
    assert d.nombre_conocido("SHA-1")
    assert not d.nombre_conocido("RSA-2048-algo")   # contiene "RSA" pero no es igual
    assert not d.nombre_conocido("AESX") and not d.nombre_conocido("") and not d.nombre_conocido(None)


def test_lista_sale_de_cryptography_defs():
    enum = json.loads(paquete("cyclonedx", "cryptography-defs.schema.json").read_text(encoding="utf-8"))[
        "definitions"]["algorithmFamiliesEnum"]["enum"]
    assert len(d.familias_conocidas()) >= len(enum) - 3 and len(enum) > 50
