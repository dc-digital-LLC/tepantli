"""Catálogo único de textos ES/EN de los reportes (R8.13)."""
import re

from tepantli.reportes import avance, eua, guia_proveedores, mexico, plan, reglas, resumen, resumen_en, tecnico
from tepantli.reportes import textos as T


def _planas(obj, ruta=""):
    """Todas las cadenas de un valor anidado, con su ruta."""
    if isinstance(obj, str):
        yield ruta, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _planas(v, f"{ruta}/{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _planas(v, f"{ruta}[{i}]")


def test_toda_clave_es_tiene_su_en():
    for nombre in ("MESES", "ROTULO_CUANDO", "CUANDO", "ETAPAS", "CALENDARIO"):
        d = getattr(T, nombre)
        assert set(d) == {"es", "en"}, nombre
        if isinstance(d["es"], dict):
            assert set(d["es"]) == set(d["en"]), nombre
        elif isinstance(d["es"], (tuple, list)):
            assert len(d["es"]) == len(d["en"]), nombre
    assert set(T.REEMPLAZOS) == {"es", "en"}
    assert T.AVISO["resumen"].keys() == T.AVISO["guia"].keys() == {"es", "en"}
    assert "en" in T.AVISO["eua"]                       # el aviso de EUA solo existe en inglés
    for sid in ("S0", "S1", "S2", "S3", "S4"):
        assert sid in T.ETAPAS["es"] and sid in T.ETAPAS["en"] and set(T.ESTADO_ETAPA_EN) >= {"S0", "S4"}
    # los marcadores {…} de cada texto español están también en su par inglés
    for k in T.CUANDO["es"]:
        assert re.findall(r"\{\w+\}", T.CUANDO["es"][k]) == re.findall(r"\{\w+\}", T.CUANDO["en"][k]), k
    for k in T.CALENDARIO["es"]:
        assert re.findall(r"\{\w+\}", str(T.CALENDARIO["es"][k])) == re.findall(r"\{\w+\}", str(T.CALENDARIO["en"][k])), k


def test_los_modulos_usan_el_catalogo_sin_copias():
    assert resumen.AVISO is T.AVISO["resumen"]["es"] and resumen_en.AVISO is T.AVISO["resumen"]["en"]
    assert eua.DISCLAIMER is T.AVISO["eua"]["en"] and reglas.AVISO_EN is resumen_en.AVISO
    assert reglas.AVISO_ES is resumen.AVISO                 # un solo aviso en español (antes REGLAS.md decía «Esto es un…»)
    assert guia_proveedores.AVISO_ES is T.AVISO["guia"]["es"] and guia_proveedores.AVISO_EN is T.AVISO["guia"]["en"]
    assert resumen.MESES is T.MESES["es"] and resumen_en.MESES is T.MESES["en"]
    assert plan.TEXTO_ES is T.ETAPAS["es"] and plan._TEXTO_EN is T.ETAPAS["en"]
    assert eua.MOSCA_EN is T.MOSCA_EN and eua.STATUS_EN is T.ESTADO_ETAPA_EN
    assert mexico.SIN_OBLIGACION is T.MEXICO["sin_obligacion"]
    from tepantli.reportes import calendario
    assert calendario._T is T.CALENDARIO
    assert avance._T["es"]["cuando"] == T.ROTULO_CUANDO["es"] and avance._T["en"]["cuando"] == T.ROTULO_CUANDO["en"]


def test_ninguna_frase_de_promesa_fuera_del_aviso():
    avisos = [v for _, v in _planas(T.AVISO)]
    for idioma, rx in (("es", re.compile(T.PROHIBIDAS_ES, re.I)), ("en", re.compile(T.PROHIBIDAS_EN, re.I))):
        for nombre in ("ETAPAS", "CUANDO", "MEXICO", "CALENDARIO", "FORMULA_ES", "FORMULA_EN", "MOSCA_ES", "MOSCA_EN",
                       "NOTA_METODO_EN", "ESTADO_ETAPA_EN", "ROTULO_CUANDO"):
            v = getattr(T, nombre)
            if isinstance(v, dict) and set(v) == {"es", "en"}:
                v = v[idioma]
            for ruta, txt in _planas(v):
                limpio = txt
                for a in avisos:
                    limpio = limpio.replace(a, "")
                assert not rx.search(limpio), (nombre, ruta, txt)
    # todos los avisos dicen que no es certificación ni garantía
    for ruta, a in _planas(T.AVISO):
        assert re.search(r"(?i)no es una certificaci[oó]n|not a certification", a), ruta


def test_neutralizar_igual_que_antes():
    assert resumen.sin_promesas("El certificado cumple; garantía de cumplimiento certificados") == \
        "La credencial digital está alineado; seguridad de requisitos credenciales digitales".replace("La ", "El ")
    assert eua.neutral("Certified and compliant, non-compliant; guarantee") == "validated and aligned, not aligned; assurance"
    assert T.suave("certificado y cumple") == "credencial digital y cumple"


# --- Las salidas no cambian: huellas de referencia tomadas ANTES de juntar los textos (datos de ClientePrueba) ---------------
import hashlib
import json
import pathlib

RAIZ = pathlib.Path(__file__).resolve().parents[2]
REFERENCIA = pathlib.Path(__file__).with_name("referencia_textos.json")


def _salidas():
    from tepantli.reportes.pagina import a_html, a_markdown
    c = RAIZ / "pruebas" / "clienteprueba"
    res = [json.loads((c / n).read_text(encoding="utf-8")) for n in ("2026-12-11-codigo.json", "2026-12-11-manual.json")]
    exc = json.loads((c / "excepciones.json").read_text(encoding="utf-8"))
    out = {}
    for i in ("es", "en"):
        r = resumen.resumen_dueno(res, exc, idioma=i)
        out[f"resumen-{i}.md"], out[f"resumen-{i}.html"] = a_markdown(r), a_html(r)
        d = tecnico.datos(res, exc, None, None, None, i)
        out[f"tecnico-{i}.md"] = tecnico.a_markdown(d)
        from tepantli.reportes import calendario
        dc = calendario.datos(res, exc, None, i, 5)
        out[f"ruta-{i}.ics"], out[f"ruta-{i}.csv"] = calendario.a_ics(dc), calendario.a_csv(dc)
        out[f"guia-{i}.md"] = guia_proveedores.a_markdown(guia_proveedores.datos(
            json.loads((RAIZ / "escaner" / "tepantli" / "datos" / "proveedores-mx.json").read_text(encoding="utf-8")), None, i))
    return out


def test_salidas_iguales_a_la_referencia():
    esperado = json.loads(REFERENCIA.read_text(encoding="utf-8"))
    actual = {k: hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in _salidas().items()}
    assert actual == esperado, [k for k in esperado if actual.get(k) != esperado[k]]
