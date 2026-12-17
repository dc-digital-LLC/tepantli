"""O-051: las muestras de venta (ventas/muestras/) coinciden con lo guardado y no llevan nada que no deban."""
from __future__ import annotations

import importlib.util
import pathlib
import re
import sys

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
MUESTRAS = RAIZ / "ventas" / "muestras"
ARCHIVOS = sorted(f"{b}.{i}.{e}" for b in ("reporte-dueno", "resumen-junta", "reporte-dueno-despues", "reporte-dueno-migrada",
                                          "resumen-junta-antes-despues") for i in ("es", "en") for e in ("html", "pdf"))


@pytest.fixture(scope="module")
def regeneradas(tmp_path_factory):
    spec = importlib.util.spec_from_file_location("regenerar_muestras", MUESTRAS / "regenerar.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    salida = tmp_path_factory.mktemp("muestras")
    m.generar(salida)
    return salida


def test_coinciden_con_lo_guardado(regeneradas):
    for n in ARCHIVOS:
        assert (MUESTRAS / n).read_bytes() == (regeneradas / n).read_bytes(), f"{n} cambió: corre ventas/muestras/regenerar.sh"


def test_son_deterministas(regeneradas, tmp_path):
    spec = importlib.util.spec_from_file_location("regenerar_muestras2", MUESTRAS / "regenerar.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.generar(tmp_path)
    for n in ARCHIVOS:
        assert (tmp_path / n).read_bytes() == (regeneradas / n).read_bytes()


def _texto(ruta: pathlib.Path) -> str:
    return ruta.read_bytes().decode("latin-1")      # el PDF es texto WinAnsi sin comprimir de forma legible solo en parte


def _plano(ruta: pathlib.Path) -> str:
    import zlib
    datos = ruta.read_bytes()
    if ruta.suffix != ".pdf":
        return datos.decode("utf-8")
    # el PDF crudo sin los bytes comprimidos (que pueden parecer texto por casualidad) + cada flujo ya descomprimido
    partes = [re.sub(rb"stream\r?\n.*?\r?\nendstream", b"stream endstream", datos, flags=re.S).decode("latin-1")]
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", datos, re.S):
        try:
            partes.append(zlib.decompress(m.group(1)).decode("latin-1"))
        except zlib.error:
            pass
    return "\n".join(partes)


@pytest.mark.parametrize("nombre", ARCHIVOS)
def test_sin_palabras_ni_rutas_prohibidas(nombre):
    t = _plano(MUESTRAS / nombre)
    assert not re.search(r"certificad[oa]s?\b", t, re.I), "no se promete 'certificado'"
    assert not re.search(r"clienteprueba", t, re.I)
    assert not re.search(r"(\$\s?\d|\bUSD\b|\bMXN\b|\bpesos\b|\bprecio|\bprice\b|\bpricing\b)", t, re.I), "sin precios"
    assert not re.search(r"(/home/|/root/|/tmp/|/Users/|[A-Za-z]:\\\\|wt/reportes)", t), "sin rutas de esta máquina"
    assert str(RAIZ) not in t


@pytest.mark.parametrize("nombre", ARCHIVOS)
def test_llevan_marca_y_aviso(nombre):
    t = _plano(MUESTRAS / nombre)
    assert "Tepantli" in t
    if nombre.endswith(".html"):
        assert ("No es una certificación" in t) or ("not a certification" in t)


def test_resumen_junta_es_de_una_pagina():
    for i in ("es", "en"):
        for base in ("resumen-junta", "resumen-junta-antes-despues"):
            assert len(re.findall(rb"/Type /Page\b", (MUESTRAS / f"{base}.{i}.pdf").read_bytes())) == 1


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_misma_unidad_sin_temas_repetidos_y_ti_en_mayusculas(idioma):
    """r34: «temas (lugares)» en todos los documentos, ningún tema dos veces, «TI» nunca en minúscula."""
    import re as _re
    from tepantli.reportes.resumen import resumen_dueno, revisado
    sys.path.insert(0, str(MUESTRAS))
    import regenerar
    r = resumen_dueno([regenerar.escanear()], {}, None, idioma)
    titulos = [p["titulo"] for p in r["problemas"] + r["otros"]]
    assert len(titulos) == len(set(titulos)), titulos
    t = r["totales"]
    unidad = f"{t['problemas']} " + ("temas" if idioma == "es" else "topics")
    assert unidad in r["frase"] and unidad in revisado(t, idioma)
    assert str(t["hallazgos"]) in r["frase"]
    texto = " ".join(p["que_hacer"] for p in r["problemas"] + r["otros"])
    assert not _re.search(r"\b(ti|it team)\b", texto) and "Pásale" not in texto and "Pass this on" not in texto


def test_demo_avance_da_d_o_mejor_y_la_de_antes_sigue_en_e():
    """r38: la demo «a medio migrar» sale D o mejor (con la red sin escanear dicha y la llave de host Ed25519 a la vista), la de antes sigue en E."""
    from tepantli.reportes.resumen import resumen_dueno
    sys.path.insert(0, str(MUESTRAS))
    import regenerar
    antes = resumen_dueno([regenerar.escanear()], {}, None, "es")["letra"]
    despues = resumen_dueno([regenerar.escanear(regenerar.TIENDA_DESPUES)], {}, None, "es")["letra"]
    assert antes["letra"] == "E"
    assert despues["letra"] in ("B", "C", "D")
    hall = regenerar.escanear(regenerar.TIENDA_DESPUES)["hallazgos"]
    assert any(h["archivo"].endswith("sshd_config") and "Ed25519" in h.get("algoritmo", h.get("titulo", "")) for h in hall), \
        "la llave de host Ed25519 real no debe esconderse para mejorar la letra"
    assert despues["sin_evidencia"] == ["red"], "la red no se escaneó y la letra debe decirlo"
    assert despues["puntos"] < antes["puntos"]


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_antes_y_despues_lado_a_lado(idioma):
    t = _plano(MUESTRAS / f"resumen-junta-antes-despues.{idioma}.html")
    assert ("Antes y después" if idioma == "es" else "Before and after") in t
    assert "<th>E</th>" not in t and "<td>E</td>" in t and any(f"<td>{x}</td>" in t for x in "BCD")
