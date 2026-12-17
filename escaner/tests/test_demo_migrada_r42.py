"""O-090 (r42): demo «ya migrada» que llega a A o B, con red y servidores escaneados en 127.0.0.1.

Antes (`pruebas/demo/tienda`) E, a medio migrar (`tienda-avance`) C, migrada (`tienda-migrada` + su red guardada) A o B.
Rápidas y sin red: la red de la migrada es el resultado GUARDADO del laboratorio local. Solo la prueba que vuelve a medir
TLS en vivo necesita OpenSSL 3.5+ (TEPANTLI_OPENSSL o el del PATH) y se salta si no está.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import sys

import pytest

RAIZ = pathlib.Path(__file__).resolve().parents[2]
MUESTRAS = RAIZ / "ventas" / "muestras"
RED = RAIZ / "pruebas" / "demo" / "red-migrada"


def _cargar(nombre: str, ruta: pathlib.Path):
    spec = importlib.util.spec_from_file_location(nombre, ruta)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture(scope="module")
def regenerar():
    return _cargar("regenerar_muestras_r42", MUESTRAS / "regenerar.py")


@pytest.fixture(scope="module")
def medir():
    return _cargar("medir_red_migrada_r42", RED / "medir.py")


@pytest.fixture(scope="module")
def letras(regenerar):
    from tepantli.reportes.resumen import resumen_dueno
    return {
        "antes": resumen_dueno([regenerar.escanear()], {}, None, "es")["letra"],
        "medio": resumen_dueno([regenerar.escanear(regenerar.TIENDA_DESPUES)], {}, None, "es")["letra"],
        "migrada": resumen_dueno(regenerar.resultados_migrada(), {}, None, "es")["letra"],
        "migrada_solo_codigo": resumen_dueno([regenerar.escanear(regenerar.TIENDA_MIGRADA)], {}, None, "es")["letra"],
    }


def test_tres_letras(letras):
    assert letras["antes"]["letra"] == "E"
    assert letras["medio"]["letra"] == "C"
    assert letras["migrada"]["letra"] in ("A", "B")
    assert letras["antes"]["puntos"] > letras["medio"]["puntos"] > letras["migrada"]["puntos"]


def test_en_la_migrada_red_y_servidores_cuentan_y_no_topan(letras):
    m = letras["migrada"]
    assert m["sin_evidencia"] == [] and m["topes"] == [] and m["desglose"]["sin_evidencia"] == 0
    # sin la red guardada, la misma tienda queda con «red sin escanear»: la red es la que cuenta
    assert letras["migrada_solo_codigo"]["sin_evidencia"] == ["red"]
    assert letras["medio"]["sin_evidencia"] == ["red"]


def test_red_guardada_es_de_127_y_dice_de_donde_salio(regenerar):
    red = regenerar.red_migrada()
    assert red["tipo"] == "red"
    assert all(h["objetivo"].startswith("127.0.0.1:") for h in red["hallazgos"])
    lab = red["laboratorio"]
    assert "guardado" in lab["origen_es"] and "saved" in lab["origen_en"].lower()
    assert "no es OpenSSH" in lab["origen_es"] and "not OpenSSH" in lab["origen_en"]
    assert re.match(r"OpenSSL 3\.(5|[6-9])", lab["openssl"])
    vistos = {(h["regla"], h["nivel"], h["algoritmo"]) for h in red["hallazgos"]}
    assert ("PQC-TLS-KEX-001", "verde", "X25519MLKEM768") in vistos
    assert ("PQC-CERT-PQ-001", "verde", "ML-DSA-65") in vistos
    assert ("PQC-SSH-KEX-001", "verde", "mlkem768x25519-sha256") in vistos
    assert not any(h["nivel"] == "rojo" for h in red["hallazgos"])
    texto = json.dumps(red)
    assert "/home/" not in texto and "/tmp/" not in texto and "PRIVATE KEY" not in texto


def test_lo_que_no_se_migro_no_se_esconde(regenerar):
    """La llave de host SSH Ed25519 sale en amarillo en el código y en la red (no se maquilla la letra)."""
    codigo = regenerar.escanear(regenerar.TIENDA_MIGRADA)["hallazgos"]
    assert any(h["archivo"].endswith("sshd_config") and h["nivel"] == "amarillo" and "Ed25519" in h["algoritmo"]
               for h in codigo)
    red = regenerar.red_migrada()["hallazgos"]
    assert any(h["regla"] == "PQC-SSH-HOSTKEY-003" and h["nivel"] == "amarillo" for h in red)
    assert not any(h["nivel"] == "rojo" for h in codigo), "la migrada no debe tener rojos en su propio código"


def test_saludo_ssh_de_prueba_solo_en_127(medir):
    alg = medir.algoritmos_sshd()
    assert alg == {"kex": ["mlkem768x25519-sha256"], "host_key": ["ssh-ed25519"]}
    hs = medir.medir_ssh(alg)
    assert {(h.regla, h.nivel) for h in hs} == {("PQC-SSH-KEX-001", "verde"), ("PQC-SSH-HOSTKEY-003", "amarillo")}
    assert all(h.objetivo.startswith("127.0.0.1:") for h in hs)
    assert medir.HOST == "127.0.0.1"


def test_sin_openssl_35_no_mide_ni_toca_nada(medir, tmp_path):
    antes = (RED / "red-laboratorio.json").read_bytes()
    assert medir.main(["--openssl", str(tmp_path / "no-existe"), "--guardar"]) == 2
    assert (RED / "red-laboratorio.json").read_bytes() == antes


def _openssl_35():
    from tepantli.red import laboratorio
    import os
    det = laboratorio.detectar(os.environ.get("TEPANTLI_OPENSSL"))
    return det if det["listo"] and det["modo"] == "nativo" else None


def test_medir_en_vivo_da_lo_mismo_que_lo_guardado(medir):
    det = _openssl_35()
    if not det:
        pytest.skip("sin OpenSSL 3.5+ (TEPANTLI_OPENSSL o PATH): se usa el resultado guardado del laboratorio")
    vivo = medir.medir(det["ruta"])
    guardado = json.loads((RED / "red-laboratorio.json").read_text(encoding="utf-8"))
    clave = lambda r: sorted((h["regla"], h["nivel"], h["algoritmo"], h["objetivo"]) for h in r["hallazgos"])  # noqa: E731
    assert clave(vivo) == clave(guardado)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_junta_antes_despues_con_las_tres(idioma):
    t = (MUESTRAS / f"resumen-junta-antes-despues.{idioma}.html").read_text(encoding="utf-8")
    fila = re.search(r"<tr><th[^>]*>(?:Letra|Grade)</th>(.*?)</tr>", t).group(1)
    assert re.findall(r"<td>([A-E])</td>", fila)[:2] == ["E", "C"]
    assert re.findall(r"<td>([A-E])</td>", fila)[2] in ("A", "B")
    assert "127.0.0.1" in t and ("no OpenSSH" in t or "not OpenSSH" in t)
    assert ("guardado" in t) if idioma == "es" else ("saved" in t)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_reporte_migrada_dice_resultado_guardado(idioma):
    t = (MUESTRAS / f"reporte-dueno-migrada.{idioma}.html").read_text(encoding="utf-8")
    assert ("resultado guardado del laboratorio" in t) if idioma == "es" else ("saved lab result" in t)
    assert re.search(r"(Letra|Grade) [AB]:", t)


def test_regenerar_hace_las_tres_muestras(regenerar):
    import inspect
    src = inspect.getsource(regenerar.generar)
    for base in ("reporte-dueno.", "reporte-dueno-despues.", "reporte-dueno-migrada.", "resumen-junta-antes-despues."):
        assert base in src
    assert "regenerar.py" in (MUESTRAS / "regenerar.sh").read_text(encoding="utf-8")


@pytest.mark.parametrize("nombre", ["guion-demo-10-min.md", "guion-demo-10-min.en.md"])
def test_guion_usa_las_tres_sin_palabras_prohibidas(nombre):
    ruta = RAIZ / "ventas" / nombre
    if not ruta.is_file():  # el guion de ventas es interno: la copia pública solo lleva ventas/muestras/
        pytest.skip("guion interno, no va en la copia pública")
    t = ruta.read_text(encoding="utf-8")
    for f in ("reporte-dueno.", "reporte-dueno-despues.", "reporte-dueno-migrada.", "resumen-junta-antes-despues."):
        assert f in t, f
    assert "tienda-migrada" in t and "127.0.0.1" in t
    assert not re.search(r"certificad[oa]s?\b|\bcumple\b|garantizad|\bcertified\b|\bcomplies\b|\bguarantee", t, re.I)
    assert not re.search(r"clienteprueba", t, re.I)
    assert not re.search(r"(\$\s?\d|\bUSD\b|\bMXN\b|\bpesos\b|\bprecio\b|\bprice\b)", t, re.I)


@pytest.mark.parametrize("idioma", ["es", "en"])
def test_migrada_no_dice_vence_en_0_30_por_el_certificado_de_laboratorio(idioma):
    """El certificado de prueba del laboratorio vale 1 día: la muestra de venta no debe decir «vence en 0–30 días»."""
    guardado = json.loads((RED / "red-laboratorio.json").read_text(encoding="utf-8"))
    for h in guardado["hallazgos"]:
        assert "dias_restantes" not in (h.get("evidencia") or {})
    html = (MUESTRAS / f"reporte-dueno-migrada.{idioma}.html").read_text(encoding="utf-8")
    assert "0–30" not in html and "0-30" not in html
    marca = "SSH con saludo de prueba, no OpenSSH" if idioma == "es" else "SSH with a test greeting, not OpenSSH"
    assert marca in html
