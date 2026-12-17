"""R42 (O-088): todo JSON que viene de un archivo del usuario o de un repo tiene tope de tamaño y de profundidad.

Se rechaza con un mensaje claro ES/EN (código de salida 2), nunca con un traceback ni un RecursionError."""
import json
import pathlib

import pytest

from tepantli import seguro
from tepantli.cli import main
from tepantli.seguro import JsonDemasiado, cargar_json_tope, cargar_json_texto

PROFUNDO = 100_000


@pytest.fixture
def profundo(tmp_path):
    p = tmp_path / "profundo.json"
    p.write_text("[" * PROFUNDO + "]" * PROFUNDO)
    return p


@pytest.fixture
def grande(tmp_path, monkeypatch):
    monkeypatch.setattr(seguro, "TOPE_JSON_BYTES", 2048)
    p = tmp_path / "grande.json"
    p.write_text(json.dumps({"herramienta": "pqc-scan", "hallazgos": [], "relleno": "x" * 5000}))
    return p


def test_funcion_normal_y_cadenas_con_corchetes(tmp_path):
    assert cargar_json_texto('{"a": ["[[[[", "]]]]", {"b": [1]}]}') == {"a": ["[[[[", "]]]]", {"b": [1]}]}
    assert cargar_json_texto(b'\xef\xbb\xbf{"a": 1}') == {"a": 1}
    p = tmp_path / "a.json"
    p.write_text('{"x": "\\"[[[["}')
    assert cargar_json_tope(p) == {"x": '"[[[['}
    # 300 corchetes dentro de una cadena no cuentan como profundidad
    assert cargar_json_texto(json.dumps(["[" * 300]), max_profundidad=5) == ["[" * 300]


def test_profundidad_justo_en_el_tope():
    assert cargar_json_texto("[" * 10 + "]" * 10, max_profundidad=10)
    with pytest.raises(JsonDemasiado):
        cargar_json_texto("[" * 11 + "]" * 11, max_profundidad=10)


def test_cien_mil_niveles_no_revienta(profundo):
    with pytest.raises(JsonDemasiado) as e:
        cargar_json_tope(profundo)
    assert "anidado" in e.value.es and "nested" in e.value.en and "profundo.json" in e.value.es
    # truncado (sin cerrar) y con llaves
    with pytest.raises(JsonDemasiado):
        cargar_json_texto('{"a":' * PROFUNDO)


def test_tope_de_bytes_lee_solo_max_mas_uno(tmp_path):
    p = tmp_path / "disperso.json"
    with open(p, "wb") as f:       # archivo disperso de 1 GB: no se lee entero
        f.seek(1024 ** 3)
        f.write(b"0")
    with pytest.raises(JsonDemasiado) as e:
        cargar_json_tope(p)
    assert "demasiado grande" in e.value.es and "too large" in e.value.en


def test_json_roto_sigue_siendo_valueerror(tmp_path):
    p = tmp_path / "roto.json"
    p.write_text("{no")
    with pytest.raises(ValueError) as e:
        cargar_json_tope(p)
    assert not isinstance(e.value, JsonDemasiado)


def _sin_traceback(capsys, codigo, *claves):
    sal = capsys.readouterr()
    assert codigo == 2
    assert "Traceback" not in sal.err and "RecursionError" not in sal.err
    for c in claves:
        assert c in sal.err
    return sal.err


@pytest.mark.parametrize("cmd", ["resumen-pr", "evidencia", "app-resumen"])
def test_comandos_con_resultado_profundo(cmd, profundo, tmp_path, capsys):
    if cmd == "resumen-pr":
        argv = ["resumen-pr", "--resultados", str(profundo)]
    elif cmd == "evidencia":
        argv = ["evidencia", "--salida", str(tmp_path / "ev"), str(profundo)]
    else:
        argv = ["resumen-pr", "--resultados", str(profundo), "--base", str(profundo), "--idioma", "en"]
    codigo = main(argv)
    err = _sin_traceback(capsys, codigo)
    assert "anidado" in err or "nested" in err or "No pude leer" in err or "could not read" in err


def test_resumen_pr_grande_es_en(grande, capsys):
    assert main(["resumen-pr", "--resultados", str(grande)]) == 2
    assert "demasiado grande" in capsys.readouterr().err
    assert main(["--idioma", "en", "resumen-pr", "--resultados", str(grande)]) == 2
    assert "too large" in capsys.readouterr().err


def test_cbom_unir_profundo(profundo, tmp_path, capsys):
    codigo = main(["cbom", "--unir", str(profundo), "--salida", str(tmp_path / "o.json")])
    _sin_traceback(capsys, codigo, "anidado")
    assert not (tmp_path / "o.json").exists()


def test_cbom_unir_grande(grande, tmp_path, capsys):
    codigo = main(["cbom", "--unir", str(grande), "--salida", str(tmp_path / "o.json")])
    _sin_traceback(capsys, codigo, "demasiado grande")
    assert not (tmp_path / "o.json").exists()


def test_red_anterior(profundo, grande):
    from tepantli.red import alertas
    with pytest.raises(JsonDemasiado):
        alertas.cargar_anterior(str(profundo))
    with pytest.raises(JsonDemasiado):
        alertas.cargar_anterior(str(grande))


def test_importar_profundo(profundo, capsys):
    codigo = main(["importar", str(profundo)])
    _sin_traceback(capsys, codigo, "anidado")


def test_historial_guardar(profundo, grande, tmp_path, capsys):
    from tepantli import historial
    for f in (profundo, grande):
        with pytest.raises(JsonDemasiado):
            historial.guardar(f, tmp_path / "h")


def test_leer_resultado_verificar_evidencia(profundo, grande):
    from tepantli.reportes import evidencia
    for f in (profundo, grande):
        with pytest.raises(evidencia.ErrorEvidencia) as e:
            evidencia.leer_resultado(f)
        assert e.value.args


def test_mcp_linea_profunda_no_tumba():
    from tepantli.mcp.protocolo import Servidor
    s = Servidor.__new__(Servidor)
    r = s.atender_linea(b"[" * PROFUNDO)
    assert r and r[0]["error"]["code"] == -32700


def test_licencia_profunda_no_lanza():
    from tepantli.app import licencia
    r = licencia.verificar(b"[" * 30000, llave_publica=object()) if hasattr(licencia, "verificar") else None
    assert r is None or r.estado == licencia.INVALIDA


def test_verificar_json_profundo_en_paquete():
    from tepantli import verificar
    mal = verificar._revisar_datos({"report-data.json": b"[" * PROFUNDO}, "es")[0]
    assert mal and "demasiado" in mal[0]
    mal = verificar._revisar_datos({"cbom.cdx.json": b"[" * PROFUNDO}, "en")[0]
    assert mal and "too" in mal[0]
