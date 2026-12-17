"""MANIFIESTO.sha256 y `pqc-scan verificar-manifiesto` (R10.6)."""
import json
import re
import shutil
import subprocess
import sys

import pytest

from tepantli.cli import main
from tepantli.reportes import manifiesto as M
from test_app_multi import _escaneo, _h
from test_reporte_eua import _generar


def _app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = tmp_path / "r.json"
    r.write_text(json.dumps(_escaneo([_h("PQC-RSA-001", "rojo", "a.py")], "x")), encoding="utf-8")
    salida = tmp_path / "app"
    assert main(["app", "--resultados", str(r), "--salida", str(salida), "--historial", str(tmp_path / "no")]) == 0
    return salida


def test_app_y_eua_escriben_el_manifiesto(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    assert (app / M.NOMBRE).is_file() and (app / "eua" / M.NOMBRE).is_file()
    _generar(tmp_path)
    assert (tmp_path / "out" / M.NOMBRE).is_file()


def test_formato_estable_y_compatible_con_sha256sum(tmp_path, monkeypatch):
    app = _app(tmp_path, monkeypatch)
    texto = (app / M.NOMBRE).read_text(encoding="utf-8")
    lineas = texto.splitlines()
    assert lineas[0].startswith("#") and "no es una firma" in lineas[0] and "certificación" in lineas[0]
    datos = [l for l in lineas if not l.startswith("#")]
    assert all(re.fullmatch(r"[0-9a-f]{64}  \S.*", l) for l in datos)
    rutas = [l[66:] for l in datos]
    assert rutas == sorted(rutas) and M.NOMBRE not in rutas and "index.html" in rutas
    assert "\r" not in texto and texto.endswith("\n")
    if shutil.which("sha256sum"):
        r = subprocess.run(["sha256sum", "-c", M.NOMBRE], cwd=app, capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 0, r.stdout + r.stderr
    antes = texto
    M.escribir(app)                                            # sin fechas: el mismo contenido siempre
    assert (app / M.NOMBRE).read_text(encoding="utf-8") == antes


def test_verifica_sin_cambios_cambiados_faltan_sobran(tmp_path, monkeypatch, capsys):
    app = _app(tmp_path, monkeypatch)
    assert main(["verificar-manifiesto", str(app)]) == 0
    assert "Todo coincide" in capsys.readouterr().out
    (app / "index.html").write_text("cambiado", encoding="utf-8")
    (app / "assistant.html").unlink(missing_ok=True)
    (app / "asistente.html").unlink(missing_ok=True)
    (app / "nuevo.txt").write_text("x", encoding="utf-8")
    assert main(["verificar-manifiesto", str(app)]) == 1
    salida = capsys.readouterr().out
    assert "Cambiados: 1" in salida and "index.html" in salida
    assert "Faltan: 1" in salida and "Sobran (no están en el manifiesto): 1" in salida and "nuevo.txt" in salida
    assert "no es una firma ni una certificación" in salida
    r = M.verificar(app)
    assert r["cambiados"] == ["index.html"] and r["sobran"] == ["nuevo.txt"] and r["faltan"]


def test_sin_manifiesto_es_error_claro(tmp_path, capsys):
    assert main(["verificar-manifiesto", str(tmp_path)]) == 2
    assert "MANIFIESTO.sha256" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="crea un archivo con '\\' en el nombre ('ñ\\x.txt'), que en Windows es separador de carpeta y no es un nombre válido")
def test_nombres_raros_y_manifiesto_alterado(tmp_path):
    (tmp_path / "a b.txt").write_text("1", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "ñ\\x.txt").write_text("2", encoding="utf-8")
    M.escribir(tmp_path)
    r = M.verificar(tmp_path)
    assert sorted(r["sin_cambios"]) == ["a b.txt", "sub/ñ\\x.txt"] and not (r["cambiados"] or r["faltan"] or r["sobran"])
    (tmp_path / M.NOMBRE).write_text("basura\n", encoding="utf-8")
    with pytest.raises(ValueError):
        M.leer(tmp_path)


def test_empresa_tambien_lleva_manifiesto(tmp_path, monkeypatch):
    for n in ("A", "B"):
        h = tmp_path / n / ".pqc" / "historial"
        h.mkdir(parents=True)
        (h / "a.json").write_text(json.dumps(_escaneo([_h("PQC-RSA-001", "rojo", "a.py")], n)), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["app", "--salida", str(tmp_path / "e"), "--proyectos", f"A={tmp_path / 'A'}", f"B={tmp_path / 'B'}"]) == 0
    assert M.verificar(tmp_path / "e")["cambiados"] == [] and (tmp_path / "e" / "a" / M.NOMBRE).is_file()
    assert main(["verificar-manifiesto", str(tmp_path / "e")]) == 0
