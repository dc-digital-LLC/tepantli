"""R17.7: `pqc-scan app --zip` y `verificar-manifiesto` sobre el .zip."""
import hashlib
import json
import zipfile

import pytest

from tepantli.cli import main
from tepantli.reportes import manifiesto as M

CODIGO = "SENTINELA_ZIP = RSA.generate(2048)"


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.py").write_text(f"{CODIGO}\n", encoding="utf-8")
    assert main(["codigo", str(tmp_path / "repo"), "--json", str(tmp_path / "r.json")]) in (0, 1)
    assert main(["app", "--resultados", str(tmp_path / "r.json"), "--historial", str(tmp_path / "h"),
                 "--salida", str(tmp_path / "out"), "--zip"]) == 0
    return tmp_path


def test_zip_valido_con_manifiesto_y_sin_codigo(app):
    z = app / "out.zip"
    assert z.is_file()
    with zipfile.ZipFile(z) as zf:
        assert zf.testzip() is None
        nombres = zf.namelist()
        assert nombres[0] == M.NOMBRE and "index.html" in nombres
        assert nombres == [M.NOMBRE] + sorted(n for n in nombres if n != M.NOMBRE)
        for n in nombres:
            assert not n.startswith("/") and ".." not in n
            assert not (set(n.split("/")) & M.PARTES_PROHIBIDAS) and not n.endswith(".py")
            assert CODIGO.encode() not in zf.read(n) and b"SENTINELA_ZIP" not in zf.read(n)
        assert all(i.date_time == M.FECHA_ZIP for i in zf.infolist())
        # el manifiesto de adentro coincide con lo que trae el zip
        esperado = M._analizar(zf.read(M.NOMBRE).decode())
        for n, h in esperado.items():
            assert hashlib.sha256(zf.read(n)).hexdigest() == h


def test_reproducible_byte_a_byte(app):
    a = (app / "out.zip").read_bytes()
    M.escribir_zip(app / "out", app / "otra" / "copia.zip")
    assert (app / "otra" / "copia.zip").read_bytes() == a
    import os
    os.utime(app / "out" / "index.html", (1, 1))          # otra fecha de archivo: mismo zip
    M.escribir_zip(app / "out", app / "tercera.zip")
    assert (app / "tercera.zip").read_bytes() == a


def test_verificar_manifiesto_acepta_zip(app, capsys):
    assert main(["verificar-manifiesto", str(app / "out.zip")]) == 0
    assert "Todo coincide" in capsys.readouterr().out
    # un zip alterado se detecta
    malo = app / "malo.zip"
    with zipfile.ZipFile(app / "out.zip") as src, zipfile.ZipFile(malo, "w") as dst:
        for i in src.infolist():
            datos = src.read(i.filename)
            if i.filename == "index.html":
                datos += b"<!-- cambio -->"
            dst.writestr(i, datos)
        dst.writestr("extra.txt", "x")
    r = M.verificar(malo)
    assert r["cambiados"] == ["index.html"] and r["sobran"] == ["extra.txt"]
    assert main(["verificar-manifiesto", str(malo)]) == 1


def test_zip_inseguro_o_sin_manifiesto(app):
    raro = app / "raro.zip"
    with zipfile.ZipFile(raro, "w") as z:
        z.writestr(M.NOMBRE, M.AVISO + "\n")
        z.writestr("../fuera.txt", "x")
    with pytest.raises(ValueError):
        M.verificar(raro)
    sin = app / "sin.zip"
    with zipfile.ZipFile(sin, "w") as z:
        z.writestr("a.txt", "x")
    with pytest.raises(FileNotFoundError):
        M.verificar(sin)
    assert main(["verificar-manifiesto", str(sin)]) == 2


def test_nunca_empaqueta_historial_pqc_ni_codigo(app, capsys):
    out = app / "out"
    for rel, contenido in ((".pqc/historial/x.json", "{}"), ("historial/a.json", "{}"), ("src/a.py", CODIGO),
                           ("crudo.json", json.dumps({"herramienta": "pqc-scan", "hallazgos": []})),
                           ("frag.json", '{"fragmento": "x"}')):
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(contenido, encoding="utf-8")
        M.escribir(out)
        with pytest.raises(ValueError):
            M.escribir_zip(out, app / "no.zip")
        assert not (app / "no.zip").exists()
        p.unlink()
    M.escribir(out)
    with pytest.raises(ValueError):
        M.escribir_zip(out, out / "dentro.zip")          # no dentro de la propia carpeta


def test_nombre_y_empresa(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    h = tmp_path / "p" / ".pqc" / "historial"
    h.mkdir(parents=True)
    (h / "a.json").write_text(json.dumps({"herramienta": "pqc-scan", "version": "x", "tipo": "codigo", "objetivo": "p",
                                          "fecha": "2026-12-01T10:00:00+00:00", "hallazgos": []}), encoding="utf-8")
    assert main(["app", "--proyectos", f"Tienda={tmp_path / 'p'}", "--salida", str(tmp_path / "e"), "--zip", "paquete.zip",
                 "--idioma", "en"]) == 0
    with zipfile.ZipFile(tmp_path / "paquete.zip") as z:
        n = z.namelist()
        assert M.NOMBRE in n and not any(".pqc" in x or "historial" in x for x in n)
    assert main(["verificar-manifiesto", str(tmp_path / "paquete.zip")]) == 0
    # sin --zip no se escribe nada
    assert main(["app", "--historial", str(tmp_path / "hh"), "--salida", str(tmp_path / "s")]) == 0
    assert not (tmp_path / "s.zip").exists()
