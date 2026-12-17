"""R15.3: salida SARIF 2.1.0 de `pqc-scan codigo --formato sarif` (estructura, niveles, rutas y privacidad)."""
from __future__ import annotations

import json
import re
import pathlib

import yaml

from tepantli.cli import main

RAIZ = pathlib.Path(__file__).resolve().parents[2]
SECRETO = "SECRETO_SARIF_91827"


def _proyecto(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text(
        f"import hashlib\nclave = '{SECRETO}'\nh = hashlib.md5(clave.encode())\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("h = hashlib.md5(b'x')  # " + SECRETO + "\n", encoding="utf-8")
    return tmp_path


def _sarif(tmp_path, *extra):
    salida = tmp_path.parent / (tmp_path.name + ".sarif")
    main(["codigo", str(tmp_path), "--formato", "sarif", "--salida", str(salida), *extra])
    return salida.read_text(encoding="utf-8"), json.loads(salida.read_text(encoding="utf-8"))


def test_estructura(tmp_path):
    _, d = _sarif(_proyecto(tmp_path))
    assert d["version"] == "2.1.0" and d["$schema"].endswith("sarif-2.1.0.json")
    run = d["runs"][0]
    drv = run["tool"]["driver"]
    assert drv["name"] == "pqc-scan" and "informationUri" not in drv  # opcional en SARIF; sin URL pública decidida no se pone
    ids = {r["id"] for r in drv["rules"]}
    assert ids and len(ids) == len(drv["rules"])
    for r in drv["rules"]:
        assert r["shortDescription"]["text"] and r["help"]["text"]
        assert r["defaultConfiguration"]["level"] in {"error", "warning", "note"}
    assert run["results"]
    for r in run["results"]:
        assert r["ruleId"] in ids and r["level"] in {"error", "warning", "note"} and r["message"]["text"]
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] and loc["region"]["startLine"] >= 1


def test_niveles_y_rutas(tmp_path):
    _, d = _sarif(_proyecto(tmp_path))
    res = d["runs"][0]["results"]
    prod = [r for r in res if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/a.py"]
    assert any(r["level"] == "error" for r in prod)          # rojo -> error
    prueba = [r for r in res if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "tests/test_x.py"]
    assert prueba and all(r["level"] != "error" for r in prueba)  # pruebas: como máximo warning
    for r in res:
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri and not uri.startswith(("/", "./")) and str(tmp_path) not in uri
    _, d2 = _sarif(tmp_path, "--prefijo", "app")
    assert all(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("app/")
               for r in d2["runs"][0]["results"])


def test_verde_no_se_incluye(tmp_path):
    (tmp_path / "b.py").write_text("x = 'ML-KEM-768'\nimport hashlib\nhashlib.md5(b'')\n", encoding="utf-8")
    from tepantli.codigo.escaner import escanear_ruta
    from tepantli.codigo import salidas
    from tepantli.modelo import Resultado
    hs = escanear_ruta(str(tmp_path))
    d = salidas.sarif(Resultado(tipo="codigo", objetivo=str(tmp_path), hallazgos=hs))
    assert len(d["runs"][0]["results"]) == len([h for h in hs if h.nivel != "verde"])


def test_sin_texto_del_codigo(tmp_path):
    texto, d = _sarif(_proyecto(tmp_path), "--incluir-fragmento")
    assert SECRETO not in texto and "hashlib.md5(clave" not in texto
    for prohibido in ("snippet", "contextRegion", "fragmento", "endColumn", "startColumn"):
        assert prohibido not in texto


def test_formato_necesita_salida(tmp_path, capsys):
    assert main(["codigo", str(_proyecto(tmp_path)), "--formato", "sarif"]) == 2
    assert "--salida" in capsys.readouterr().err


def test_accion_input_sarif_apagado_por_defecto():
    d = yaml.safe_load((RAIZ / ".github" / "actions" / "pqc-scan" / "action.yml").read_text(encoding="utf-8"))
    assert d["inputs"]["sarif"]["default"] == "false" and d["inputs"]["subir-sarif"]["default"] == "false"
    # R19.3: la subida existe pero solo corre si el programador la prende, y la acción de GitHub va fijada por SHA
    subir = [p for p in d["runs"]["steps"] if "upload-sarif" in p.get("uses", "")]
    assert len(subir) == 1 and "inputs.subir-sarif == 'true'" in subir[0]["if"]
    assert re.fullmatch(r"github/codeql-action/upload-sarif@[0-9a-f]{40}", subir[0]["uses"])
    assert subir[0]["with"] == {"sarif_file": "pqc.sarif"}


# ---------------------------------------------------------------- R19.7: límites de GitHub (recorte por severidad)
def _enorme(n_rojos, n_amarillos):
    from tepantli.modelo import Hallazgo, Resultado
    hs = []
    for i in range(n_amarillos):  # los amarillos van primero a propósito: el recorte debe ordenar, no cortar al final
        hs.append(Hallazgo("PQC-SHA-001", "amarillo", "codigo", "SHA-1", "x", "y", archivo=f"a/{i}.py", linea=i + 1))
    for i in range(n_rojos):
        hs.append(Hallazgo("PQC-RSA-001", "rojo", "codigo", "RSA-2048", "x", "y", archivo=f"b/{i}.py", linea=i + 1))
    return Resultado(tipo="codigo", objetivo=".", hallazgos=hs)


def test_recorta_por_severidad_rojo_primero():
    from tepantli.codigo import salidas
    res = _enorme(n_rojos=3000, n_amarillos=60000)
    d = salidas.sarif(res)
    rs = d["runs"][0]["results"]
    assert len(rs) == salidas.MAX_RESULTADOS_SARIF == 5000
    assert sum(r["level"] == "error" for r in rs) == 3000      # todos los rojos entraron
    assert sum(r["level"] == "warning" for r in rs) == 2000
    assert salidas.sarif_omitidos(d) == 58000
    assert d["runs"][0]["properties"]["pqcOmitidosPorNivel"] == {"warning": 58000}
    assert len(d["runs"]) <= salidas.MAX_RUNS_SARIF
    assert salidas._tam_gzip(d) <= salidas.MAX_BYTES_SARIF_GZIP


def test_si_hay_mas_rojos_que_el_limite_se_van_rojos_pero_ninguno_amarillo():
    from tepantli.codigo import salidas
    d = salidas.sarif(_enorme(n_rojos=7000, n_amarillos=10))
    rs = d["runs"][0]["results"]
    assert len(rs) == 5000 and all(r["level"] == "error" for r in rs)
    assert salidas.sarif_omitidos(d) == 2010


def test_sin_pasarse_no_hay_aviso_ni_propiedades():
    from tepantli.codigo import salidas
    d = salidas.sarif(_enorme(5, 5))
    assert "properties" not in d["runs"][0] and salidas.sarif_omitidos(d) == 0 and len(d["runs"][0]["results"]) == 10


def test_recorta_por_tamano_comprimido():
    from tepantli.codigo import salidas
    res = _enorme(2000, 2000)
    completo = salidas._tam_gzip(salidas.sarif(res))
    d = salidas.sarif(res, max_bytes_gzip=completo // 3)
    assert salidas._tam_gzip(d) <= completo // 3
    rs = d["runs"][0]["results"]
    assert 0 < len(rs) < 4000 and salidas.sarif_omitidos(d) == 4000 - len(rs)
    assert rs[0]["level"] == "error"
    # las reglas que ya no se usan no se escriben
    assert {r["id"] for r in d["runs"][0]["tool"]["driver"]["rules"]} == {r["ruleId"] for r in rs}


def test_cli_avisa_cuantos_quedaron_fuera(tmp_path, capsys, monkeypatch):
    from tepantli.codigo import salidas
    monkeypatch.setattr(salidas, "MAX_RESULTADOS_SARIF", 2)
    # el valor por defecto se enlaza al definir la función: se pasa explícito vía envoltura
    original = salidas.sarif
    monkeypatch.setattr(salidas, "sarif", lambda res, prefijo="": original(res, prefijo, max_resultados=2))
    p = _proyecto(tmp_path)
    md = tmp_path.parent / (tmp_path.name + ".md")
    main(["codigo", str(p), "--formato", "sarif", "--salida", str(tmp_path.parent / "o.sarif"), "--markdown", str(md)])
    d = json.loads((tmp_path.parent / "o.sarif").read_text(encoding="utf-8"))
    fuera = salidas.sarif_omitidos(d)
    assert fuera >= 1 and len(d["runs"][0]["results"]) == 2
    assert f"Aviso: el SARIF solo lleva los hallazgos más graves" in capsys.readouterr().err
    assert f"**{fuera}** quedaron fuera" in md.read_text(encoding="utf-8")
