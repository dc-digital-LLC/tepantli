"""R22.1: `arreglar pendientes` y `arreglar plan` incluyen los manifiestos de dependencias (Python, Node, Java)."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.codigo.escaner import escanear_ruta
from tepantli.migracion import pendientes as P
from tepantli.migracion.plan import construir, texto

POM = """<project>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.70</version>
    </dependency>
  </dependencies>
</project>
"""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pom.xml").write_text(POM)
    (tmp_path / "requirements.txt").write_text("pycryptodome==3.20.0\n")
    (tmp_path / "package.json").write_text('{"dependencies": {"node-forge": "^1.3.1"}}\n')
    res = {"objetivo": str(tmp_path), "hallazgos": [h.to_dict() if hasattr(h, "to_dict") else vars(h)
                                                     for h in escanear_ruta(tmp_path)]}
    (tmp_path / "res.json").write_text(json.dumps(res, default=str))
    return tmp_path, res


def test_reunir_distingue_arreglable_y_guia(repo):
    _, res = repo
    it = {x["archivo"]: x for x in P.reunir(res)}
    assert it["pom.xml"]["estado"] == "pendiente" and it["pom.xml"]["tipo"] == "deps-java"
    assert it["requirements.txt"]["estado"] == "a_mano" and it["requirements.txt"]["tipo"] == "deps-python"
    assert it["package.json"]["estado"] == "a_mano" and it["package.json"]["tipo"] == "deps-node"


def test_plan_comando_exacto_y_guia(repo):
    tmp, res = repo
    pasos = {p["archivo"]: p for p in construir(res, "es", "2026-12-13")["pasos"]}
    pom = pasos["pom.xml"]
    assert any("pqc-scan arreglar dependencias pom.xml --copia" in a for a in pom["antes"])
    assert any("pqc-scan arreglar dependencias pom.xml --aplicar" in a for a in pom["antes"])
    assert pom["aplicar"]
    for n in ("requirements.txt", "package.json"):
        assert pasos[n]["aplicar"] is None
        assert any("Solo guía" in a for a in pasos[n]["antes"])
    assert "pip" in texto(res, "es", "2026-12-13") and "pip" in texto(res, "en", "2026-12-13")


def test_pendientes_lista_y_plan_no_aplican_nada(repo, capsys):
    tmp, _ = repo
    antes = {p.name: p.read_bytes() for p in tmp.iterdir()}
    assert main(["arreglar", "pendientes", "--resultados", "res.json"]) == 0
    out = capsys.readouterr().out
    assert "[deps-java] pom.xml" in out and "[deps-python] requirements.txt" in out and "[deps-node] package.json" in out
    assert main(["arreglar", "plan", "--resultados", "res.json"]) == 0
    assert {p.name: p.read_bytes() for p in tmp.iterdir()} == antes and not (tmp / ".pqc").exists()


def test_aplicar_exige_diff_y_la_guia_no_cambia(repo, capsys):
    tmp, res = repo
    n = {x["archivo"]: x["n"] for x in P.reunir(res)}
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", str(n["pom.xml"])]) == 2
    assert "1.70" in (tmp / "pom.xml").read_text()
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--uno", str(n["pom.xml"])]) == 0
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", str(n["pom.xml"])]) == 0
    assert "<version>1.79</version>" in (tmp / "pom.xml").read_text()
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", str(n["requirements.txt"])]) == 0
    assert (tmp / "requirements.txt").read_text() == "pycryptodome==3.20.0\n"
