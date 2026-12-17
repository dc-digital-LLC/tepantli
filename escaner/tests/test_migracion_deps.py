"""R21.4: `arreglar dependencias` en Python, Node y Java: diff, copia, aplicar, deshacer, sin cambios y guía cuando no hay versión con fuente."""
from __future__ import annotations

import pytest

from tepantli.cli import main
from tepantli.codigo.escaner import escanear_texto
from tepantli.migracion import adivinar_tipo, proponer

POM = """\
<project>
  <dependencies>
    <!-- viejo -->
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>1.70</version>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcpkix-jdk18on</artifactId>
      <version>[1.60,1.70)</version>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk15on</artifactId>
      <version>1.70</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13</version>
    </dependency>
  </dependencies>
</project>
"""
GRADLE = """\
dependencies {
    implementation 'org.bouncycastle:bcprov-jdk18on:1.72'   // viejo
    implementation "org.bouncycastle:bcprov-jdk18on:1.79"
    implementation "org.bouncycastle:bcpkix-jdk18on:1.70.+"
    implementation 'com.google.guava:guava:33.0.0-jre'
}
"""
REQ = """\
# deps
pycryptodome==3.10.1   # RSA
requests>=2.0
pqcrypto
"""
PYPROJECT = """\
[project]
name = "x"
dependencies = [
  "rsa>=4.0",   # RSA
  "requests",
]
"""
PACKAGE = """\
{
  "name": "x",
  "dependencies": {
    "node-rsa": "^1.1.1",
    "express": "^4.0.0"
  }
}
"""


def test_pom_sube_solo_bouncycastle_con_version_simple():
    p = proponer("deps-java", POM)
    o, n = POM.splitlines(), p.nuevo.splitlines()
    assert [i for i, (a, b) in enumerate(zip(o, n)) if a != b] == [6]
    assert n[6] == "      <version>1.79</version>" and "<!-- viejo -->" in p.nuevo and "[1.60,1.70)" in p.nuevo
    av = " ".join(p.avisos)
    assert "bcpkix-jdk18on" in av and "jdk15on" in av and p.a_mano and "puede cambiar APIs" in av
    assert not [h for h in escanear_texto(p.nuevo, "pom.xml") if h.regla == "PQC-DEP-002" and h.linea < 9]


def test_gradle_sube_solo_version_simple_y_conserva_comentario():
    p = proponer("deps-java", GRADLE)
    n = p.nuevo.splitlines()
    assert n[1] == "    implementation 'org.bouncycastle:bcprov-jdk18on:1.79'   // viejo"
    assert n[2:] == GRADLE.splitlines()[2:] and p.a_mano and "bcpkix-jdk18on" in " ".join(p.avisos)
    assert not proponer("deps-java", p.nuevo).hay_cambios


def test_crlf():
    for t in (POM, GRADLE):
        c = proponer("deps-java", t.replace("\n", "\r\n")).nuevo
        assert "1.79" in c and "\n" not in c.replace("\r\n", "")


@pytest.mark.parametrize("tipo,texto,paquete", [("deps-python", REQ, "pycryptodome"), ("deps-python", PYPROJECT, "rsa"),
                                                ("deps-node", PACKAGE, "node-rsa")])
def test_python_y_node_sin_version_con_fuente_son_guia(tipo, texto, paquete):
    p = proponer(tipo, texto)
    assert not p.hay_cambios and p.nuevo == texto and p.a_mano
    av = " ".join(p.avisos)
    assert paquete in av and "por confirmar" in av and "solo guía" in av
    assert "pqcrypto" not in av and "requests" not in av and "express" not in av


def test_archivo_sin_cambios():
    p = proponer("deps-python", "requests\nflask\n")
    assert not p.hay_cambios and not p.a_mano and not p.avisos
    p = proponer("deps-java", POM.replace("1.70", "1.80").replace("[1.60,", "[1.79,").replace("jdk15on", "jdk18on"))
    assert not p.hay_cambios


def test_adivina_tipo_por_nombre():
    for nombre, tipo in (("requirements.txt", "deps-python"), ("requirements-dev.in", "deps-python"), ("pyproject.toml", "deps-python"),
                         ("package.json", "deps-node"), ("pom.xml", "deps-java"), ("build.gradle", "deps-java"), ("build.gradle.kts", "deps-java")):
        assert adivinar_tipo(nombre, "") == tipo


def test_flujo_diff_copia_aplicar_deshacer(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "pom.xml"
    f.write_text(POM)
    antes = f.read_bytes()
    assert main(["arreglar", "dependencias", "pom.xml"]) == 0
    s = capsys.readouterr().out
    assert "-      <version>1.70</version>" in s and "+      <version>1.79</version>" in s and f.read_bytes() == antes
    assert main(["arreglar", "dependencias", "pom.xml", "--copia", "prueba"]) == 0
    assert f.read_bytes() == antes and "1.79" in (tmp_path / "prueba" / "pom.xml").read_text()
    assert main(["arreglar", "dependencias", "pom.xml", "--aplicar"]) == 0
    assert "<version>1.79</version>" in f.read_text() and list(tmp_path.glob("pom.xml.pqc-respaldo-*"))
    assert main(["arreglar", "dependencias", "pom.xml", "--deshacer"]) == 0
    assert f.read_bytes() == antes
    capsys.readouterr()


def test_flujo_guia_no_escribe_y_nombre_desconocido(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "requirements.txt").write_text(REQ)
    assert main(["arreglar", "dependencias", "requirements.txt", "--aplicar"]) == 0
    s = capsys.readouterr().out
    assert "Nada que cambiar" in s and "pycryptodome" in s and not list(tmp_path.glob("*.pqc-respaldo-*"))
    (tmp_path / "otro.txt").write_text("x")
    assert main(["arreglar", "dependencias", "otro.txt"]) != 0
