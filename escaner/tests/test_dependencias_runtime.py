"""Versión del lenguaje sin TLS híbrido (R19.26): Go, Node, Python y Java. Código inventado."""
from __future__ import annotations

from tepantli.codigo.dependencias import es_manifiesto, escanear_manifiesto
from tepantli.codigo.escaner import escanear_archivo, escanear_ruta


def dep(nombre, texto):
    return [(h.regla, h.nivel, h.linea) for h in escanear_manifiesto(nombre, texto, nombre)
            if h.regla in ("PQC-DEP-030", "PQC-DEP-031", "PQC-DEP-032", "PQC-DEP-033", "PQC-DEP-034", "PQC-DEP-035")]


def test_se_reconocen_los_archivos():
    for n in (".nvmrc", ".node-version", ".python-version", ".java-version"):
        assert es_manifiesto(n), n


# ------------------------------------------------------------------ Go
def test_go_menor_a_124_amarillo():
    assert dep("go.mod", "module x\n\ngo 1.23\n") == [("PQC-DEP-030", "amarillo", 3)]
    assert dep("go.mod", "module x\ngo 1.22.5\n") == [("PQC-DEP-030", "amarillo", 2)]


def test_go_124_o_mas_verde():
    assert dep("go.mod", "go 1.24\n") == [("PQC-DEP-035", "verde", 1)]
    assert dep("go.mod", "go 1.25.1\n") == [("PQC-DEP-035", "verde", 1)]


def test_go_mensaje_dice_subir_el_lenguaje():
    h = escanear_manifiesto("go.mod", "go 1.23\n", "go.mod")[0]
    assert "Sube el lenguaje" in h.arreglo_es and "no es un error de tu código" in h.explicacion_es.lower()
    assert "Upgrade the language" in h.arreglo_en and "guidance only" in h.arreglo_en
    assert "tlsmlkem=0" in h.explicacion_es


def test_godebug_tlsmlkem0_en_go_mod_en_linea_y_en_bloque():
    t = "go 1.24\ngodebug tlsmlkem=0\n"
    assert ("PQC-DEP-031", "rojo", 2) in dep("go.mod", t)  # O-077: rojo «alto» (antes amarillo)
    t = "go 1.24\ngodebug (\n    default=go1.24\n    tlsmlkem=0\n)\n"
    assert ("PQC-DEP-031", "rojo", 4) in dep("go.mod", t)  # O-077: rojo «alto» (antes amarillo)


def test_godebug_tlsmlkem1_o_comentado_no_marca():
    assert dep("go.mod", "go 1.24\ngodebug tlsmlkem=1\n// godebug tlsmlkem=0\n") == [("PQC-DEP-035", "verde", 1)]


def test_go_debug_en_codigo(tmp_path):
    (tmp_path / "main.go").write_text("//go:debug tlsmlkem=0\npackage main\n\nfunc main() {}\n")
    (tmp_path / "otro.go").write_text("//go:debug tlsmlkem=1\npackage main\n")
    hs = [h for h in escanear_ruta(tmp_path) if h.regla == "PQC-DEP-031"]
    assert [(h.archivo, h.linea) for h in hs] == [("main.go", 1)]


# ------------------------------------------------------------------ Node
def test_node_engines_sin_openssl35_amarillo():
    for r in (">=18", ">=20", "^22.10.0", ">=22", "20 || 22", "*", "^22.10 || ^24", ">=24.4.0"):
        t = '{\n  "engines": {"node": "%s"}\n}' % r
        assert dep("package.json", t) == [("PQC-DEP-032", "amarillo", 2)], r


def test_node_engines_con_openssl35_verde():
    for r in (">=22.20.0", "^22.20.0", ">=24.5.0", "^24.5", ">=25", "22.20.0 || >=24.5.0", ">=22.20 <23"):
        t = '{"engines": {"node": "%s"}}' % r
        assert dep("package.json", t) == [("PQC-DEP-035", "verde", 1)], r


def test_node_sin_engines_o_malformado_no_marca():
    assert dep("package.json", '{"name": "x"}') == []
    assert dep("package.json", "{no es json") == []
    assert dep("package.json", '{"engines": {"npm": ">=9"}}') == []


def test_nvmrc_y_node_version():
    assert dep(".nvmrc", "v20.11.0\n") == [("PQC-DEP-032", "amarillo", 1)]
    assert dep(".nvmrc", "20\n") == [("PQC-DEP-032", "amarillo", 1)]
    assert dep(".node-version", "24.4.1\n") == [("PQC-DEP-032", "amarillo", 1)]
    assert dep(".nvmrc", "v22.20.0\n") == [("PQC-DEP-035", "verde", 1)]
    assert dep(".nvmrc", "24\n") == [("PQC-DEP-035", "verde", 1)]   # sin parche: el último de la línea
    assert dep(".node-version", "# nota\n25.0.0\n") == [("PQC-DEP-035", "verde", 2)]


def test_nvmrc_alias_no_se_adivina():
    for v in ("lts/*", "node", "latest", "lts/iron"):
        assert dep(".nvmrc", v + "\n") == [], v


def test_node_mensaje_cita_versiones():
    h = escanear_manifiesto("package.json", '{"engines":{"node":">=18"}}', "package.json")[0]
    assert all(v in h.explicacion_es for v in ("22.20.0", "24.5.0", "25.0.0")) and "Sube el lenguaje" in h.arreglo_es


# ------------------------------------------------------------------ Python
def test_python_menor_a_315_amarillo_informativo():
    t = '[project]\nname = "x"\nrequires-python = ">=3.9"\n'
    hs = escanear_manifiesto("pyproject.toml", t, "pyproject.toml")
    assert [(h.regla, h.nivel, h.linea) for h in hs if h.regla.startswith("PQC-DEP-03")] == [("PQC-DEP-033", "verde", 3)]
    h = [h for h in hs if h.regla == "PQC-DEP-033"][0]
    assert h.evidencia["informativo"] is True and "informativo" in h.explicacion_es.lower() and "3.15" in h.arreglo_es


def test_python_315_o_mas_verde():
    assert dep("pyproject.toml", '[project]\nrequires-python = ">=3.15"\n') == [("PQC-DEP-035", "verde", 2)]
    assert dep("pyproject.toml", '[project]\nrequires-python = ">=3.15,<4"\n') == [("PQC-DEP-035", "verde", 2)]


def test_python_poetry_y_python_version():
    assert dep("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.10"\n') == [("PQC-DEP-033", "verde", 2)]
    assert dep(".python-version", "3.12.1\n") == [("PQC-DEP-033", "verde", 1)]
    assert dep(".python-version", "3.15\n") == [("PQC-DEP-035", "verde", 1)]


def test_python_sin_version_o_con_nombre_no_marca():
    assert dep("pyproject.toml", '[project]\nname = "x"\n') == []
    assert dep("pyproject.toml", '[tool.otro]\nrequires-python = ">=3.8"\n') == []
    assert dep(".python-version", "mi-entorno\n") == []
    assert dep("pyproject.toml", '[project]\nrequires-python = "<3.9"\n') == []


# ------------------------------------------------------------------ Java
def test_java_menor_a_27_amarillo():
    assert dep("pom.xml", "<properties>\n<maven.compiler.release>17</maven.compiler.release>\n</properties>") == [("PQC-DEP-034", "amarillo", 2)]
    assert dep("pom.xml", "<configuration>\n  <release>21</release>\n</configuration>") == [("PQC-DEP-034", "amarillo", 2)]
    assert dep("build.gradle.kts", "java {\n toolchain {\n  languageVersion.set(JavaLanguageVersion.of(21))\n }\n}") == [("PQC-DEP-034", "amarillo", 3)]
    assert dep("build.gradle", "java { toolchain { languageVersion = JavaLanguageVersion.of(17) } }") == [("PQC-DEP-034", "amarillo", 1)]
    assert dep(".java-version", "17.0.2\n") == [("PQC-DEP-034", "amarillo", 1)]
    assert dep(".java-version", "1.8\n") == [("PQC-DEP-034", "amarillo", 1)]
    assert dep(".java-version", "temurin-21\n") == [("PQC-DEP-034", "amarillo", 1)]


def test_java_27_o_mas_verde():
    assert dep("pom.xml", "<maven.compiler.release>27</maven.compiler.release>") == [("PQC-DEP-035", "verde", 1)]
    assert dep("build.gradle", "languageVersion = JavaLanguageVersion.of(28)") == [("PQC-DEP-035", "verde", 1)]
    assert dep(".java-version", "27\n") == [("PQC-DEP-035", "verde", 1)]


def test_java_mensaje_cita_jep_y_dice_subir():
    h = escanear_manifiesto("pom.xml", "<release>17</release>", "pom.xml")[0]
    assert "JEP 527" in h.explicacion_es and "Sube el lenguaje" in h.arreglo_es and "JDK 27" in h.arreglo_es


def test_java_comentario_gradle_y_pom_sin_release():
    assert dep("build.gradle", "// languageVersion = JavaLanguageVersion.of(11)\n") == []
    assert dep("pom.xml", "<project><modelVersion>4.0.0</modelVersion></project>") == []


# ------------------------------------------------------------------ en la carpeta completa
def test_se_escanean_los_archivos_con_punto(tmp_path):
    (tmp_path / ".nvmrc").write_text("18\n")
    (tmp_path / ".python-version").write_text("3.11\n")
    (tmp_path / ".java-version").write_text("17\n")
    reglas = sorted(h.regla for h in escanear_ruta(tmp_path))
    assert reglas == ["PQC-DEP-032", "PQC-DEP-033", "PQC-DEP-034"]


def test_los_hallazgos_no_llevan_codigo_en_el_resumen(tmp_path):
    (tmp_path / "go.mod").write_text("go 1.23\n")
    h = escanear_archivo(tmp_path / "go.mod", "go.mod")[0]
    assert "fragmento" not in h.a_dict() and h.categoria == "dependencia"


def test_dep_033_python_no_cambia_el_semaforo_ni_cuenta_como_amarillo():
    """Revisor (R19.26): PQC-DEP-033 es solo un aviso: nunca pone el semáforo en amarillo ni suma a los amarillos."""
    from tepantli.modelo import Resultado, semaforo
    hs = [h for h in escanear_manifiesto("pyproject.toml", '[project]\nrequires-python = ">=3.9"\n', "pyproject.toml")
          if h.regla == "PQC-DEP-033"]
    assert hs and all(h.nivel == "verde" for h in hs)
    assert semaforo(hs) == "verde"
    assert Resultado(tipo="codigo", objetivo=".", hallazgos=hs).resumen()["amarillo"] == 0
