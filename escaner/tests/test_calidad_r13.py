"""R13.1: falsos positivos hallados al correr todas las reglas sobre proyectos públicos. Todo el código es inventado."""
from __future__ import annotations

from tepantli.codigo.escaner import escanear_archivo, escanear_texto
from tepantli.modelo import contexto_de_ruta


def reglas(texto, rel):
    return [h.regla for h in escanear_texto(texto, rel)]


def test_nombres_de_secret_de_kubernetes_no_son_llaves_hmac():
    t = "monitor:\n  createTokenSecret: true\n  bearerTokenSecret: {}\n  bearerTokenSecretName: mi-secreto\n  tokenSecret: false\n"
    assert not [r for r in reglas(t, "values.yaml") if r.startswith("PQC-JWTC")]


def test_secreto_jwt_booleano_o_vacio_no_marca():
    for t in ("jwt.secret=true\n", "jwt:\n  secret: {}\n", "JWT_SECRET=false\n", "jwt:\n  secret: []\n"):
        assert not [r for r in reglas(t, "a.yml" if "jwt:" in t else "a.properties") if r == "PQC-JWTC-003"], t


def test_secreto_jwt_corto_real_sigue_marcando():
    assert "PQC-JWTC-003" in reglas("jwt:\n  signing_key: CHANGEME0000\n", "a.yml")
    assert "PQC-JWTC-003" in reglas("app.jwtSecret=poco\n", "a.properties")


def test_go_sum_no_repite_el_go_mod(tmp_path):
    (tmp_path / "go.mod").write_text("module ejemplo\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.33.0\n")
    (tmp_path / "go.sum").write_text("golang.org/x/crypto v0.33.0 h1:abc=\ngolang.org/x/crypto v0.33.0/go.mod h1:def=\n")
    assert [h.regla for h in escanear_archivo(tmp_path / "go.mod", "go.mod")] == ["PQC-DEP-001", "PQC-DEP-030"]  # 030: go 1.22 < 1.24 (R19.26)
    assert escanear_archivo(tmp_path / "go.sum", "go.sum") == []


def test_go_sum_solo_o_sin_lineas_de_go_mod(tmp_path):
    (tmp_path / "go.sum").write_text("golang.org/x/crypto v0.33.0 h1:abc=\ngolang.org/x/crypto v0.33.0/go.mod h1:def=\n"
                                     "golang.org/x/crypto v0.1.0/go.mod h1:ghi=\n")
    hh = escanear_archivo(tmp_path / "go.sum", "go.sum")
    assert [h.linea for h in hh] == [1]  # las líneas `/go.mod h1:` son solo el grafo de módulos


def test_carpetas_de_certificados_de_prueba_son_de_prueba():
    assert contexto_de_ruta("pkg/testcerts/generate-certs.sh") == "prueba"
    assert contexto_de_ruta("pkg/certs/generate-certs.sh") == "produccion"


def test_rendimiento_en_yaml_grande():
    import time
    t = "spec:\n  versions:\n" + "".join(f"    - name: v{i}\n      key: valor{i}\n      schema:\n        type: object\n" for i in range(4000))
    ini = time.time()
    escanear_texto(t, "crd.yaml")
    assert time.time() - ini < 10  # antes de R13.1 un YAML de 800 KB tardaba más de 25 s
