"""R24.5: `arreglar dependencias/pendientes/plan` cambia BouncyCastle (PQC-DEP-002) donde la versión de verdad está escrita en Gradle:
entrada del catálogo `libs.versions.toml`, línea de `gradle.properties` o de `ext`/`val`. Con duda, queda como guía."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.codigo.escaner import escanear_ruta
from tepantli.migracion import pendientes as pend
from tepantli.migracion.deps import proponer_java

CAT = '''[versions]
bc = "1.70"   # nota
guava = "1.70"
kotlin = "1.9.0"
[libraries]
bc-prov = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "bc" }
bc-util = "org.bouncycastle:bcutil-jdk18on:1.69"
bc-pkix = { group = "org.bouncycastle", name = "bcpkix-jdk18on", version = "1.68" }
g = { module = "com.google.guava:guava", version.ref = "guava" }
'''
BUILD = '''dependencies {
  implementation "org.bouncycastle:bcprov-jdk18on:$bcVersion"
  implementation "org.bouncycastle:bcpkix-jdk18on:${bcVersion}"
  implementation "com.google.guava:guava:31.0"
}
'''


def _reglas(carpeta):
    return sorted((h.archivo, h.linea) for h in escanear_ruta(str(carpeta)) if h.regla == "PQC-DEP-002")


def _res(carpeta):
    return {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": str(carpeta),
            "hallazgos": [h.a_dict() for h in escanear_ruta(str(carpeta))]}


def test_catalogo_cambia_donde_esta_la_version(tmp_path):
    f = tmp_path / "gradle" / "libs.versions.toml"
    f.parent.mkdir()
    f.write_text(CAT)
    p = proponer_java(CAT, f)
    nuevo = p.nuevo.splitlines()
    assert nuevo[1] == 'bc = "1.79"   # nota'          # la entrada de [versions], no la línea que la usa
    assert nuevo[5] == CAT.splitlines()[5]              # la línea con version.ref queda igual
    assert nuevo[6].endswith(":1.79\"") and nuevo[7].endswith('version = "1.79" }')
    assert nuevo[2] == 'guava = "1.70"' and nuevo[3] == 'kotlin = "1.9.0"'   # otras versiones intactas
    assert nuevo[8] == CAT.splitlines()[8]
    assert len(p.cambios) == 3 and not p.a_mano
    assert [l for l in p.nuevo.splitlines() if l not in CAT.splitlines()] == [nuevo[1], nuevo[6], nuevo[7]]


def test_catalogo_sin_ruta_tambien_y_crlf(tmp_path):
    t = CAT.replace("\n", "\r\n")
    p = proponer_java(t)   # el catálogo es autónomo: no necesita ruta
    assert p.nuevo.count("1.79") == 3 and "\r\n" in p.nuevo and "\n" not in p.nuevo.replace("\r\n", "")


def test_catalogo_ref_compartida_con_otra_libreria_es_guia():
    t = '[versions]\nv = "1.70"\n[libraries]\nbc = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "v" }\ng = { module = "com.google.guava:guava", version.ref = "v" }\n'
    p = proponer_java(t)
    assert not p.hay_cambios and p.a_mano
    assert any("la usan también otras librerías" in a and "guava" in a for a in p.avisos)


def test_catalogo_ref_usada_en_plugins_es_guia():
    t = '[versions]\nv = "1.70"\n[libraries]\nbc = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "v" }\n[plugins]\nx = { id = "a.b", version.ref = "v" }\n'
    p = proponer_java(t)
    assert not p.hay_cambios and p.a_mano and any("[plugins]" in a for a in p.avisos)


def test_catalogo_version_no_simple_es_guia_y_79_no_se_toca():
    t = '[versions]\nv = "1.70.+"\nw = "1.79"\n[libraries]\na = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "v" }\nb = { module = "org.bouncycastle:bcpkix-jdk18on", version.ref = "w" }\n'
    p = proponer_java(t)
    assert not p.hay_cambios and p.a_mano and any("no es un número simple" in a for a in p.avisos)


def test_properties_cambia_la_linea_que_define_la_variable(tmp_path):
    (tmp_path / "gradle.properties").write_text("org.gradle.jvmargs=-Xmx2g\nbcVersion=1.70\nguavaVersion=1.70\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(BUILD)
    f = tmp_path / "gradle.properties"
    p = proponer_java(f.read_text(), f)
    assert p.nuevo == "org.gradle.jvmargs=-Xmx2g\nbcVersion=1.79\nguavaVersion=1.70\n"
    assert p.cambios == ["BouncyCastle, variable bcVersion (línea 2): «1.70» → «1.79»"]


def test_properties_sin_ruta_no_adivina(tmp_path):
    p = proponer_java("bcVersion=1.70\n")
    assert not p.hay_cambios


def test_variable_compartida_con_otra_libreria_es_guia(tmp_path):
    (tmp_path / "gradle.properties").write_text("v=1.70\n")
    (tmp_path / "build.gradle").write_text('dependencies {\n implementation "org.bouncycastle:bcprov-jdk18on:$v"\n implementation "com.google.guava:guava:$v"\n}\n')
    f = tmp_path / "gradle.properties"
    p = proponer_java(f.read_text(), f)
    assert not p.hay_cambios and p.a_mano and any("también otras librerías" in a for a in p.avisos)


def test_variable_con_otro_uso_es_guia(tmp_path):
    (tmp_path / "gradle.properties").write_text("bcVersion=1.70\n")
    (tmp_path / "build.gradle").write_text(BUILD + 'tasks.register("x") { println(findProperty("bcVersion")) }\n')
    f = tmp_path / "gradle.properties"
    p = proponer_java(f.read_text(), f)
    assert not p.hay_cambios and p.a_mano and any("no puedo asegurar" in a for a in p.avisos)


def test_variable_no_ubicable_no_se_adivina(tmp_path):
    # la variable la define otro archivo que no se puede resolver: no hay hallazgo ni cambio
    (tmp_path / "build.gradle").write_text(BUILD)
    p = proponer_java((tmp_path / "build.gradle").read_text(), tmp_path / "build.gradle")
    assert not p.hay_cambios


def test_ext_local_y_kts(tmp_path):
    g = tmp_path / "build.gradle"
    g.write_text("ext.bcVersion = '1.70'\next.otra = '1.70'\n" + BUILD)
    p = proponer_java(g.read_text(), g)
    assert p.nuevo.splitlines()[:2] == ["ext.bcVersion = '1.79'", "ext.otra = '1.70'"]
    k = tmp_path / "k" / "build.gradle.kts"
    k.parent.mkdir()
    k.write_text('val bcVersion = "1.70"\ndependencies {\n  implementation("org.bouncycastle:bcprov-jdk18on:$bcVersion")\n}\n')
    p = proponer_java(k.read_text(), k)
    assert p.nuevo.startswith('val bcVersion = "1.79"\n') and p.nuevo.count("1.79") == 1


def test_ext_compartida_en_subproyecto(tmp_path):
    (tmp_path / "build.gradle").write_text("ext.bcVersion = '1.70'\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "build.gradle").write_text(BUILD)
    f = tmp_path / "build.gradle"
    p = proponer_java(f.read_text(), f)
    assert p.nuevo == "ext.bcVersion = '1.79'\n"


def test_literal_sigue_funcionando_con_ruta(tmp_path):
    g = tmp_path / "build.gradle"
    t = "dependencies {\n implementation 'org.bouncycastle:bcprov-jdk18on:1.72'\n implementation 'x:y:1.72'\n}\n"
    g.write_text(t)
    assert proponer_java(t, g).nuevo == t.replace("bcprov-jdk18on:1.72", "bcprov-jdk18on:1.79")


def test_flujo_completo_pendientes_aplicar_deshacer_y_volver_a_escanear(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text(CAT)
    (tmp_path / "gradle.properties").write_text("bcVersion=1.70\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(BUILD)
    antes = {n: (tmp_path / n).read_bytes() for n in ("gradle/libs.versions.toml", "gradle.properties", "app/build.gradle")}
    assert _reglas(tmp_path)
    res = _res(tmp_path)
    (tmp_path / "res.json").write_text(json.dumps(res))
    items = pend.reunir(res)
    assert {it["archivo"] for it in items} == {"gradle/libs.versions.toml", "gradle.properties"}   # se arregla donde está definida
    assert all(it["estado"] == "pendiente" for it in items)
    base = ["arreglar", "pendientes", "--resultados", "res.json"]
    for n in (1, 2):
        assert main(base + ["--uno", str(n)]) == 0       # primero se ve el diff
        assert main(base + ["--aplicar", str(n)]) == 0
    assert (tmp_path / "app" / "build.gradle").read_bytes() == antes["app/build.gradle"]   # el archivo que la usa no se toca
    assert _reglas(tmp_path) == []
    cambiado = (tmp_path / "gradle" / "libs.versions.toml").read_text()
    assert 'guava = "1.70"' in cambiado and 'kotlin = "1.9.0"' in cambiado and "guava:guava" not in cambiado.replace("com.google.guava:guava", "")
    for n in ("gradle/libs.versions.toml", "gradle.properties"):
        assert main(["arreglar", "dependencias", n, "--deshacer"]) == 0
        assert (tmp_path / n).read_bytes() == antes[n]


def test_dependencias_cli_diff_no_cambia_y_copia(tmp_path, capsys):
    f = tmp_path / "gradle.properties"
    f.write_text("bcVersion=1.70\n")
    (tmp_path / "build.gradle").write_text(BUILD)
    assert main(["arreglar", "dependencias", str(f)]) == 0
    s = capsys.readouterr().out
    assert "-bcVersion=1.70" in s and "+bcVersion=1.79" in s and f.read_text() == "bcVersion=1.70\n"


def test_plan_incluye_el_archivo_que_define(tmp_path, monkeypatch):
    from tepantli.migracion import plan
    monkeypatch.chdir(tmp_path)
    (tmp_path / "gradle.properties").write_text("bcVersion=1.70\n")
    (tmp_path / "build.gradle").write_text(BUILD)
    pasos = plan.construir(_res(tmp_path))["pasos"]
    assert any(p["archivo"] == "gradle.properties" and "PQC-DEP-002" in p["reglas"] for p in pasos)
