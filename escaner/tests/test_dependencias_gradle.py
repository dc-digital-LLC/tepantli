"""R22.5: catálogo libs.versions.toml, variables de build.gradle(.kts) y gradle.properties."""
from tepantli.codigo.dependencias import escanear_manifiesto, es_manifiesto
from tepantli.codigo.escaner import escanear_ruta


def _r(nombre, texto, rel=None):
    return [(h.regla, h.nivel, h.archivo, h.linea) for h in escanear_manifiesto(nombre, texto, rel or nombre)]


CAT = '''[versions]
kotlin = "1.9.0"
bc = "1.70"
bcnuevo = { strictly = "1.80" }

[libraries]
bc-prov = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "bc" }
bc-pkix = { group = "org.bouncycastle", name = "bcpkix-jdk18on", version = "1.68" }
bc-ok = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "bcnuevo" }
bc-directa = "org.bouncycastle:bcprov-jdk18on:1.72"
bc-viejo = { module = "org.bouncycastle:bcprov-jdk15on", version.ref = "no-existe" }
'''


def test_catalogo_es_manifiesto():
    assert es_manifiesto("libs.versions.toml")


def test_catalogo_mala():
    r = _r("libs.versions.toml", CAT, "gradle/libs.versions.toml")
    assert ("PQC-DEP-002", "amarillo", "gradle/libs.versions.toml", 3) in r  # version.ref -> línea de [versions]
    assert ("PQC-DEP-002", "amarillo", "gradle/libs.versions.toml", 8) in r  # versión directa en la propia línea
    assert ("PQC-DEP-002", "amarillo", "gradle/libs.versions.toml", 10) in r
    # jdk15on con ref que no existe: se marca por nombre, sin inventar versión
    assert ("PQC-DEP-001", "amarillo", "gradle/libs.versions.toml", 11) in r


def test_catalogo_buena():
    r = _r("libs.versions.toml", CAT, "gradle/libs.versions.toml")
    assert not any(x[3] == 9 for x in r)  # 1.80 y la fila bc-ok no se marcan
    assert _r("libs.versions.toml", '[versions]\nbc = "1.79"\n[libraries]\np = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "bc" }\n') == []


def test_groovy_ext_y_variables():
    t = "ext.bcVersion = '1.70'\ndependencies {\n  implementation \"org.bouncycastle:bcprov-jdk18on:$bcVersion\"\n  implementation \"org.bouncycastle:bcpkix-jdk18on:${bcVersion}\"\n}\n"
    r = _r("build.gradle", t)
    assert [x for x in r if x[0] == "PQC-DEP-002"] == [("PQC-DEP-002", "amarillo", "build.gradle", 1)] * 2


def test_kotlin_val_y_mapa():
    t = 'val bcVersion = "1.70"\ndependencies {\n  implementation("org.bouncycastle:bcprov-jdk18on:$bcVersion")\n}\n'
    assert _r("build.gradle.kts", t) == [("PQC-DEP-002", "amarillo", "build.gradle.kts", 1)]
    t = "ext { bc = '1.70' }\ndef v = '1.70'\ndependencies { implementation group: 'org.bouncycastle', name: 'bcprov-jdk18on', version: \"$v\" }\n"
    assert _r("build.gradle", t) == [("PQC-DEP-002", "amarillo", "build.gradle", 2)]


def test_variable_nueva_o_sin_resolver_no_marca():
    t = "ext.bcVersion = '1.79'\ndependencies {\n implementation \"org.bouncycastle:bcprov-jdk18on:$bcVersion\"\n implementation \"org.bouncycastle:bcpkix-jdk18on:$desconocida\"\n}\n"
    assert [x for x in _r("build.gradle", t) if x[0].startswith("PQC-DEP-00")] == []


def test_variable_en_comentario_no_cuenta():
    t = "// ext.bcVersion = '1.70'\ndependencies { implementation \"org.bouncycastle:bcprov-jdk18on:$bcVersion\" }\n"
    assert _r("build.gradle", t) == []


def test_gradle_properties(tmp_path):
    (tmp_path / "gradle.properties").write_text("org.gradle.daemon=true\nbcVersion=1.70\n")
    sub = tmp_path / "app"
    sub.mkdir()
    (sub / "build.gradle").write_text('dependencies {\n implementation "org.bouncycastle:bcprov-jdk18on:${bcVersion}"\n}\n')
    hs = [h for h in escanear_ruta(tmp_path) if h.regla == "PQC-DEP-002"]
    assert [(h.archivo, h.linea) for h in hs] == [("gradle.properties", 2)]


def test_catalogo_por_escaneo_de_carpeta(tmp_path):
    (tmp_path / "gradle").mkdir()
    (tmp_path / "gradle" / "libs.versions.toml").write_text(CAT)
    hs = [h for h in escanear_ruta(tmp_path) if h.regla == "PQC-DEP-002"]
    assert sorted(h.linea for h in hs) == [3, 8, 10]


# ---------------------------------------------------------------- R23.2: variables del build raíz y de buildSrc

def _dep(v):
    return 'dependencies {\n    implementation "org.bouncycastle:bcprov-jdk18on:%s"\n}\n' % v


def _lineas(tmp_path):
    return sorted((h.archivo, h.linea) for h in escanear_ruta(tmp_path) if h.regla == "PQC-DEP-002")


def test_ext_en_el_build_raiz_groovy_mala(tmp_path):
    (tmp_path / "build.gradle").write_text("plugins { id 'java' }\next {\n    bcVersion = '1.70'\n}\n")
    for m in ("app", "lib"):
        (tmp_path / m).mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${bcVersion}"))
    (tmp_path / "lib" / "build.gradle").write_text(_dep("${rootProject.ext.bcVersion}"))
    # un hallazgo por cada módulo, y todos apuntan a donde está escrita la versión (el build raíz)
    assert _lineas(tmp_path) == [("build.gradle", 3), ("build.gradle", 3)]


def test_ext_punto_y_kotlin_extra(tmp_path):
    (tmp_path / "build.gradle.kts").write_text('val bcVersion by extra("1.70")\nextra["otra"] = "1.69"\n')
    (tmp_path / "k").mkdir()
    (tmp_path / "k" / "build.gradle.kts").write_text(
        'dependencies {\n    implementation("org.bouncycastle:bcprov-jdk18on:${otra}")\n'
        '    implementation("org.bouncycastle:bcprov-jdk18on:$bcVersion")\n}\n')
    (tmp_path / "g").mkdir()
    (tmp_path / "build.gradle").write_text("ext.viejo = '1.70'\n")
    (tmp_path / "g" / "build.gradle").write_text(_dep("$viejo"))
    assert _lineas(tmp_path) == [("build.gradle", 1), ("build.gradle.kts", 1), ("build.gradle.kts", 2)]


def test_ext_raiz_buena_version_nueva_no_marca(tmp_path):
    (tmp_path / "build.gradle").write_text("ext { bcVersion = '1.80' }\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${bcVersion}"))
    assert _lineas(tmp_path) == []


def test_ext_raiz_sin_resolver_no_inventa_ni_avisa(tmp_path):
    (tmp_path / "build.gradle").write_text("ext { bcVersion = project.findProperty('x') ?: '1.70' }\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${bcVersion}") + _dep("${noExiste}"))
    antes = {h.regla for h in escanear_ruta(tmp_path)}
    assert antes == set()  # ni versión inventada ni aviso nuevo por la variable que no se pudo resolver


def test_variable_propia_del_subproyecto_gana_a_la_del_raiz(tmp_path):
    (tmp_path / "build.gradle").write_text("ext.bcVersion = '1.70'\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text("ext.bcVersion = '1.80'\n" + _dep("${bcVersion}"))
    assert _lineas(tmp_path) == []


def test_buildsrc_object_y_ext(tmp_path):
    (tmp_path / "settings.gradle").write_text("include 'app'\n")
    src = tmp_path / "buildSrc" / "src" / "main" / "kotlin"
    src.mkdir(parents=True)
    (src / "Versions.kt").write_text('object Versions {\n    const val bc = "1.70"\n    const val ok = "1.80"\n}\n')
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${Versions.bc}") + _dep("${Versions.ok}"))
    assert _lineas(tmp_path) == [("buildSrc/src/main/kotlin/Versions.kt", 2)]


def test_ext_de_un_hermano_o_de_otro_arbol_no_cuenta(tmp_path):
    # la variable vive en otro módulo (no en una carpeta de arriba): no se resuelve
    (tmp_path / "otro").mkdir()
    (tmp_path / "otro" / "build.gradle").write_text("ext.bcVersion = '1.70'\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${bcVersion}"))
    assert _lineas(tmp_path) == []


def test_ext_raiz_en_comentario_no_cuenta(tmp_path):
    (tmp_path / "build.gradle").write_text("// ext.bcVersion = '1.70'\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${bcVersion}"))
    assert _lineas(tmp_path) == []


# ---- R24.3: visibilidad real entre proyectos (docs.gradle.org, ver project docs)

def _build(tmp_path, ext="ext.bcVersion = '1.70'\n"):
    (tmp_path / "settings.gradle").write_text("include 'a:b:c:d:e'\n")
    (tmp_path / "build.gradle").write_text(ext)
    p = tmp_path / "a" / "b" / "c" / "d" / "e"
    p.mkdir(parents=True)
    (p / "build.gradle").write_text(_dep("${bcVersion}"))


def test_ext_de_un_ancestro_lejano_si_se_ve(tmp_path):
    _build(tmp_path)  # la raíz está 5 carpetas arriba: antes (tope de 3) no se resolvía
    assert _lineas(tmp_path) == [("build.gradle", 1)]


def test_ext_mas_alla_de_la_raiz_del_build_no_se_ve(tmp_path):
    # `app` es otro build (tiene su settings): el `ext` de la carpeta de arriba ya no es su ancestro
    (tmp_path / "build.gradle").write_text("ext.bcVersion = '1.70'\n")
    (tmp_path / "otro").mkdir()
    (tmp_path / "otro" / "settings.gradle").write_text("")
    (tmp_path / "otro" / "app").mkdir()
    (tmp_path / "otro" / "app" / "build.gradle").write_text(_dep("${bcVersion}"))
    assert _lineas(tmp_path) == []


def test_gradle_properties_intermedio_no_se_lee_pero_el_de_la_raiz_si(tmp_path):
    (tmp_path / "settings.gradle").write_text("")
    (tmp_path / "gradle.properties").write_text("bcRaiz=1.70\n")
    (tmp_path / "mid").mkdir()
    (tmp_path / "mid" / "gradle.properties").write_text("bcMid=1.70\n")
    (tmp_path / "mid" / "app").mkdir()
    (tmp_path / "mid" / "app" / "gradle.properties").write_text("bcPropio=1.70\n")
    (tmp_path / "mid" / "app" / "build.gradle").write_text(_dep("${bcRaiz}") + _dep("${bcMid}") + _dep("${bcPropio}"))
    assert _lineas(tmp_path) == [("gradle.properties", 1), ("mid/app/gradle.properties", 1)]


def test_ext_de_buildsrc_no_se_ve_pero_sus_clases_si(tmp_path):
    (tmp_path / "settings.gradle").write_text("")
    bs = tmp_path / "buildSrc"
    bs.mkdir()
    (bs / "build.gradle").write_text("ext.soloBuildSrc = '1.70'\n")
    src = bs / "src" / "main" / "kotlin"
    src.mkdir(parents=True)
    (src / "Versions.kt").write_text('object Versions {\n    const val bc = "1.70"\n}\n')
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "build.gradle").write_text(_dep("${soloBuildSrc}") + _dep("${Versions.bc}"))
    assert _lineas(tmp_path) == [("buildSrc/src/main/kotlin/Versions.kt", 2)]


def test_buildsrc_fuera_de_la_raiz_no_cuenta(tmp_path):
    (tmp_path / "settings.gradle").write_text("")
    src = tmp_path / "app" / "buildSrc" / "src"
    src.mkdir(parents=True)
    (src / "Versions.kt").write_text('object Versions {\n    const val bc = "1.70"\n}\n')
    (tmp_path / "app" / "build.gradle").write_text(_dep("${Versions.bc}"))
    assert _lineas(tmp_path) == []


# ---- R25.5: `projectDir` cambiado en settings.gradle(.kts): el `ext` sigue la ruta de proyecto, no las carpetas

def _esc(tmp_path, settings, nombre="settings.gradle", destino="mover/hijo", ext_padre="ext.bcVersion = '1.70'\n",
         ext_carpeta="", padre_dir="padre"):
    """:padre en `padre/` (o donde diga el settings), :padre:hijo en `destino`."""
    (tmp_path / nombre).write_text(settings)
    (tmp_path / "build.gradle").write_text("")
    d = tmp_path / padre_dir
    d.mkdir(parents=True, exist_ok=True)
    (d / "build.gradle").write_text(ext_padre)
    h = tmp_path / destino
    h.mkdir(parents=True, exist_ok=True)
    (h / "build.gradle").write_text(_dep("${bcVersion}"))
    if ext_carpeta:
        (h.parent / "build.gradle").write_text(ext_carpeta)


def test_projectdir_groovy_ve_el_ext_del_padre_logico(tmp_path):
    _esc(tmp_path, "include ':padre:hijo'\nproject(':padre:hijo').projectDir = file('mover/hijo')\n")
    assert _lineas(tmp_path) == [("padre/build.gradle", 1)]


def test_projectdir_groovy_new_file_settingsdir(tmp_path):
    _esc(tmp_path, "include 'padre:hijo'\nproject(':padre:hijo').projectDir = new File(settingsDir, 'mover/hijo')\n")
    assert _lineas(tmp_path) == [("padre/build.gradle", 1)]


def test_projectdir_kotlin_file_y_File(tmp_path):
    _esc(tmp_path, 'include(":padre:hijo")\nproject(":padre:hijo").projectDir = file("mover/hijo")\n', "settings.gradle.kts")
    assert _lineas(tmp_path) == [("padre/build.gradle", 1)]
    _esc(tmp_path, 'include(":padre:hijo")\nproject(":padre:hijo").projectDir = File(settingsDir, "mover/hijo")\n', "settings.gradle.kts")
    assert _lineas(tmp_path) == [("padre/build.gradle", 1)]


def test_projectdir_la_carpeta_de_arriba_ya_no_cuenta(tmp_path):
    # `mover/build.gradle` es carpeta ancestro pero no es padre lógico: su `ext` no se ve
    _esc(tmp_path, "include ':padre:hijo'\nproject(':padre:hijo').projectDir = file('mover/hijo')\n",
         ext_padre="", ext_carpeta="ext.bcVersion = '1.70'\n")
    assert _lineas(tmp_path) == []


def test_projectdir_padre_tambien_movido(tmp_path):
    _esc(tmp_path, "include ':padre:hijo'\nproject(':padre').projectDir = file('otro')\n"
         "project(':padre:hijo').projectDir = file('mover/hijo')\n", padre_dir="otro")
    assert _lineas(tmp_path) == [("otro/build.gradle", 1)]


def test_projectdir_que_escapa_de_la_raiz_no_se_lee(tmp_path):
    raiz = tmp_path / "raiz"
    raiz.mkdir()
    (tmp_path / "fuera").mkdir()
    (tmp_path / "fuera" / "build.gradle").write_text("ext.bcVersion = '1.70'\n")
    (raiz / "settings.gradle").write_text("include ':padre:hijo'\nproject(':padre').projectDir = file('../fuera')\n"
                                          "project(':padre:hijo').projectDir = file('mover/hijo')\n")
    (raiz / "mover" / "hijo").mkdir(parents=True)
    (raiz / "mover" / "hijo" / "build.gradle").write_text(_dep("${bcVersion}"))
    assert [h for h in escanear_ruta(raiz) if h.regla == "PQC-DEP-002"] == []


def test_projectdir_ruta_no_literal_conserva_lo_de_antes(tmp_path):
    # con `$` o variable no se evalúa: el `ext` de la carpeta de arriba sigue viéndose como antes
    _esc(tmp_path, 'include ":padre:hijo"\nval d = "mover"\nproject(":padre:hijo").projectDir = file("$d/hijo")\n',
         "settings.gradle.kts", ext_padre="", ext_carpeta="ext.bcVersion = '1.70'\n")
    assert _lineas(tmp_path) == [("mover/build.gradle", 1)]


def test_projectdir_ciclo_o_carpeta_repetida_termina(tmp_path):
    (tmp_path / "settings.gradle").write_text(
        "include ':a:b'\nproject(':a').projectDir = file('x')\nproject(':a:b').projectDir = file('x')\n")
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "build.gradle").write_text(_dep("${bcVersion}"))
    assert _lineas(tmp_path) == []  # dos proyectos en la misma carpeta: ambiguo, no se inventa nada


def test_settings_proyectos_solo_literales():
    from tepantli.codigo.dependencias_gradle import settings_proyectos
    inc, cam = settings_proyectos(
        "include ':a:b', 'c'\ninclude(\":d\")\n// include 'z'\nincludeBuild('../x')\n"
        "project(':a:b').projectDir = file('../x')\nproject(':c').projectDir = file(dir)\n")
    assert inc == {":a", ":a:b", ":c", ":d"} and cam == {":a:b": "../x"}
