"""PQC-TLS-GRP-*: listas explícitas de grupos TLS en Go, Node, Python y Java (R19.22)."""
from tepantli.codigo.escaner import escanear_texto


def _r(texto, rel):
    return escanear_texto(texto, rel)


def _ids(hs):
    return [(h.linea, h.regla, h.nivel) for h in hs]


def _grp(hs):
    return [h for h in hs if h.regla.startswith("PQC-TLS-GRP")]


# ------------------------------------------------------------------ malas
def test_go_lista_sin_hibrido_amarilla_con_version_y_arreglar():
    hs = _r("c := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}\n", "a.go")
    g = _grp(hs)
    assert [(h.regla, h.nivel) for h in g] == [("PQC-TLS-GRP-001", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert "Go 1.24" in g[0].arreglo_es and "arreglar codigo" in g[0].arreglo_es
    assert "Go 1.24" in g[0].arreglo_en


def test_go_lista_multilinea():
    t = "c := &tls.Config{\n    CurvePreferences: []tls.CurveID{\n        tls.CurveP384,\n    },\n}\n"
    g = _grp(_r(t, "a.go"))
    assert [(h.linea, h.regla) for h in g] == [(2, "PQC-TLS-GRP-001")]


def test_node_ecdhcurve_con_curva_clasica_enriquece_ecc():
    hs = _r("tls.createSecureContext({ ecdhCurve: 'secp384r1' })\n", "s.js")
    assert [h.regla for h in hs] == ["PQC-ECC-001"]
    assert "22.20.0" in hs[0].arreglo_es and hs[0].evidencia["grupos_tls"] == "PQC-TLS-GRP-001"


def test_node_ecdhcurve_sin_regla_generica_emite_nueva():
    hs = _grp(_r("const o = { ecdhCurve: 'foo:bar' };\n", "s.js"))
    assert [h.regla for h in hs] == ["PQC-TLS-GRP-001"]
    for v in ("22.20.0", "24.5.0", "25.0.0"):
        assert v in hs[0].arreglo_es


def test_python_set_ecdh_curve_siempre_amarilla_o_enriquece():
    hs = _r("ctx.set_ecdh_curve('foo')\n", "s.py")
    assert [h.regla for h in _grp(hs)] == ["PQC-TLS-GRP-001"]
    assert "3.15" in _grp(hs)[0].arreglo_es


def test_python_set_groups_sin_hibrido():
    hs = _grp(_r("ctx.set_groups('foo:bar')\n", "s.py"))
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-TLS-GRP-001", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_java_setproperty_y_setnamedgroups():
    t = 'System.setProperty("jdk.tls.namedGroups", "foo, bar");\np.setNamedGroups(new String[]{"foo"});\n'
    hs = _grp(_r(t, "A.java"))
    assert [(h.linea, h.regla) for h in hs] == [(1, "PQC-TLS-GRP-001"), (2, "PQC-TLS-GRP-001")]
    assert "JEP 527" in hs[0].arreglo_es


def test_java_setnamedgroups_multilinea():
    t = 'p.setNamedGroups(new String[]{\n  "foo"});\n'
    assert [(h.linea, h.regla) for h in _grp(_r(t, "A.java"))] == [(1, "PQC-TLS-GRP-001")]


# ------------------------------------------------------------------ buenas
def test_go_con_hibrido_verde_y_sin_rojo_por_el_respaldo():
    hs = _r("c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n", "a.go")
    assert not any(h.nivel == "rojo" for h in hs)
    assert any(h.nivel == "verde" for h in hs)


def test_node_auto_verde_sin_ecc003():
    hs = _r("const o = { ecdhCurve: 'auto' };\n", "s.js")
    assert _ids(hs) == [(1, "PQC-TLS-GRP-003", "verde")]


def test_node_lista_con_hibrido_verde():
    hs = _r("const o = { ecdhCurve: 'X25519MLKEM768:X25519:prime256v1' };\n", "s.js")
    assert not any(h.nivel in ("rojo", "amarillo") for h in hs)


def test_python_set_groups_con_hibrido_verde():
    hs = _r("ctx.set_groups('X25519MLKEM768:X25519')\n", "s.py")
    assert not any(h.nivel != "verde" for h in hs) and hs


def test_java_con_hibrido_verde():
    hs = _r('System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768, x25519");\n', "A.java")
    assert hs and not any(h.nivel != "verde" for h in hs)


def test_variable_y_comentarios_no_se_marcan():
    assert not _grp(_r("c := &tls.Config{CurvePreferences: prefs}\n// CurvePreferences: []tls.CurveID{tls.CurveP384}\n", "a.go"))
    assert not _grp(_r("# ctx.set_groups('foo')\nctx.set_groups(grupos)\n", "s.py"))
    assert not _grp(_r('System.setProperty("jdk.tls.namedGroups", grupos);\n', "A.java"))
    assert not _grp(_r("ctx.set_groups('foo')  # pqc-scan: ignorar\n", "s.py"))


def test_archivo_de_otro_tipo_no_se_revisa():
    assert not _grp(_r("CurvePreferences: []tls.CurveID{tls.CurveP384}\n", "notas.txt"))


# ------------------------------------------------------------------ sin duplicados
def test_no_duplica_con_ecc_enriquece():
    hs = _r("ctx.set_ecdh_curve('prime256v1')\n", "s.py")
    assert [h.regla for h in hs] == ["PQC-ECC-001"]
    assert hs[0].evidencia["grupos_tls"] == "PQC-TLS-GRP-001"
    assert "set_ecdh_curve" in hs[0].explicacion_es and "3.15" in hs[0].arreglo_es
    assert "set_ecdh_curve" in hs[0].explicacion_en


def test_go_ecc_en_la_lista_se_enriquece():
    t = "c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"
    hs = _r(t, "a.go")
    assert [h.regla for h in hs] == ["PQC-ECC-002"]
    assert hs[0].evidencia["grupos_tls"] == "PQC-TLS-GRP-001"


def test_java_namedgroups_clave_valor_sigue_en_svc():
    hs = _r("jdk.tls.namedGroups=secp256r1\n", "app.properties")
    assert [h.regla for h in hs if "GRP" in h.regla or "SVC" in h.regla] == ["PQC-SVC-060"]
