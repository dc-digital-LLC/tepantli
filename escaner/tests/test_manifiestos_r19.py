"""R19.28: Cargo (tablas, workspace, default-features), Meson .wrap y vcpkg-configuration. Código inventado."""
from __future__ import annotations

from tepantli.codigo.dependencias import es_manifiesto, escanear_manifiesto


def dep(nombre, texto):
    return [(h.regla, h.nivel, h.linea) for h in escanear_manifiesto(nombre, texto, nombre)]


# ---------------------------------------------------------------- Cargo.toml
def test_tabla_aparte_con_version():
    t = '[dependencies.rustls]\nversion = "0.21.5"\n'
    assert dep("Cargo.toml", t) == [("PQC-DEP-022", "amarillo", 1)]
    assert not dep("Cargo.toml", '[dependencies.rustls]\nversion = "0.23.27"\n')


def test_workspace_dependencies():
    assert dep("Cargo.toml", '[workspace.dependencies]\nrustls = "0.22"\n') == [("PQC-DEP-022", "amarillo", 2)]
    assert dep("Cargo.toml", '[workspace.dependencies.rustls]\nversion = "0.22"\n') == [("PQC-DEP-022", "amarillo", 1)]


def test_rustls_sin_aws_lc_rs():
    t = '[dependencies.rustls]\nversion = "0.23.27"\ndefault-features = false\nfeatures = ["ring", "std"]\n'
    assert dep("Cargo.toml", t) == [("PQC-DEP-023", "amarillo", 1)]
    t = '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["ring"] }\n'
    assert dep("Cargo.toml", t) == [("PQC-DEP-023", "amarillo", 2)]
    t = '[dependencies]\nrustls = { version = "0.23", default-features = false }\n'
    assert dep("Cargo.toml", t) == [("PQC-DEP-023", "amarillo", 2)]


def test_rustls_features_multilinea():
    t = '[dependencies.rustls]\nversion = "0.23.27"\ndefault-features = false\nfeatures = [\n  "ring",\n  "aws_lc_rs",\n]\n'
    assert not dep("Cargo.toml", t)
    t = t.replace('"aws_lc_rs"', '"std"')
    assert dep("Cargo.toml", t) == [("PQC-DEP-023", "amarillo", 1)]


def test_rustls_con_aws_lc_rs_no_avisa():
    for f in ("aws_lc_rs", "aws-lc-rs", "fips", "prefer-post-quantum"):
        t = f'[dependencies]\nrustls = {{ version = "0.23", default-features = false, features = ["{f}"] }}\n'
        assert not dep("Cargo.toml", t), f
    assert not dep("Cargo.toml", '[dependencies]\nrustls = "0.23"\n')   # funciones por defecto: traen aws_lc_rs
    assert not dep("Cargo.toml", '[dependencies]\nrustls = { version = "0.23", features = ["ring"] }\n')  # sin quitar las de siempre


def test_rustls_otro_crate_pone_el_grupo():
    t = '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["ring"] }\nrustls-post-quantum = "0.2"\n'
    assert [x for x in dep("Cargo.toml", t) if x[0] == "PQC-DEP-023"] == []
    t = '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["ring"] }\naws-lc-rs = "1"\n'
    assert not [x for x in dep("Cargo.toml", t) if x[0] == "PQC-DEP-023"]
    t = '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["custom-provider"] }\n'
    assert not dep("Cargo.toml", t)


def test_rustls_sin_version_o_en_workspace_no_avisa():
    assert not dep("Cargo.toml", '[dependencies]\nrustls = { workspace = true, default-features = false }\n')
    t = '[workspace.dependencies]\nrustls = { version = "0.23", default-features = false }\n'
    assert not dep("Cargo.toml", t)   # cada crate puede sumar `aws_lc_rs`: no se ve desde la raíz
    assert not dep("Cargo.toml", '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["ring"] } # x\n'.replace("0.23", "0.24"))
    assert not dep("Cargo.toml", '# [dependencies.rustls]\n[dependencies]\nserde = "1"\n')


# ---------------------------------------------------------------- Cargo.lock
LOCK = ('[[package]]\nname = "rustls"\nversion = "%s"\ndependencies = [\n "log",\n %s "rustls-webpki",\n]\n\n'
        '[[package]]\nname = "log"\nversion = "0.4.0"\n')


def test_lock_rustls_sin_aws_lc_rs():
    assert dep("Cargo.lock", LOCK % ("0.23.27", '"ring 0.17.8",\n')) == [("PQC-DEP-023", "amarillo", 2)]


def test_lock_rustls_con_aws_lc_rs_no_avisa():
    assert not dep("Cargo.lock", LOCK % ("0.23.27", '"aws-lc-rs",\n'))
    con_pq = LOCK % ("0.23.27", '"ring",\n') + '\n[[package]]\nname = "rustls-post-quantum"\nversion = "0.2.0"\n'
    assert [x for x in dep("Cargo.lock", con_pq) if x[0] == "PQC-DEP-023"] == []
    assert not dep("Cargo.lock", LOCK % ("0.24.0", '"ring",\n'))


def test_lock_rustls_vieja_ya_la_cubre_dep_022():
    assert [r for r, _, _ in dep("Cargo.lock", LOCK % ("0.23.10", '"ring",\n'))] == ["PQC-DEP-022"]


# ---------------------------------------------------------------- Meson .wrap
def test_wrap_file_openssl():
    t = "[wrap-file]\ndirectory = openssl-3.0.13\nsource_url = https://www.openssl.org/source/openssl-3.0.13.tar.gz\nsource_hash = abc\n"
    h = escanear_manifiesto("openssl.wrap", t, "subprojects/openssl.wrap")
    assert [(x.regla, x.nivel, x.linea) for x in h] == [("PQC-DEP-003", "amarillo", 3)]
    assert "archivo .wrap de Meson" in h[0].explicacion_es and "Meson .wrap file" in h[0].explicacion_en
    assert not dep("openssl.wrap", t.replace("3.0.13", "3.5.0"))


def test_wrap_git():
    w = "[wrap-git]\nurl = https://github.com/wolfSSL/wolfssl.git\nrevision = v5.7.2-stable\n"
    assert dep("wolfssl.wrap", w) == [("PQC-DEP-020", "amarillo", 3)]
    assert not dep("wolfssl.wrap", w.replace("v5.7.2-stable", "v5.8.0-stable"))
    assert not dep("wolfssl.wrap", w.replace("v5.7.2-stable", "HEAD"))
    assert not dep("wolfssl.wrap", w.replace("v5.7.2-stable", "0123456789abcdef0123456789abcdef01234567"))
    o = "[wrap-git]\nurl = https://github.com/openssl/openssl.git\nrevision = openssl-3.0.13\n"
    assert dep("openssl.wrap", o) == [("PQC-DEP-003", "amarillo", 3)]
    assert not dep("openssl.wrap", o.replace("3.0.13", "3.5.1"))


def test_wrap_liboqs_verde_y_otros_no_marcan():
    assert dep("liboqs.wrap", "[wrap-git]\nurl = https://github.com/open-quantum-safe/liboqs.git\nrevision = HEAD\n") == [("PQC-DEP-010", "verde", 2)]
    assert not dep("zlib.wrap", "[wrap-file]\ndirectory = zlib-1.3\nsource_url = https://zlib.net/zlib-1.3.tar.gz\n")
    assert not dep("openssl.wrap", "# [wrap-file]\n# source_url = https://www.openssl.org/source/openssl-1.1.1.tar.gz\n")
    assert not dep("openssl.wrap", "[provide]\ndependency_names = openssl\n")


def test_wrap_se_reconoce_como_manifiesto():
    assert es_manifiesto("openssl.wrap") and es_manifiesto("CMakeLists.txt")


def test_wrap_en_carpeta(tmp_path):
    from tepantli.codigo.escaner import escanear_ruta
    (tmp_path / "subprojects").mkdir()
    (tmp_path / "subprojects" / "openssl.wrap").write_text(
        "[wrap-file]\ndirectory = openssl-1.1.1w\nsource_url = https://www.openssl.org/source/openssl-1.1.1w.tar.gz\n")
    r = escanear_ruta(str(tmp_path))
    hh = r.hallazgos if hasattr(r, "hallazgos") else r
    assert {h.regla for h in hh} == {"PQC-DEP-003"}


# ---------------------------------------------------------------- vcpkg-configuration.json
def test_vcpkg_configuration_no_marca():
    t = '{"default-registry": {"kind": "git", "baseline": "eefee7408133f3a0fef711ef9c6a3677b7e06fd7", "repository": "https://x/y"},\n"registries": [{"kind": "git", "packages": ["openssl"], "baseline": "768f6a3ad9f9b6c4c2ff390137690cf26e3c3453", "repository": "https://x/z"}]}\n'
    assert not dep("vcpkg-configuration.json", t)
