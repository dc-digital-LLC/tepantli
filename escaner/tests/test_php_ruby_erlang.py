"""R19.46: PHP (openssl, sodium, phpseclib), Ruby (OpenSSL, grupos TLS) y Erlang/Elixir (crypto, public_key, ssl).

Pruebas malas (deben salir con su regla) y buenas (sin rojos ni falsos positivos). Fuentes: project docs, R19.46.
"""
from __future__ import annotations

import pytest

from tepantli.codigo import lenguajes as L
from tepantli.codigo.dependencias import escanear_manifiesto
from tepantli.codigo.escaner import escanear_ruta, escanear_texto, tipo_archivo


def hs(texto: str, archivo: str):
    return escanear_texto(texto, archivo)


def reglas(texto: str, archivo: str) -> set[str]:
    return {h.regla for h in hs(texto, archivo)}


def por_regla(texto: str, archivo: str, regla: str):
    return [h for h in hs(texto, archivo) if h.regla == regla]


# (archivo, código, regla esperada, nivel, algoritmo)
MALOS = [
    # ---------------- PHP
    ("a.php", "<?php\nopenssl_sign($datos, $firma, $llave);", "PQC-PHP-005", "rojo", "SHA-1"),
    ("a.php", "<?php\n$ok = openssl_verify($datos, $firma, $publica);", "PQC-PHP-005", "rojo", "SHA-1"),
    ("a.php", "<?php\nopenssl_seal($datos, $sellado, $llaves, [$publica], 'aes-256-cbc');", "PQC-PHP-006", "amarillo", None),
    ("a.php", "<?php\nopenssl_open($sellado, $abierto, $llave_cifrada, $privada, 'aes-256-cbc');", "PQC-PHP-006", "amarillo", None),
    ("a.php", "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);",
     "PQC-PHP-001", "rojo", "RSA-2048"),
    ("a.php", "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);",
     "PQC-PHP-002", "rojo", "ECC P-256"),
    ("a.php", "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED25519]);", "PQC-PHP-002", "amarillo", "Ed25519"),  # O-074: firma
    ("a.php", "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_X25519]);", "PQC-PHP-002", "rojo", "X25519"),
    ("a.php", "<?php\n$par = sodium_crypto_box_keypair();", "PQC-PHP-002", "rojo", "X25519"),
    ("a.php", "<?php\n$firma = sodium_crypto_sign($mensaje, $secreta);", "PQC-PHP-002", "amarillo", "Ed25519"),  # O-074: firma
    ("a.php", "<?php\nuse phpseclib4\\Crypt\\RSA;\n$k = RSA::createKey(2048);", "PQC-PHP-001", "rojo", "RSA-2048"),
    ("a.php", "<?php\n$k = \\phpseclib4\\Crypt\\EC::createKey('secp256r1');", "PQC-PHP-002", "rojo", None),
    ("a.php", "<?php\n$k = \\phpseclib3\\Crypt\\RSA::createKey(1024);", "PQC-RSA-002", "rojo", "RSA-1024"),
    ("a.php", "<?php\n$ssh = new \\phpseclib4\\Net\\SSH2('servidor');", "PQC-PHP-007", "amarillo", None),
    ("a.php", "<?php\n$sftp = new SFTP('servidor');", "PQC-PHP-007", "amarillo", None),
    # ---------------- Ruby
    ("a.rb", "k = OpenSSL::PKey::RSA.new(2048)", "PQC-RB-001", "rojo", "RSA-2048"),
    ("a.rb", "e = OpenSSL::PKey::EC.generate('prime256v1')", "PQC-RB-002", "rojo", "ECC P-256"),
    ("a.rb", "ctx = OpenSSL::SSL::SSLContext.new\nctx.ecdh_curves = 'X25519:prime256v1'", "PQC-ECC-001", "rojo", "ECC P-256"),
    # ---------------- Erlang
    ("a.erl", "f() -> crypto:generate_key(ecdh, secp256r1).", "PQC-ERL-002", "rojo", "ECC P-256"),
    ("a.erl", "f() -> crypto:generate_key(rsa, {2048, 65537}).", "PQC-ERL-001", "rojo", "RSA-2048"),
    ("a.erl", "f() -> crypto:generate_key(rsa, {1024, 65537}).", "PQC-RSA-002", "rojo", "RSA-1024"),
    ("a.erl", "f() -> public_key:generate_key({rsa, 4096, 65537}).", "PQC-ERL-001", "rojo", "RSA-4096"),
    ("a.erl", "f() -> public_key:generate_key({namedCurve, secp384r1}).", "PQC-ERL-002", "rojo", "ECC P-384"),
    ("a.erl", "f(M, K) -> crypto:sign(ecdsa, sha256, M, [K, secp256r1]).", "PQC-ERL-002", "rojo", None),
    ("a.erl", "f() -> crypto:generate_key(eddh, x25519).", "PQC-ERL-002", "rojo", "X25519"),
    ("a.erl", "f() -> crypto:generate_key(eddsa, ed25519).", "PQC-ERL-002", "amarillo", "Ed25519"),  # O-074: firma
    ("a.erl", "f() -> crypto:generate_key(dh, [P, G]).", "PQC-ERL-003", "rojo", "DH"),
    ("a.erl", "f(M, K) -> crypto:sign(dss, sha, M, K).", "PQC-ERL-003", "rojo", "DSA"),
    ("a.erl", "-record(k, {p = #'RSAPrivateKey'{}}).", "PQC-ERL-001", "rojo", None),
    # ---------------- Elixir
    ("a.ex", "def f, do: :crypto.generate_key(:ecdh, :secp256r1)", "PQC-ERL-002", "rojo", "ECC P-256"),
    ("a.ex", "def f, do: :crypto.generate_key(:rsa, {2048, 65537})", "PQC-ERL-001", "rojo", "RSA-2048"),
    ("a.ex", "def f, do: :public_key.generate_key({:rsa, 3072, 65537})", "PQC-ERL-001", "rojo", "RSA-3072"),
    ("a.exs", "k = :public_key.generate_key({:namedCurve, :secp256r1})", "PQC-ERL-002", "rojo", "ECC P-256"),
    ("a.ex", "def f, do: :crypto.generate_key(:dh, [p, g])", "PQC-ERL-003", "rojo", "DH"),
]


@pytest.mark.parametrize("archivo,codigo,regla,nivel,alg", MALOS)
def test_malos(archivo, codigo, regla, nivel, alg):
    r = [h for h in hs(codigo, archivo) if h.regla == regla]
    assert r, f"{regla} no salió; salieron {sorted(reglas(codigo, archivo))}"
    assert r[0].nivel == nivel
    if alg:
        assert r[0].algoritmo == alg


BUENOS = [
    # Sin criptografía clásica a la vista: no debe salir nada en rojo ni en amarillo.
    ("a.php", "<?php\nopenssl_sign($d, $f, $k, OPENSSL_ALGO_SHA256);"),            # el algoritmo viene explícito
    ("a.php", "<?php\nopenssl_sign($d, $f, $k, $algoritmo);"),
    ("a.php", "<?php\n// openssl_sign($d, $f, $k);  openssl_seal(...)\n# new SSH2('x')"),
    ("a.php", "<?php\n$h = hash('sha256', $x); $c = sodium_crypto_secretbox($m, $n, $k);"),
    ("a.rb", "# k = OpenSSL::PKey::RSA.new(2048)\nputs 'hola'"),
    ("a.rb", "ctx = OpenSSL::SSL::SSLContext.new\nctx.min_version = OpenSSL::SSL::TLS1_3_VERSION"),
    ("a.erl", "% crypto:generate_key(rsa, {2048, 65537})\nf() -> ok."),
    ("a.erl", "f() -> crypto:strong_rand_bytes(32).\ng() -> crypto:hash(sha256, <<\"x\">>)."),
    ("a.erl", "f() -> $%.\ng() -> ok. % crypto:generate_key(ecdh, secp256r1)"),
    ("a.ex", "# :crypto.generate_key(:rsa, {2048, 65537})\ndef f, do: :crypto.strong_rand_bytes(32)"),
    ("a.ex", 'def f, do: "color #{x} # no es llave"'),
]


@pytest.mark.parametrize("archivo,codigo", BUENOS)
def test_buenos(archivo, codigo):
    malos = [h for h in hs(codigo, archivo) if h.nivel in ("rojo", "amarillo")]
    assert malos == [], [(h.regla, h.linea) for h in malos]


VERDES = [
    ("a.erl", "f() -> crypto:generate_key(mlkem768, []).", "ML-KEM-768"),
    ("a.ex", "def f, do: :crypto.generate_key(:mlkem1024, [])", "ML-KEM-1024"),
    ("a.erl", "f() -> crypto:generate_key(mldsa65, []).", "ML-DSA-65"),
    ("a.rb", 'k = OpenSSL::PKey.generate_key("ML-DSA-44")', "ML-DSA-44"),
    ("a.rb", 'ctx.groups = "X25519MLKEM768:X25519"', "X25519MLKEM768"),
]


@pytest.mark.parametrize("archivo,codigo,alg", VERDES)
def test_postcuantico_sale_verde(archivo, codigo, alg):
    r = hs(codigo, archivo)
    assert any(h.nivel == "verde" and h.algoritmo == alg for h in r), [(h.regla, h.algoritmo) for h in r]
    assert not [h for h in r if h.nivel in ("rojo", "amarillo")]


# ------------------------------------------------------------------ grupos TLS (PQC-TLS-GRP)
def _grp(texto, archivo):
    """Hallazgos de grupos: o son GRP-* solos, o van pegados a la curva que ya salió (evidencia `grupos_tls`)."""
    out = []
    for h in hs(texto, archivo):
        if h.regla.startswith("PQC-TLS-GRP"):
            out.append(h.regla)
        elif h.evidencia.get("grupos_tls"):
            out.append(h.evidencia["grupos_tls"])
    return out


GRUPOS_MALOS = [
    ("a.rb", "ctx.groups = 'X25519:prime256v1'"),
    ("a.rb", "ctx.ecdh_curves = 'X25519:prime256v1'"),
    ("a.rb", "ctx.groups = %w[X25519 secp384r1]"),
    ("a.rb", "ctx.ecdh_curves = ['prime256v1']"),
    ("a.erl", "c() -> ssl:connect(H, 443, [{supported_groups, [x25519, secp256r1]}])."),
    ("a.erl", "c() -> ssl:connect(H, 443, [{eccs, [secp256r1]}])."),
    ("a.erl", "c() -> ssl:connect(H, 443, [{supported_groups, [sect163k1]}])."),
    ("a.ex", ":ssl.connect(h, 443, supported_groups: [:x25519, :secp256r1])"),
    ("a.ex", ":ssl.connect(h, 443, [{:eccs, [:secp256r1]}])"),
]


@pytest.mark.parametrize("archivo,codigo", GRUPOS_MALOS)
def test_grupos_sin_hibrido(archivo, codigo):
    assert "PQC-TLS-GRP-001" in _grp(codigo, archivo)


GRUPOS_BUENOS = [
    ("a.rb", "ctx.groups = 'X25519MLKEM768:X25519:prime256v1'"),
    ("a.rb", "ctx.ecdh_curves = %w[X25519MLKEM768 X25519]"),
    ("a.erl", "c() -> ssl:connect(H, 443, [{supported_groups, [x25519mlkem768, x25519, secp256r1]}])."),
    ("a.ex", ":ssl.connect(h, 443, supported_groups: [:x25519mlkem768, :x25519])"),
]


@pytest.mark.parametrize("archivo,codigo", GRUPOS_BUENOS)
def test_grupos_con_hibrido_verde(archivo, codigo):
    g = _grp(codigo, archivo)
    assert "PQC-TLS-GRP-002" in g and "PQC-TLS-GRP-001" not in g
    assert not [h for h in hs(codigo, archivo) if h.nivel in ("rojo", "amarillo")]


def test_grupos_ignora_comentarios_y_textos():
    assert _grp("% {supported_groups, [x25519]}\nS = \"{eccs, [x]}\".\n", "a.erl") == []
    assert _grp("# supported_groups: [:x25519]\n", "a.ex") == []
    assert _grp("# ctx.groups = 'X25519'\n", "a.rb") == []


def test_grupos_lista_en_varias_lineas():
    t = "c() ->\n  ssl:connect(H, 443, [{supported_groups, [\n    x25519,\n    secp256r1\n  ]}]).\n"
    assert "PQC-TLS-GRP-001" in _grp(t, "a.erl")


# ------------------------------------------------------------------ manifiestos
def test_composer_phpseclib_dice_que_ninguna_version_trae_pqc():
    r = escanear_manifiesto("composer.json", '{"require": {"phpseclib/phpseclib": "^4.0"}}', "composer.json")
    assert [(h.nivel, h.regla) for h in r] == [("amarillo", "PQC-DEP-001")]
    assert "ninguna versión" in r[0].explicacion_es


def test_composer_lock_phpseclib():
    lock = '{"packages": [{"name": "phpseclib/phpseclib", "version": "3.0.59"}, {"name": "monolog/monolog", "version": "3.0.0"}]}'
    r = escanear_manifiesto("composer.lock", lock, "composer.lock")
    assert [(h.nivel, h.evidencia["paquete"]) for h in r] == [("amarillo", "phpseclib/phpseclib")]


def test_gemfile_y_lock_con_la_gema_openssl():
    r = escanear_manifiesto("Gemfile", "source 'https://rubygems.org'\ngem 'openssl', '~> 3.2'\ngem 'rails'\n", "Gemfile")
    assert [(h.nivel, h.evidencia["paquete"]) for h in r] == [("amarillo", "openssl")]
    assert "3.5" in r[0].explicacion_es
    lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    openssl (3.3.0)\n    rails (7.1.0)\n"
    r = escanear_manifiesto("Gemfile.lock", lock, "Gemfile.lock")
    assert [(h.nivel, h.evidencia["paquete"], h.evidencia.get("version")) for h in r] == [("amarillo", "openssl", "3.3.0")]


# ------------------------------------------------------------------ archivos y comentarios
def test_extensiones_de_erlang_y_elixir():
    for nombre, leng in (("a.erl", "erlang"), ("a.hrl", "erlang"), ("a.escript", "erlang"), ("a.ex", "elixir"),
                         ("a.exs", "elixir")):
        assert L.lenguaje_de(nombre) == leng
        assert tipo_archivo(nombre) is not None


def test_el_comentario_de_erlang_no_se_come_el_codigo():
    assert L.sin_comentarios("a() -> 1. % uno\n$% \"%\" 'a%b' x % y\n", "erlang") == ["a() -> 1. ", "$% \"%\" 'a%b' x "]


def test_recorre_carpeta_con_los_tres_lenguajes(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "k.erl").write_text("f() -> crypto:generate_key(rsa, {2048, 65537}).\n")
    (tmp_path / "src" / "k.ex").write_text("def f, do: :crypto.generate_key(:ecdh, :secp256r1)\n")
    (tmp_path / "k.php").write_text("<?php\nopenssl_sign($d, $f, $k);\n")
    (tmp_path / "k.rb").write_text("OpenSSL::PKey::RSA.new(2048)\n")
    r = {(h.archivo, h.regla) for h in escanear_ruta(tmp_path)}
    assert {("src/k.erl", "PQC-ERL-001"), ("src/k.ex", "PQC-ERL-002"), ("k.php", "PQC-PHP-005"),
            ("k.rb", "PQC-RB-001")} <= r


def test_las_reglas_nuevas_tienen_texto_en_ambos_idiomas():
    for r in L.TODAS_LENG:
        if r.id.startswith(("PQC-ERL-", "PQC-PHP-00")):
            assert r.explicacion_es and r.arreglo_es and r.explicacion_en and r.arreglo_en, r.id
            assert "postcuántic" in (r.explicacion_es + r.arreglo_es) or "computadora cuántica" in r.explicacion_es or "SHA-1" in r.explicacion_es
