"""O-078 (R41): una sola regla de «versión de TLS fija» en todos los lenguajes.

Misma entrada conceptual -> mismo nivel y misma gravedad:
  - fija o topa TLS 1.2        -> rojo, gravedad «alto»
  - 1.2 como mínimo o con 1.3  -> amarillo
  - TLS 1.0/1.1 o SSL          -> rojo, gravedad «crítico»
"""
import pytest

from tepantli import semaforo_uso as U
from tepantli.codigo.escaner import escanear_texto
from tepantli.reportes import reglas as RG


# (archivo, línea) por concepto
FIJA = [
    ("a.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)  # timeout in minutes"),   # «min» dentro de una palabra común no es mínimo

    ("A.java", 'SSLContext c = SSLContext.getInstance("TLSv1.2");'),
    ("a.go", "cfg := &tls.Config{MaxVersion: tls.VersionTLS12}"),
    ("a.py", "ctx.maximum_version = ssl.TLSVersion.TLSv1_2"),
    ("a.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)"),
    ("a.js", "tls.connect({maxVersion: 'TLSv1.2'})"),
    ("a.js", "https.request({secureProtocol: 'TLSv1_2_method'})"),
    ("a.rs", "builder.max_tls_version(Version::TLS_1_2);"),
    ("a.rs", "let c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]);"),
    ("a.php", "$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]];"),
    ("a.rb", "ctx.max_version = :TLS1_2"),
    ("a.rb", "ctx.ssl_version = :TLSv1_2"),
    ("a.cs", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;"),
    ("a.cs", "var o = SslProtocols.Tls12;"),
    ("a.pas", "IdSSL.SSLOptions.Method := sslvTLSv1_2;"),
    ("a.lua", 'local p = { mode = "client", protocol = "tlsv1_2" }'),
]
MINIMO = [
    ("A.java", 'sslParameters.setProtocols(new String[]{"TLSv1.2", "TLSv1.3"});'),
    ("a.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS12}"),
    ("a.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2"),
    ("a.js", "tls.connect({minVersion: 'TLSv1.2'})"),
    ("a.rs", "builder.min_tls_version(Version::TLS_1_2);"),
    ("a.rs", "let p = native_tls::Protocol::Tlsv12; b.min_protocol_version(Some(p));"),
    ("a.php", "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);"),
    ("a.rb", "ctx.min_version = :TLS1_2"),
    ("a.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);"),   # revisor r41: «proto» sin «version» pegado
    ("a.cpp", "ctx.set_min_proto(TLS1_2);"),
    ("a.cs", "var o = SslProtocols.Tls12 | SslProtocols.Tls13;"),
    ("a.cs", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;"),
    ("a.pas", "IdSSL.SSLOptions.SSLVersions := [sslvTLSv1_2, sslvTLSv1_3];"),
    ("a.lua", 'local p = { protocol = "tlsv1_2", options = "tlsv1_3" }'),
]
VIEJA = [
    ("A.java", 'SSLContext c = SSLContext.getInstance("TLSv1");'),
    ("a.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}"),
    ("a.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)"),
    ("a.js", "https.request({secureProtocol: 'TLSv1_method'})"),
    ("a.cs", "var o = SslProtocols.Tls11;"),
    ("a.pas", "IdSSL.SSLOptions.Method := sslvTLSv1;"),
    ("a.lua", 'local p = { protocol = "tlsv1_1" }'),
]


def _tls(linea, archivo):
    hs = escanear_texto(linea + "\n", archivo)
    return [h for h in hs if "TLS" in h.algoritmo or h.regla in U.REGLAS_TLS12_CODIGO]


def _un_nivel(linea, archivo):
    hs = _tls(linea, archivo)
    assert hs, (archivo, linea)
    return {(h.nivel, U.gravedad(h)) for h in hs}


@pytest.mark.parametrize("archivo,linea", FIJA)
def test_fija_o_topa_tls12_es_rojo_alto(archivo, linea):
    assert _un_nivel(linea, archivo) == {("rojo", "alto")}


@pytest.mark.parametrize("archivo,linea", MINIMO)
def test_tls12_minimo_o_con_13_es_amarillo(archivo, linea):
    assert _un_nivel(linea, archivo) == {("amarillo", None)}


@pytest.mark.parametrize("archivo,linea", VIEJA)
def test_tls10_o_11_es_rojo_critico(archivo, linea):
    assert _un_nivel(linea, archivo) == {("rojo", "critico")}


def test_criterio_unico_en_semaforo_uso():
    assert U.nivel_tls12("MaxVersion: tls.VersionTLS12") == "rojo"
    assert U.nivel_tls12("MinVersion: tls.VersionTLS12") == "amarillo"
    assert U.REGLAS_TLS12_CODIGO <= U.REGLAS_TLS12_MAX <= U.REGLAS_O077


def test_ninguna_regla_de_tls12_del_codigo_queda_amarilla_por_defecto():
    """Toda regla de TLS 1.2 fijo en el código arranca en rojo (el amarillo lo decide la línea con `nivel_tls12`)."""
    from tepantli.codigo import lenguajes as L, reglas as R
    todas = {r.id: r for r in list(R.TODAS) + list(L.TODAS_LENG)}
    for rid in U.REGLAS_TLS12_CODIGO:
        assert todas[rid].nivel == "rojo", rid
        assert RG._nivel_codigo(todas[rid]) == "rojo/amarillo", rid
    assert all(r.familia != "TLS12" or r.id in U.REGLAS_TLS12_CODIGO for r in todas.values())


def test_reglas_md_tiene_la_tabla_coherente():
    md = RG.a_markdown()
    assert "### Reglas de versión TLS" in md and "### TLS version rules" in md
    for rid in U.REGLAS_TLS12_CODIGO:
        assert md.count(f"| {rid} | ") == 2          # una fila en la tabla de versión TLS en español y otra en inglés
        assert md.count(f"| `{rid}` | ") == 2        # y una en cada tabla general
    filas = RG.filas_tls_version()
    assert {f["id"] for f in filas} == set(U.REGLAS_TLS12_CODIGO)
    assert all(f["criticas"] for f in filas)
