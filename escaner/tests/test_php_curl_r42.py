"""O-087 (R42): PHP y cURL con la semántica confirmada en fuente (ver project docs)."""
import pytest

from tepantli import semaforo_uso as U
from tepantli.codigo.escaner import escanear_texto


def _niveles(linea, archivo="a.php"):
    hs = escanear_texto(linea + "\n", archivo)
    hs = [h for h in hs if "TLS" in h.algoritmo or "SSL" in h.algoritmo or h.regla in U.REGLAS_TLS12_CODIGO]
    return hs, {(h.nivel, U.gravedad(h)) for h in hs}


ROJO_ALTO = [
    "$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT]];",
    "stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_SERVER);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_2);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);",
]
AMARILLO = [
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_3);",
    "$m = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;",
]
SIN_HALLAZGO_TLS12 = [
    "$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLS_ANY_CLIENT]];",
    "$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_ANY_CLIENT]];",
    "$o = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT]];",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_DEFAULT);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_DEFAULT);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_3);",
]
CRITICO = [
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1);",
    "curl_setopt($c, CURLOPT_SSLVERSION, CURL_SSLVERSION_SSLv3);",
    "$m = STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT;",
    "$m = STREAM_CRYPTO_METHOD_TLSv1_1_SERVER;",
]


@pytest.mark.parametrize("linea", ROJO_ALTO)
def test_php_curl_tope_o_exacto_es_rojo_alto(linea):
    hs, n = _niveles(linea)
    assert hs and n == {("rojo", "alto")}


@pytest.mark.parametrize("linea", AMARILLO)
def test_php_curl_minimo_es_amarillo(linea):
    hs, n = _niveles(linea)
    assert hs and {x[0] for x in n} == {"amarillo"}


@pytest.mark.parametrize("linea", SIN_HALLAZGO_TLS12)
def test_php_curl_que_no_topa_no_marca_tls12(linea):
    hs, _ = _niveles(linea)
    assert not [h for h in hs if h.regla == "PQC-TLS-002"]


@pytest.mark.parametrize("linea", CRITICO)
def test_php_curl_tls_viejo_es_rojo_critico(linea):
    hs, n = _niveles(linea)
    assert hs and n == {("rojo", "critico")}, n


def test_sin_por_confirmar_de_php_curl():
    import pathlib
    for f in ("tepantli/semaforo_uso.py", "tepantli/codigo/reglas.py", "REGLAS.md"):
        for l in pathlib.Path(f).read_text(encoding="utf-8").splitlines():
            if "por confirmar" in l.lower():
                assert "curl" not in l.lower() and "STREAM_CRYPTO" not in l, (f, l)
