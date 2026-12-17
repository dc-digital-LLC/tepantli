"""R15.1: VB.NET, VB6, Delphi/Object Pascal, Perl y Lua en el escáner de código.

Pruebas malas (deben salir en rojo/amarillo con su regla) y buenas (sin rojos) por lenguaje,
más comentarios propios de cada lenguaje, contexto de prueba y que los archivos se recorran.
"""
from __future__ import annotations

import json

import pytest

from tepantli.codigo import lenguajes as L
from tepantli.codigo.escaner import escanear_ruta, escanear_texto, tipo_archivo
from tepantli.modelo import contexto_de_ruta


def hs(texto: str, archivo: str):
    return escanear_texto(texto, archivo)


def rojos(texto: str, archivo: str) -> list:
    return [h for h in hs(texto, archivo) if h.nivel == "rojo"]


# (archivo, código, algoritmo esperado, regla esperada, nivel)
MALOS = [
    # ---------------- VB.NET (System.Security.Cryptography, mismas clases que C#)
    ("a.vb", "Dim r As New RSACryptoServiceProvider(1024)", "RSA-1024", "PQC-RSA-002", "rojo"),
    ("a.vb", "Using r = RSA.Create(2048)", "RSA-2048", "PQC-CS-001", "rojo"),
    ("a.vb", "Dim e = ECDsa.Create(ECCurve.NamedCurves.nistP256)", "ECDSA", "PQC-CS-002", "amarillo"),  # O-074: firma
    ("a.vb", "Dim d = ECDiffieHellman.Create()", "ECDH", "PQC-CS-002", "rojo"),
    ("a.vb", "Dim h = MD5.Create()", "MD5", "PQC-MD5-001", "rojo"),
    ("a.vb", "Dim h As New SHA1CryptoServiceProvider()", "SHA-1", "PQC-SHA1-001", "rojo"),
    ("a.vb", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11", "TLS 1.1", "PQC-CS-004", "rojo"),
    ("a.vb", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12", "TLS 1.2", "PQC-CS-005", "rojo"),  # O-078: fija TLS 1.2 = rojo alto (TLS-002)
    ("a.vb", "ServicePointManager.ServerCertificateValidationCallback = Function(s, c, ch, e) True",
     "Verificación de certificados apagada", "PQC-CS-006", "rojo"),
    ("a.cs", "ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true;",
     "Verificación de certificados apagada", "PQC-CS-006", "rojo"),
    ("a.cs", "h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;",
     "Verificación de certificados apagada", "PQC-CS-006", "rojo"),
    # ---------------- VB6 / CryptoAPI / CAPICOM (también VB.NET con Declare y C/C++)
    ("a.bas", "lRes = CryptGenKey(hProv, CALG_RSA_KEYX, RSA1024BIT_KEY Or CRYPT_EXPORTABLE, hKey)",
     "RSA-1024", "PQC-RSA-002", "rojo"),
    ("a.bas", "lRes = CryptGenKey(hProv, CALG_RSA_SIGN, 0, hKey)", "RSA", "PQC-WIN-001", "rojo"),
    ("a.cls", "lRes = CryptCreateHash(hProv, CALG_MD5, 0, 0, hHash)", "MD5", "PQC-WIN-005", "rojo"),
    ("a.frm", "lRes = CryptCreateHash(hProv, CALG_SHA1, 0, 0, hHash)", "SHA-1", "PQC-WIN-004", "rojo"),
    ("a.bas", "lRes = CryptCreateHash(hProv, CALG_SHA, 0, 0, hHash)", "SHA-1", "PQC-WIN-004", "rojo"),
    ("a.bas", "lRes = CryptGenKey(hProv, CALG_DSS_SIGN, 0, hKey)", "DSA", "PQC-WIN-003", "rojo"),
    ("a.bas", "lRes = CryptGenKey(hProv, CALG_DH_EPHEM, 0, hKey)", "DH", "PQC-WIN-003", "rojo"),
    ("a.cls", "oHash.Algorithm = CAPICOM_HASH_ALGORITHM_SHA1", "SHA-1", "PQC-WIN-004", "rojo"),
    ("a.cls", "oHash.Algorithm = CAPICOM_HASH_ALGORITHM_MD5", "MD5", "PQC-WIN-005", "rojo"),
    ("a.vb", "st = BCryptOpenAlgorithmProvider(h, BCRYPT_RSA_ALGORITHM, Nothing, 0)", "RSA", "PQC-WIN-001", "rojo"),
    ("a.cpp", "BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0);", "ECDSA P-256", "PQC-WIN-002", "amarillo"),  # O-074: firma
    ("a.c", "CryptGenKey(hProv, CALG_ECDH_EPHEM, 0, &hKey);", "ECDH", "PQC-WIN-002", "rojo"),
    # ---------------- Delphi / Object Pascal (Indy, DCPcrypt, LockBox, OpenSSL)
    ("a.pas", "IdSSL.SSLOptions.Method := sslvTLSv1;", "TLS 1.0", "PQC-PAS-001", "rojo"),
    ("a.pas", "IdSSL.SSLOptions.Method := sslvSSLv3;", "SSLv3", "PQC-PAS-001", "rojo"),
    ("a.pas", "IdSSL.SSLOptions.Method := sslvSSLv23;", "SSLv2", "PQC-PAS-001", "rojo"),   # R17.2: Indy lo define y abre SSLv2/3
    ("a.pas", "IdSSL.SSLOptions.SSLVersions := [sslvTLSv1_1];", "TLS 1.1", "PQC-PAS-001", "rojo"),
    ("a.pas", "IdSSL.SSLOptions.Method := sslvTLSv1_2;", "TLS 1.2", "PQC-PAS-002", "rojo"),  # O-078
    ("a.pas", "IdSSL.SSLOptions.VerifyMode := [];", "Verificación de certificados apagada", "PQC-PAS-004", "rojo"),
    ("a.pas", "Hash := TIdHashMessageDigest5.Create;", "MD5", "PQC-PAS-003", "rojo"),
    ("a.pas", "Hash := TIdHashSHA1.Create;", "SHA-1", "PQC-SHA1-001", "rojo"),
    ("a.pas", "Hash := TDCP_md5.Create(nil);", "MD5", "PQC-MD5-001", "rojo"),
    ("a.pas", "Hash := TDCP_sha1.Create(nil);", "SHA-1", "PQC-SHA1-001", "rojo"),
    ("a.pas", "LbRSA1 := TLbRSA.Create(nil);", "RSA", "PQC-RSA-001", "rojo"),
    ("a.dpr", "rsa := RSA_generate_key(1024, RSA_F4, nil, nil);", "RSA-1024", "PQC-RSA-002", "rojo"),
    ("a.pas", "k := EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", "ECC P-256", "PQC-C-002", "rojo"),
    ("a.pas", "ctx := SSL_CTX_new(TLSv1_method());", "TLS 1.0", "PQC-C-004", "rojo"),
    # ---------------- Perl (CPAN)
    ("a.pl", "my $rsa = Crypt::OpenSSL::RSA->generate_key(1024);", "RSA-1024", "PQC-RSA-002", "rojo"),
    ("a.pl", "my $rsa = Crypt::OpenSSL::RSA->generate_key(3072);", "RSA-3072", "PQC-PL-001", "rojo"),
    ("a.pm", "my $pk = Crypt::PK::RSA->new($archivo);", "RSA", "PQC-PL-001", "rojo"),
    ("a.pl", "my $pk = Crypt::PK::ECC->new; $pk->generate_key('secp256r1');", "ECC P-256", "PQC-PL-002", "rojo"),
    ("a.pl", "my $pk = Crypt::PK::Ed25519->new;", "Ed25519", "PQC-PL-002", "amarillo"),  # O-074: firma
    ("a.pl", "my $pk = Crypt::PK::X25519->new;", "X25519", "PQC-PL-002", "rojo"),
    ("a.pl", "my $dh = Crypt::PK::DH->new;", "DH", "PQC-PL-003", "rojo"),
    ("a.pl", "my $dsa = Crypt::OpenSSL::DSA->generate_parameters(1024);", "DSA", "PQC-PL-003", "rojo"),
    ("a.pl", "my $h = Digest::MD5->new;", "MD5", "PQC-MD5-001", "rojo"),
    ("a.pl", "my $h = Digest::SHA1->new;", "SHA-1", "PQC-SHA1-001", "rojo"),
    ("a.pl", "my $s = IO::Socket::SSL->new(PeerHost => $h, SSL_version => 'TLSv1');", "TLS 1.0", "PQC-TLS-001", "rojo"),
    ("a.pl", "my $s = IO::Socket::SSL->new(PeerHost => $h, SSL_version => 'SSLv3');", "SSLv3", "PQC-TLS-001", "rojo"),
    ("a.pl", "my $s = IO::Socket::SSL->new(PeerHost => $h, SSL_verify_mode => SSL_VERIFY_NONE);",
     "Verificación de certificados apagada", "PQC-PL-004", "rojo"),
    ("a.pl", "my $s = IO::Socket::SSL->new(SSL_verify_mode => 0);",
     "Verificación de certificados apagada", "PQC-PL-004", "rojo"),
    ("a.pl", "my $ua = LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });",
     "Verificación de certificados apagada", "PQC-PL-004", "rojo"),
    ("a.pl", "$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME} = 0;", "Verificación de certificados apagada", "PQC-PL-004", "rojo"),
    # ---------------- Lua (LuaSec, luaossl)
    ("a.lua", 'local p = { mode = "client", protocol = "tlsv1", verify = "peer" }', "TLS 1.0", "PQC-LUA-001", "rojo"),
    ("a.lua", 'local p = { mode = "client", protocol = "tlsv1_1" }', "TLS 1.1", "PQC-LUA-001", "rojo"),
    ("a.lua", 'local p = { mode = "client", protocol = "sslv3" }', "SSLv3", "PQC-LUA-001", "rojo"),
    ("a.lua", 'local p = { mode = "client", protocol = "tlsv1_2" }', "TLS 1.2", "PQC-LUA-002", "rojo"),  # O-078
    ("a.lua", 'local p = { mode = "client", protocol = "any", verify = "none" }',
     "Verificación de certificados apagada", "PQC-LUA-003", "rojo"),
    ("a.lua", 'local p = { mode = "server", verify = {"none"} }',
     "Verificación de certificados apagada", "PQC-LUA-003", "rojo"),
    ("a.lua", 'local key = pkey.new({ type = "RSA", bits = 1024 })', "RSA-1024", "PQC-RSA-002", "rojo"),
    ("a.lua", 'local key = pkey.new{ type = "RSA", bits = 3072 }', "RSA-3072", "PQC-LUA-004", "rojo"),
    ("a.lua", 'local key = pkey.new{ type = "EC", curve = "prime256v1" }', "ECC P-256", "PQC-LUA-005", "rojo"),
    ("a.lua", 'local key = pkey.new{ type = "DSA", bits = 2048 }', "DSA", "PQC-LUA-006", "rojo"),
    ("a.lua", 'local key = pkey.new{ type = "DH", bits = 2048 }', "DH", "PQC-LUA-006", "rojo"),
    ("a.lua", "local h = md5.sumhexa(s)", "MD5", "PQC-MD5-001", "rojo"),
]


@pytest.mark.parametrize("archivo,codigo,esperado,regla,nivel", MALOS,
                         ids=[f"{m[0]}-{i}" for i, m in enumerate(MALOS)])
def test_malos(archivo, codigo, esperado, regla, nivel):
    r = [h for h in hs(codigo + "\n", archivo) if h.nivel == nivel]
    assert (esperado, regla) in [(h.algoritmo, h.regla) for h in r], [(h.algoritmo, h.regla, h.nivel) for h in r]


BUENOS = [
    ("a.vb", "Dim h = SHA256.Create()"),
    ("a.vb", "Using k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768)"),
    ("a.vb", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls13"),
    ("a.vb", "Dim universal = transversal + 1"),
    ("a.vb", "' Antes: Dim r As New RSACryptoServiceProvider(1024)"),
    ("a.vb", "REM CALG_MD5 ya no se usa"),
    ("a.vb", "Dim x = 1 ' MD5 viejo"),
    ("a.vb", "AddHandler h.ServerCertificateCustomValidationCallback, AddressOf Validar"),
    ("a.bas", "lRes = CryptCreateHash(hProv, CALG_SHA_256, 0, 0, hHash)"),
    ("a.bas", "Rem CryptGenKey(hProv, CALG_RSA_KEYX, 0, hKey)"),
    ("a.pas", "IdSSL.SSLOptions.SSLVersions := [sslvTLSv1_3];"),
    ("a.pas", "IdSSL.SSLOptions.VerifyMode := [sslvrfPeer];"),
    ("a.pas", "Hash := THashSHA2.GetHashString(s);"),
    ("a.pas", "{ antes usábamos TIdHashMessageDigest5 } x := 1;"),
    ("a.pas", "(* sslvTLSv1 *) x := 2; // RSA"),
    ("a.pas", "raise Exception.Create('No se pudo crear la llave RSA');"),
    ("a.pl", "use Digest::SHA qw(sha256_hex);"),
    ("a.pl", "my $s = IO::Socket::SSL->new(SSL_verify_mode => SSL_VERIFY_PEER);"),
    ("a.pl", "my $s = IO::Socket::SSL->new(SSL_version => 'SSLv23:!SSLv3:!SSLv2');"),
    ("a.pl", "# Crypt::OpenSSL::RSA ya no se usa"),
    ("a.pl", 'die "No hay soporte para RSA";'),
    ("a.pl", "my $n = $#lista;  # MD5 viejo"),
    ("a.lua", 'local p = { mode = "client", protocol = "tlsv1_3", verify = "peer" }'),
    ("a.lua", 'local p = { mode = "client", protocol = "any", verify = "peer" }'),
    ("a.lua", '-- protocol = "tlsv1"'),
    ("a.lua", 'error("no se pudo cargar RSA")'),
    ("a.lua", 'local d = digest.new("sha256")'),
]


@pytest.mark.parametrize("archivo,codigo", BUENOS, ids=[f"{b[0]}-{i}" for i, b in enumerate(BUENOS)])
def test_buenos_sin_rojos(archivo, codigo):
    assert rojos(codigo + "\n", archivo) == []


# ------------------------------------------------------------ comentarios de bloque
def test_delphi_comentarios_de_varias_lineas():
    c = "{\n  Antes: sslvTLSv1 y TIdHashMessageDigest5\n}\n(*\n RSA_generate_key(1024)\n*)\nx := 'a{b}';\nIdSSL.SSLOptions.Method := sslvTLSv1;\n"
    r = rojos(c, "a.pas")
    assert [(h.linea, h.regla) for h in r] == [(8, "PQC-PAS-001")]


def test_perl_pod_y_end_no_cuentan():
    c = ("use strict;\n=pod\n\nUsa Crypt::OpenSSL::RSA y Digest::MD5.\n\n=cut\n"
         "my $pk = Crypt::PK::ECC->new;\n__END__\nCrypt::PK::RSA y SSL_VERIFY_NONE\n")
    r = rojos(c, "a.pm")
    assert [(h.linea, h.regla) for h in r] == [(7, "PQC-PL-002")]


def test_lua_comentario_largo_y_cadena_larga():
    c = ('--[[\nprotocol = "tlsv1"\nverify = "none"\n]]\nlocal s = [[ -- no es comentario ]]\n'
         '--[==[ md5 ]==] local p = { protocol = "sslv3" }\n')
    r = rojos(c, "a.lua")
    assert [(h.linea, h.regla) for h in r] == [(6, "PQC-LUA-001")]


def test_vb_apostrofe_dentro_de_cadena_no_corta():
    r = rojos('Dim s = "it\'s" : Dim h = MD5.Create() \' comentario SHA1\n', "a.vb")
    assert [h.algoritmo for h in r] == ["MD5"]


def test_perl_dolar_gato_no_es_comentario():
    r = rojos("my $n = $#lista; my $h = Digest::MD5->new;\n", "a.pl")
    assert [h.algoritmo for h in r] == ["MD5"]


def test_lua_tamano_rsa_en_otra_linea():
    c = 'local key = pkey.new{\n  type = "RSA",\n  bits = 1024,\n}\n'
    r = rojos(c, "a.lua")
    assert r and r[0].algoritmo == "RSA-1024" and r[0].regla == "PQC-RSA-002"


def test_perl_crypt_pk_tamano_en_bytes_no_se_confunde():
    # Crypt::PK::RSA->generate_key(256) son 256 BYTES (2048 bits): no se reporta como RSA-256
    r = rojos("my $pk = Crypt::PK::RSA->new; $pk->generate_key(256);\n", "a.pl")
    assert r and r[0].algoritmo == "RSA" and r[0].regla == "PQC-PL-001"


def test_tls12_se_calla_con_hibrido_en_el_archivo():
    c = 'local p = { protocol = "tlsv1_2", curve = "X25519MLKEM768" }\n'
    assert [h for h in hs(c, "a.lua") if h.regla == "PQC-LUA-002"] == []


# ------------------------------------------------------------- recorrido y contexto
@pytest.mark.parametrize("nombre,leng", [
    ("Modulo.vb", "vbnet"), ("Modulo1.bas", "vb6"), ("Clase1.cls", "vb6"), ("Form1.frm", "vb6"),
    ("Unit1.pas", "delphi"), ("Proyecto.dpr", "delphi"), ("script.pl", "perl"), ("Mi/Modulo.pm", "perl"),
    ("t/basico.t", "perl"), ("init.lua", "lua"),
])
def test_extensiones(nombre, leng):
    assert L.lenguaje_de(nombre.rsplit("/", 1)[-1]) == leng
    assert tipo_archivo(nombre.rsplit("/", 1)[-1]) is not None


@pytest.mark.parametrize("ruta,ctx", [
    ("t/rsa.t", "prueba"), ("lib/Cripto.pm", "produccion"), ("spec/tls_spec.lua", "prueba"),
    ("src/tls_spec.lua", "prueba"), ("src/tls.lua", "produccion"), ("src/TestCripto.pas", "prueba"),
    ("src/Testamento.pas", "produccion"), ("src/CriptoTests.vb", "prueba"), ("src/Cripto.vb", "produccion"),
])
def test_contexto_de_prueba(ruta, ctx):
    assert contexto_de_ruta(ruta) == ctx


def test_escanear_ruta_recorre_los_lenguajes_nuevos_sin_guardar_codigo(tmp_path):
    archivos = {
        "app/Modulo1.bas": "lRes = CryptCreateHash(hProv, CALG_MD5, 0, 0, hHash)\n",
        "app/Cripto.vb": "Using r = RSA.Create(2048)\nEnd Using\n",
        "app/Unit1.pas": "IdSSL.SSLOptions.Method := sslvTLSv1;\n",
        "app/lib/Firma.pm": "my $pk = Crypt::PK::ECC->new;\n",
        "app/tls.lua": 'local p = { protocol = "tlsv1" }\n',
        "app/t/rsa.t": "my $rsa = Crypt::OpenSSL::RSA->generate_key(2048);\n",
    }
    for rel, texto in archivos.items():
        ruta = tmp_path / rel
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(texto, encoding="utf-8")
    hallados = escanear_ruta(tmp_path)
    por_archivo = {h.archivo: h for h in hallados}
    assert set(por_archivo) == set(archivos)
    assert por_archivo["app/t/rsa.t"].contexto == "prueba"
    assert por_archivo["app/tls.lua"].contexto in (None, "", "produccion")
    # lo que se guarda (JSON) solo lleva regla, archivo, línea y nivel: nunca el código
    for h in hallados:
        texto = json.dumps(h.a_dict(), ensure_ascii=False)
        assert "hProv" not in texto and "IdSSL" not in texto and "$pk" not in texto
