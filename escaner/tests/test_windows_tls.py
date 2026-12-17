"""Schannel / IIS (PQC-WIN-*): `.reg`, PowerShell del módulo TLS y applicationHost.config (R19.38). Ejemplos inventados."""
from tepantli.codigo.escaner import escanear_archivo, escanear_texto

SC = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"


def _ms(lista):
    return "hex(7):" + ",".join("%02x" % b for b in ("\0".join(lista) + "\0\0").encode("utf-16-le"))


def reg(cuerpo):
    return "Windows Registry Editor Version 5.00\n\n" + cuerpo


def win(texto, rel):
    return [(h.linea, h.regla, h.nivel) for h in escanear_texto(texto, rel) if h.regla.startswith("PQC-SCH")]


# ------------------------------------------------------------------ .reg: malas
def test_reg_ssl3_rojo_y_tls10_amarillo():
    t = reg(f'[{SC}\\Protocols\\SSL 3.0\\Server]\n"Enabled"=dword:00000001\n[{SC}\\Protocols\\TLS 1.0\\Server]\n"Enabled"=dword:00000001\n')
    assert win(t, "a.reg") == [(4, "PQC-SCH-001", "rojo"), (6, "PQC-SCH-001", "amarillo")]


def test_reg_tls13_apagado_amarillo():
    t = reg(f'[{SC}\\Protocols\\TLS 1.3\\Server]\n"Enabled"=dword:00000000\n')
    assert win(t, "a.reg") == [(4, "PQC-SCH-002", "amarillo")]


def test_reg_cifrado_debil():
    t = reg(f'[{SC}\\Ciphers\\RC4 128/128]\n"Enabled"=dword:ffffffff\n')
    assert win(t, "a.reg") == [(4, "PQC-SCH-003", "amarillo")]


def test_reg_ecccurves_sin_pq_amarillo_y_con_pq_verde():
    k = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002]\n"
    assert win(reg(k + f'"EccCurves"={_ms(["NistP256", "curve25519"])}\n'), "a.reg") == [(4, "PQC-SCH-004", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert win(reg(k + f'"EccCurves"={_ms(["X25519_MLKEM768", "NistP256"])}\n'), "a.reg") == [(4, "PQC-SCH-005", "verde")]


def test_reg_mensaje_cita_cmdlet_y_por_confirmar():
    h = [h for h in escanear_texto(reg(f'[{SC}\\Protocols\\TLS 1.0\\Server]\n"Enabled"=dword:00000001\n'), "a.reg")][0]
    assert h.evidencia["por_confirmar"] is True and "por confirmar" in h.explicacion_es.lower()
    assert "no cambia el registro" in h.arreglo_es


# ------------------------------------------------------------------ .reg: buenas
def test_reg_protocolos_viejos_apagados_no_marca():
    t = reg(f'[{SC}\\Protocols\\TLS 1.0\\Server]\n"Enabled"=dword:00000000\n"DisabledByDefault"=dword:00000001\n'
            f'[{SC}\\Protocols\\SSL 3.0\\Server]\n"Enabled"=dword:00000000\n[{SC}\\Protocols\\TLS 1.2\\Server]\n"Enabled"=dword:00000001\n'
            f'[{SC}\\Ciphers\\RC4 128/128]\n"Enabled"=dword:00000000\n')
    assert win(t, "a.reg") == []


def test_reg_clave_borrada_o_otra_cosa_no_marca():
    assert win(reg(f'[-{SC}\\Protocols\\SSL 3.0\\Server]\n"Enabled"=dword:00000001\n'), "a.reg") == []
    assert win(reg('[HKEY_CURRENT_USER\\Software\\Otro]\n"Enabled"=dword:00000001\n'), "a.reg") == []
    assert win(reg(f'; [{SC}\\Protocols\\SSL 3.0\\Server]\n'), "a.reg") == []


def test_reg_utf16_con_bom(tmp_path):
    t = reg(f'[{SC}\\Protocols\\SSL 3.0\\Server]\n"Enabled"=dword:00000001\n')
    p = tmp_path / "schannel.reg"
    p.write_bytes(t.encode("utf-16"))
    assert [(h.regla, h.nivel) for h in escanear_archivo(p, "schannel.reg") if h.regla.startswith("PQC-SCH")] == [("PQC-SCH-001", "rojo")]


# ------------------------------------------------------------------ PowerShell
def test_ps_verde_con_hibrido():
    t = 'Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0\n'
    assert win(t, "a.ps1") == [(1, "PQC-SCH-010", "verde")]
    hs = escanear_texto(t, "a.ps1")
    assert [h.regla for h in hs] == ["PQC-SCH-010"]  # sin el PQC-PQ-001 genérico repetido


def test_ps_curva_clasica_informativa_y_disable_pq():
    t = "Enable-TlsEccCurve -Name curve25519 -Position 1\nDisable-TlsEccCurve -Name x25519_mlkem768\n"
    assert win(t, "a.ps1") == [(1, "PQC-SCH-011", "amarillo"), (2, "PQC-SCH-012", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    h = escanear_texto(t, "a.ps1")[0]
    assert h.evidencia["informativo"] is True and "X25519_MLKEM768" in h.arreglo_es and "Position 0" in h.arreglo_es


def test_ps_cifrado_debil_y_bueno():
    t = "Enable-TlsCipherSuite -Name TLS_RSA_WITH_RC4_128_SHA\nEnable-TlsCipherSuite -Name TLS_AES_256_GCM_SHA384\n"
    assert win(t, "a.ps1") == [(1, "PQC-SCH-013", "amarillo")]


def test_ps_comentarios_y_ignorar_no_marcan():
    assert win("# Enable-TlsEccCurve -Name curve25519\n", "a.ps1") == []
    assert win("Enable-TlsEccCurve -Name curve25519  # pqc-scan: ignorar\n", "a.ps1") == []


# ------------------------------------------------------------------ IIS
def test_applicationhost_https_una_vez_informativo():
    t = '<bindings>\n<binding protocol="https" bindingInformation="*:443:a" />\n<binding protocol="https" bindingInformation="*:444:b" />\n</bindings>\n'
    assert win(t, "applicationHost.config") == [(2, "PQC-SCH-020", "amarillo")]
    assert escanear_texto(t, "applicationHost.config")[0].evidencia["informativo"] is True


def test_applicationhost_http_no_marca_y_web_config_tampoco():
    assert win('<binding protocol="http" bindingInformation="*:80:" />\n', "applicationHost.config") == []
    assert win('<binding protocol="https" />\n', "web.config") == []
