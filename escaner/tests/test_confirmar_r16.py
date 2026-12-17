"""R16.3: valores de RDP y FTPS confirmados contra MS-RDPBCGR, RFC 2228/4217 e IANA (ver project docs)."""
import struct

from tepantli.red import starttls as st


def test_rdp_neg_req_segun_ms_rdpbcgr():
    # 2.2.1.1.1: tipo 0x01, largo 8; PROTOCOL_RDP 0, SSL 1, HYBRID 2, HYBRID_EX 8
    assert (st.PROTOCOL_RDP, st.PROTOCOL_SSL, st.PROTOCOL_HYBRID, st.PROTOCOL_HYBRID_EX) == (0, 1, 2, 8)
    neg = st.RDP_CONNECTION_REQUEST[11:]
    assert neg[0] == 0x01 and neg[2:4] == b"\x08\x00"
    assert struct.unpack("<I", neg[4:8])[0] == st.PROTOCOL_SSL | st.PROTOCOL_HYBRID
    assert st.RDP_CONNECTION_REQUEST[:4] == b"\x03\x00\x00\x13"


def test_rdp_failure_codes_segun_2_2_1_2_2():
    esperado = {1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
                4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER",
                6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER", 7: "ENTRA_AUTH_REQUIRED_BY_SERVER"}
    assert st.RDP_FALLAS == esperado
    assert st.RDP_SIN_TLS == {2, 3}


def test_ftp_codigos_de_auth_segun_rfc_2228():
    assert st.FTP_SIN_TLS == {500, 502, 504, 534}
    assert 234 not in st.FTP_SIN_TLS and 431 not in st.FTP_SIN_TLS
