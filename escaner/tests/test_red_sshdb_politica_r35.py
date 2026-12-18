"""R35 (O-060 #7, #8, #9): base de algoritmos SSH (ssh-audit, MIT), perfiles TLS y `pqc-scan politica`, renglones por
servidor y estado gris «no se pudo confirmar» (código 3). Servidores locales, sin internet."""
import json
import pathlib
import socket
import ssl

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tepantli import comparar
from tepantli.cli import main
from tepantli.modelo import Hallazgo
from tepantli.red import datos_ssh, politica, renglones, ssh, tls
from test_red import srv, ssh_falso  # noqa: F401 (fixtures)

PAQ = pathlib.Path(__file__).resolve().parents[1] / "tepantli"


def puerto_cerrado() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ---------------------------------------------------------------- #7 base SSH
def test_encabezado_conserva_el_aviso_de_ssh_audit_y_esta_en_third_party():
    t = (PAQ / "red" / "datos_ssh.py").read_text(encoding="utf-8")
    assert "The MIT License (MIT)" in t and "Copyright (C) 2017-2026 Joe Testa" in t and "Andris Raugulis" in t
    notices = (PAQ.parents[1] / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "ssh-audit" in notices and "Joe Testa" in notices


def test_clasifica_pq_hibrido_clasico_y_nist():
    c = datos_ssh.clasificar("kex", "mlkem768x25519-sha256")
    assert c["pq"] == "hibrido" and c["nist"] == 3 and c["desde"]["openssh"] == "9.9" and c["desde"]["dropbear"] == "2025.87"
    assert datos_ssh.clasificar("kex", "mlkem1024nistp384-sha384")["nist"] == 5
    assert datos_ssh.clasificar("kex", "mlkem768nistp256-sha256")["pq"] == "hibrido"
    n = datos_ssh.clasificar("kex", "curve25519-sha256")
    assert n["pq"] == "no_pq" and any("post-quantum" in a for a in n["avisos_en"]) and n["avisos_es"]
    g = datos_ssh.clasificar("kex", "diffie-hellman-group1-sha1")
    assert len(g["fallas_en"]) == 3 and any("Logjam" in x for x in g["fallas_en"])
    assert datos_ssh.clasificar("key", "ssh-rsa")["fallas_en"] == ["using broken SHA-1 hash algorithm"]


def test_pq_sin_hibrido_kyber_borrador_retirado_y_desconocido():
    assert datos_ssh.clasificar("key", "ssh-mldsa65")["pq"] == "solo_pq"
    assert datos_ssh.clasificar("key", "ssh-mldsa44-ed25519")["pq"] == "hibrido"
    assert datos_ssh.clasificar("kex", "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org")["pq"] == "experimental"
    assert datos_ssh.clasificar("kex", "sntrup4591761x25519-sha512@tinyssh.org")["pq"] == "retirado"
    d = datos_ssh.clasificar("kex", "algo-inventado-sha999")
    assert d["conocido"] is False and d["pq"] is None
    assert datos_ssh.clasificar("kex", "gss-group14-sha256-abcdef")["conocido"] is True      # comodín
    assert datos_ssh.es_postcuantico_kex("sntrup761x25519-sha512@openssh.com")
    assert not datos_ssh.es_postcuantico_kex("ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org")


def test_ssh_escanear_pone_la_clasificacion_en_la_evidencia(ssh_falso):
    p = ssh_falso(["mlkem768nistp256-sha256", "curve25519-sha256", "raro-kex"], ["ssh-ed25519"])
    h = ssh.escanear("127.0.0.1", p, 5)
    kex = next(x for x in h if x.regla == "PQC-SSH-KEX-001")          # mlkem768nistp256 ahora cuenta como PQ
    assert kex.evidencia["clasificacion_kex"]["mlkem768nistp256-sha256"]["pq"] == "hibrido"
    assert kex.evidencia["clasificacion_kex"]["curve25519-sha256"]["pq"] == "no_pq"
    assert kex.evidencia["no_clasificados"] == ["raro-kex"]


OS = {
    "ubuntu": 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\n',
    "debian": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n',
    "rocky": 'ID="rocky"\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4"\n',
    "amzn": 'ID="amzn"\nVERSION_ID="2023"\nPRETTY_NAME="AWS Linux 2023"\n',
}


@pytest.mark.parametrize("cual,via", [("ubuntu", "sshd_config.d"), ("debian", "sshd_config.d"),
                                      ("rocky", "crypto-policies"), ("amzn", "crypto-policies")])
def test_propuesta_por_distro(cual, via, tmp_path):
    p = datos_ssh.proponer_endurecimiento(OS[cual])
    assert not p["sin_guia"] and p["via"] == via and "KexAlgorithms" in p["contenido"]
    assert ("RequiredRSASize 3072" in p["contenido"]) == (cual != "amzn")
    assert "awk '$5 >= 3071'" in " ".join(p["pasos"])           # el filtro de moduli es un paso a mano, no se ejecuta
    ruta = datos_ssh.escribir_propuesta(p, str(tmp_path))
    assert pathlib.Path(ruta).read_text(encoding="utf-8").startswith("# PROPUESTA")
    assert str(tmp_path) in ruta and not ruta.startswith("/etc")


def test_distro_sin_guia_no_inventa():
    p = datos_ssh.proponer_endurecimiento('ID=arch\nVERSION_ID=""\n')
    assert p["sin_guia"] is True
    with pytest.raises(ValueError):
        datos_ssh.escribir_propuesta(p, "/tmp")
    assert datos_ssh.proponer_endurecimiento(OS["ubuntu"].replace("ubuntu", "linuxmint"))["avisos"]   # familia cercana: avisa


def test_cli_propuesta_ssh_escribe_solo_en_la_copia(tmp_path, capsys):
    osr = tmp_path / "os-release"
    osr.write_text(OS["debian"], encoding="utf-8")
    copia = tmp_path / "copia"
    assert main(["politica", "--propuesta-ssh", str(copia), "--os-release", str(osr)]) == 0
    assert (copia / "sshd_config.d" / "tepantli-endurecimiento.conf").is_file()
    assert "no se aplicó nada" in capsys.readouterr().out
    assert main(["politica", "--propuesta-ssh", str(copia), "--os-release", str(tmp_path / "no-hay")]) == 2


# ---------------------------------------------------------------- #8 perfiles
def test_perfiles_citan_tlsref():
    d = politica.cargar_perfiles()
    assert set(d["perfiles"]) == {"moderno", "intermedio"} and "MPL" in d["fuente_licencia"]
    assert d["fuente_url"] == "https://data.tlsref.org/guidelines/6.0.json"
    assert d["perfiles"]["moderno"]["versiones"] == ["1.3"] and d["perfiles"]["intermedio"]["versiones"] == ["1.2", "1.3"]
    assert d["perfiles"]["intermedio"]["certificado"]["rsa_min"] == 2048
    for p in d["perfiles"].values():
        assert p["deja_fuera_es"] and p["deja_fuera_en"]


def _ec(srv, **kw):
    return srv(llave=ec.generate_private_key(ec.SECP256R1()), **kw)


def test_intermedio_con_cert_ecdsa_no_tiene_campos_que_no_pasan(srv):
    s = _ec(srv)
    r = politica.comparar_servidor("127.0.0.1", s.puerto, "intermedio", 5)
    assert not [c for c in r["campos"] if c["estado"] == "no_pasa"], r["campos"]
    assert {c["campo"] for c in r["campos"]} >= {"tls_1.0", "tls_1.1", "cifrado", "intercambio", "certificado_tipo",
                                                  "certificado_curva", "certificado_firma"}
    assert r["estado"] in ("pasa", "no_confirmado")


def test_moderno_con_rsa_no_pasa_y_sale_1(srv, capsys, tmp_path):
    s = srv()                                              # RSA 2048
    salida = tmp_path / "p.json"
    assert main(["politica", f"127.0.0.1:{s.puerto}", "--perfil", "moderno", "--json", str(salida)]) == 1
    d = json.loads(salida.read_text(encoding="utf-8"))
    assert d["tipo"] == "politica"
    campos = {c["campo"]: c for c in d["servidores"][0]["campos"]}
    assert campos["certificado_tipo"]["estado"] == "no_pasa"
    assert any(h["regla"] in ("PQC-PERFIL-001", "PQC-PERFIL-002") for h in d["hallazgos"])
    err = capsys.readouterr().err
    assert "NO PASA" in err and "Clientes que se quedarían fuera" in err


def test_moderno_con_servidor_solo_tls12_no_pasa_13(srv):
    s = _ec(srv, max_version=ssl.TLSVersion.TLSv1_2)
    r = politica.comparar_servidor("127.0.0.1", s.puerto, "moderno", 5)
    c = {x["campo"]: x for x in r["campos"]}
    assert c["tls_1.3"]["estado"] == "no_pasa" and c["tls_1.2"]["estado"] == "no_pasa"
    assert r["estado"] == "no_pasa"


def test_servidor_que_no_contesta_es_gris_codigo_3_nunca_pasa(tmp_path, capsys):
    salida = tmp_path / "p.json"
    assert main(["politica", f"127.0.0.1:{puerto_cerrado()}", "--timeout", "0.5", "--json", str(salida)]) == 3
    d = json.loads(salida.read_text(encoding="utf-8"))
    assert d["servidores"][0]["estado"] == "no_confirmado"
    h = d["hallazgos"][0]
    assert h["regla"] == "PQC-PERFIL-GRIS-001" and h["estado"] == "no_confirmado"
    assert "NO SE PUDO CONFIRMAR" in capsys.readouterr().err


def test_politica_en_ingles(srv, capsys):
    s = srv()
    main(["politica", f"127.0.0.1:{s.puerto}", "--perfil", "moderno", "--idioma", "en"])
    assert "FAIL" in capsys.readouterr().err


# ---------------------------------------------------------------- #9 renglones y gris
def test_red_sin_conexion_sale_3_y_el_renglon_es_gris(tmp_path, capsys):
    salida = tmp_path / "r.json"
    assert main(["red", f"127.0.0.1:{puerto_cerrado()}", "--timeout", "0.5", "--json", str(salida)]) == 3
    d = json.loads(salida.read_text(encoding="utf-8"))
    r = d["servidores"][0]
    assert r["intercambio"]["estado"] == "gris" and r["certificado"]["estado"] == "gris"
    assert d["hallazgos"][0]["estado"] == "no_confirmado"
    assert "No se pudo confirmar" in capsys.readouterr().err


def test_red_servidor_local_da_renglon_de_intercambio_y_de_certificado(srv, tmp_path):
    s = srv()
    salida = tmp_path / "r.json"
    code = main(["red", f"127.0.0.1:{s.puerto}", "--json", str(salida)])
    d = json.loads(salida.read_text(encoding="utf-8"))
    r = d["servidores"][0]
    assert r["servidor"] == f"127.0.0.1:{s.puerto}"
    # R45: el servidor de prueba es el `ssl` de Python; solo ofrece ML-KEM si su OpenSSL es 3.5+. Con un OpenSSL más viejo
    # (p. ej. el runner de Windows) el servidor de verdad no tiene intercambio postcuántico y «rojo» es la respuesta correcta.
    if ssl.OPENSSL_VERSION_INFO >= (3, 5) and not ssl.OPENSSL_VERSION.startswith("LibreSSL"):
        assert r["intercambio"]["estado"] in ("verde", "amarillo", "gris")
    else:
        assert r["intercambio"]["estado"] == "rojo"
        assert any(h["regla"] == "PQC-TLS-KEX-002" for h in d["hallazgos"])
    assert r["certificado"]["estado"] in ("verde", "amarillo", "rojo")
    assert code in (0, 1, 3)
    if any(h["regla"] == "PQC-TLS-KEX-001" for h in d["hallazgos"]):
        assert r["acepta_solo_clasicos"] is True        # el servidor de prueba también acepta X25519 solo


def test_sonda_solo_clasico_contra_servidor_local(srv):
    s = srv()
    r = tls.sonda_solo_clasico("127.0.0.1", s.puerto, 5)
    assert r["acepta"] is True, r
    assert tls.sonda_solo_clasico("127.0.0.1", puerto_cerrado(), 0.5)["acepta"] is None


def test_renglones_sin_certificado_es_gris():
    h = Hallazgo("PQC-TLS-KEX-002", "rojo", "tls", "TLS 1.3 sin ML-KEM", "x", "y")  # O-074
    r = renglones.renglones_de("a:1", [h])
    assert r["intercambio"]["estado"] == "rojo" and r["certificado"]["estado"] == "gris"


def test_gris_nunca_cuenta_como_arreglado():
    antes = [{"regla": "PQC-TLS-VER-002", "nivel": "amarillo", "algoritmo": "TLS 1.2", "objetivo": "a:443"},
             {"regla": "PQC-TLS-VER-002", "nivel": "amarillo", "algoritmo": "TLS 1.2", "objetivo": "b:443"}]
    ahora = [{"regla": "PQC-RED-CONN-001", "nivel": "amarillo", "algoritmo": "sin conexión", "objetivo": "a:443",
              "estado": "no_confirmado"}]
    c = comparar.comparar(antes, ahora)
    assert [h["objetivo"] for h in c["arreglados"]] == ["b:443"]          # b ya no sale: sí se arregló
    assert [h["objetivo"] for h in c.get("sin_confirmar", [])] == ["a:443"]       # a no contestó: no se da por arreglado


def test_hallazgo_gris_marca_el_estado_en_json():
    g = Hallazgo("PQC-TLS-KEX-003", "amarillo", "tls", "x", "e", "a")
    n = Hallazgo("PQC-TLS-KEX-002", "amarillo", "tls", "x", "e", "a")
    assert g.es_gris and g.a_dict()["estado"] == "no_confirmado"
    assert not n.es_gris and "estado" not in n.a_dict()


def test_red_ssh_renglon_de_certificado_no_aplica_y_no_es_gris(ssh_falso, tmp_path, capsys):
    p = ssh_falso(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"])
    salida = tmp_path / "s.json"
    main(["red", "--ssh", f"127.0.0.1:{p}", "--json", str(salida)])
    r = json.loads(salida.read_text(encoding="utf-8"))["servidores"][0]
    assert r["intercambio"]["estado"] == "verde" and r["certificado"]["estado"] == "no_aplica"
    assert "Gris =" not in capsys.readouterr().err
