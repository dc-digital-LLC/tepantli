"""R39 O-069: portada completa de MASTER_DB (kex y key) y guías de endurecimiento de ssh-audit (MIT), sin red."""
import pytest

from tepantli.migracion import ssh as mig_ssh
from tepantli.red import datos_ssh

H1 = ("sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,"
      "rsa-sha2-256-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256")
H2 = ("sk-ssh-ed25519-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,ssh-ed25519,"
      "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-256")
M512 = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com"
M256 = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com"
PQ = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
R9 = ("sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,gss-curve25519-sha256-,"
      "diffie-hellman-group16-sha512,gss-group16-sha512-,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256")

# (os-release, vía, archivo, KexAlgorithms, MACs, Hostbased, Pubkey, RequiredRSASize, reinicio) según hardening_guides.py (c5ed303)
GUIAS = {
    "ubuntu24": ('ID=ubuntu\nVERSION_ID="24.04"\n', "sshd_config.d", "sshd_config.d/tepantli-endurecimiento.conf",
                 ("sntrup761x25519-sha512@openssh.com,gss-curve25519-sha256-,curve25519-sha256,curve25519-sha256@libssh.org,"
                  "diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256,gss-group16-sha512-,"
                  "diffie-hellman-group16-sha512"), M512, H1, H1, True, "service ssh restart"),
    "ubuntu26": ('ID=ubuntu\nVERSION_ID="26.04"\n', "sshd_config.d", "sshd_config.d/tepantli-endurecimiento.conf",
                 PQ, M512, H1, H1, True, "service ssh restart"),
    "debian12": ('ID=debian\nVERSION_ID="12"\n', "sshd_config.d", "sshd_config.d/tepantli-endurecimiento.conf",
                 ("sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,"
                  "gss-curve25519-sha256-,diffie-hellman-group16-sha512,gss-group16-sha512-,diffie-hellman-group18-sha512,"
                  "diffie-hellman-group-exchange-sha256"), M256, H2, H2, True, "service ssh restart"),
    "debian13": ('ID=debian\nVERSION_ID="13"\n', "sshd_config.d", "sshd_config.d/debian13-tepantli-endurecimiento.conf",
                 PQ, M512, H1, H1, True, "service ssh restart"),
    "rocky9": ('ID="rocky"\nVERSION_ID="9.4"\n', "crypto-policies", "crypto-policies/back-ends/opensshserver.config",
               R9, M256, H2, H1, True, "systemctl restart sshd"),
    "rocky10": ('ID="rocky"\nVERSION_ID="10.0"\n', "sshd_config.d", "sshd_config.d/rocky10-tepantli-endurecimiento.conf",
                PQ, M256, H2, H1, True, "systemctl restart sshd"),
    "amzn2023": ('ID="amzn"\nVERSION_ID="2023"\n', "crypto-policies", "crypto-policies/back-ends/opensshserver.config",
                 R9, M256, H2, H1, False, "systemctl restart sshd"),
}


@pytest.mark.parametrize("clave", sorted(GUIAS))
def test_guia_coincide_con_ssh_audit(clave):
    osr, via, archivo, kex, macs, hostbased, pubkey, rsa, reinicio = GUIAS[clave]
    p = datos_ssh.proponer_endurecimiento(osr)
    assert p["sin_guia"] is False and p["via"] == via and p["archivo"] == archivo
    lin = {x.split(" ", 1)[0]: x.split(" ", 1)[1] for x in p["contenido"].splitlines() if x and not x.startswith("#")}
    assert lin["KexAlgorithms"] == kex and lin["MACs"] == macs
    assert lin["HostbasedAcceptedAlgorithms"] == hostbased and lin["PubkeyAcceptedAlgorithms"] == pubkey
    assert lin["HostKeyAlgorithms"] == H1
    assert lin["GSSAPIKexAlgorithms"] == "gss-curve25519-sha256-,gss-group16-sha512-"   # sin asterisco, como en ssh-audit
    assert "*" not in p["contenido"]
    assert ("RequiredRSASize" in lin) is rsa
    assert any(reinicio in x for x in p["pasos"])
    assert p["avisos"] and datos_ssh.proponer_endurecimiento(osr, "en")["avisos"]


def test_al2023_usa_el_orden_de_servidor_y_no_el_de_cliente():
    p = datos_ssh.proponer_endurecimiento(GUIAS["amzn2023"][0])
    kex = next(x for x in p["contenido"].splitlines() if x.startswith("KexAlgorithms")).split()[1].split(",")
    assert kex[:3] == ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org"]


@pytest.mark.parametrize("clave", ["ubuntu26", "debian13", "rocky10"])
def test_guias_nuevas_solo_postcuanticas(clave):
    p = datos_ssh.proponer_endurecimiento(GUIAS[clave][0])
    pasos = " ".join(p["pasos"])
    assert "awk" not in pasos and "mlkem768x25519-sha256` primero" not in pasos     # no tocan moduli; ya van primero
    assert len(p["avisos"]) >= 3
    kex = next(x for x in p["contenido"].splitlines() if x.startswith("KexAlgorithms")).split()[1]
    for k in kex.split(","):
        assert datos_ssh.es_postcuantico_kex(k)


def test_rocky10_trae_hostkey_y_quita_la_politica_de_red_hat():
    es = datos_ssh.proponer_endurecimiento(GUIAS["rocky10"][0])
    assert "HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key" in es["contenido"]
    assert "40-redhat-crypto-policies.conf" in es["pasos"][0]
    en = datos_ssh.proponer_endurecimiento(GUIAS["rocky10"][0], "en")
    assert "Red Hat crypto policy" in en["pasos"][0]


def test_las_guias_viejas_siguen_con_el_filtro_de_moduli():
    for clave in ("ubuntu24", "debian12", "rocky9", "amzn2023"):
        assert "awk '$5 >= 3071'" in " ".join(datos_ssh.proponer_endurecimiento(GUIAS[clave][0])["pasos"])


def test_ubuntu_22_y_otras_siguen_sin_guia():
    assert datos_ssh.proponer_endurecimiento('ID=ubuntu\nVERSION_ID="22.04"\n')["sin_guia"] is True
    aviso = datos_ssh.proponer_endurecimiento('ID=arch\nVERSION_ID=""\n')["aviso"]
    for n in ("Ubuntu 26.04", "Debian 13", "Rocky Linux 10"):
        assert n in aviso


# --- portada completa de MASTER_DB ----------------------------------------------------------------------------------
def test_tablas_completas():
    assert len(datos_ssh.MASTER_DB["kex"]) == 114 and len(datos_ssh.MASTER_DB["key"]) == 100


@pytest.mark.parametrize("tipo,nombre,falla", [
    ("kex", "diffie-hellman-group-exchange-sha1", "using broken SHA-1 hash algorithm"),
    ("key", "ssh-dss", "using small 1024-bit modulus"),
    ("kex", "diffie-hellman-group1-sha1", "using small 1024-bit modulus"),
])
def test_fallas_que_antes_se_perdian(tipo, nombre, falla):
    c = datos_ssh.clasificar(tipo, nombre)
    assert c["conocido"] and falla in c["fallas_en"] and c["fallas_es"]


def test_ya_no_son_desconocidos_los_comunes():
    assert datos_ssh.desconocidos("key", ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-dss"]) == []
    assert datos_ssh.desconocidos("kex", ["diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                                          "diffie-hellman-group-exchange-sha256", "ext-info-c", "kex-strict-s-v00@openssh.com",
                                          "gss-group16-sha512-AAAA"]) == []
    assert datos_ssh.desconocidos("kex", ["algo-que-no-existe"]) == ["algo-que-no-existe"]


def test_todos_los_nombres_de_fallas_y_avisos_tienen_texto_es_y_en():
    for tipo in ("kex", "key"):
        for nombre, (_v, fallas, avisos, _i) in datos_ssh.MASTER_DB[tipo].items():
            assert all(f in datos_ssh.FAIL or f in datos_ssh.WARN for f in fallas), nombre     # xmss: WARN en fallas (upstream)
            assert all(a in datos_ssh.WARN for a in avisos), nombre
            c = datos_ssh.clasificar(tipo, nombre)
            solo_fallas = [f for f in fallas if f in datos_ssh.FAIL]
            assert len(c["fallas_es"]) == len(c["fallas_en"]) == len(solo_fallas)
            assert len(c["avisos_es"]) == len(c["avisos_en"]) == len(avisos) + len(fallas) - len(solo_fallas)
            assert c["pq"] in ("hibrido", "solo_pq", "no_pq", "experimental", "retirado")


def test_clasificacion_pq_de_los_conocidos_no_cambia():
    assert datos_ssh.clasificar("kex", "mlkem768x25519-sha256")["pq"] == "hibrido"
    assert datos_ssh.clasificar("kex", "sntrup761x25519-sha512@openssh.com")["pq"] == "hibrido"
    assert datos_ssh.clasificar("kex", "ecdh-nistp256-kyber-512r3-sha256-d00@openquantumsafe.org")["pq"] == "experimental"
    assert datos_ssh.clasificar("kex", "curve25519-sha256")["pq"] == "no_pq"
    assert datos_ssh.clasificar("key", "ssh-mldsa44-ed25519")["pq"] == "hibrido"


def test_xmss_no_pierde_sus_avisos():
    c = datos_ssh.clasificar("key", "ssh-xmss@openssh.com")
    assert c["pq"] == "experimental" and len(c["avisos_en"]) == 2 and c["fallas_en"] == []


def test_aviso_mit_de_los_autores_sigue_en_el_encabezado():
    doc = datos_ssh.__doc__
    assert "Joe Testa" in doc and "Andris Raugulis" in doc and "The MIT License (MIT)" in doc


def test_desde_documenta_servidor_y_cliente():
    d = datos_ssh.desde("diffie-hellman-group1-sha1")
    assert d["otras"] == ["6.6", "6.9"]
    assert "servidor" in datos_ssh.desde.__doc__ and "cliente" in datos_ssh.desde.__doc__
    assert datos_ssh.desde("diffie-hellman-group-exchange-sha1")["otras"] == ["6.6", None]


def test_paso_6_en_ingles_habla_de_la_llave_hibrida_y_tiene_paso_7():
    import inspect
    fuente = inspect.getsource(mig_ssh)
    assert "no stable post-quantum host keys" not in fuente
    assert "Hybrid post-quantum host key (OpenSSH 10.6+" in fuente and "7. Once all your clients have 10.6+" in fuente
