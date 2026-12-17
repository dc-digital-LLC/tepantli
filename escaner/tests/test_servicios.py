"""Servicios (PQC-SVC-*): Postfix, Dovecot, PostgreSQL, MySQL, Redis y Java. Al menos 2 malos y 2 buenos por formato."""
from __future__ import annotations

import pytest

from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def ids(texto, archivo):
    return sorted({(h.regla, h.nivel) for h in escanear_texto(texto, archivo) if h.regla.startswith("PQC-SVC")})


def tiene(texto, archivo, regla, nivel=None):
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in escanear_texto(texto, archivo))


def sin(texto, archivo):
    """Sin rojos y sin avisos PQC-SVC (el amarillo genérico de "TLS 1.2 sin grupo híbrido" no cuenta)."""
    return not [h for h in escanear_texto(texto, archivo)
                if h.nivel == "rojo" or (h.nivel != "verde" and h.regla.startswith("PQC-SVC"))]


# ---------------------------------------------------------------- Postfix
def test_postfix_malos():
    assert tiene("smtpd_tls_security_level = none\n", "main.cf", "PQC-SVC-001", "rojo")
    assert tiene("smtp_tls_security_level = may\n", "etc/postfix/main.cf", "PQC-SVC-002", "amarillo")
    assert tiene("smtpd_tls_mandatory_protocols = SSLv2, SSLv3, TLSv1, TLSv1.1\n", "main.cf", "PQC-SVC-003", "rojo")
    assert tiene("smtpd_tls_protocols = >=TLSv1\n", "main.cf", "PQC-SVC-003", "rojo")
    assert tiene("smtpd_tls_protocols = !SSLv2, !SSLv3\n", "main.cf", "PQC-SVC-004", "amarillo")
    assert tiene("tls_eecdh_auto_curves = prime256v1 secp384r1\n", "main.cf", "PQC-SVC-005", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("submission inet n - y - - smtpd\n  -o smtpd_tls_security_level=none\n", "master.cf", "PQC-SVC-001")


def test_postfix_buenos():
    assert sin("smtpd_tls_security_level = encrypt\nsmtpd_tls_mandatory_protocols = >=TLSv1.2\n"
               "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\n", "main.cf")
    assert tiene("tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1\n", "main.cf", "PQC-SVC-006", "verde")
    assert sin("# smtpd_tls_security_level = none\n#smtpd_tls_protocols = SSLv3\n", "main.cf")
    assert sin("smtpd_tls_security_level = may\n  # comentado\n".replace("may", "verify"), "main.cf")


def test_postfix_linea_de_master_es_la_correcta():
    h = [x for x in escanear_texto("smtp inet n - y - - smtpd\n  -o smtpd_tls_security_level=none\n", "master.cf")
         if x.regla == "PQC-SVC-001"][0]
    assert h.linea == 2


# ---------------------------------------------------------------- Dovecot
def test_dovecot_malos():
    assert tiene("ssl = no\n", "dovecot.conf", "PQC-SVC-010", "rojo")
    assert tiene("ssl_min_protocol = TLSv1\n", "etc/dovecot/conf.d/10-ssl.conf", "PQC-SVC-011", "rojo")
    assert tiene("ssl_min_protocol = SSLv3\n", "dovecot/local.conf", "PQC-SVC-011")


def test_dovecot_buenos():
    assert sin("ssl = required\nssl_min_protocol = TLSv1.2\n", "etc/dovecot/conf.d/10-ssl.conf")
    assert sin("ssl = yes\n# ssl = no\n# ssl_min_protocol = TLSv1\n", "dovecot.conf")
    assert not ids("ssl = no\n", "otro.conf")  # solo archivos de Dovecot


# ---------------------------------------------------------------- PostgreSQL
def test_postgres_malos():
    assert tiene("ssl = off\n", "postgresql.conf", "PQC-SVC-020", "rojo")
    assert tiene("ssl_min_protocol_version = 'TLSv1.1'\n", "data/postgresql.conf", "PQC-SVC-021", "rojo")
    assert tiene("ssl_min_protocol_version = TLSv1\n", "postgresql.conf", "PQC-SVC-021")


def test_postgres_buenos():
    assert sin("ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n", "postgresql.conf")
    assert sin("#ssl = off\n#ssl_min_protocol_version = 'TLSv1'\nssl = on  # ssl = off\n", "postgresql.conf")
    t = escanear_texto("ssl_min_protocol_version = 'TLSv1.1'\n", "postgresql.conf")
    assert [h.regla for h in t] == ["PQC-SVC-021"]   # sin avisos duplicados


# ---------------------------------------------------------------- MySQL / MariaDB
def test_mysql_malos():
    assert tiene("[mysqld]\ntls_version = TLSv1,TLSv1.1,TLSv1.2\n", "my.cnf", "PQC-SVC-030", "rojo")
    assert tiene("[mysqld]\ntls_version=TLSv1.1\n", "mysql/conf.d/mysqld.cnf", "PQC-SVC-030")
    assert tiene("[mysqld]\nrequire_secure_transport = OFF\n", "my.cnf", "PQC-SVC-031", "amarillo")
    assert tiene("[mysqld]\nrequire_secure_transport=0\n", "mysqld.cnf", "PQC-SVC-031")


def test_mysql_buenos():
    assert sin("[mysqld]\ntls_version = TLSv1.2,TLSv1.3\nrequire_secure_transport = ON\n", "my.cnf")
    assert sin("[mysqld]\n; tls_version = TLSv1\n# require_secure_transport = OFF\n", "my.cnf")


# ---------------------------------------------------------------- Redis
def test_redis_malos():
    assert tiene("port 6379\n", "redis.conf", "PQC-SVC-040", "amarillo")
    assert tiene("bind 0.0.0.0\nport 6380\n", "redis.conf", "PQC-SVC-040")
    assert tiene('tls-port 6379\nport 0\ntls-protocols "TLSv1 TLSv1.1 TLSv1.2"\n', "redis.conf", "PQC-SVC-041", "rojo")


def test_redis_buenos():
    assert sin("port 0\ntls-port 6379\ntls-protocols \"TLSv1.2 TLSv1.3\"\n", "redis.conf")
    assert sin("bind 127.0.0.1 ::1\nport 6379\n", "redis.conf")   # solo en la misma máquina
    assert sin("port 6379\ntls-port 6380\n# tls-protocols \"TLSv1\"\n", "redis.conf")


# ---------------------------------------------------------------- java.security y namedGroups
JAVA_MALO = "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, \\\n    MD5withRSA, RSA keySize < 1024\n"
JAVA_BUENO = ("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, 3DES_EDE_CBC, \\\n"
              "    SHA1 usage SignedJAR & denyAfter 2019-01-01, RSA keySize < 2048\n")


def test_java_security_malos():
    assert tiene(JAVA_MALO, "conf/security/java.security", "PQC-SVC-050", "rojo")
    assert tiene(JAVA_MALO, "java.security", "PQC-SVC-051", "amarillo")
    assert tiene(JAVA_MALO, "java.security", "PQC-SVC-052", "amarillo")
    assert tiene("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, SHA1 usage SignedJAR\n", "java.security", "PQC-SVC-052", "amarillo")
    assert tiene("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RSA keySize < 512, SHA1\n", "java.security", "PQC-SVC-052", "rojo")


def test_java_security_buenos():
    assert not ids(JAVA_BUENO, "java.security")
    assert sin(JAVA_BUENO, "java.security")  # SHA1 en la lista de bloqueo no es hallazgo
    assert not ids("# jdk.tls.disabledAlgorithms=SSLv3\njdk.security.provider.1=SUN\n", "java.security")


def test_java_named_groups():
    assert tiene('ENV JAVA_OPTS="-Djdk.tls.namedGroups=secp256r1,x25519"\n', "Dockerfile", "PQC-SVC-060", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("jdk.tls.namedGroups = secp256r1, secp384r1\n", "java.security", "PQC-SVC-062")
    assert tiene('java -Djdk.tls.namedGroups="X25519MLKEM768,x25519" -jar a.jar\n', "run.sh", "PQC-SVC-061", "verde")
    assert not ids("# -Djdk.tls.namedGroups=secp256r1\n", "run.sh")


def test_ignorar_y_escaneo_de_carpeta(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "main.cf").write_text("smtpd_tls_security_level = none  # pqc-scan: ignorar\n")
    (tmp_path / "etc" / "redis.conf").write_text("port 6379\n")
    (tmp_path / "java.security").write_text(JAVA_MALO)
    assert sorted({h.regla for h in escanear_ruta(tmp_path) if h.regla.startswith("PQC-SVC")}) == [
        "PQC-SVC-040", "PQC-SVC-050", "PQC-SVC-051", "PQC-SVC-052"]


# ---------------------------------------------------------------- R14.3 (seguimiento): fuentes confirmadas
def test_postfix_kem_con_version_en_el_texto():
    h = [x for x in escanear_texto("tls_eecdh_auto_curves = X25519MLKEM768 x25519\n", "main.cf") if x.regla == "PQC-SVC-006"][0]
    assert h.nivel == "verde" and "3.10" in h.explicacion_es
    h = [x for x in escanear_texto("tls_eecdh_auto_curves = prime256v1\n", "main.cf") if x.regla == "PQC-SVC-005"][0]
    assert h.nivel == "rojo" and "3.10" in h.arreglo_es   # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)


def test_postgres_ssl_groups():
    assert tiene("ssl_groups = 'X25519:prime256v1'\n", "postgresql.conf", "PQC-SVC-022", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene("ssl_groups = 'X25519MLKEM768:X25519'\n", "postgresql.conf", "PQC-SVC-023", "verde")
    h = [x for x in escanear_texto("ssl_groups = prime256v1\n", "postgresql.conf") if x.regla == "PQC-SVC-022"][0]
    assert "por confirmar" in h.arreglo_es


def test_redis_tls_groups():
    assert tiene("tls-groups prime256v1\n", "redis.conf", "PQC-SVC-042", "rojo")  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert tiene('tls-groups "X25519MLKEM768:X25519"\n', "redis.conf", "PQC-SVC-043", "verde")
    assert not tiene("# tls-groups prime256v1\n", "redis.conf", "PQC-SVC-042")


def test_mariadb_no_tiene_require_secure_transport():
    assert tiene("[mariadb]\nrequire_secure_transport = ON\n", "my.cnf", "PQC-SVC-032", "amarillo")
    assert tiene("[mysqld]\nrequire_secure_transport = OFF\n", "mariadb.cnf", "PQC-SVC-032")
    assert not tiene("[mysqld]\nrequire_secure_transport = OFF\n", "mariadb.cnf", "PQC-SVC-031")
    assert tiene("[mysqld]\nrequire_secure_transport = OFF\n", "mysqld.cnf", "PQC-SVC-031")     # MySQL: igual que antes


def test_namedgroups_en_java_security_no_tiene_efecto():
    assert tiene("jdk.tls.namedGroups=X25519MLKEM768,x25519\n", "java.security", "PQC-SVC-062", "amarillo")
    assert not tiene("jdk.tls.namedGroups=X25519MLKEM768,x25519\n", "java.security", "PQC-SVC-061")
    assert tiene('ENV JAVA_OPTS="-Djdk.tls.namedGroups=X25519MLKEM768,x25519"\n', "Dockerfile", "PQC-SVC-061", "verde")
