"""R15.4: arreglar servicios (PostgreSQL, Redis, Postfix, Dovecot) con diff, copia, aplicar, deshacer e idempotencia. Archivos inventados."""
from __future__ import annotations

import json

import pytest

from tepantli.cli import main
from tepantli.migracion import adivinar_tipo, proponer
from tepantli.migracion.plan import texto as plan_texto

PG = "# conf\nssl = on\nssl_min_protocol_version = 'TLSv1.1'   # viejo\nport = 5432\n"
PG_SIN = "listen_addresses = '*'\nssl = on\nport = 5432\n"
REDIS = 'port 0\ntls-port 6379\ntls-protocols "TLSv1 TLSv1.1 TLSv1.2"\n'
POSTFIX = ("myhostname = mx.ejemplo.test\nsmtpd_tls_security_level = may\nsmtpd_tls_protocols = SSLv3, TLSv1\n"
           "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3\n")
DOVECOT = "ssl = required\nssl_min_protocol = TLSv1\nssl_cert = </etc/ssl/c.pem\n"

CASOS = [("postgresql", "postgresql.conf", PG), ("redis", "redis.conf", REDIS),
         ("postfix", "main.cf", POSTFIX), ("dovecot", "10-ssl.conf", DOVECOT)]


def test_postgresql_cambia_y_agrega():
    p = proponer("postgresql", PG)
    assert "ssl_min_protocol_version = 'TLSv1.2'   # viejo" in p.nuevo and p.hay_cambios
    q = proponer("postgresql", PG_SIN)
    assert q.nuevo == "listen_addresses = '*'\nssl = on\nssl_min_protocol_version = 'TLSv1.2'\nport = 5432\n"
    assert not proponer("postgresql", "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n").hay_cambios


def test_postgresql_tls13_y_ssl_apagado():
    from tepantli.migracion.servicios import proponer_postgresql
    assert "'TLSv1.3'" in proponer_postgresql("ssl = on\nssl_min_protocol_version = 'TLSv1.2'\n", "TLSv1.3").nuevo
    off = proponer_postgresql("ssl = off\n")
    assert not off.hay_cambios and any("apagado" in a for a in off.avisos)
    with pytest.raises(ValueError):
        proponer_postgresql("ssl = on\n", "TLSv1")


def test_redis():
    p = proponer("redis", REDIS)
    assert 'tls-protocols "TLSv1.2 TLSv1.3"\n' in p.nuevo and p.nuevo.startswith("port 0\ntls-port 6379\n")
    assert not proponer("redis", "tls-port 6379\n").hay_cambios          # sin la línea: el valor por defecto ya es TLSv1.2/1.3
    assert any("tls-groups" in a and "por confirmar" in a for a in p.avisos)


def test_postfix_forma_con_signo_si_no_hay_pista():
    p = proponer("postfix", POSTFIX)
    assert "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\n" in p.nuevo
    assert "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\n" in p.nuevo
    assert any(">=TLSv1.2" in a and "3.6" in a for a in p.avisos)


def test_postfix_usa_la_forma_del_archivo():
    t = "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1\nsmtpd_tls_mandatory_protocols = >=TLSv1.2\n"
    p = proponer("postfix", t)
    assert p.nuevo == "smtpd_tls_security_level = may\nsmtpd_tls_protocols = >=TLSv1.2\nsmtpd_tls_mandatory_protocols = >=TLSv1.2\n"
    bien = "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\nsmtpd_tls_mandatory_protocols = TLSv1.2, TLSv1.3\n"
    assert not proponer("postfix", bien).hay_cambios


def test_postfix_continuacion_y_faltantes():
    t = "smtpd_tls_security_level = may\nsmtpd_tls_protocols = SSLv3,\n    TLSv1\n"
    p = proponer("postfix", t)
    assert p.nuevo.count("smtpd_tls_protocols") == 1 and "    TLSv1" not in p.nuevo
    assert p.nuevo.endswith("smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1\n")
    assert not proponer("postfix", "myhostname = x\n").hay_cambios      # sin TLS de entrada: no se agrega nada


def test_postfix_valor_raro_queda_a_mano():
    p = proponer("postfix", "smtpd_tls_protocols = <=TLSv1.2\n")
    assert not p.hay_cambios and p.a_mano


def test_dovecot():
    p = proponer("dovecot", DOVECOT)
    assert "ssl_min_protocol = TLSv1.2\n" in p.nuevo and p.nuevo.count("ssl_min_protocol") == 1
    q = proponer("dovecot", "ssl = yes\nssl_cert = </x\n")
    assert q.nuevo.startswith("ssl = yes\nssl_min_protocol = TLSv1.2\n")
    assert not proponer("dovecot", "ssl = yes\nssl_min_protocol = TLSv1.3\n").hay_cambios
    assert not proponer("dovecot", "#ssl_min_protocol = TLSv1\n").hay_cambios


@pytest.mark.parametrize("tipo,nombre,texto", CASOS)
def test_idempotente_y_crlf(tipo, nombre, texto):
    p = proponer(tipo, texto)
    assert p.hay_cambios
    assert not proponer(tipo, p.nuevo).hay_cambios
    c = proponer(tipo, texto.replace("\n", "\r\n")).nuevo
    assert "\r\n" in c and "\n" not in c.replace("\r\n", "")
    assert c.replace("\r\n", "\n") == p.nuevo


def test_adivinar_tipo(tmp_path):
    for tipo, nombre, texto in CASOS:
        assert adivinar_tipo(tmp_path / "conf.d" / nombre if tipo == "dovecot" else nombre, texto) == tipo
    assert adivinar_tipo("master.cf", POSTFIX) is None


@pytest.mark.parametrize("tipo,nombre,texto", CASOS)
def test_cli_diff_no_toca_nada_copia_aplicar_deshacer(tipo, nombre, texto, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    ruta = tmp_path / "etc" / ("conf.d" if tipo == "dovecot" else "app") / nombre
    ruta.parent.mkdir(parents=True)
    ruta.write_text(texto)
    # 1) solo diff
    assert main(["arreglar", "servicios", str(ruta)]) == 0
    sal = capsys.readouterr().out
    assert "--- " in sal and "No cambié nada" in sal and ruta.read_text() == texto
    # 2) copia
    assert main(["arreglar", "servicios", str(ruta), "--copia", str(tmp_path / "prueba")]) == 0
    assert ruta.read_text() == texto and (tmp_path / "prueba" / nombre).read_text() == proponer(tipo, texto).nuevo
    # 3) aplicar
    assert main(["arreglar", "servicios", str(ruta), "--aplicar"]) == 0
    assert ruta.read_text() == proponer(tipo, texto).nuevo
    assert len(list(ruta.parent.glob(nombre + ".pqc-respaldo-*"))) == 1
    assert "Reinicia o recarga" in capsys.readouterr().out
    # 4) idempotencia: ya al día
    assert main(["arreglar", "servicios", str(ruta), "--aplicar"]) == 0
    assert "Nada que cambiar" in capsys.readouterr().out
    assert len(list(ruta.parent.glob(nombre + ".pqc-respaldo-*"))) == 1
    # 5) deshacer
    assert main(["arreglar", "servicios", str(ruta), "--deshacer"]) == 0
    assert ruta.read_text() == texto


def test_cli_tls_tipo_y_min_tls(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "postgresql.conf").write_text(PG)
    assert main(["arreglar", "tls", "postgresql.conf", "--min-tls", "1.3", "--aplicar"]) == 0
    assert "ssl_min_protocol_version = 'TLSv1.3'" in (tmp_path / "postgresql.conf").read_text()
    (tmp_path / "redis.conf").write_text(REDIS)
    assert main(["arreglar", "tls", "redis.conf", "--min-tls", "1.3"]) != 0
    assert main(["arreglar", "tls", "redis.conf", "--verificar", "ejemplo.test", "--copia", "p"]) != 0
    assert (tmp_path / "redis.conf").read_text() == REDIS


def _h(regla, archivo, linea):
    return {"regla": regla, "nivel": "rojo", "categoria": "codigo", "algoritmo": "TLS 1.0", "archivo": archivo, "linea": linea}


def test_pendientes_y_plan_los_proponen(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    for _, nombre, texto in CASOS[:3]:
        (tmp_path / nombre).write_text(texto)
    hall = [_h("PQC-SVC-021", "postgresql.conf", 3), _h("PQC-SVC-041", "redis.conf", 3), _h("PQC-SVC-003", "main.cf", 3),
            _h("PQC-SVC-032", "my.cnf", 2)]            # MySQL no tiene arreglo: no entra (MariaDB `tls_version`: test_migracion_mariadb.py)
    (tmp_path / "res.json").write_text(json.dumps({"herramienta": "pqc-scan", "objetivo": str(tmp_path), "hallazgos": hall}))
    assert main(["arreglar", "pendientes", "--resultados", "res.json"]) == 0
    sal = capsys.readouterr().out
    assert "Arreglos pendientes: 3" in sal and "[postgresql]" in sal and "[redis]" in sal and "[postfix]" in sal and "my.cnf" not in sal
    # ver el diff no cambia nada; aplicar sin ver el diff se niega
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", "1"]) == 2
    assert (tmp_path / "main.cf").read_text() == POSTFIX
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--uno", "1"]) == 0
    assert (tmp_path / "main.cf").read_text() == POSTFIX
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", "1"]) == 0
    assert "smtpd_tls_protocols = !SSLv2" in (tmp_path / "main.cf").read_text()
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--deshacer", "1"]) == 0
    assert (tmp_path / "main.cf").read_text() == POSTFIX
    capsys.readouterr()
    assert main(["arreglar", "plan", "--resultados", "res.json"]) == 0
    plan = capsys.readouterr().out
    assert "pqc-scan codigo" in plan and "PQC-SVC-041" in plan


def test_sin_cambios_desconocidos(tmp_path):
    (tmp_path / "otro.txt").write_text("x\n")
    assert main(["arreglar", "servicios", str(tmp_path / "otro.txt")]) != 0
