"""R16.2: arreglar servicios --tipo mariadb (`tls_version`), con diff, copia, aplicar, deshacer, pendientes y plan. Archivos inventados."""
from __future__ import annotations

import json

from tepantli.cli import main
from tepantli.migracion import adivinar_tipo, proponer

MDB = "[client]\nport = 3306\n\n[mysqld]\nssl_cert = /etc/mysql/c.pem\ntls_version = TLSv1,TLSv1.1,TLSv1.2   # viejo\n"
BIEN = "[mariadb]\ntls_version = TLSv1.2,TLSv1.3\n"


def test_cambia_y_conserva_comentario():
    p = proponer("mariadb", MDB)
    assert p.hay_cambios and "tls_version = TLSv1.2,TLSv1.3   # viejo\n" in p.nuevo
    assert p.nuevo.startswith("[client]\nport = 3306\n") and "ssl_cert = /etc/mysql/c.pem\n" in p.nuevo
    assert any("reinicia" in a.lower() for a in p.avisos)


def test_secciones_y_comillas_y_guion():
    t = "[server]\ntls-version = 'TLSv1.1'\n[mariadb-10.6]\ntls_version=\"TLSv1\"\n[mariadbd]\ntls_version = TLSv1.2\n"
    p = proponer("mariadb", t)
    assert "tls-version = 'TLSv1.2,TLSv1.3'\n" in p.nuevo and 'tls_version="TLSv1.2,TLSv1.3"\n' in p.nuevo
    assert p.nuevo.endswith("[mariadbd]\ntls_version = TLSv1.2\n") and len(p.cambios) == 2


def test_no_toca_lo_que_esta_bien_ni_agrega():
    assert not proponer("mariadb", BIEN).hay_cambios
    assert not proponer("mariadb", "[mysqld]\nssl_cert = /x\n").hay_cambios          # sin la línea, el defecto ya es TLSv1.2,TLSv1.3
    assert not proponer("mariadb", "[mysqld]\n#tls_version = TLSv1\n").hay_cambios
    assert not proponer("mariadb", "[mysqld]\ntls_version = TLSv1.3\n").hay_cambios


def test_otra_seccion_o_sin_seccion_no_se_toca():
    for t in ("[client]\ntls_version = TLSv1\n", "tls_version = TLSv1\n", "[mysql]\ntls_version = TLSv1.1\n"):
        p = proponer("mariadb", t)
        assert not p.hay_cambios and p.nuevo == t and any("no lo toco" in a for a in p.avisos)


def test_valor_raro_queda_a_mano():
    p = proponer("mariadb", "[mysqld]\ntls_version = TLSv1.9\n")
    assert not p.hay_cambios and p.a_mano and any("no reconozco" in a for a in p.avisos)


def test_require_secure_transport_solo_aviso():
    t = "[mariadb]\nrequire_secure_transport = ON\ntls_version = TLSv1.1\n"
    p = proponer("mariadb", t)
    assert "require_secure_transport = ON\n" in p.nuevo                       # no se escribe ni se quita
    assert any("require_secure_transport" in a and "a mano" in a for a in p.avisos)
    assert any("MySQL" in a and "no están confirmados" in a for a in p.avisos)


def test_idempotente_y_crlf():
    p = proponer("mariadb", MDB)
    assert not proponer("mariadb", p.nuevo).hay_cambios
    c = proponer("mariadb", MDB.replace("\n", "\r\n")).nuevo
    assert "\r\n" in c and "\n" not in c.replace("\r\n", "") and c.replace("\r\n", "\n") == p.nuevo


def test_adivinar_tipo(tmp_path):
    assert adivinar_tipo("etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\ntls_version = TLSv1\n") == "mariadb"
    assert adivinar_tipo("mariadb.cnf", "[mysqld]\n") == "mariadb"
    assert adivinar_tipo("my.cnf", "[mariadb]\ntls_version = TLSv1\n") == "mariadb"
    assert adivinar_tipo("my.cnf", "[mysqld]\nrequire_secure_transport = OFF\n") is None   # puede ser MySQL: no se adivina
    assert adivinar_tipo("etc/mysql/mysql.conf.d/mysqld.cnf", "[mysqld]\n") is None
    assert adivinar_tipo("config.cnf", "[mariadb]\n") is None                              # nombre que no es de MariaDB
    assert adivinar_tipo("postgresql.conf", "ssl = on\n") == "postgresql"


def test_cli_diff_copia_aplicar_deshacer(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    ruta = tmp_path / "etc" / "mysql" / "mariadb.conf.d" / "50-server.cnf"
    ruta.parent.mkdir(parents=True)
    ruta.write_text(MDB)
    nuevo = proponer("mariadb", MDB).nuevo
    assert main(["arreglar", "servicios", str(ruta)]) == 0
    sal = capsys.readouterr().out
    assert "--- " in sal and "No cambié nada" in sal and ruta.read_text() == MDB
    assert main(["arreglar", "servicios", str(ruta), "--copia", str(tmp_path / "prueba")]) == 0
    assert ruta.read_text() == MDB and (tmp_path / "prueba" / "50-server.cnf").read_text() == nuevo
    assert main(["arreglar", "servicios", str(ruta), "--aplicar"]) == 0
    assert ruta.read_text() == nuevo and len(list(ruta.parent.glob("50-server.cnf.pqc-respaldo-*"))) == 1
    assert main(["arreglar", "servicios", str(ruta), "--aplicar"]) == 0
    assert "Nada que cambiar" in capsys.readouterr().out
    assert main(["arreglar", "servicios", str(ruta), "--deshacer"]) == 0
    assert ruta.read_text() == MDB


def test_cli_tipo_explicito_y_tls(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "my.cnf").write_text("[mysqld]\ntls_version = TLSv1.1\n")
    assert main(["arreglar", "servicios", "my.cnf", "--aplicar"]) != 0               # ambiguo: pide --tipo
    assert main(["arreglar", "tls", "my.cnf", "--tipo", "mariadb", "--aplicar"]) == 0
    assert (tmp_path / "my.cnf").read_text() == "[mysqld]\ntls_version = TLSv1.2,TLSv1.3\n"
    (tmp_path / "otro.cnf").write_text(MDB)
    assert main(["arreglar", "servicios", "otro.cnf", "--tipo", "mariadb", "--min-tls", "1.3"]) != 0


def _h(regla, archivo, linea):
    return {"regla": regla, "nivel": "rojo", "categoria": "codigo", "algoritmo": "TLS 1.0", "archivo": archivo, "linea": linea}


def test_pendientes_y_plan(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "mariadb.cnf").write_text(MDB)
    (tmp_path / "my.cnf").write_text("[mysqld]\ntls_version = TLSv1\n")            # MySQL ambiguo: solo guía
    hall = [_h("PQC-SVC-030", "mariadb.cnf", 7), _h("PQC-SVC-030", "my.cnf", 2), _h("PQC-SVC-032", "mariadb.cnf", 3)]
    (tmp_path / "res.json").write_text(json.dumps({"herramienta": "pqc-scan", "objetivo": str(tmp_path), "hallazgos": hall}))
    assert main(["arreglar", "pendientes", "--resultados", "res.json"]) == 0
    sal = capsys.readouterr().out
    assert "[mariadb]" in sal and "Arreglos pendientes: 1" in sal
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", "1"]) == 2   # sin ver el diff
    assert (tmp_path / "mariadb.cnf").read_text() == MDB
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--uno", "1"]) == 0
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--aplicar", "1"]) == 0
    assert "TLSv1.2,TLSv1.3" in (tmp_path / "mariadb.cnf").read_text() and (tmp_path / "my.cnf").read_text() == "[mysqld]\ntls_version = TLSv1\n"
    assert main(["arreglar", "pendientes", "--resultados", "res.json", "--deshacer", "1"]) == 0
    assert (tmp_path / "mariadb.cnf").read_text() == MDB
    capsys.readouterr()
    assert main(["arreglar", "plan", "--resultados", "res.json"]) == 0
    assert "PQC-SVC-030" in capsys.readouterr().out
