"""Scripts y cuadernos (PQC-SCR-*): Bash, PowerShell, Makefile, Dockerfile, SQL y Jupyter. 2+ malos y 2+ buenos por formato."""
from __future__ import annotations

import json

from tepantli.codigo.escaner import escanear_archivo, escanear_ruta, escanear_texto


def hs(texto, archivo):
    return escanear_texto(texto, archivo)


def tiene(texto, archivo, regla, nivel=None):
    return any(h.regla == regla and (nivel is None or h.nivel == nivel) for h in hs(texto, archivo))


def reglas(texto, archivo):
    return sorted(h.regla for h in hs(texto, archivo))


# ---------------------------------------------------------------- Bash
def test_bash_openssl_llaves():
    assert tiene("openssl genrsa -out k.pem 2048\n", "gen.sh", "PQC-SCR-001", "rojo")
    assert tiene("openssl req -x509 -newkey rsa:3072 -nodes -keyout k -out c\n", "gen.sh", "PQC-SCR-001")
    # llave corta (< 2048): la regla genérica PQC-RSA-002 la explica, una sola vez
    assert reglas("openssl req -newkey rsa:1024 -nodes -keyout k\n", "gen.sh") == ["PQC-RSA-002"]
    assert reglas("ssh-keygen -t rsa -b 1024\n", "gen.sh") == ["PQC-RSA-002"]
    assert tiene("openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out k\n", "gen.sh", "PQC-SCR-001")
    assert tiene("openssl ecparam -name prime256v1 -genkey -out k\n", "gen.sh", "PQC-SCR-002", "rojo")
    assert tiene("openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256\n", "gen.sh", "PQC-SCR-002")
    assert tiene("openssl req -newkey ed25519 -nodes -keyout k\n", "gen.sh", "PQC-SCR-002")


def test_bash_tamano_en_la_evidencia():
    h = [x for x in hs("openssl genrsa 3072\n", "a.sh") if x.regla == "PQC-SCR-001"][0]
    assert h.evidencia["tamano"] == 3072 and "3072" in h.explicacion_es and "3072" in h.explicacion_en


def test_bash_ssh_keygen():
    # O-074: una llave SSH firma -> amarillo (con -b < 2048 sale PQC-RSA-002, rojo)
    assert tiene("ssh-keygen -t rsa -b 2048 -f k\n", "a.sh", "PQC-SCR-003", "amarillo")
    assert tiene("ssh-keygen -t ecdsa -b 256\n", "a.sh", "PQC-SCR-005", "amarillo")
    assert tiene("ssh-keygen -t rsa\n", "a.sh", "PQC-SCR-003")
    assert tiene("ssh-keygen -t dsa\n", "a.sh", "PQC-SCR-004", "rojo")
    assert tiene("ssh-keygen -t ecdsa -b 256\n", "a.sh", "PQC-SCR-005")
    assert tiene("ssh-keygen -t ed25519 -C x\n", "a.sh", "PQC-SCR-005")


def test_bash_no_marca_lo_que_no_genera():
    assert not [h for h in hs("ssh-keygen -l -f k.pub\nssh-keygen -R host\nopenssl x509 -in c -noout -text\n"
                              "openssl dgst -sha256 f\nopenssl rand -hex 16\n", "a.sh")]


def test_bash_comentario_no_marca():
    assert not hs("# openssl genrsa 1024\n  # ssh-keygen -t dsa\n", "a.sh")


def test_bash_ignorar_en_la_linea():
    assert not hs("openssl genrsa 2048  # pqc-scan: ignorar\n", "a.sh")


def test_bash_continuacion_de_linea():
    t = "openssl req -x509 \\\n  -newkey rsa:2048 \\\n  -keyout k\n"
    h = [x for x in hs(t, "a.sh") if x.regla == "PQC-SCR-001"]
    assert len(h) == 1 and h[0].linea == 1


def test_sin_duplicar_genericas():
    for t in ("openssl genrsa 2048\n", "ssh-keygen -t rsa -b 2048\n", "openssl ecparam -name secp256r1 -genkey\n", "ssh-keygen -t dsa\n"):
        h = hs(t, "a.sh")
        assert len(h) == 1 and h[0].regla.startswith("PQC-SCR"), (t, [x.regla for x in h])


def test_hashes_siguen_con_las_genericas():
    r = reglas("openssl dgst -sha1 f\nopenssl dgst -md5 f\nopenssl dgst -sha256 f\n", "a.sh")
    assert r == ["PQC-MD5-001", "PQC-SHA1-001"]


# ---------------------------------------------------------------- PowerShell, bat, Makefile, Dockerfile
def test_powershell():
    assert tiene("ssh-keygen.exe -t rsa -b 3072\n", "a.ps1", "PQC-SCR-003")
    assert tiene("& openssl genrsa -out k.pem 2048\n", "a.ps1", "PQC-SCR-001")
    assert tiene("openssl req `\n  -newkey rsa:2048 `\n  -keyout k\n", "a.ps1", "PQC-SCR-001")
    assert not hs("<# openssl genrsa 1024\n#>\nWrite-Host hola\n", "a.ps1")


def test_bat():
    assert tiene("openssl genrsa -out k.pem 2048\n", "gen.bat", "PQC-SCR-001")
    assert not hs("REM openssl genrsa 2048\n:: ssh-keygen -t dsa\n", "gen.bat")


def test_makefile():
    assert tiene("key:\n\topenssl genrsa -out k.pem 4096\n", "Makefile", "PQC-SCR-001")
    assert tiene("k:\n\tssh-keygen -t dsa -f x\n", "Makefile", "PQC-SCR-004")
    assert not hs("all:\n\techo hola\n", "Makefile")


def test_dockerfile_run():
    t = "FROM alpine\nRUN apk add openssl && \\\n    openssl req -x509 -newkey rsa:2048 -nodes -keyout k -out c\n"
    h = [x for x in hs(t, "Dockerfile") if x.regla == "PQC-SCR-001"]
    assert len(h) == 1 and h[0].linea == 2
    assert tiene("RUN ssh-keygen -A && ssh-keygen -t ecdsa -f /k\n", "Dockerfile", "PQC-SCR-005")
    assert not hs("FROM alpine\nRUN apk add openssl\n", "Dockerfile")


# ---------------------------------------------------------------- SQL
def test_sql_pgcrypto_malos():
    assert tiene("SELECT crypt('x', gen_salt('md5'));\n", "a.sql", "PQC-SCR-010", "rojo")
    assert tiene("UPDATE u SET p = crypt(p, gen_salt('des'));\n", "a.sql", "PQC-SCR-010")
    assert tiene("SELECT digest('x', 'sha1');\n", "a.sql", "PQC-SCR-011", "amarillo")
    assert tiene("SELECT digest(p, 'md5');\n", "a.sql", "PQC-SCR-011")
    assert len([h for h in hs("select gen_salt('des'), gen_salt('xdes');\n", "a.sql") if h.regla == "PQC-SCR-010"]) == 2


def test_sql_buenos():
    assert not [h for h in hs("SELECT crypt('x', gen_salt('bf', 12));\nSELECT digest('x', 'sha256');\n"
                              "SELECT crypt('x', stored_hash);\n", "a.sql")]
    assert not hs("-- gen_salt('md5')\n/* digest(x,'sha1') */\n", "a.sql")


def test_sql_md5_sha1_siguen_con_las_genericas():
    assert {"PQC-MD5-001", "PQC-SHA1-001"} <= set(reglas("select md5(p); select sha1(p);\n", "a.sql"))


# ---------------------------------------------------------------- Jupyter
def cuaderno(celdas, salidas=None):
    cs = []
    for tipo, src in celdas:
        c = {"cell_type": tipo, "metadata": {}, "source": src.splitlines(keepends=True)}
        if tipo == "code":
            c.update({"execution_count": None, "outputs": salidas or []})
        cs.append(c)
    return json.dumps({"cells": cs, "metadata": {}, "nbformat": 4, "nbformat_minor": 5}, indent=1)


def escribir(tmp_path, nombre, texto):
    r = tmp_path / nombre
    r.write_text(texto)
    return r


def test_ipynb_celda_y_linea(tmp_path):
    nb = cuaderno([("markdown", "# titulo\nopenssl genrsa 1024\n"),
                   ("code", "import os\nprint(1)\n"),
                   ("code", "x = 1\n!openssl genrsa -out k.pem 2048\n"),
                   ("code", "from Crypto.PublicKey import RSA\nk = RSA.generate(1024)\n")])
    ruta = escribir(tmp_path, "n.ipynb", nb)
    hh = escanear_archivo(ruta, "n.ipynb")
    celdas = {(h.evidencia["celda"], h.evidencia["linea_en_celda"]) for h in hh}
    assert (3, 2) in celdas and (4, 2) in celdas
    assert not any(h.evidencia["celda"] in (1, 2) for h in hh)
    lineas = nb.splitlines()
    for h in hh:
        assert h.archivo == "n.ipynb" and h.linea and "genrsa" in lineas[h.linea - 1] or "RSA.generate" in lineas[h.linea - 1]


def test_ipynb_no_lee_ni_guarda_salidas(tmp_path):
    secreto = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowSECRETO\\n"
    salidas = [{"output_type": "stream", "name": "stdout", "text": [secreto + "openssl genrsa 1024\n", "ssh-keygen -t dsa\n"]}]
    nb = cuaderno([("code", "print('hola')\n")], salidas)
    ruta = escribir(tmp_path, "n.ipynb", nb)
    assert escanear_archivo(ruta, "n.ipynb") == []
    nb2 = cuaderno([("code", "!openssl genrsa 2048\n")], salidas)
    ruta2 = escribir(tmp_path, "m.ipynb", nb2)
    hh = escanear_archivo(ruta2, "m.ipynb")
    assert hh and "SECRETO" not in json.dumps([h.a_dict() for h in hh])


def test_ipynb_celda_bash(tmp_path):
    nb = cuaderno([("code", "%%bash\nssh-keygen -t dsa -f k\n")])
    hh = escanear_archivo(escribir(tmp_path, "n.ipynb", nb), "n.ipynb")
    assert [h.regla for h in hh] == ["PQC-SCR-004"] and hh[0].evidencia["linea_en_celda"] == 2


def test_ipynb_buenos_y_mal_formado(tmp_path):
    assert escanear_archivo(escribir(tmp_path, "a.ipynb", cuaderno([("code", "import hashlib\nhashlib.sha256(b'x')\n")])), "a.ipynb") == []
    assert escanear_archivo(escribir(tmp_path, "b.ipynb", "{no es json"), "b.ipynb") == []
    assert escanear_archivo(escribir(tmp_path, "c.ipynb", "[1, 2]"), "c.ipynb") == []
    assert escanear_archivo(escribir(tmp_path, "d.ipynb", '{"cells": 5}'), "d.ipynb") == []


def test_ipynb_en_carpeta(tmp_path):
    escribir(tmp_path, "n.ipynb", cuaderno([("code", "!ssh-keygen -t rsa -b 2048\n")]))
    r = escanear_ruta(str(tmp_path))
    hh = r.hallazgos if hasattr(r, "hallazgos") else r
    assert any(h.regla == "PQC-SCR-003" and h.archivo == "n.ipynb" for h in hh)
