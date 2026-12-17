"""Pruebas del escáner de código (pqc-scan codigo)."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tepantli.cli import main
from tepantli.codigo.dependencias import escanear_manifiesto
from tepantli.codigo.diff import lineas_agregadas
from tepantli.codigo.escaner import escanear_ruta, escanear_texto


def niveles(texto: str, archivo: str = "x.py") -> list[tuple[str, str, int]]:
    return [(h.nivel, h.algoritmo, h.linea) for h in escanear_texto(texto, archivo)]


def rojos(texto: str, archivo: str = "x.py") -> list:
    return [h for h in escanear_texto(texto, archivo) if h.nivel == "rojo"]


# ---------------------------------------------------------------- ejemplos malos
MALOS = [
    ("python", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "RSA-2048"),
    ("javascript", "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });", "RSA-2048"),
    ("go", "k, err := rsa.GenerateKey(rand.Reader, 2048)", "RSA-2048"),
    ("texto", "usamos RSA-2048 para firmar", "RSA-2048"),
    ("sha1-py", "h = hashlib.sha1(datos).hexdigest()", "SHA-1"),
    ("sha1-java", 'MessageDigest.getInstance("SHA-1");', "SHA-1"),
    ("md5-js", "crypto.createHash('md5').update(x)", "MD5"),
    ("ecdsa-py", "k = ec.generate_private_key(ec.SECP256R1())", "ECC P-256"),
    ("ecdsa-go", "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "ECC P-256"),
    ("prime256v1", "ecdh = crypto.createECDH('prime256v1')", "ECC P-256"),
    ("x25519", "k = X25519PrivateKey.generate()", "X25519"),
    ("dh", "d = crypto.createDiffieHellman(2048)", "DH"),
    ("dsa", "k = dsa.generate_private_key(key_size=2048)", "DSA"),
    # O-074: lo que solo firma (Ed25519, JWT RS256) sale AMARILLO: ver FIRMAS abajo.
]
FIRMAS = [
    ("ed25519", "k = Ed25519PrivateKey.generate()", "Ed25519"),
    ("jwt", "jwt.sign(datos, llave, { algorithm: 'RS256' })", "RSA (RS256)"),
]


@pytest.mark.parametrize("nombre,codigo,algoritmo", FIRMAS, ids=[m[0] for m in FIRMAS])
def test_firmas_salen_amarillo(nombre, codigo, algoritmo):
    hs = [h for h in escanear_texto(codigo, "x.py") if h.algoritmo == algoritmo]
    assert hs and {h.nivel for h in hs} == {"amarillo"}, nombre


@pytest.mark.parametrize("nombre,codigo,algoritmo", MALOS, ids=[m[0] for m in MALOS])
def test_malos_salen_rojo(nombre, codigo, algoritmo):
    r = rojos(codigo)
    assert r, f"{nombre}: no salió rojo"
    assert algoritmo in [h.algoritmo for h in r]
    h = r[0]
    assert h.explicacion_es and h.arreglo_es and h.explicacion_en and h.arreglo_en
    assert h.regla.startswith("PQC-")


def test_java_rsa_con_initialize_en_otra_linea():
    codigo = 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\nkpg.initialize(2048);\n'
    r = rojos(codigo, "A.java")
    assert [(h.algoritmo, h.linea) for h in r] == [("RSA-2048", 1)]


def test_python_key_size_en_otra_linea():
    codigo = "k = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=3072,\n)\n"
    r = rojos(codigo)
    assert r[0].algoritmo == "RSA-3072" and r[0].linea == 1


def test_rsa_corta_es_debil_hoy():
    r = rojos("k = rsa.generate_private_key(public_exponent=65537, key_size=1024)")
    assert r[0].regla == "PQC-RSA-002"
    assert "además ya es débil hoy" in r[0].explicacion_es
    assert r[0].algoritmo == "RSA-1024"


def test_nginx_tls_viejo_rojo_y_tls12_amarillo():
    conf = "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\nssl_protocols TLSv1.2 TLSv1.3;\n"
    hs = escanear_texto(conf, "nginx.conf")
    assert ("rojo", 2) in [(h.nivel, h.linea) for h in hs]
    # el aviso de "sin grupo híbrido" sale una vez por archivo (PQC-IAC-003)
    # O-076: «sin grupo ML-KEM» ahora es rojo «alto» (antes amarillo); sigue saliendo una vez, en la línea 2
    assert [(h.nivel, h.linea) for h in hs if h.regla == "PQC-IAC-003"] == [("rojo", 2)]
    assert any(h.algoritmo == "TLS 1.0" for h in hs)


def test_tls12_con_hibrido_no_es_amarillo():
    conf = "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
    hs = escanear_texto(conf, "nginx.conf")
    assert not [h for h in hs if h.nivel == "amarillo"]
    # X25519 dentro de la lista con el híbrido sí es clásico, pero el híbrido sale verde
    assert any(h.nivel == "verde" and h.algoritmo == "X25519MLKEM768" for h in hs)


def test_apache_deshabilitar_tls_viejo_no_es_rojo():
    # O-076: el único rojo que queda es «sin grupo ML-KEM» (PQC-IAC-003, rojo «alto»); ningún rojo de protocolo viejo
    assert [h.regla for h in rojos("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", "ssl.conf")] == ["PQC-IAC-003"]


def test_configs_genericas():
    # O-074: una llave SSH firma -> amarillo
    assert [h.nivel for h in escanear_texto("ssh-keygen -t rsa -b 4096 -f llave", "x.sh") if h.algoritmo == "RSA-4096"] == ["amarillo"]
    assert rojos("openssl genrsa -out k.pem 1024", "x.sh")[0].regla == "PQC-RSA-002"
    assert rojos("openssl req -new -newkey rsa:2048 -nodes", "x.sh")[0].algoritmo == "RSA-2048"
    assert rojos("-----BEGIN RSA PRIVATE KEY-----", "k.pem")[0].regla == "PQC-PEM-001"
    assert rojos("-----BEGIN EC PRIVATE KEY-----", "k.pem")


# ---------------------------------------------------------------- ejemplos buenos
BUENOS = [
    "kem = oqs.KeyEncapsulation('ML-KEM-768')",
    "grupos = 'X25519MLKEM768'",
    "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}",
    "ssl_ecdh_curve X25519MLKEM768;",
    "h = hashlib.sha256(datos).hexdigest()",
    "h = hashlib.sha512(datos)",
    "firma = ml_dsa.sign(llave, msj)  # ML-DSA-65",
    "def parsearsa(x): return x",
    "transversal = 'compras'",
    "h = hashlib.md5(datos)  # pqc-scan: ignorar",
    "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com",
    "cipher = AES.new(llave, AES.MODE_GCM)  # AES256",
]


@pytest.mark.parametrize("codigo", BUENOS)
def test_buenos_no_salen_rojo(codigo):
    assert not rojos(codigo), [h.algoritmo for h in rojos(codigo)]


def test_pq_sale_verde():
    hs = escanear_texto("kem = oqs.KeyEncapsulation('ML-KEM-768')\n", "x.py")
    assert {h.algoritmo for h in hs if h.nivel == "verde"} >= {"ML-KEM-768"}
    hs = escanear_texto("g = 'X25519MLKEM768'\n", "x.py")
    assert [(h.nivel, h.algoritmo) for h in hs] == [("verde", "X25519MLKEM768")]


def test_una_por_familia_por_linea():
    hs = rojos("Signature.getInstance(\"SHA256withRSA\"); // RSA RSA", "A.java")
    assert len([h for h in hs if h.evidencia["familia"] == "RSA"]) == 1


# ---------------------------------------------------------------- recorrido de carpetas
def test_ignora_carpetas_binarios_y_grandes(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "a.js").write_text("rsa.encrypt()")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "a.py").write_text("rsa.encrypt()")
    (tmp_path / "bin.py").write_bytes(b"rsa\x00\x01\x02")
    (tmp_path / "grande.py").write_text("rsa = 1\n" + "#" * (3 * 1024 * 1024))
    (tmp_path / "LEEME.md").write_text("Usamos RSA")
    (tmp_path / "bueno.py").write_text("rsa.encrypt()\n")
    hs = escanear_ruta(tmp_path)
    assert [h.archivo for h in hs if h.regla != "PQC-INFO-TAMANO"] == ["bueno.py"]
    assert [h.archivo for h in hs if h.regla == "PQC-INFO-TAMANO"] == ["grande.py"]


def test_excluir_y_pqcignore(tmp_path):
    (tmp_path / "pruebas").mkdir()
    (tmp_path / "pruebas" / "a.py").write_text("rsa.encrypt()\n")
    (tmp_path / "b.py").write_text("rsa.encrypt()\n")
    (tmp_path / "c.py").write_text("rsa.encrypt()\n")
    (tmp_path / ".pqcignore").write_text("# comentario\npruebas/\n")
    assert sorted(h.archivo for h in escanear_ruta(tmp_path, excluir=["c.py"])) == ["b.py"]


# ---------------------------------------------------------------- dependencias
def test_dependencias():
    req = "cryptography>=42\npycryptodome==3.20  # viejo\nliboqs-python\n-r otros.txt\n"
    hs = escanear_manifiesto("requirements.txt", req, "requirements.txt")
    assert [(h.nivel, h.linea) for h in hs] == [("amarillo", 2), ("verde", 3)]

    pj = json.dumps({"dependencies": {"node-rsa": "^1.1", "express": "4"},
                     "devDependencies": {"@noble/post-quantum": "^0.2"}}, indent=2)
    hs = escanear_manifiesto("package.json", pj, "package.json")
    assert {(h.nivel, h.evidencia["paquete"]) for h in hs} == {("amarillo", "node-rsa"), ("verde", "@noble/post-quantum")}
    assert all(pj.splitlines()[h.linea - 1].strip().startswith(f'"{h.evidencia["paquete"]}"') for h in hs)

    gomod = "module x\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/crypto v0.31.0\n\tgithub.com/cloudflare/circl v1.5.0\n)\n"
    hs = [h for h in escanear_manifiesto("go.mod", gomod, "go.mod") if h.regla != "PQC-DEP-035"]  # 035: go 1.24 ya trae el híbrido (R19.26)
    assert [(h.nivel, h.linea) for h in hs] == [("amarillo", 6), ("verde", 7)]

    pom = """<project><dependencies>
  <dependency>
    <groupId>org.bouncycastle</groupId>
    <artifactId>bcprov-jdk18on</artifactId>
    <version>1.70</version>
  </dependency>
  <dependency>
    <groupId>org.bouncycastle</groupId>
    <artifactId>bcprov-jdk18on</artifactId>
    <version>1.80</version>
  </dependency>
</dependencies></project>"""
    hs = escanear_manifiesto("pom.xml", pom, "pom.xml")
    assert [(h.regla, h.linea) for h in hs] == [("PQC-DEP-002", 4)]

    gradle = "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk15on:1.70'\n}\n"
    assert escanear_manifiesto("build.gradle", gradle, "build.gradle")[0].linea == 2

    pyproject = ('[project]\nname = "x"\nkeywords = ["rsa"]\ndependencies = [\n  "rsa>=4",\n  "oqs",\n]\n'
                 '[tool.poetry.dependencies]\npython = "^3.10"\necdsa = "^0.18"\n')
    hs = [h for h in escanear_manifiesto("pyproject.toml", pyproject, "pyproject.toml") if h.regla != "PQC-DEP-033"]  # 033: python ^3.10 < 3.15 (R19.26)
    assert [(h.evidencia["paquete"], h.linea) for h in hs] == [("rsa", 5), ("oqs", 6), ("ecdsa", 10)]


# ---------------------------------------------------------------- modo diff
def test_lineas_agregadas_parser():
    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -3,0 +4,2 @@\n+uno\n+dos\n"
        "@@ -10 +12 @@\n-viejo\n+nuevo\n"
        "diff --git a/b.py b/b.py\ndeleted file mode 100644\n--- a/b.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
    )
    assert lineas_agregadas(diff) == {"a.py": {4, 5, 12}}


def _git(carpeta: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(carpeta), "-c", "user.name=prueba", "-c", "user.email=p@p",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


requiere_git = pytest.mark.skipif(shutil.which("git") is None, reason="git no está instalado")


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "app.py").write_text("import hashlib\n\n\ndef huella(x):\n    return hashlib.sha256(x).hexdigest()\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base limpia")
    _git(tmp_path, "checkout", "-qb", "rama")
    return tmp_path


@requiere_git
def test_diff_marca_solo_lineas_nuevas(repo, tmp_path_factory, capsys):
    app = repo / "app.py"
    app.write_text(app.read_text() + "\n\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
                   "LLAVE = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    _git(repo, "commit", "-qam", "agrega RSA-2048")
    salida = tmp_path_factory.mktemp("out") / "r.json"
    codigo = main(["codigo", str(repo), "--diff", "main", "--json", str(salida)])
    assert codigo == 1
    datos = json.loads(salida.read_text())
    rojos_ = [h for h in datos["hallazgos"] if h["nivel"] == "rojo"]
    # 1.9: el `import` no se duplica si la misma familia ya sale en el uso (línea 9)
    assert {(h["archivo"], h["linea"]) for h in rojos_} == {("app.py", 9)}
    assert any(h["algoritmo"] == "RSA-2048" and h["linea"] == 9 for h in rojos_)
    assert "RSA-2048" in capsys.readouterr().out


@requiere_git
def test_diff_no_marca_lo_que_ya_estaba(repo):
    app = repo / "app.py"
    app.write_text("LLAVE = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n" + app.read_text())
    _git(repo, "commit", "-qam", "RSA en la base")
    _git(repo, "branch", "-f", "main", "HEAD")  # la base ya tiene el RSA
    app.write_text(app.read_text() + "\nVERSION = '1.0'\n")
    _git(repo, "commit", "-qam", "cambio limpio")
    assert main(["codigo", str(repo), "--diff", "main"]) == 0
    # y sin --diff sí lo ve
    assert main(["codigo", str(repo)]) == 1


@requiere_git
def test_diff_subcarpeta_y_referencia_inexistente(repo):
    (repo / "src").mkdir()
    (repo / "src" / "a.go").write_text("package a\n\nvar k, _ = rsa.GenerateKey(rand.Reader, 2048)\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "go")
    hs = escanear_ruta(repo / "src", solo={"a.go": {3}})
    assert [(h.archivo, h.linea) for h in hs] == [("a.go", 3)]
    assert main(["codigo", str(repo / "src"), "--diff", "main"]) == 1
    assert main(["codigo", str(repo), "--diff", "no-existe"]) == 2


# ---------------------------------------------------------------- CBOM y salidas
def test_cbom(tmp_path):
    (tmp_path / "a.py").write_text(
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "h = hashlib.sha1(x)\nkem = 'ML-KEM-768'\n"
    )
    (tmp_path / "s.conf").write_text("ssl_protocols TLSv1 TLSv1.2;\n")
    (tmp_path / "requirements.txt").write_text("pycryptodome==3.20\n")
    cbom = tmp_path / "cbom.json"
    assert main(["codigo", str(tmp_path), "--cbom", str(cbom)]) == 1
    d = json.loads(cbom.read_text())
    assert d["bomFormat"] == "CycloneDX" and d["specVersion"] == "1.7"
    assert d["serialNumber"].startswith("urn:uuid:")
    por_nombre = {c["name"]: c for c in d["components"]}
    rsa = por_nombre["RSA-2048"]
    assert rsa["type"] == "cryptographic-asset"
    assert rsa["cryptoProperties"]["assetType"] == "algorithm"
    assert rsa["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "2048"
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert rsa["evidence"]["occurrences"] == [{"location": "a.py", "line": 1}]
    assert por_nombre["SHA-1"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "hash"
    assert por_nombre["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert por_nombre["TLS 1.0"]["cryptoProperties"]["assetType"] == "protocol"
    assert por_nombre["pycryptodome"]["type"] == "library"
    assert por_nombre["pycryptodome"]["purl"] == "pkg:pypi/pycryptodome@3.20"


def test_markdown_anotaciones_y_codequality(tmp_path, capsys):
    (tmp_path / "a.py").write_text("h = hashlib.md5(x)\n")
    # O-076: `ssl_protocols TLSv1.2;` ya no da amarillo (sin grupo ML-KEM = rojo «alto»); el amarillo sale de una
    # llave de host solo de firma (O-074), con el mismo nombre de archivo para la anotación
    (tmp_path / "n.conf").write_text("HostKey /etc/ssh/ssh_host_ed25519_key\n")
    md, cq = tmp_path / "r.md", tmp_path / "cq.json"
    assert main(["codigo", str(tmp_path), "--markdown", str(md), "--codequality", str(cq),
                 "--anotaciones-github", "--prefijo", "sub", "--excluir", "*.md"]) == 1
    texto = md.read_text()
    assert "| **ROJO** | `sub/a.py:1` | MD5 |" in texto
    assert "AMARILLO" in texto
    out = capsys.readouterr().out
    assert "::error file=sub/a.py,line=1," in out
    assert "::warning file=sub/n.conf,line=1," in out
    datos = json.loads(cq.read_text())
    assert {d["severity"] for d in datos} == {"critical", "minor"}


def test_falla_en_amarillo(tmp_path):
    # O-076: `ssl_protocols TLSv1.2;` ahora es rojo «alto»; se usa un amarillo de firma (llave de host Ed25519)
    (tmp_path / "sshd_config").write_text("HostKey /etc/ssh/ssh_host_ed25519_key\n")
    assert main(["codigo", str(tmp_path)]) == 0
    assert main(["codigo", str(tmp_path), "--falla-en", "amarillo"]) == 1


def test_respaldo_clasico_junto_al_hibrido_no_es_rojo():
    assert not rojos("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", "nginx.conf")
    assert rojos("ssl_ecdh_curve X25519:prime256v1;", "nginx.conf")


# ---------------------------------------------------------------- 1.8 nube TLS
def test_nube_politica_elb_sin_pq_es_amarilla_con_arreglo_pq():
    hs = escanear_texto('ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n', "lb.tf")
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-CLOUD-001", "rojo")]  # O-076: grupos sin ML-KEM = rojo «alto» (antes amarillo)
    assert "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" in hs[0].arreglo_es


@pytest.mark.parametrize("pol", ["ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS-1-0-2015-04",
                                 "ELBSecurityPolicy-TLS-1-1-2017-01", "ELBSecurityPolicy-FS-2018-06"])
def test_nube_politica_elb_con_tls_viejo_es_roja(pol):
    hs = escanear_texto(f"    SslPolicy: {pol}\n", "plantilla.yml")
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-CLOUD-002", "rojo")]


def test_nube_politica_pq_es_verde():
    hs = escanear_texto('ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n', "lb.tf")
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-CLOUD-003", "verde")]


@pytest.mark.parametrize("v,nivel", [("TLSv1", "rojo"), ("TLSv1_2016", "rojo"), ("TLSv1.1_2016", "rojo")])
def test_nube_cloudfront_tls_minimo_viejo_es_rojo(v, nivel):
    hs = escanear_texto(f'  minimum_protocol_version = "{v}"\n', "cf.tf")
    assert [(h.regla, h.nivel) for h in hs] == [("PQC-CLOUD-004", nivel)]


def test_nube_cloudfront_tls12_no_es_rojo():
    assert not [h for h in escanear_texto('minimum_protocol_version = "TLSv1.2_2021"\n', "cf.tf")
                if h.regla == "PQC-CLOUD-004"]


# ---------------------------------------------------------------- 1.9 ruido
@pytest.mark.parametrize("linea", [
    "fingerprint = hashlib.md5(data).hexdigest()",
    "etag = hashlib.sha1(body).hexdigest()",
    "cache_key = md5(url)",
    'SELECT md5(email) FROM users',
    "huella = hashlib.md5(x)",
])
def test_hash_como_huella_es_amarillo(linea):
    hs = escanear_texto(linea + "\n", "x.py")
    assert [h.nivel for h in hs] == ["amarillo"]
    assert "parece usarse como huella, no para seguridad; confirmar" in hs[0].explicacion_es


def test_hash_sin_contexto_sigue_rojo():
    assert [h.nivel for h in escanear_texto("pw = hashlib.md5(password)\n", "x.py")] == ["rojo"]


def test_import_no_duplica_si_hay_uso_pero_cuenta_si_es_el_unico_indicio():
    con_uso = escanear_texto("import rsa\nk = rsa.newkeys(2048)\n", "x.py")
    assert [h.linea for h in con_uso] == [2]
    solo = escanear_texto("import rsa\n", "x.py")
    assert [h.linea for h in solo] == [1]


# ---------------------------------------------------------------- P.3 resumen para la nube
def test_salida_nube_no_lleva_codigo(tmp_path):
    proyecto = tmp_path / "p"
    proyecto.mkdir()
    (proyecto / "app.py").write_text(
        'TOKEN_SECRETO_XYZ = "sk-ultra-secreto-12345"; k = rsa.generate_private_key(key_size=2048)\n'
        "etag_secreto_abc = hashlib.md5(x)\n")
    (proyecto / "lb.tf").write_text('ssl_policy = "ELBSecurityPolicy-2016-08" # POLITICA_SECRETA_QQ\n')
    salida = tmp_path / "nube.json"
    assert main(["codigo", str(proyecto), "--salida-nube", str(salida)]) == 1
    texto = salida.read_text(encoding="utf-8")
    for secreto in ("sk-ultra-secreto", "TOKEN_SECRETO_XYZ", "etag_secreto_abc", "POLITICA_SECRETA_QQ",
                    "ELBSecurityPolicy-2016-08", "generate_private_key"):
        assert secreto not in texto
    datos = json.loads(texto)
    assert len(datos["hallazgos"]) >= 3
    for h in datos["hallazgos"]:
        assert set(h) <= {"regla", "nivel", "algoritmo", "archivo", "linea", "categoria"}
        assert {"regla", "nivel", "algoritmo", "archivo", "linea", "categoria"} <= set(h)
    assert "fragmento" not in texto and "explicacion" not in texto and "arreglo" not in texto
