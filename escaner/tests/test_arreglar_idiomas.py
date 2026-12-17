"""R19.35: los mensajes de `arreglar` (lo que dice de cada cambio y aviso) tienen su par ES/EN en la fuente.

- El catálogo `tepantli/migracion/mensajes.py` trae el par de CADA mensaje que los módulos de migración agregan a
  `cambios` y `avisos` (se compara contra el código fuente: un mensaje nuevo sin par hace fallar la prueba).
- Cada `arreglar <tipo>` corre con `--idioma en` SIN el traductor de líneas (la red de seguridad) y no debe salir español.
- Los datos (cambios/avisos, JSON, registro) siguen en español: solo cambia lo que se muestra.
"""
from __future__ import annotations

import ast
import contextlib
import datetime as dt
import json
import pathlib
import re

import pytest

from tepantli import cli, idioma_cli
from tepantli.migracion import mensajes
from tepantli.migracion import ssh as _ssh
from tepantli.migracion.tls import TIPOS, proponer
from test_cli_idiomas import correr, espanol_en_ingles

MIGRACION = pathlib.Path(mensajes.__file__).parent


# ------------------------------------------------------------------ extracción de plantillas desde el código fuente
def _plantilla(nodo, env):
    cnt = [0]

    def hueco():
        i = cnt[0]
        cnt[0] += 1
        return "{%d}" % i

    def go(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return n.value
        if isinstance(n, ast.JoinedStr):
            return "".join(go(v) if isinstance(v, ast.Constant) else hueco() for v in n.values)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return go(n.left) + go(n.right)
        if isinstance(n, ast.Name) and env.get(n.id) is not None:
            return env[n.id]
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and env.get(n.attr) is not None:
            return env[n.attr]
        return hueco()
    return go(nodo)


def plantillas_del_codigo() -> set[str]:
    arboles = {f.name: ast.parse(f.read_text(encoding="utf-8")) for f in MIGRACION.glob("*.py")}
    por_modulo: dict[str, dict] = {}
    for nombre, arbol in arboles.items():
        env: dict = {}
        for n in arbol.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                    and isinstance(n.value, (ast.Constant, ast.BinOp, ast.JoinedStr)):
                s = _plantilla(n.value, env)
                if "{0}" not in s:
                    env[n.targets[0].id] = s
        por_modulo[nombre] = env
    globales: dict = {}
    for e in por_modulo.values():
        globales.update(e)
    sal: set[str] = set()
    for nombre, arbol in arboles.items():
        for n in ast.walk(arbol):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("append", "extend"):
                o = n.func.value
                nom = o.attr if isinstance(o, ast.Attribute) else getattr(o, "id", None)
                if nom in ("cambios", "avisos"):
                    for a in n.args:
                        for it in (a.elts if isinstance(a, (ast.List, ast.Tuple)) else [a]):
                            sal.add(_plantilla(it, {**globales, **por_modulo[nombre]}))
    return sal


def test_cada_mensaje_de_la_fuente_tiene_su_par():
    del_codigo = plantillas_del_codigo()
    assert len(del_codigo) >= 100, "no encontré los mensajes: ¿cambió la forma de escribirlos?"
    sin_par = sorted(del_codigo - set(mensajes.MENSAJES))
    assert not sin_par, f"mensajes en español sin su par en inglés en mensajes.py:\n" + "\n".join(sin_par)
    sobran = sorted(set(mensajes.MENSAJES) - del_codigo)
    assert not sobran, f"pares en mensajes.py que ya no existen en el código:\n" + "\n".join(sobran)


def test_los_pares_son_coherentes():
    for es, en in {**mensajes.MENSAJES, **mensajes.MENSAJES_CODIGO}.items():
        assert sorted(re.findall(r"\{\d+\}", es)) == sorted(re.findall(r"\{\d+\}", en)), es
        mal = espanol_en_ingles(en)
        assert mal == [], f"el inglés trae español {mal}: {en[:120]}"
        if espanol_en_ingles(es):      # si el español ya no trae español, el mensaje es neutral (solo valores técnicos)
            assert en != es, f"sin traducir: {es[:100]}"
    assert mensajes.traducir("cualquier cosa sin par", "en") == "cualquier cosa sin par"
    assert mensajes.traducir("línea 3: x", "es") == "línea 3: x"


def test_las_constantes_de_codigo_tienen_su_par():
    from tepantli.migracion import codigo
    for texto in [*codigo.GUIA_LLAVES.values(), codigo.OTRO_LLAVES, *codigo._NOTAS_JAVA, *codigo.GUIA_TLS.values()]:
        assert mensajes.tiene_par(texto), texto[:80]
        assert espanol_en_ingles(mensajes.traducir(texto, "en")) == []


# ------------------------------------------------------------------ muestras: cada tipo de `arreglar`
NGINX = "server {\n    listen 443 ssl;\n    ssl_certificate_key /k.key;\n    ssl_protocols TLSv1 TLSv1.2;\n    ssl_ecdh_curve prime256v1;\n}\n"
APACHE = "SSLCertificateFile /c.pem\nSSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Curves prime256v1\n"
CADDY = "ejemplo.test {\n    tls {\n        protocols tls1.0 tls1.3\n        curves x25519 secp256r1\n    }\n}\n"
HAPROXY = ("global\n    ssl-default-bind-options ssl-min-ver TLSv1.0\nfrontend f\n    bind :443 ssl crt /c.pem curves prime256v1\n")
TF = ('resource "aws_lb_listener" "x" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'
      'resource "aws_lb_listener" "y" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
      'resource "aws_lb_listener" "z" {\n  protocol = "TLS"\n}\n'
      'resource "aws_lb_listener" "w" {\n  protocol = "HTTPS"\n  ssl_policy = var.politica\n}\n')
PG = "ssl = on\nssl_min_protocol_version = 'TLSv1'\nssl_ciphers = 'HIGH'\n"
REDIS = "tls-port 6379\ntls-protocols \"TLSv1 TLSv1.1\"\n"
POSTFIX = "smtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2, !SSLv3\n"
DOVECOT = "ssl = yes\nssl_protocols = !SSLv2 !SSLv3\n"
MDB = "[mysqld]\ntls_version = TLSv1,TLSv1.1\nrequire_secure_transport = ON\n[client]\ntls_version = TLSv1\n"
JAVA = "jdk.tls.disabledAlgorithms=SSLv3, RC4\njdk.certpath.disabledAlgorithms=MD2, RSA keySize < 1024\n"
SW = "connections {\n  c {\n    children {\n      t { esp_proposals = aes256-sha256 }\n    }\n    proposals = aes256-sha256-modp1024, default\n  }\n}\n"
IPSEC = "conn x\n    ike=aes256-sha256-modp1024\n"
OV = "tls-version-min 1.0\ncipher BF-CBC\ndata-ciphers BF-CBC:AES-256-GCM\n"
SSHD = ("Port 22\nKexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1\n"
        "HostKeyAlgorithms ssh-ed25519,ssh-rsa,ssh-dss\nInclude /etc/ssh/extra.conf\nMatch User x\n    KexAlgorithms diffie-hellman-group14-sha1\n")
SSHC = ("Host *\n    KexAlgorithms diffie-hellman-group14-sha1\n    HostKeyAlgorithms ssh-rsa\n    PubkeyAcceptedAlgorithms ssh-ed25519,ssh-rsa\n"
        "Include /x/y\nHost viejo\n    KexAlgorithms +diffie-hellman-group1-sha1\n")
CMAKE = "find_package(OpenSSL 1.1.1 REQUIRED)\npkg_check_modules(SSL openssl>=1.1)\n"
CONAN = "[requires]\nopenssl/1.1.1w\nzlib/1.3.1\n"
VCPKG = '{\n  "dependencies": [ { "name": "openssl", "version>=": "1.1.1n" } ],\n  "overrides": [ { "name": "openssl", "version": "1.1.1n" } ]\n}\n'
ING = ('apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  ssl-protocols: "TLSv1 TLSv1.2"\n'
       "  ssl-ecdh-curve: 'prime256v1'\n")
ANOT = ('apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: tienda\n  annotations:\n'
        '    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.2"\n')
CERT = ("apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: tienda\nspec:\n  secretName: tienda-tls\n"
        "  privateKey:\n    algorithm: RSA\n    size: 2048\n")
XML = ('<Server>\n  <Service name="Catalina">\n    <Connector port="8443" SSLEnabled="true">\n'
       '      <SSLHostConfig hostName="a.test" protocols="TLSv1+TLSv1.1+TLSv1.2"/>\n'
       '      <SSLHostConfig hostName="b.test" groups="x25519"/>\n      <SSLHostConfig hostName="c.test"/>\n'
       '    </Connector>\n  </Service>\n</Server>\n')

# (archivo, contenido, argumentos de `arreglar`)
ENVOY = "common_tls_context:\n  tls_params:\n    ecdh_curves:\n    - X25519\n    - P-256\n"
TRAEFIK = "tls:\n  options:\n    default:\n      curvePreferences:\n        - CurveP256\n"

CASOS = {
    "tls-envoy": ("envoy.yaml", ENVOY, ["tls", "--tipo", "envoy"]),
    "tls-traefik": ("traefik.yml", TRAEFIK, ["tls", "--tipo", "traefik"]),
    "tls-nginx": ("nginx.conf", NGINX, ["tls", "--tipo", "nginx"]),
    "tls-apache": ("httpd.conf", APACHE, ["tls", "--tipo", "apache"]),
    "tls-caddy": ("Caddyfile", CADDY, ["tls", "--tipo", "caddy"]),
    "tls-haproxy": ("haproxy.cfg", HAPROXY, ["tls", "--tipo", "haproxy"]),
    "tls-terraform": ("alb.tf", TF, ["tls", "--tipo", "terraform-aws"]),
    "tls-k8s-cm": ("ing.yaml", ING, ["tls", "--tipo", "kubernetes"]),
    "tls-k8s-ing": ("ingress.yaml", ANOT, ["tls", "--tipo", "kubernetes"]),
    "tls-k8s-cert": ("cert.yaml", CERT, ["tls", "--tipo", "kubernetes"]),
    "tls-tomcat": ("server.xml", XML, ["tls", "--tipo", "tomcat"]),
    "serv-postgresql": ("postgresql.conf", PG, ["servicios", "--tipo", "postgresql"]),
    "serv-redis": ("redis.conf", REDIS, ["servicios", "--tipo", "redis"]),
    "serv-postfix": ("main.cf", POSTFIX, ["servicios", "--tipo", "postfix"]),
    "serv-dovecot": ("dovecot.conf", DOVECOT, ["servicios", "--tipo", "dovecot"]),
    "serv-mariadb": ("my.cnf", MDB, ["servicios", "--tipo", "mariadb"]),
    "java": ("java.security", JAVA, ["java"]),
    "vpn-strongswan": ("swanctl.conf", SW, ["vpn", "--tipo", "strongswan"]),
    "vpn-ipsec": ("ipsec.conf", IPSEC, ["vpn", "--tipo", "strongswan"]),
    "vpn-openvpn": ("server.ovpn", OV, ["vpn", "--tipo", "openvpn"]),
    "ssh": ("sshd_config", SSHD, ["ssh"]),
    "ssh-cliente": ("ssh_config", SSHC, ["ssh", "--cliente"]),
    "dep-cmake": ("CMakeLists.txt", CMAKE, ["dependencias"]),
    "dep-conan": ("conanfile.txt", CONAN, ["dependencias"]),
    "dep-vcpkg": ("vcpkg.json", VCPKG, ["dependencias"]),
}


def _sin_diff(texto: str) -> str:
    """Quita los bloques de diff (son el contenido del archivo del usuario, no mensajes nuestros)."""
    sal, dentro = [], False
    for linea in texto.splitlines():
        if linea.startswith("--- "):
            dentro = True
        if dentro and linea[:1] in (" ", "+", "-", "@", "\\"):
            continue
        dentro = False
        sal.append(linea)
    return "\n".join(sal)


@pytest.fixture
def sin_traductor(monkeypatch):
    """Apaga el traductor de líneas: lo que salga en inglés tiene que venir de la fuente."""
    monkeypatch.setattr(idioma_cli, "salida_en", lambda idioma: contextlib.nullcontext())


@pytest.fixture
def carpeta(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize("caso", list(CASOS))
def test_arreglar_en_ingles_sin_traductor_de_lineas(caso, carpeta, sin_traductor, monkeypatch):
    nombre, contenido, args = CASOS[caso]
    (carpeta / nombre).write_text(contenido)
    for extra in ([], ["--copia", "prueba"]):
        rc, en = correr(["arreglar", *args, nombre, *extra], "en", monkeypatch)
        assert rc in (0, 1), en
        assert en.strip()
        assert espanol_en_ingles(_sin_diff(en)) == [], f"{caso} {extra}: sale español en inglés\n{en}"
    rc, es = correr(["arreglar", *args, nombre], "es", monkeypatch)
    assert rc == 0 and "Tipo:" in es and "Type:" not in es


@pytest.mark.parametrize("caso", list(CASOS))
def test_cada_cambio_y_aviso_real_tiene_su_par(caso):
    nombre, contenido, args = CASOS[caso]
    tipo = args[args.index("--tipo") + 1] if "--tipo" in args else ("java" if args[0] == "java" else None)
    if args[0] == "ssh":
        p = _ssh.proponer_ssh_cliente(contenido) if "--cliente" in args else _ssh.proponer_ssh(contenido)
    elif args[0] == "dependencias":
        p = proponer("cpp", contenido)
    else:
        p = proponer(tipo, contenido)
    assert p.cambios or p.avisos, caso
    for m in [*p.cambios, *p.avisos]:
        assert mensajes.tiene_par(m), f"{caso}: sin par: {m}"
        assert espanol_en_ingles(mensajes.traducir(m, "en")) == [], m


def test_aplicar_y_deshacer_en_ingles(carpeta, sin_traductor, monkeypatch):
    (carpeta / "nginx.conf").write_text(NGINX)
    antes = (carpeta / "nginx.conf").read_bytes()
    rc, en = correr(["arreglar", "tls", "nginx.conf", "--tipo", "nginx", "--aplicar"], "en", monkeypatch)
    assert rc == 0 and espanol_en_ingles(_sin_diff(en)) == [], en
    assert (carpeta / "nginx.conf").read_bytes() != antes
    rc, en = correr(["arreglar", "tls", "nginx.conf", "--deshacer"], "en", monkeypatch)
    assert rc == 0 and espanol_en_ingles(en) == [], en
    assert (carpeta / "nginx.conf").read_bytes() == antes


def test_ssh_llaves_host_y_servicios_con_verificar_en_ingles(carpeta, sin_traductor, monkeypatch):
    (carpeta / "sshd_config").write_text(SSHD)
    rc, en = correr(["arreglar", "ssh", "sshd_config", "--llaves-host"], "en", monkeypatch)
    assert rc == 0 and espanol_en_ingles(en) == [], en


CODIGO = {
    "srv.go": ("package main\ncfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}\n", 2),
    "ya.go": ("cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}\n", 1),
    "App.java": ('System.setProperty("jdk.tls.namedGroups", "secp256r1, x25519");\n', 1),
    "Ssl.java": ('p.setNamedGroups(new String[]{"secp256r1"});\n', 1),
    "srv.js": ("const o = { ecdhCurve: 'prime256v1', key };\n", 1),
    "srv.py": ("import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve('prime256v1')\n", 3),
    "Prog.cs": ("var s = new SslStream(x);\n", 1),
    "otro.go": ("x := 1\n", 1),
}


@pytest.mark.parametrize("nombre", list(CODIGO))
def test_arreglar_codigo_en_ingles(nombre, carpeta, sin_traductor, monkeypatch):
    texto, n = CODIGO[nombre]
    (carpeta / nombre).write_text(texto)
    for extra in ([], ["--copia", "prueba"]):
        rc, en = correr(["arreglar", "codigo", f"{nombre}:{n}", *extra], "en", monkeypatch)
        assert rc == 0, en
        limpio = "\n".join(l for l in _sin_diff(en).splitlines() if "pqc-scan: se quit" not in l)
        assert espanol_en_ingles(limpio) == [], f"{nombre}: sale español en inglés\n{en}"


def _cert_pem(carpeta, bits=2048) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    llave = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    nombre = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ejemplo.test")])
    ahora = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nombre).issuer_name(nombre).public_key(llave.public_key())
            .serial_number(1).not_valid_before(ahora - dt.timedelta(days=400)).not_valid_after(ahora - dt.timedelta(days=5))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("ejemplo.test")]), False).sign(llave, hashes.SHA256()))
    ruta = carpeta / "c.pem"
    ruta.write_bytes(cert.public_bytes(serialization.Encoding.PEM)
                     + llave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return ruta.name


def test_arreglar_certificado_y_iis_en_ingles(carpeta, sin_traductor, monkeypatch):
    pem = _cert_pem(carpeta, 1024)
    rc, en = correr(["arreglar", "certificado", pem], "en", monkeypatch)
    assert rc == 0 and espanol_en_ingles(en) == [], en
    rc, es = correr(["arreglar", "certificado", pem], "es", monkeypatch)
    assert "Qué hacer" in es
    rc, en = correr(["arreglar", "iis"], "en", monkeypatch)
    assert rc == 0 and "Guide for IIS" in en
    # `schannel-respaldo.reg` es el nombre del archivo que se le pide crear al usuario: no se traduce
    assert espanol_en_ingles(en.replace("schannel-respaldo.reg", "")) == [], en


def _res(carpeta) -> str:
    def h(regla, archivo):
        return {"regla": regla, "nivel": "amarillo", "categoria": "codigo", "algoritmo": "TLS",
                "explicacion_es": "x", "arreglo_es": "y", "archivo": archivo, "linea": 1}
    (carpeta / "nginx.conf").write_text(NGINX)
    (carpeta / "sshd_config").write_text(SSHD)
    (carpeta / "alb.tf").write_text(TF)
    (carpeta / "cert.yaml").write_text(CERT)
    res = {"herramienta": "pqc-scan", "tipo": "codigo", "objetivo": str(carpeta),
           "hallazgos": [h("PQC-IAC-001", "nginx.conf"), h("PQC-SSH-001", "sshd_config"), h("PQC-CLOUD-001", "alb.tf"),
                         h("PQC-IAC-001", "cert.yaml"), h("PQC-RSA-001", "app.py")]}
    (carpeta / "res.json").write_text(json.dumps(res))
    return "res.json"


def test_arreglar_pendientes_y_plan_en_ingles(carpeta, sin_traductor, monkeypatch):
    r = _res(carpeta)
    base = ["arreglar", "pendientes", "--resultados", r]
    rc, en = correr(base, "en", monkeypatch)
    assert rc == 0 and "Pending fixes" in en and espanol_en_ingles(en) == [], en
    n = 1
    while True:
        rc, en = correr([*base, "--uno", str(n)], "en", monkeypatch)
        if "Fix" not in en:
            break
        assert rc in (0, 1) and espanol_en_ingles(_sin_diff(en)) == [], en
        n += 1
        if n > 6:
            break
    rc, en = correr([*base, "--uno", "1", "--copia", "prueba"], "en", monkeypatch)
    assert espanol_en_ingles(_sin_diff(en)) == [], en
    rc, en = correr([*base, "--aplicar", "1"], "en", monkeypatch)
    assert espanol_en_ingles(en) == [], en
    rc, en = correr([*base, "--aplicar", "1"], "en", monkeypatch)
    assert espanol_en_ingles(en) == [], en
    rc, en = correr(["arreglar", "plan", "--resultados", r], "en", monkeypatch)
    assert rc == 0 and "Change plan" in en


def test_los_datos_siguen_en_espanol(carpeta, monkeypatch):
    """El JSON y el registro no cambian con el idioma: cambios y avisos se guardan en español."""
    (carpeta / "nginx.conf").write_text(NGINX)
    for idioma, reg in (("es", "es.json"), ("en", "en.json")):
        (carpeta / "n.conf").write_text(NGINX)
        rc, _ = correr(["arreglar", "tls", "n.conf", "--tipo", "nginx", "--aplicar", "--registro", reg], idioma, monkeypatch)
        assert rc == 0
        (carpeta / "n.conf").unlink()
        for f in carpeta.glob("n.conf.pqc-respaldo-*"):
            f.unlink()
    es = json.loads((carpeta / "es.json").read_text())
    en = json.loads((carpeta / "en.json").read_text())

    def limpiar(x):
        if isinstance(x, str):
            return re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+|[0-9a-f]{64}|pqc-respaldo-\S+", "X", x)
        if isinstance(x, list):
            return [limpiar(i) for i in x]
        if isinstance(x, dict):
            return {k: limpiar(v) for k, v in x.items()}
        return x
    assert limpiar(es) == limpiar(en)
    assert "propone" in json.dumps(es, ensure_ascii=False) or "ssl_protocols" in json.dumps(es, ensure_ascii=False)


def test_el_diff_y_el_codigo_de_salida_no_cambian_con_el_idioma(carpeta, monkeypatch):
    for nombre, contenido, args in CASOS.values():
        (carpeta / nombre).write_text(contenido)
        rc_es, es = correr(["arreglar", *args, nombre], "es", monkeypatch)
        rc_en, en = correr(["arreglar", *args, nombre], "en", monkeypatch)
        assert rc_es == rc_en
        def cuerpo(t):
            return [l for l in t.splitlines() if l.startswith(("+", "-")) and not l.startswith(("  ", "---", "+++"))]
        assert cuerpo(es) == cuerpo(en), nombre
