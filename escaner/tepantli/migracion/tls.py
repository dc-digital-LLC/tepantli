"""Propuestas de cambio para configuración TLS: nginx, Apache, Caddy, HAProxy y Terraform (AWS).

Cada `proponer_*` recibe el texto del archivo y devuelve una `Propuesta` con el
texto nuevo. Reglas comunes:
- cambios mínimos: solo se tocan las líneas necesarias; se conservan comentarios,
  sangría y saltos de línea (LF o CRLF);
- idempotente: si ya está bien, el texto nuevo es idéntico al original;
- nada se escribe aquí: eso lo hace `aplicar.py` y solo con `--aplicar`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from . import aws

TIPOS = ("nginx", "apache", "caddy", "haproxy", "terraform-aws", "kubernetes", "tomcat",
         "postgresql", "redis", "postfix", "dovecot", "mariadb", "java", "strongswan", "openvpn", "cpp", "envoy", "traefik", "malla", "deps-python", "deps-node", "deps-java", "deps-nuget", "deps-cargo")  # `ssh` va aparte: `arreglar ssh`

GRUPOS = "X25519MLKEM768:X25519:prime256v1"
PQ = "x25519mlkem768"
MARCA = "Postcuántica:"
VIEJAS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}


@dataclass
class Propuesta:
    tipo: str
    original: str
    nuevo: str
    cambios: list[str] = field(default_factory=list)
    avisos: list[str] = field(default_factory=list)
    a_mano: bool = False  # hay algo que arreglar pero no hay un cambio con fuente: no es "ya está al día"

    @property
    def hay_cambios(self) -> bool:
        return self.nuevo != self.original


# ---------------------------------------------------------------- utilidades

def _partir(linea: str) -> tuple[str, str]:
    """Separa el contenido de la línea y su salto (\\n, \\r\\n o nada)."""
    if linea.endswith("\r\n"):
        return linea[:-2], "\r\n"
    if linea.endswith("\n"):
        return linea[:-1], "\n"
    return linea, ""


def _salto(lineas: list[str]) -> str:
    for l in lineas:
        s = _partir(l)[1]
        if s:
            return s
    return "\n"


def _sangria(linea: str) -> str:
    return linea[: len(linea) - len(linea.lstrip())]


def _insertar_despues(lineas: list[str], i: int, nuevas: list[str]) -> None:
    """Inserta `nuevas` (sin salto) después de la línea i, con su misma sangría."""
    contenido, salto = _partir(lineas[i])
    eol = salto or _salto(lineas)
    if not salto:  # última línea sin salto: se lo ponemos para poder agregar debajo
        lineas[i] = contenido + eol
    sang = _sangria(contenido)
    for k, n in enumerate(nuevas):
        lineas.insert(i + 1 + k, sang + n + eol)


def _ya_tiene_comentario(lineas: list[str], i: int) -> bool:
    return i > 0 and MARCA in lineas[i - 1]


# ---------------------------------------------------------------- nginx

_NGX = r"^(\s*)({nombre})(\s+)([^;#]*?)(\s*;.*)$"
_NGX_COMENTARIO = (f"# {MARCA} X25519MLKEM768 (híbrido postcuántico) requiere OpenSSL 3.5+; "
                   "los clientes viejos siguen funcionando con X25519/P-256.")


def proponer_nginx(texto: str) -> Propuesta:
    p = Propuesta("nginx", texto, texto)
    lineas = texto.splitlines(keepends=True)
    re_prot = re.compile(_NGX.format(nombre="ssl_protocols"))
    re_curva = re.compile(_NGX.format(nombre="ssl_ecdh_curve"))
    re_llave = re.compile(_NGX.format(nombre="ssl_certificate_key"))

    # 1) ssl_protocols: solo si permite versiones viejas.
    protocolos = []
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = re_prot.match(c)
        if not m:
            continue
        protocolos.append(i)
        if {t.lower() for t in m.group(4).split()} & VIEJAS:
            lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}TLSv1.2 TLSv1.3{m.group(5)}{s}"
            p.cambios.append(f"ssl_protocols: «{m.group(4).strip()}» → «TLSv1.2 TLSv1.3» (se quitan SSL/TLS 1.0/1.1)")

    # 2) ssl_ecdh_curve existentes.
    curvas = [i for i, l in enumerate(lineas) if re_curva.match(_partir(l)[0])]
    for i in reversed(curvas):
        c, s = _partir(lineas[i])
        m = re_curva.match(c)
        if PQ in m.group(4).lower():
            continue
        lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{GRUPOS}{m.group(5)}{s}"
        p.cambios.append(f"ssl_ecdh_curve: «{m.group(4).strip()}» → «{GRUPOS}»")
        if not _ya_tiene_comentario(lineas, i):
            lineas.insert(i, m.group(1) + _NGX_COMENTARIO + (s or _salto(lineas)))

    # 3) Si no hay ssl_ecdh_curve, se agrega junto a ssl_protocols (o junto a la llave del certificado).
    if not curvas:
        nuevas = [_NGX_COMENTARIO, f"ssl_ecdh_curve {GRUPOS};"]
        anclas = protocolos
        if not anclas:
            anclas = [i for i, l in enumerate(lineas) if re_llave.match(_partir(l)[0])]
            nuevas = ["ssl_protocols TLSv1.2 TLSv1.3;"] + nuevas
        for i in reversed(anclas):
            _insertar_despues(lineas, i, nuevas)
        if anclas:
            p.cambios.append(f"se agrega ssl_ecdh_curve {GRUPOS} en {len(anclas)} lugar(es)")
            if not protocolos:
                p.cambios.append("se agrega ssl_protocols TLSv1.2 TLSv1.3")
        else:
            p.avisos.append("No encontré ssl_protocols ni ssl_certificate_key: ¿este archivo tiene TLS?")

    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Requiere nginx compilado con OpenSSL 3.5 o más nuevo. Revisa con `nginx -V`. "
                        "Si `nginx -t` falla con un error de «curves»/«groups», tu OpenSSL es más viejo: usa --deshacer.")
        p.avisos.append("Antes de recargar: `nginx -t && nginx -s reload`.")
    return p


# ---------------------------------------------------------------- Apache

_AP_COMENTARIO = (f"# {MARCA} X25519MLKEM768 (híbrido postcuántico) requiere mod_ssl con OpenSSL 3.5+; "
                  "los clientes viejos siguen funcionando con X25519/P-256.")
_TODAS = ["sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"]


def _apache_habilitados(valor: str) -> set[str]:
    activos: set[str] = set()
    for t in valor.split():
        signo, nombre = (t[0], t[1:]) if t[0] in "+-" else ("+", t)
        nombre = nombre.lower()
        grupo = set(_TODAS) if nombre == "all" else {nombre}
        activos = activos | grupo if signo == "+" else activos - grupo
    return activos


def proponer_apache(texto: str) -> Propuesta:
    p = Propuesta("apache", texto, texto)
    lineas = texto.splitlines(keepends=True)
    re_prot = re.compile(r"^(\s*)(SSLProtocol)(\s+)(.*?)(\s*)$", re.I)
    re_grupos = re.compile(r"^(\s*)(SSLOpenSSLConfCmd)(\s+)(Groups|Curves)(\s+)(\S+)(.*)$", re.I)
    re_llave = re.compile(r"^\s*SSLCertificateKeyFile\s", re.I)
    re_cert = re.compile(r"^\s*SSLCertificateFile\s", re.I)

    protocolos = []
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = re_prot.match(c)
        if not m:
            continue
        protocolos.append(i)
        if _apache_habilitados(m.group(4)) & VIEJAS:
            lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}-all +TLSv1.2 +TLSv1.3{m.group(5)}{s}"
            p.cambios.append(f"SSLProtocol: «{m.group(4)}» → «-all +TLSv1.2 +TLSv1.3»")

    grupos = [i for i, l in enumerate(lineas) if re_grupos.match(_partir(l)[0])]
    for i in reversed(grupos):
        c, s = _partir(lineas[i])
        m = re_grupos.match(c)
        if PQ in m.group(6).lower():
            continue
        lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}{m.group(5)}{GRUPOS}{m.group(7)}{s}"
        p.cambios.append(f"SSLOpenSSLConfCmd {m.group(4)}: «{m.group(6)}» → «{GRUPOS}»")
        if not _ya_tiene_comentario(lineas, i):
            lineas.insert(i, m.group(1) + _AP_COMENTARIO + (s or _salto(lineas)))

    if not grupos:
        nuevas = [_AP_COMENTARIO, f"SSLOpenSSLConfCmd Groups {GRUPOS}"]
        anclas = protocolos
        if not anclas:
            anclas = [i for i, l in enumerate(lineas) if re_llave.match(l)] or \
                     [i for i, l in enumerate(lineas) if re_cert.match(l)]
            nuevas = ["SSLProtocol -all +TLSv1.2 +TLSv1.3"] + nuevas
        for i in reversed(anclas):
            _insertar_despues(lineas, i, nuevas)
        if anclas:
            p.cambios.append(f"se agrega SSLOpenSSLConfCmd Groups {GRUPOS} en {len(anclas)} lugar(es)")
            if not protocolos:
                p.cambios.append("se agrega SSLProtocol -all +TLSv1.2 +TLSv1.3")
        else:
            p.avisos.append("No encontré SSLProtocol ni SSLCertificateFile: ¿este archivo tiene TLS?")

    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Requiere Apache httpd 2.4.8 o más nuevo (existe `SSLOpenSSLConfCmd`) con mod_ssl compilado contra "
                        "OpenSSL 3.5 o más nuevo (de ahí viene X25519MLKEM768; `+TLSv1.3` pide OpenSSL 1.1.1+). "
                        "`Groups` y `Curves` son comandos válidos de SSL_CONF (en 3.5 los nombres no distinguen mayúsculas). "
                        "Ojo: `Groups` reemplaza la lista por defecto de OpenSSL. "
                        "Fuentes: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html y https://docs.openssl.org/master/man3/SSL_CONF_cmd/. "
                        "Revisa con `apachectl -t` (o `apache2ctl -t`) antes de recargar.")
    return p


# ---------------------------------------------------------------- Caddy

def proponer_caddy(texto: str) -> Propuesta:
    """Caddy 2.10+ (Go 1.24+) ya ofrece X25519MLKEM768 por defecto.

    Lo único que lo impide es una lista `curves` forzada sin x25519mlkem768. Esa
    línea se cambia por un comentario que explica qué se quitó y por qué.
    """
    p = Propuesta("caddy", texto, texto)
    lineas = texto.splitlines(keepends=True)
    re_curvas = re.compile(r"^(\s*)curves\s+(.*?)\s*$")
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = re_curvas.match(c)
        if not m:
            continue
        valores = m.group(2).split("#")[0].split()
        if PQ in [v.lower() for v in valores]:
            continue
        lineas[i] = (f"{m.group(1)}# {MARCA} se quitó «curves {' '.join(valores)}» para que Caddy 2.10+ "
                     f"use X25519MLKEM768 (híbrido postcuántico) por defecto.{s}")
        p.cambios.append(f"se quita «curves {' '.join(valores)}» (bloqueaba X25519MLKEM768)")
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Requiere Caddy 2.10 o más nuevo (compilado con Go 1.24+). Revisa con `caddy version` "
                        "y valida con `caddy validate --config Caddyfile` antes de recargar.")
    else:
        p.avisos.append("No hay curvas forzadas. Caddy 2.10+ ya ofrece X25519MLKEM768 por defecto; "
                        "solo confirma tu versión con `caddy version`.")
    return p


# ---------------------------------------------------------------- HAProxy

_HA_COMENTARIO = (f"# {MARCA} X25519MLKEM768 requiere HAProxy 2.2+ enlazado con OpenSSL 3.5+; "
                  "los clientes viejos siguen funcionando con X25519/P-256.")


def _haproxy_min_ver(lineas: list[str], p: Propuesta) -> None:
    """ssl-min-ver TLSv1.2: sube las versiones viejas; si no hay ninguna, lo agrega en `global`."""
    viejas = re.compile(r"(\bssl-min-ver\s+)(SSLv3|TLSv1\.0|TLSv1\.1)\b")
    hay = False
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith("#"):
            continue
        if re.search(r"\bssl-min-ver\s+\S+", c):
            hay = True
            n = viejas.sub(r"\1TLSv1.2", c)
            if n != c:
                lineas[i] = n + s
                p.cambios.append("ssl-min-ver: versión vieja → TLSv1.2")
    if hay:
        return
    ini = next((i for i, l in enumerate(lineas) if re.match(r"^global\b", l)), None)
    if ini is None:
        return
    eol = _partir(lineas[ini])[1] or _salto(lineas)
    sang = "    "
    if ini + 1 < len(lineas) and not re.match(r"^\S", lineas[ini + 1]) and lineas[ini + 1].strip():
        sang = _sangria(lineas[ini + 1])
    if not _partir(lineas[ini])[1]:
        lineas[ini] += eol
    lineas.insert(ini + 1, f"{sang}ssl-default-bind-options ssl-min-ver TLSv1.2{eol}")
    p.cambios.append("se agrega ssl-default-bind-options ssl-min-ver TLSv1.2 en `global`")


def proponer_haproxy(texto: str) -> Propuesta:
    p = Propuesta("haproxy", texto, texto)
    lineas = texto.splitlines(keepends=True)
    re_global = re.compile(r"^(\s*)(ssl-default-bind-curves)(\s+)(\S+)(.*)$")
    re_bind = re.compile(r"^(\s*bind\s.*?\bcurves\s+)(\S+)(.*)$")

    globales = []
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith("#"):
            continue
        m = re_global.match(c)
        if m:
            globales.append(i)
            if PQ not in m.group(4).lower():
                lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{GRUPOS}{m.group(5)}{s}"
                p.cambios.append(f"ssl-default-bind-curves: «{m.group(4)}» → «{GRUPOS}»")
            continue
        m = re_bind.match(c)
        if m and PQ not in m.group(2).lower():
            lineas[i] = f"{m.group(1)}{GRUPOS}{m.group(3)}{s}"
            p.cambios.append(f"bind … curves: «{m.group(2)}» → «{GRUPOS}»")

    if not globales:
        ini = next((i for i, l in enumerate(lineas) if re.match(r"^global\b", l)), None)
        if ini is None:
            p.avisos.append("No hay sección `global`: agrega a mano `ssl-default-bind-curves " + GRUPOS + "`.")
        else:
            # Se inserta al final de las líneas ssl-default-bind-* de global, o justo después de `global`.
            fin = ini
            sang = "    "
            j = ini + 1
            while j < len(lineas) and not re.match(r"^\S", lineas[j]):
                c = _partir(lineas[j])[0]
                if c.strip():
                    sang = _sangria(c)
                    if c.strip().startswith("ssl-default-bind-"):
                        fin = j
                j += 1
            contenido, salto = _partir(lineas[fin])
            eol = salto or _salto(lineas)
            if not salto:
                lineas[fin] = contenido + eol
            lineas.insert(fin + 1, sang + f"ssl-default-bind-curves {GRUPOS}" + eol)
            lineas.insert(fin + 1, sang + _HA_COMENTARIO + eol)
            p.cambios.append(f"se agrega ssl-default-bind-curves {GRUPOS} en `global`")

    _haproxy_min_ver(lineas, p)
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Requiere HAProxy enlazado con OpenSSL 3.5+ (si no, no arranca o ignora X25519MLKEM768): HAProxy pasa la lista "
                        "tal cual a OpenSSL y su manual solo da el ejemplo `X25519:P-256`. Versiones: `curves` en `bind` desde 1.8, "
                        "`ssl-default-bind-curves` desde 2.2, `ssl-min-ver` (también en `ssl-default-bind-options`) desde 1.8 "
                        "y su valor por defecto es TLSv1.2 en 2.8 y 3.x. "
                        "Fuente: https://docs.haproxy.org/ (doc/configuration.txt de https://github.com/haproxy/haproxy). "
                        "Valida con `haproxy -c -f ARCHIVO` antes de recargar.")
    return p


# ---------------------------------------------------------------- Terraform (AWS ELB)

def _protocolo_del_bloque(lineas: list[str], i: int) -> str | None:
    """`protocol = "HTTPS"|"TLS"` del bloque (resource) donde está la línea i."""
    ini = i
    while ini > 0 and not re.match(r"^\s*resource\s", lineas[ini]):
        ini -= 1
    fin = i + 1
    while fin < len(lineas) and not re.match(r"^\s*resource\s", lineas[fin]):
        fin += 1
    m = re.search(r'^\s*protocol\s*=\s*"([^"]+)"', "".join(lineas[ini:fin]), re.M)
    return m.group(1) if m else None


def proponer_terraform_aws(texto: str) -> Propuesta:
    p = Propuesta("terraform-aws", texto, texto)
    lineas = texto.splitlines(keepends=True)
    re_pol = re.compile(r'^(\s*ssl_policy\s*=\s*")([^"]+)(".*)$')
    vistas = 0
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = re_pol.match(c)
        if not m:
            continue
        vistas += 1
        actual = m.group(2)
        if aws.es_pq(actual):
            continue
        nueva = aws.equivalente(actual)
        if nueva:
            lineas[i] = f"{m.group(1)}{nueva}{m.group(3)}{s}"
            p.cambios.append(f"ssl_policy: «{actual}» → «{nueva}» (misma política con ML-KEM híbrido)")
        elif "${" in actual or "var." in actual:
            p.a_mano = True
            p.avisos.append(f"ssl_policy usa una variable («{actual}»): requiere elegir política a mano; "
                            "cámbiala donde se define.")
        else:
            rec = aws.recomendada(_protocolo_del_bloque(lineas, i))
            if rec:
                lineas[i] = f"{m.group(1)}{rec}{m.group(3)}{s}"
                p.cambios.append(f"ssl_policy: «{actual}» → «{rec}» (política PQ recomendada; NO es equivalente exacta)")
                p.avisos.append(f"«{actual}» no tiene equivalente -PQ- directo. «{rec}» es la recomendada por AWS, pero "
                                "CAMBIA la versión mínima de TLS (TLS 1.2 como mínimo, con TLS 1.3) y la lista de cifrados: "
                                "los clientes viejos (TLS 1.0/1.1 o cifrados antiguos) dejarán de conectarse. "
                                "Pruébalo con tus clientes reales en un ambiente de pruebas antes de aplicar.")
            else:
                p.a_mano = True
                p.avisos.append(f"«{actual}» no tiene equivalente -PQ- directo y no puedo saber si el listener es de ALB o NLB: "
                                "requiere elegir política a mano. ALB (HTTPS): «" + aws.RECOMENDADA_ALB + "»; "
                                "NLB (TLS): «" + aws.RECOMENDADA_NLB + "».")
    if not vistas and re.search(r'protocol\s*=\s*"(HTTPS|TLS)"', texto):
        p.a_mano = True
        p.avisos.append("Hay un listener HTTPS/TLS sin `ssl_policy`: AWS usa una política vieja por defecto "
                        "en Terraform; requiere elegir política a mano. ALB (HTTPS): «" + aws.RECOMENDADA_ALB +
                        "»; NLB (TLS): «" + aws.RECOMENDADA_NLB + "».")
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Fuente de las equivalencias: " + aws.FUENTE)
        p.avisos.append("Revisa con `terraform plan` y pruébalo primero en un ambiente de pruebas.")
    return p


# ---------------------------------------------------------------- entrada

def _proponer_tomcat(texto: str) -> Propuesta:
    from .tomcat import proponer_tomcat
    return proponer_tomcat(texto)


def _servicio(nombre: str):
    def f(texto: str) -> Propuesta:
        from . import servicios  # import tardío: servicios.py importa este módulo
        return getattr(servicios, f"proponer_{nombre}")(texto)
    return f


def _proponer_k8s(texto: str) -> Propuesta:
    from .k8s import proponer_kubernetes  # import tardío: k8s.py importa este módulo
    return proponer_kubernetes(texto)


_FUNCIONES = {
    "nginx": proponer_nginx,
    "apache": proponer_apache,
    "caddy": proponer_caddy,
    "haproxy": proponer_haproxy,
    "terraform-aws": proponer_terraform_aws,
    "kubernetes": _proponer_k8s,
    "tomcat": _proponer_tomcat,
    "postgresql": _servicio("postgresql"),
    "redis": _servicio("redis"),
    "postfix": _servicio("postfix"),
    "dovecot": _servicio("dovecot"),
    "mariadb": _servicio("mariadb"),
    "java": _servicio("java"),
    "cpp": lambda t: __import__("tepantli.migracion.cpp", fromlist=["x"]).proponer_cpp(t),   # R19.13
    "deps-python": lambda t: __import__("tepantli.migracion.deps", fromlist=["x"]).proponer_python(t),   # R21.4
    "deps-node": lambda t: __import__("tepantli.migracion.deps", fromlist=["x"]).proponer_node(t),
    "deps-java": lambda t: __import__("tepantli.migracion.deps", fromlist=["x"]).proponer_java(t),
    "deps-nuget": lambda t: __import__("tepantli.migracion.deps", fromlist=["x"]).proponer_nuget(t),   # R23.4
    "deps-cargo": lambda t: __import__("tepantli.migracion.deps", fromlist=["x"]).proponer_cargo(t),
    "envoy": lambda t: __import__("tepantli.migracion.proxies", fromlist=["x"]).proponer_envoy(t),       # R19.48
    "traefik": lambda t: __import__("tepantli.migracion.proxies", fromlist=["x"]).proponer_traefik(t),
    "malla": lambda t: __import__("tepantli.migracion.malla", fromlist=["x"]).proponer_malla(t),   # R20.3
    "strongswan": lambda t: __import__("tepantli.migracion.vpn", fromlist=["x"]).proponer_strongswan(t),
    "openvpn": lambda t: __import__("tepantli.migracion.vpn", fromlist=["x"]).proponer_openvpn(t),
}


def adivinar_tipo(ruta: str | Path, texto: str) -> str | None:
    nombre = Path(ruta).name.lower()
    from .deps import tipo_por_nombre   # R21.4: dependencias de Python, Node y Java, solo por el nombre del archivo
    if tipo_por_nombre(nombre):
        return tipo_por_nombre(nombre)
    if nombre != "master.cf":  # R15.4: servicios por nombre de archivo (main.cf, postgresql.conf, redis.conf, Dovecot)
        from ..codigo.servicios import _es_mariadb, tipo_servicio
        t = tipo_servicio(Path(ruta).as_posix())
        if t in ("postgresql", "redis", "postfix", "dovecot"):
            return t
        if t == "java.security":   # R17.6
            return "java"
        if t == "mysql" and _es_mariadb(Path(ruta).as_posix(), texto):   # R16.2: [mysqld] solo es ambiguo (puede ser MySQL): no se adivina
            return "mariadb"
    if nombre.endswith(".tf") or "aws_lb_listener" in texto or "aws_alb_listener" in texto:
        return "terraform-aws"
    if nombre == "server.xml" or re.search(r"<SSLHostConfig\b", texto):
        return "tomcat"
    if re.search(r"^\s*(?:-\s*)?[\"']?(?:nginx\.ingress\.kubernetes\.io/)?(ssl-protocols|ssl-ecdh-curve)[\"']?\s*:|cert-manager\.io/",
                 texto, re.M) and (nombre.endswith((".yaml", ".yml")) or re.search(r"^kind\s*:", texto, re.M)):
        return "kubernetes"
    from . import malla as _malla   # R20.3: Istio y Consul Connect (`ecdhCurves`)
    if _malla.es_malla(texto, nombre):
        return "malla"
    if nombre in ("vcpkg.json", "conanfile.txt", "conanfile.py", "cmakelists.txt", "meson.build") or nombre.endswith(".cmake"):
        return "cpp"   # R19.13: dependencias de C/C++ (OpenSSL < 3.5)
    from . import vpn as _vpn   # R18.3: strongSwan (swanctl.conf/ipsec.conf) y OpenVPN
    t_vpn = _vpn.tipo_vpn(texto, nombre)
    if t_vpn:
        return t_vpn
    if re.search(r"^\s*(?:-\s+)?ecdh_?curves\s*:", texto, re.M | re.I) and nombre.endswith((".yaml", ".yml")):
        return "envoy"   # R19.48
    if re.search(r"curvePreferences\s*[:=]|traefik\.(?:http|tcp)\.serverstransports\.", texto) and "traefik" in (nombre + texto).lower():
        return "traefik"
    if nombre.startswith("caddyfile") or nombre.endswith(".caddyfile"):
        return "caddy"
    if "haproxy" in nombre or (re.search(r"^\s*(frontend|backend|listen)\s", texto, re.M)
                               and re.search(r"^\s*bind\s", texto, re.M)):
        return "haproxy"
    if re.search(r"^\s*(SSLEngine|SSLProtocol|SSLCertificateFile)\b|<VirtualHost", texto, re.M | re.I):
        return "apache"
    if re.search(r"^\s*(ssl_certificate|ssl_protocols|server\s*\{)", texto, re.M):
        return "nginx"
    return None


def proponer(tipo: str, texto: str, ruta: str | Path | None = None) -> Propuesta:
    """`ruta` (opcional, R24.5): solo la usa `deps-java` para ubicar la variable de versión de Gradle donde está definida."""
    if tipo not in _FUNCIONES:
        raise ValueError(f"tipo desconocido: {tipo} (usa uno de: {', '.join(TIPOS)})")
    if tipo == "deps-java" and ruta is not None:
        from .deps import proponer_java
        return proponer_java(texto, ruta)
    return _FUNCIONES[tipo](texto)
