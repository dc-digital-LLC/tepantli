"""`pqc-scan red --desde ARCHIVO`: arma la lista de servidores a partir de archivos que TU empresa ya tiene.

NUNCA se conecta a nada: solo lee archivos locales y escribe un CSV (host, puerto, tipo, grupo) con el mismo formato
de `red --lista`, para que lo revises y, si es correcto, corras después `red --lista lista-red.csv --confirmar-objetivos`.

Lee (el formato se reconoce por el contenido):
  - inventario de Ansible, INI o YAML: hosts, `ansible_host`, `ansible_port`, grupos (`ansible_connection=local`
    y `winrm` se saltan: no hablan SSH). YAML con un lector mínimo propio (solo biblioteca estándar): grupos, `hosts`,
    `children` y variables en bloques; no entiende anclas, listas ni plantillas Jinja (esos hosts se cuentan como saltados);
  - `~/.ssh/config`: Host / HostName / Port; los patrones con comodines (`*`, `?`, `!`) se ignoran;
  - `known_hosts`: los nombres en claro; los hasheados (`|1|...`) se cuentan pero no se pueden nombrar;
  - kubeconfig (`~/.kube/config`): `clusters[].cluster.server` (tipo tls) y, sin red, los certificados de
    `certificate-authority(-data)` y `client-certificate(-data)` (las rutas solo si quedan dentro de la raíz) con las reglas de certificados.py. NUNCA lee ni guarda
    `client-key`, `client-key-data`, tokens ni contraseñas. Además avisa de `insecure-skip-tls-verify: true` (PQC-K8S-001).

Además saca hallazgos SIN red: tipos de llave de host de known_hosts (reglas PQC-SSH-HOSTKEY-004/005/006, con los mismos
niveles que ssh.py) y `HostKeyAlgorithms` / `KexAlgorithms` de ssh_config (reglas PQC-IAC-006 a 018 de `codigo/iac.py`).
Los reportes son inventario y plan de migración; no son una certificación.
"""
from __future__ import annotations

import csv
import dataclasses
import io
import os
import re

from ..modelo import Hallazgo
from . import ssh
from .inventario import COLUMNAS, Objetivo

MAX_BYTES = 20 * 1024 * 1024
MAX_HOSTS = 100000
MAX_RANGO = 1000
GRUPO_MAX = 40


class DesdeInvalido(ValueError):
    pass


@dataclasses.dataclass
class Lectura:
    formato: str                                    # ansible-ini | ansible-yaml | ssh_config | known_hosts | kubeconfig
    ruta: str
    objetivos: list[Objetivo] = dataclasses.field(default_factory=list)
    hashed: int = 0                                 # known_hosts: nombres hasheados (no se pueden nombrar)
    saltados: int = 0                               # comodines, plantillas, conexiones que no son SSH...
    hallazgos: list[Hallazgo] = dataclasses.field(default_factory=list)
    avisos: list[str] = dataclasses.field(default_factory=list)   # p. ej. rutas de certificado que no se leyeron


# ------------------------------------------------------------------ utilidades
def _leer_texto(ruta: str) -> str:
    try:
        if os.path.getsize(ruta) > MAX_BYTES:
            raise DesdeInvalido(f"{ruta}: el archivo pesa más de {MAX_BYTES // (1024 * 1024)} MB; no se lee")
        with open(ruta, encoding="utf-8-sig", errors="replace") as f:
            return f.read()
    except OSError as e:
        raise DesdeInvalido(f"{ruta}: no se pudo leer ({e.strerror or e})") from None


def _grupo(g: str) -> str:
    g = re.sub(r"\s+", "_", g.strip())
    return g[:GRUPO_MAX]


def _host_valido(h: str) -> bool:
    return bool(h) and not any(c in h for c in " \t*?!{}$%,;'\"\\") and not h.startswith(("-", "|", "[", "=", "+", "@"))


def _puerto(p, defecto: int = 22) -> int | None:
    if p in (None, ""):
        return defecto
    p = str(p).strip()
    return int(p) if p.isdigit() and 1 <= int(p) <= 65535 else None


def _agregar(lec: Lectura, host: str, puerto: int | None, grupo: str, vistos: set, tipo: str = "ssh") -> None:
    if puerto is None or not _host_valido(host):
        lec.saltados += 1
        return
    if (host, puerto) in vistos:
        return
    vistos.add((host, puerto))
    if len(lec.objetivos) >= MAX_HOSTS:
        raise DesdeInvalido(f"{lec.ruta}: más de {MAX_HOSTS} servidores; usa un archivo más chico")
    lec.objetivos.append(Objetivo(tipo, host, puerto, _grupo(grupo)))


def _expandir_rango(patron: str) -> list[str] | None:
    """`web[01:03].x` -> web01.x, web02.x, web03.x. Sin corchetes devuelve [patron]; None si el rango es raro."""
    m = re.search(r"\[(\w+):(\w+)\]", patron)
    if not m:
        return [patron]
    a, b = m.group(1), m.group(2)
    if a.isdigit() and b.isdigit():
        ancho = len(a) if a.startswith("0") else 0
        i, j = int(a), int(b)
        if j < i or j - i + 1 > MAX_RANGO:
            return None
        valores = [str(n).zfill(ancho) for n in range(i, j + 1)]
    elif len(a) == len(b) == 1 and a.isalpha() and b.isalpha() and ord(a) <= ord(b):
        valores = [chr(c) for c in range(ord(a), ord(b) + 1)]
    else:
        return None
    return [patron[:m.start()] + v + patron[m.end():] for v in valores] if "[" not in patron[m.end():] else None


# ------------------------------------------------------------------ Ansible
_SIN_SSH = ("local", "winrm", "psrp")


def _host_ansible(lec: Lectura, nombre: str, vars_: dict, grupo: str, vistos: set, defecto_grupo: dict) -> None:
    if str(vars_.get("ansible_connection", defecto_grupo.get("ansible_connection", ""))).lower() in _SIN_SSH:
        lec.saltados += 1
        return
    nombres = _expandir_rango(nombre)
    if nombres is None:
        lec.saltados += 1
        return
    for n in nombres:
        destino = vars_.get("ansible_host") or defecto_grupo.get("ansible_host") or n
        if "[" in str(destino):
            destino = n
        puerto = _puerto(vars_.get("ansible_port", defecto_grupo.get("ansible_port")))
        _agregar(lec, str(destino).strip().strip("'\""), puerto, grupo, vistos)


def _quitar_comillas(v: str) -> str:
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v


def _leer_ini(texto: str, ruta: str) -> Lectura:
    lec = Lectura("ansible-ini", ruta)
    vistos: set = set()
    seccion, tipo = "ungrouped", "hosts"
    hosts: list[tuple[str, dict, str]] = []
    vars_grupo: dict[str, dict] = {}
    for crudo in texto.splitlines():
        l = crudo.strip()
        if not l or l[0] in "#;":
            continue
        m = re.match(r"^\[([^\]:]+)(?::(vars|children))?\]\s*$", l)
        if m:
            seccion, tipo = m.group(1), m.group(2) or "hosts"
            continue
        if tipo == "children":
            continue
        if tipo == "vars":
            k, _, v = l.partition("=")
            vars_grupo.setdefault(seccion, {})[k.strip()] = _quitar_comillas(v.split(" #")[0])
            continue
        l = re.sub(r"\s+#.*$", "", l)
        partes = re.findall(r"""(?:[^\s"']|"[^"]*"|'[^']*')+""", l)
        vs = {}
        for p in partes[1:]:
            k, eq, v = p.partition("=")
            if eq:
                vs[k] = _quitar_comillas(v)
        hosts.append((partes[0], vs, seccion))
    for nombre, vs, sec in hosts:
        gv = {**vars_grupo.get("all", {}), **vars_grupo.get(sec, {})}
        _host_ansible(lec, nombre, vs, sec, vistos, gv)
    return lec


def _escalar(v: str):
    v = v.split(" #")[0].strip()
    if v in ("", "~", "null"):
        return None
    if v == "{}":
        return {}
    if v[0] in "&*|>[{":
        return "{{raro}}"
    return _quitar_comillas(v)


def _yaml_minimo(texto: str) -> dict:
    """Solo mapeos anidados por sangría (lo que usa un inventario de Ansible). Lo que no entiende se vuelve `{{raro}}`."""
    raiz: dict = {}
    pila: list[tuple[int, dict]] = [(-1, raiz)]
    for crudo in texto.splitlines():
        if not crudo.strip() or crudo.lstrip().startswith("#") or crudo.strip() in ("---", "..."):
            continue
        ind = len(crudo) - len(crudo.lstrip(" "))
        l = crudo.strip()
        if l.startswith("- "):
            continue
        m = re.match(r"""^("[^"]*"|'[^']*'|[^:#]+?)\s*:(?:\s+(.*))?$""", l)
        if not m:
            continue
        clave, valor = _quitar_comillas(m.group(1)), (m.group(2) or "").strip()
        while pila and pila[-1][0] >= ind:
            pila.pop()
        padre = pila[-1][1] if pila else raiz
        if valor == "" or valor.startswith("#"):
            nuevo: dict = {}
            padre[clave] = nuevo
            pila.append((ind, nuevo))
        else:
            padre[clave] = _escalar(valor)
    return raiz


def _recorrer_grupo(lec: Lectura, nombre: str, nodo, vistos: set, heredado: dict, nivel: int = 0) -> None:
    if not isinstance(nodo, dict) or nivel > 20:
        return
    vs = {**heredado, **{k: v for k, v in (nodo.get("vars") or {}).items() if isinstance(nodo.get("vars"), dict)}}
    hosts = nodo.get("hosts")
    if isinstance(hosts, dict):
        for h, hv in hosts.items():
            _host_ansible(lec, h, hv if isinstance(hv, dict) else {}, nombre, vistos, vs)
    elif hosts is not None:
        lec.saltados += 1
    hijos = nodo.get("children")
    if isinstance(hijos, dict):
        for g, n in hijos.items():
            _recorrer_grupo(lec, g, n, vistos, vs, nivel + 1)


def _leer_yaml(texto: str, ruta: str) -> Lectura:
    lec = Lectura("ansible-yaml", ruta)
    arbol = _yaml_minimo(texto)
    vistos: set = set()
    for g, nodo in arbol.items():
        if isinstance(nodo, dict) and ({"hosts", "children", "vars"} & set(nodo)):
            _recorrer_grupo(lec, g, nodo, vistos, {})
    return lec


# ------------------------------------------------------------------ ssh_config
def _leer_ssh_config(texto: str, ruta: str) -> Lectura:
    from ..codigo import iac
    lec = Lectura("ssh_config", ruta)
    vistos: set = set()
    bloques: list[tuple[list[str], dict]] = []
    actual: tuple[list[str], dict] | None = None
    for crudo in texto.splitlines():
        l = crudo.strip()
        if not l or l.startswith("#"):
            continue
        m = re.match(r"^(\w+)(?:\s*=\s*|\s+)(.*)$", l)
        if not m:
            continue
        k, v = m.group(1).lower(), re.sub(r"\s+#.*$", "", m.group(2)).strip()
        if k == "host":
            actual = ([_quitar_comillas(x) for x in v.split()], {})
            bloques.append(actual)
        elif k == "match":
            actual = None
        elif k in ("hostname", "port") and actual is not None:
            actual[1].setdefault(k, _quitar_comillas(v))
    for alias, d in bloques:
        for a in alias:
            if any(c in a for c in "*?!"):
                lec.saltados += 1
                continue
            destino = d.get("hostname", a).replace("%h", a)
            _agregar(lec, destino, _puerto(d.get("port")), "ssh_config", vistos)
    lec.hallazgos = [h for h in iac.revisar(texto, ruta)[0] if h.evidencia.get("formato") == "ssh"]
    for h in lec.hallazgos:
        h.objetivo = ruta
    return lec


# ------------------------------------------------------------------ known_hosts
_PQ = ssh.HOSTKEY_PQ_PREFIJOS
_KH_REGLAS = {
    "rojo": ("PQC-SSH-HOSTKEY-004", "RSA o DSA"),
    "amarillo": ("PQC-SSH-HOSTKEY-005", "clásica"),
    "verde": ("PQC-SSH-HOSTKEY-006", "postcuántica"),
}


def nivel_tipo_llave(tipo: str) -> str | None:
    """Nivel de un tipo de llave de host con los mismos criterios de ssh.py. None si no parece un tipo de llave SSH."""
    t = tipo.lower().split("-cert")[0]
    if t.startswith(_PQ):
        return "verde"
    if t in ssh.HOSTKEY_DEBIL:
        return "rojo"
    if t.startswith(("ecdsa-", "ssh-ed", "sk-", "webauthn-sk-")):
        return "amarillo"
    return None


def _leer_known_hosts(texto: str, ruta: str) -> Lectura:
    lec = Lectura("known_hosts", ruta)
    vistos: set = set()
    por_tipo: dict[str, dict] = {}
    for n, crudo in enumerate(texto.splitlines(), 1):
        l = crudo.strip()
        if not l or l.startswith("#"):
            continue
        campos = l.split()
        if campos[0].startswith("@"):
            if campos[0] == "@revoked":
                continue
            campos = campos[1:]
        if len(campos) < 3:
            continue
        nombres, tipo = campos[0], campos[1]
        nivel = nivel_tipo_llave(tipo)
        if nivel is None:
            continue
        info = por_tipo.setdefault(tipo.split("-cert")[0], {"nivel": nivel, "linea": n, "lineas": 0, "hosts": []})
        info["lineas"] += 1
        for nom in nombres.split(","):
            if nom.startswith("|1|"):
                lec.hashed += 1
                continue
            if any(c in nom for c in "*?!"):
                lec.saltados += 1
                continue
            host, puerto = nom, 22
            if nom.startswith("["):
                host, _, resto = nom[1:].partition("]")
                puerto = _puerto(resto[1:] if resto.startswith(":") else None)
            if len(info["hosts"]) < 5 and _host_valido(host):
                info["hosts"].append(host)
            _agregar(lec, host, puerto, "known_hosts", vistos)
    for tipo, info in por_tipo.items():
        regla, clase = _KH_REGLAS[info["nivel"]]
        lec.hallazgos.append(_hallazgo_kh(regla, info["nivel"], tipo, info, ruta))
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    lec.hallazgos.sort(key=lambda h: orden[h.nivel])
    return lec


def _hallazgo_kh(regla: str, nivel: str, tipo: str, info: dict, ruta: str) -> Hallazgo:
    n = info["lineas"]
    ev = {"formato": "known_hosts", "tipo_llave": tipo, "lineas": n, "ejemplos": info["hosts"]}
    if nivel == "rojo":
        dss = tipo == "ssh-dss"
        extra = " (ssh-dss ya es débil hoy)" if dss else " (el tipo ssh-rsa es la llave RSA del servidor)"
        extra_en = " (ssh-dss is already weak today)" if dss else " (the ssh-rsa type is the server RSA key)"
        return Hallazgo(
            regla=regla, nivel=nivel, categoria="ssh", algoritmo=tipo, archivo=ruta, linea=info["linea"], objetivo=ruta,
            explicacion_es=f"Tu archivo known_hosts guarda {n} llave(s) de servidores tipo {tipo}{extra}: firmas no postcuánticas.",
            arreglo_es=("Pide a quien administra esos servidores una llave de host nueva (ed25519 por ahora; con OpenSSH 10.6+ "
                        "agrega `mldsa44-ed25519`), y cuando la cambien actualiza tu known_hosts."),
            explicacion_en=f"Your known_hosts file holds {n} {tipo} server key(s){extra_en}: non post-quantum signatures.",
            arreglo_en=("Ask whoever runs those servers for a new host key (ed25519 for now; with OpenSSH 10.6+ add "
                        "`mldsa44-ed25519`) and update your known_hosts when they switch."),
            evidencia=ev)
    if nivel == "amarillo":
        return Hallazgo(
            regla=regla, nivel=nivel, categoria="ssh", algoritmo=tipo, archivo=ruta, linea=info["linea"], objetivo=ruta,
            explicacion_es=(f"Tu archivo known_hosts guarda {n} llave(s) de servidores tipo {tipo}: es clásica "
                            "(moderna hoy, pero una computadora cuántica podría falsificar al servidor)."),
            arreglo_es=("No urge cambiarla ahora. Cuando tus servidores usen OpenSSH 10.6+, pide que agreguen una llave "
                        "`mldsa44-ed25519` junto a la clásica y actualiza tu known_hosts."),
            explicacion_en=(f"Your known_hosts file holds {n} {tipo} server key(s): classical (modern today, but a quantum "
                            "computer could impersonate the server)."),
            arreglo_en=("No rush. When your servers run OpenSSH 10.6+, ask for an `mldsa44-ed25519` key next to the "
                        "classical one and update your known_hosts."),
            evidencia=ev)
    return Hallazgo(
        regla=regla, nivel=nivel, categoria="ssh", algoritmo=tipo, archivo=ruta, linea=info["linea"], objetivo=ruta,
        explicacion_es=f"Tu archivo known_hosts ya guarda {n} llave(s) de servidores con firma postcuántica ({tipo}).",
        arreglo_es="Nada que hacer.",
        explicacion_en=f"Your known_hosts file already holds {n} server key(s) with a post-quantum signature ({tipo}).",
        arreglo_en="Nothing to do.", evidencia=ev)


# ------------------------------------------------------------------ kubeconfig
# Lector mínimo: solo busca estas claves dentro de las secciones `clusters` y `users`. Todo lo demás (client-key-data,
# token, password, exec, auth-provider...) NO se lee, así que no puede aparecer en ninguna salida.
_KUBE_CLAVES = {"clusters": ("name", "server", "certificate-authority", "certificate-authority-data",
                             "insecure-skip-tls-verify", "tls-server-name", "proxy-url"),
                "users": ("name", "client-certificate", "client-certificate-data")}


def _kube_items(texto: str) -> dict[str, list[dict]]:
    items: dict[str, list[dict]] = {"clusters": [], "users": []}
    seccion, ind_item, actual = None, None, None
    for crudo in texto.splitlines():
        if not crudo.strip() or crudo.lstrip().startswith("#"):
            continue
        ind = len(crudo) - len(crudo.lstrip(" "))
        l = crudo.strip()
        if ind == 0 and not l.startswith("-"):
            m = re.match(r"^([\w-]+)\s*:", l)
            seccion = m.group(1) if m and m.group(1) in items else None
            ind_item, actual = None, None
            continue
        if seccion is None:
            continue
        if l.startswith("-") and (ind_item is None or ind == ind_item):
            ind_item = ind
            actual = {}
            items[seccion].append(actual)
            l = l[1:].strip()
        if actual is None:
            continue
        m = re.match(r"^([\w-]+)\s*:\s*(.*)$", l)
        if m and m.group(1) in _KUBE_CLAVES[seccion]:
            actual.setdefault(m.group(1), _quitar_comillas(re.sub(r"\s+#.*$", "", m.group(2))))
    return items


def _certs_base64(b64: str, ruta: str, etiqueta: str, posicion: str) -> list[Hallazgo]:
    """Revisa un certificado (PEM o DER en base64) con el lector de certificados.py; sin red."""
    import base64
    import binascii
    try:
        datos = base64.b64decode(b64, validate=False)
    except (binascii.Error, ValueError):
        datos = b""
    return _certs_bytes(datos, ruta, etiqueta, posicion)


def _certs_bytes(datos: bytes, ruta: str, etiqueta: str, posicion: str) -> list[Hallazgo]:
    from . import certificados
    if not datos:
        return []
    try:
        hs = []
        for i, c in enumerate(certificados.cargar_varios_pem(datos)):
            hs += certificados.analizar_certificado(c, objetivo=ruta, posicion=posicion if i == 0 else "intermedio")
    except Exception:  # noqa: BLE001 - la librería no lo entiende: se lee el OID a mano
        try:
            ders = certificados._bloques_pem(datos) if b"-----BEGIN" in datos else [datos]
            hs = [x for d in ders for x in certificados.analizar_der_crudo(d, ruta, posicion)]
        except Exception:  # noqa: BLE001
            return []
    for h in hs:
        h.archivo = ruta
        h.evidencia["origen"] = f"kubeconfig:{etiqueta}"
    return hs


MAX_CERT_BYTES = 1024 * 1024


def _leer_ca_archivo(valor: str, ruta_kube: str, raiz: str) -> tuple[bytes | None, str]:
    """Lee `certificate-authority` o `client-certificate` (ruta a archivo; solo el certificado público, nunca la llave). Misma regla que client-go: la ruta relativa se resuelve contra la
    carpeta del kubeconfig. Solo se lee si, ya resuelta (symlinks incluidos), queda DENTRO de `raiz`.
    Devuelve (bytes, "") o (None, motivo)."""
    base = os.path.dirname(os.path.abspath(ruta_kube))
    candidata = valor if os.path.isabs(valor) else os.path.join(base, valor)
    try:
        real = os.path.realpath(candidata)
        raiz_real = os.path.realpath(raiz)
        if os.path.commonpath([real, raiz_real]) != raiz_real:
            return None, "queda fuera de la raíz escaneada (o es un enlace simbólico hacia fuera); no se lee"
        if not os.path.isfile(real):
            return None, "no existe o no es un archivo; no se lee"
        if os.path.getsize(real) > MAX_CERT_BYTES:
            return None, "pesa más de 1 MB; no se lee"
        with open(real, "rb") as f:
            return f.read(), ""
    except (OSError, ValueError) as e:
        return None, f"no se pudo leer ({getattr(e, 'strerror', None) or e})"


def _es_loopback_literal(url: str) -> bool:
    """True SOLO si el server es https y su host es loopback literal: 127.0.0.0/8, ::1 o exactamente `localhost`.
    Solo parseo (urllib.parse + ipaddress): no resuelve nombres ni abre conexiones. `localhost.evil.com`,
    `127.0.0.1.nip.io`, IP privadas, vacío o inválido dan False."""
    import ipaddress
    from urllib.parse import urlsplit
    # Texto ORIGINAL antes de urlsplit (que quita tabs y saltos): barra invertida, espacios, control o userinfo => no es loopback.
    if "\\" in url or "@" in url or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        u = urlsplit(url)
        host = u.hostname
        u.port  # noqa: B018 - un puerto inválido lanza ValueError
    except ValueError:
        return False
    if u.scheme != "https" or not host:
        return False
    if host == "localhost":                          # urlsplit ya lo pasa a minúsculas
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip == ipaddress.IPv6Address("::1") if ip.version == 6 else ip in ipaddress.ip_network("127.0.0.0/8")


def _hallazgo_sin_verificar(nombre: str, url: str, ruta: str, local: bool = False, tls_nombre: str = "") -> Hallazgo:
    """`insecure-skip-tls-verify: true`: el cliente no comprueba el certificado del cluster. Sin red.
    Amarillo solo si el server es loopback literal (`local`); el nombre del cluster nunca baja el nivel."""
    n = _grupo(nombre)
    ev = {"formato": "kubeconfig", "origen": f"kubeconfig:cluster/{n}/insecure-skip-tls-verify", "servidor": url}
    if tls_nombre:
        ev["tls-server-name"] = tls_nombre
    if local:
        return Hallazgo(
            regla="PQC-K8S-001", nivel="amarillo", categoria="tls", algoritmo="TLS sin verificar", archivo=ruta, objetivo=ruta,
            explicacion_es=(f"En tu kubeconfig, el cluster {n} tiene insecure-skip-tls-verify: true, pero apunta a esta misma "
                            "computadora (localhost / 127.0.0.1 / ::1), como en un cluster de desarrollo local. Es más leve, "
                            "pero cuidado: un túnel o reenvío de puertos por localhost puede llevar a un servidor real, y "
                            "entonces nadie comprueba su certificado. El nombre del cluster no cambia esta revisión."),
            arreglo_es=("Si es solo desarrollo local, puedes dejarlo. Si localhost es un túnel a un servidor real, quita esa "
                        "línea y pon la CA en certificate-authority (y tls-server-name si el nombre no coincide)."),
            explicacion_en=(f"In your kubeconfig, cluster {n} has insecure-skip-tls-verify: true, but it points to this same "
                            "computer (localhost / 127.0.0.1 / ::1), as in a local development cluster. Milder, but careful: "
                            "a tunnel or port forward through localhost can lead to a real server, and then nobody checks "
                            "its certificate. The cluster name does not change this check."),
            arreglo_en=("If it is only local development you can leave it. If localhost is a tunnel to a real server, remove "
                        "that line and put the CA in certificate-authority (and tls-server-name if the name does not match)."),
            evidencia=ev)
    return Hallazgo(
        regla="PQC-K8S-001", nivel="rojo", categoria="tls", algoritmo="TLS sin verificar", archivo=ruta, objetivo=ruta,
        explicacion_es=(f"En tu kubeconfig, el cluster {n} tiene insecure-skip-tls-verify: true: kubectl no comprueba "
                        "el certificado del servidor, así que alguien en medio podría hacerse pasar por él (hoy, no solo "
                        "con computadoras cuánticas)."),
        arreglo_es=("Quita esa línea y pon la CA del cluster en certificate-authority (o certificate-authority-data); "
                    "si el certificado del cluster no coincide con el nombre, usa tls-server-name."),
        explicacion_en=(f"In your kubeconfig, cluster {n} has insecure-skip-tls-verify: true: kubectl does not check the "
                        "server certificate, so someone in the middle could impersonate it (a risk today, not only "
                        "with quantum computers)."),
        arreglo_en=("Remove that line and put the cluster CA in certificate-authority (or certificate-authority-data); "
                    "if the cluster certificate does not match the name, use tls-server-name."),
        evidencia=ev)


def _leer_kubeconfig(texto: str, ruta: str, raiz: str | None = None) -> Lectura:
    from urllib.parse import urlsplit
    lec = Lectura("kubeconfig", ruta)
    raiz = raiz or os.path.dirname(os.path.abspath(ruta))
    vistos: set = set()
    items = _kube_items(texto)
    for c in items["clusters"]:
        nombre = c.get("name") or "cluster"
        url = c.get("server", "")
        host, puerto, esquema = None, None, ""
        try:
            u = urlsplit(url)
            host, puerto, esquema = u.hostname, u.port or 443, u.scheme
        except ValueError:
            pass
        if esquema != "https":
            lec.saltados += 1                       # sin server, o http en claro: no hay TLS que revisar
        else:
            _agregar(lec, host or "", puerto, nombre, vistos, "tls")
        if c.get("insecure-skip-tls-verify", "").lower() == "true":
            local = _es_loopback_literal(url) and not c.get("proxy-url")      # con proxy-url, siempre rojo
            lec.hallazgos.append(_hallazgo_sin_verificar(nombre, url, ruta, local, c.get("tls-server-name", "")))
        if c.get("certificate-authority-data"):
            lec.hallazgos += _certs_base64(c["certificate-authority-data"], ruta, f"cluster/{_grupo(nombre)}/CA", "raiz")
        elif c.get("certificate-authority"):        # el -data, si existe, manda (como en client-go)
            datos, motivo = _leer_ca_archivo(c["certificate-authority"], ruta, raiz)
            if datos is None:
                lec.avisos.append(f"{ruta}: cluster {_grupo(nombre)}: certificate-authority "
                                  f"{c['certificate-authority']!r}: {motivo}")
            else:
                lec.hallazgos += _certs_bytes(datos, ruta, f"cluster/{_grupo(nombre)}/CA-archivo", "raiz")
    for usr in items["users"]:
        etiqueta = f"user/{_grupo(usr.get('name') or 'user')}/cert-cliente"
        if usr.get("client-certificate-data"):
            lec.hallazgos += _certs_base64(usr["client-certificate-data"], ruta, etiqueta, "archivo")
        elif usr.get("client-certificate"):         # el -data, si existe, manda (como en client-go)
            datos, motivo = _leer_ca_archivo(usr["client-certificate"], ruta, raiz)
            if datos is None:
                lec.avisos.append(f"{ruta}: user {_grupo(usr.get('name') or 'user')}: client-certificate "
                                  f"{usr['client-certificate']!r}: {motivo}")
            else:
                lec.hallazgos += _certs_bytes(datos, ruta, etiqueta + "-archivo", "archivo")
    return lec


# ------------------------------------------------------------------ entrada
_RE_KH = re.compile(r"^(?:@\S+\s+)?\S+\s+(?:ssh-\S+|ecdsa-\S+|sk-\S+|\S*mldsa\S*|\S*slh\S*)\s+[A-Za-z0-9+/=]{16,}", re.M)


def detectar(texto: str, ruta: str) -> str:
    nombre = os.path.basename(ruta).lower()
    if re.search(r"(?m)^kind:\s*Config\s*$", texto) and re.search(r"(?m)^clusters:", texto):
        return "kubeconfig"
    lineas = [l.strip() for l in texto.splitlines() if l.strip() and not l.strip().startswith("#")]
    if "known_hosts" in nombre or (lineas and sum(1 for l in lineas if _RE_KH.match(l)) >= max(1, len(lineas) // 2)):
        return "known_hosts"
    if nombre == "config" or nombre.endswith("ssh_config") or any(re.match(r"(?i)^host\s+\S", l) for l in lineas):
        return "ssh_config"
    if nombre.endswith((".yml", ".yaml")) or lineas[:1] == ["---"] or any(re.match(r"^[\w.-]+:\s*$", l) for l in lineas[:3]):
        return "ansible-yaml"
    return "ansible-ini"


def leer(ruta: str, raiz: str | None = None) -> Lectura:
    """`raiz`: carpeta fuera de la cual no se lee ningún certificado por ruta (por defecto, la del kubeconfig)."""
    texto = _leer_texto(ruta)
    formato = detectar(texto, ruta)
    if formato == "kubeconfig":
        lec = _leer_kubeconfig(texto, ruta, raiz)
    else:
        lec = {"known_hosts": _leer_known_hosts, "ssh_config": _leer_ssh_config, "ansible-yaml": _leer_yaml,
               "ansible-ini": _leer_ini}[formato](texto, ruta)
    if not lec.objetivos and not lec.hashed and not lec.hallazgos:
        raise DesdeInvalido(f"{ruta}: no se encontró ningún servidor (se leyó como {formato}). "
                            "Acepta inventario de Ansible (INI o YAML), ssh_config, known_hosts y kubeconfig.")
    return lec


def unir(lecturas: list[Lectura]) -> list[Objetivo]:
    """Une sin repetir (mismo host y puerto); gana el primer grupo."""
    out: list[Objetivo] = []
    for lec in lecturas:
        out += [o for o in lec.objetivos if o not in out]
    return out


def a_csv(objetivos: list[Objetivo]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COLUMNAS)
    for o in objetivos:
        w.writerow([o.host, o.puerto, o.tipo, o.grupo])
    return buf.getvalue()
