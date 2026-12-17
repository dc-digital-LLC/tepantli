"""Propuesta de cambio para `sshd_config` (OpenSSH): intercambio de llaves postcuántico híbrido.

Reglas:
- KexAlgorithms: `mlkem768x25519-sha256` primero y `sntrup761x25519-sha512@openssh.com` después;
  se conserva curve25519 como respaldo y se quitan diffie-hellman-group1-sha1 / group14-sha1.
- HostKeyAlgorithms y PubkeyAcceptedAlgorithms: se quitan ssh-rsa (SHA-1) y ssh-dss.
  (ssh-rsa con SHA-1 está apagado por defecto desde OpenSSH 8.8: https://www.openssh.org/txt/release-8.8, ver project docs.)
- Solo se tocan las líneas de arriba de cualquier `Match` (los bloques Match se respetan; si
  tienen esas palabras clave solo se avisa). Los archivos de `Include` no se leen ni se tocan.
- Idempotente, conserva comentarios, sangría y LF/CRLF. Aquí no se escribe nada ni se recarga sshd.
"""
from __future__ import annotations

import re

from .tls import MARCA, Propuesta, _partir, _salto

PQ_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com"]
RESPALDO_KEX = ["curve25519-sha256", "curve25519-sha256@libssh.org"]
KEX_DEBILES = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"}
FIRMAS_DEBILES = {"ssh-rsa", "ssh-dss", "ssh-rsa-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"}
# Confirmado en https://www.openssh.org/pq.html y https://www.openssh.org/txt/release-9.9 / release-10.0 (2026-12-11):
# mlkem768x25519-sha256 se agregó en 9.9 y es el predeterminado desde 10.0; sntrup761x25519-sha512@openssh.com
# se ofrece por defecto desde 9.0 y desde 9.9 también existe con el nombre IANA `sntrup761x25519-sha512`;
# OpenSSH 10.0 quitó DSA y apagó el DH de campo finito (modp) en sshd por defecto.
VERSION_MINIMA = "9.9"

_RE_CLAVE = re.compile(r"^(\s*)(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes)"
                       r"(\s*=\s*|\s+)(\S+)(\s*)$", re.I)
_RE_MATCH = re.compile(r"^\s*Match\s", re.I)
_RE_INCLUDE = re.compile(r"^\s*Include\s", re.I)


def _partes(valor: str) -> tuple[str, list[str]]:
    pref = valor[0] if valor[:1] in "+-^" else ""
    return pref, [t for t in valor[len(pref):].split(",") if t]


def _kex(pref: str, algs: list[str]) -> tuple[str, list[str]]:
    if pref == "-":
        return pref, algs
    algs = [a for a in algs if a.lower() not in KEX_DEBILES]
    if pref == "+":
        return pref, algs  # se agrega a los valores por defecto de tu OpenSSH; no se puede ordenar aquí
    resto = [a for a in algs if a not in PQ_KEX and a != "sntrup761x25519-sha512"]
    if pref == "" and not any(x.startswith("curve25519") for x in resto):
        resto += RESPALDO_KEX  # lista explícita: siempre queda un respaldo clásico
    return pref, PQ_KEX + resto


def _firmas(pref: str, algs: list[str]) -> tuple[str, list[str]]:
    if pref == "-":
        return pref, algs
    return pref, [a for a in algs if a.lower() not in FIRMAS_DEBILES]


def proponer_ssh(texto: str) -> Propuesta:
    p = Propuesta("ssh", texto, texto)
    lineas = texto.splitlines(keepends=True)
    fin_global = len(lineas)  # primera línea `Match` (o el final)
    for i, l in enumerate(lineas):
        if _RE_MATCH.match(_partir(l)[0]):
            fin_global = i
            break
    hay_include = any(_RE_INCLUDE.match(_partir(l)[0]) for l in lineas)
    tiene_kex = False

    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith("#"):
            continue
        m = _RE_CLAVE.match(c)
        if not m:
            continue
        clave = m.group(2)
        if i >= fin_global:
            if clave.lower() in ("kexalgorithms", "hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"):
                p.avisos.append(f"Hay `{clave}` dentro de un bloque Match (línea {i + 1}): no lo toqué; revísalo a mano.")
            continue
        pref, algs = _partes(m.group(4))
        if clave.lower() == "kexalgorithms":
            tiene_kex = True
            pref2, nuevos = _kex(pref, algs)
        else:
            pref2, nuevos = _firmas(pref, algs)
        if nuevos == algs:
            continue
        if not nuevos or (not pref2 and not nuevos):
            p.avisos.append(f"`{clave}` quedaría vacío (línea {i + 1}): no lo cambié; revísalo a mano.")
            continue
        valor = pref2 + ",".join(nuevos)
        lineas[i] = f"{m.group(1)}{clave}{m.group(3)}{valor}{m.group(5)}{s}"
        p.cambios.append(f"{clave}: «{m.group(4)}» → «{valor}»")
        if pref == "+" and clave.lower() == "kexalgorithms":
            p.avisos.append("Tu KexAlgorithms usa «+»: se suma a los valores por defecto de OpenSSH; "
                            "con OpenSSH 10.0 o más nuevo ya incluyen mlkem768x25519-sha256 primero.")

    if not tiene_kex:
        eol = _salto(lineas)
        ins = fin_global
        # Antes del primer Match, después del último renglón con contenido de la parte global.
        while ins > 0 and not _partir(lineas[ins - 1])[0].strip():
            ins -= 1
        if ins and not _partir(lineas[ins - 1])[1]:
            lineas[ins - 1] += eol
        nueva = [f"# {MARCA} intercambio de llaves postcuántico híbrido (requiere OpenSSH {VERSION_MINIMA}+){eol}",
                 f"KexAlgorithms {','.join(PQ_KEX + RESPALDO_KEX)}{eol}"]
        lineas[ins:ins] = nueva
        p.cambios.append(f"se agrega KexAlgorithms {','.join(PQ_KEX + RESPALDO_KEX)}")
        if hay_include:
            p.avisos.append("Hay `Include`: sshd usa el PRIMER valor que encuentra. Si un archivo incluido "
                            "ya define KexAlgorithms, ese gana: corre este mismo comando sobre ese archivo "
                            "y comprueba con `sshd -T | grep -i kexalgorithms`.")

    if hay_include and any("«" in c for c in p.cambios):
        p.avisos.append("Hay `Include`: sus archivos no se tocaron (revísalos con este mismo comando).")

    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append(f"Requiere OpenSSH {VERSION_MINIMA} o más nuevo en el servidor (y en el cliente que se conecte): "
                        "con una versión anterior sshd no arranca por no conocer mlkem768x25519-sha256. "
                        "Con OpenSSH 10.0 o más nuevo mlkem768x25519-sha256 ya es el predeterminado. "
                        "Revisa con `ssh -V` y valida con `sshd -t -f ARCHIVO`.")
        p.avisos.append("SEGURIDAD: NO cierres la sesión SSH actual hasta probar que puedes entrar con otra "
                        "sesión nueva. Si algo falla, vuelve con `--deshacer` desde la sesión que dejaste abierta. "
                        "Recarga tú sshd (no lo recargo yo): `systemctl reload sshd`.")
    return p


# ---------------------------------------------------------------- cliente (ssh_config)
_RE_HOST = re.compile(r"^\s*Host\s+(.+?)\s*$", re.I)


def proponer_ssh_cliente(texto: str) -> Propuesta:
    """`ssh_config` del CLIENTE: KexAlgorithms con mlkem768x25519-sha256 primero y sin ssh-rsa/ssh-dss.

    Solo se editan las líneas de la parte global (antes del primer `Host`/`Match`) y de los bloques `Host *`.
    Los `Host` específicos y los `Match` se respetan (solo se avisa). Si falta `KexAlgorithms`, se agrega al final
    de `Host *` (o se crea ese bloque al final del archivo, para no pisar lo que ya fijan los `Host` anteriores,
    porque ssh usa el primer valor que encuentra). Los archivos de `Include` no se leen ni se tocan.
    """
    p = Propuesta("ssh-cliente", texto, texto)
    lineas = texto.splitlines(keepends=True)
    eol = _salto(lineas)
    # Secciones: "global", "estrella" (Host *), "otro" (Host específico o Match)
    seccion = "global"
    secciones: list[str] = []
    hay_host = False
    for l in lineas:
        c = _partir(l)[0]
        if not c.lstrip().startswith("#"):
            mh = _RE_HOST.match(c)
            if mh:
                hay_host = True
                seccion = "estrella" if mh.group(1).split() == ["*"] else "otro"
            elif _RE_MATCH.match(c):
                seccion = "otro"
        secciones.append(seccion)
    hay_include = any(_RE_INCLUDE.match(_partir(l)[0]) for l in lineas)
    tiene_kex = False
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith("#"):
            continue
        m = _RE_CLAVE.match(c)
        if not m:
            continue
        clave = m.group(2)
        if secciones[i] == "otro":
            p.avisos.append(f"Hay `{clave}` en un bloque `Host` específico o `Match` (línea {i + 1}): no lo toqué; revísalo a mano.")
            continue
        pref, algs = _partes(m.group(4))
        if clave.lower() == "kexalgorithms":
            tiene_kex = True
            pref2, nuevos = _kex(pref, algs)
        else:
            pref2, nuevos = _firmas(pref, algs)
        if nuevos == algs:
            continue
        if not nuevos:
            p.avisos.append(f"`{clave}` quedaría vacío (línea {i + 1}): no lo cambié; revísalo a mano.")
            continue
        valor = pref2 + ",".join(nuevos)
        lineas[i] = f"{m.group(1)}{clave}{m.group(3)}{valor}{m.group(5)}{s}"
        p.cambios.append(f"{clave}: «{m.group(4)}» → «{valor}»")
    if not tiene_kex:
        linea_kex = f"KexAlgorithms {','.join(PQ_KEX + RESPALDO_KEX)}{eol}"
        comentario = f"# {MARCA} intercambio de llaves postcuántico híbrido (OpenSSH {VERSION_MINIMA}+){eol}"
        estrellas = [i for i, sec in enumerate(secciones) if sec == "estrella"]
        if not hay_host and not any(_RE_MATCH.match(_partir(l)[0]) for l in lineas):
            # Solo hay parte global: se agrega al final.
            fin = len(lineas)
            if fin and not _partir(lineas[-1])[1]:
                lineas[-1] += eol
            lineas += [comentario, linea_kex]
        elif estrellas:
            # Al final del último bloque `Host *` (después de su última línea con contenido).
            ult = estrellas[-1]
            while ult > 0 and not _partir(lineas[ult])[0].strip():
                ult -= 1
            if not _partir(lineas[ult])[1]:
                lineas[ult] += eol
            lineas[ult + 1:ult + 1] = [" " * 4 + comentario, " " * 4 + linea_kex]
        else:
            if lineas and not _partir(lineas[-1])[1]:
                lineas[-1] += eol
            lineas += [eol, f"# {MARCA} valores para todos los hosts que no fijan los suyos{eol}", f"Host *{eol}",
                       " " * 4 + linea_kex]
        p.cambios.append(f"se agrega KexAlgorithms {','.join(PQ_KEX + RESPALDO_KEX)}")
    if hay_include:
        p.avisos.append("Hay `Include`: ssh usa el PRIMER valor que encuentra; si un archivo incluido ya define estas "
                        "palabras, ese gana. Corre este mismo comando sobre ese archivo y comprueba con `ssh -G HOST`.")
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append(f"Requiere el cliente OpenSSH {VERSION_MINIMA} o más nuevo (con uno anterior, ssh no arranca por no conocer "
                        "mlkem768x25519-sha256). Con OpenSSH 10.0 o más nuevo ya es el predeterminado del cliente.")
        p.avisos.append("Servidores viejos pueden dejar de conectar: los que solo ofrecen diffie-hellman-group1/group14-sha1, o "
                        "que solo tienen llave de host ssh-rsa o ssh-dss, o que solo aceptan tu llave RSA con SHA-1. El respaldo "
                        "curve25519 sigue disponible. Prueba con `ssh -G HOST` y entrando a tus servidores desde otra terminal; "
                        "si alguno falla, agrega un bloque `Host ese-servidor` ANTES de `Host *` con los valores que necesite.")
    return p


# ---------------------------------------------------------------- guía: llaves de host del servidor
def guia_llaves_host(texto: str, idioma: str = "es") -> list[str]:
    """Guía en texto (no ejecuta nada) para rotar las llaves de host de un `sshd_config`."""
    en = idioma == "en"
    hostkeys = []
    for l in texto.splitlines():
        m = re.match(r"^\s*HostKey\s+(\S+)", l, re.I)
        if m and not l.lstrip().startswith("#"):
            hostkeys.append(m.group(1))
    debiles = [h for h in hostkeys if re.search(r"rsa|dsa", h, re.I) and "ed25519" not in h.lower()]
    g = []
    if hostkeys and en:
        g.append("HostKey in your file: " + ", ".join(hostkeys) + (f". Classical ones to retire: {', '.join(debiles)}." if debiles else "."))
    elif hostkeys:
        g.append("HostKey en tu archivo: " + ", ".join(hostkeys) + (f". Clásicas a retirar: {', '.join(debiles)}." if debiles else "."))
    elif en:
        g.append("There are no `HostKey` lines: sshd uses its default keys; check which ones with `ls /etc/ssh/ssh_host_*_key`.")
    else:
        g.append("No hay líneas `HostKey`: sshd usa sus llaves por defecto; revisa cuáles con `ls /etc/ssh/ssh_host_*_key`.")
    if en:
        g += [
            "1. Back up /etc/ssh (keys and sshd_config) before touching anything.",
            "2. Create the new key (you run this yourself, on the server): `ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N \"\"`.",
            "3. In sshd_config keep `HostKey /etc/ssh/ssh_host_ed25519_key` and remove the RSA and DSA `HostKey` lines; "
            "`pqc-scan arreglar ssh sshd_config` does not remove them on its own.",
            "4. Validate with `sshd -t` and reload sshd yourself, WITHOUT closing your current session until you can log in with a new one.",
            "5. WARN YOUR CLIENTS: the server's fingerprint changes and they will see «REMOTE HOST IDENTIFICATION HAS CHANGED». "
            "Publish the new fingerprint through a trusted channel (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and ask them to run "
            "`ssh-keygen -R server` before reconnecting. If you use a central `known_hosts` or host certificates, update them.",
            "6. Hybrid post-quantum host key (OpenSSH 10.6+ on the server AND on the clients): you create it yourself, on the server, "
            "with `ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N \"\"`. Leave it NEXT TO the Ed25519 one "
            "(add `HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key` without removing the classical one): old clients keep "
            "connecting with the classical key and new ones use `ssh-mldsa44-ed25519`. A client that already knows the classical "
            "fingerprint will see a new fingerprint for the new algorithm: publish it (`ssh-keygen -lf "
            "/etc/ssh/ssh_host_mldsa44_ed25519_key.pub`) and tell them to add it to `known_hosts`. This tool NEVER generates the key; "
            "it only tells you how. Source: openssh-portable V_10_6_P1 (`ssh-keygen -t`, `sshd_config.5`).",
            "7. Once all your clients have 10.6+, you can set `HostKeyAlgorithms ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519,"
            "ssh-ed25519` so they prefer the hybrid one (always keep a classical one as a fallback).",
        ]
        return g
    g += [
        "1. Respalda /etc/ssh (llaves y sshd_config) antes de tocar nada.",
        "2. Crea la llave nueva (esto lo corres tú, en el servidor): `ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N \"\"`.",
        "3. En sshd_config deja `HostKey /etc/ssh/ssh_host_ed25519_key` y quita las líneas `HostKey` de RSA y DSA; "
        "`pqc-scan arreglar ssh sshd_config` no las toca solo.",
        "4. Valida con `sshd -t` y recarga sshd tú mismo, SIN cerrar tu sesión actual hasta entrar con otra nueva.",
        "5. AVISA A TUS CLIENTES: la huella (fingerprint) del servidor cambia y verán «REMOTE HOST IDENTIFICATION HAS CHANGED». "
        "Publica la huella nueva por un canal confiable (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) y pídeles "
        "`ssh-keygen -R servidor` antes de reconectar. Si usas `known_hosts` central o certificados de host, actualízalos.",
        "6. Llave de host híbrida postcuántica (OpenSSH 10.6+ en el servidor Y en los clientes): la creas tú, en el servidor, "
        "con `ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N \"\"`. Déjala JUNTO a la de Ed25519 "
        "(agrega `HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key` sin quitar la clásica): los clientes viejos siguen "
        "entrando con la clásica y los nuevos usan `ssh-mldsa44-ed25519`. Un cliente que ya conoce la huella clásica verá "
        "una huella nueva para el algoritmo nuevo: publícala (`ssh-keygen -lf /etc/ssh/ssh_host_mldsa44_ed25519_key.pub`) y "
        "avisa que la agreguen a `known_hosts`. Esta herramienta NUNCA genera la llave; solo te dice cómo. "
        "Fuente: openssh-portable V_10_6_P1 (`ssh-keygen -t`, `sshd_config.5`).",
        "7. Cuando todos tus clientes tengan 10.6+, puedes dejar `HostKeyAlgorithms ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519,"
        "ssh-ed25519` para que prefieran la híbrida (conserva siempre una clásica de respaldo).",
    ]
    return g
