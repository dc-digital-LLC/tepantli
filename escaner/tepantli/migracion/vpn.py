"""Arreglos de VPN (R18.3): strongSwan (`swanctl.conf`, `ipsec.conf`) y OpenVPN. Edición mínima del texto, línea por línea.

Fuentes (project docs, entrada R17.4; POR-CONFIRMAR §28):
- strongSwan `swanctl.opt`: "With peers that support multiple IKEv2 key exchanges (RFC 9370), up to seven additional key exchanges may be
  negotiated. They can be configured by prefixing the algorithm keyword with keX_ (where X is a number between 1 and 7)"; palabra `mlkem768`
  en `proposal_keywords_static.txt`; NEWS: ML-KEM desde strongSwan 6.0.0 (con 6.0.2, OpenSSL 3.5+).
  -> `swanctl.conf`: a cada propuesta de `proposals` (IKE) con grupo clásico y sin ML-KEM se le agrega `-keN_mlkem768` al final (N = primer
  número libre); la parte clásica NO se quita. `esp_proposals` no se toca. `ipsec.conf` (V1 por confirmar: su manual no menciona `keX_`):
  SOLO GUÍA, nunca se escribe. Propuestas `default` o sin grupo clásico: no se tocan.
- OpenVPN (`tls-options.rst`, `cipher-negotiation.rst`): `tls-version-min` (por defecto 1.2 desde 2.6.0) 1.0/1.1 -> 1.2;
  `tls-groups` (lista con `:`) sin ML-KEM -> se antepone `X25519MLKEM768` (OpenSSL 3.5+; V4/V5 por confirmar: no se agrega la línea si no existe);
  BF-CBC y DES-* se quitan de `data-ciphers`/`ncp-ciphers` (si queda vacía: AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305) y en `cipher` /
  `data-ciphers-fallback` se cambian por AES-256-GCM / AES-256-CBC respectivamente SOLO si el valor es débil.
Lo no confirmado queda como aviso/guía. Se conservan comentarios, orden y LF/CRLF. Idempotente. Nada se escribe aquí.
"""
from __future__ import annotations

import re

from .tls import Propuesta, _partir

TIPOS_VPN = ("strongswan", "openvpn")
ML_KEM_SS = "mlkem768"
ML_KEM_OVPN = "X25519MLKEM768"
CIFRADOS_OVPN = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
_CLASICOS = {"modp768", "modp1024", "modp1536", "modp1024s160", "modp2048", "modp3072", "modp4096", "modp6144", "modp8192",
             "modp2048s224", "modp2048s256", "ecp192", "ecp224", "ecp256", "ecp384", "ecp521", "ecp224bp", "ecp256bp",
             "ecp384bp", "ecp512bp", "curve25519", "x25519", "curve448", "x448"}
_DEBILES = {"modp768", "modp1024", "modp1536", "modp1024s160"}
_AVISO_SS = ("strongSwan 6.0 o más nuevo en AMBOS extremos (NEWS: varios intercambios, RFC 9370, y ML-KEM con los plugins `ml`, `botan`, "
             "`wolfssl` u `openssl`; con `openssl` 3.5+ desde 6.0.2). Si el otro extremo no lo soporta, la propuesta clásica sigue sirviendo "
             "porque no se quitó. Recarga tú con `swanctl --load-all` (no lo hago yo) y prueba con una conexión de prueba.")


def tipo_vpn(texto: str, nombre: str = "") -> str | None:
    from ..codigo.vpn import tipo_vpn as t
    r = t(nombre or "archivo.conf", texto)
    return {"swanctl": "strongswan", "ipsec": "strongswan", "openvpn": "openvpn"}.get(r or "")


# ---------------------------------------------------------------- strongSwan
_SWANCTL = re.compile(r"^(\s*proposals\s*=\s*)([^#\n]*?)(\s*(?:#.*)?)$", re.I)
_IPSEC = re.compile(r"^\s*ike\s*=\s*([^#\n]*?)\s*(?:#.*)?$", re.I)


def _agregar_ke(prop: str) -> str | None:
    """`aes256-sha256-x25519` -> `aes256-sha256-x25519-ke1_mlkem768`; None si no corresponde."""
    estricta = prop.endswith("!")
    base = prop[:-1] if estricta else prop
    toks = base.split("-")
    bajos = [re.sub(r"^ke[1-7]_", "", t.lower()) for t in toks]
    if "mlkem512" in bajos or "mlkem768" in bajos or "mlkem1024" in bajos:
        return None
    if not any(t in _CLASICOS for t in bajos):
        return None
    usados = [int(m.group(1)) for t in toks if (m := re.match(r"^ke([1-7])_", t.lower()))]
    n = max(usados, default=0) + 1
    if n > 7:
        return None
    return base + f"-ke{n}_{ML_KEM_SS}" + ("!" if estricta else "")


def proponer_strongswan(texto: str) -> Propuesta:
    p = Propuesta("strongswan", texto, texto)
    lineas = texto.splitlines(keepends=True)
    es_ipsec = re.search(r"^\s*conn\s+\S+", texto, re.M) is not None and not re.search(r"^\s*connections\s*\{", texto, re.M)
    if es_ipsec:
        for i, l in enumerate(lineas):
            m = _IPSEC.match(_partir(l)[0])
            if not m:
                continue
            cand = [(x.strip(), _agregar_ke(x.strip())) for x in m.group(1).strip("\"'").split(",")]
            if any(n for _, n in cand):
                p.avisos.append(f"línea {i + 1} (ipsec.conf `ike=`): solo guía. Para agregar ML-KEM, cada propuesta clásica llevaría al final "
                                f"`-ke1_{ML_KEM_SS}` (ej. «{next(n for _, n in cand if n)}»). Que `ipsec.conf` acepte el prefijo `keX_` está por confirmar "
                                "(POR-CONFIRMAR §28, V1: su manual no lo menciona; `swanctl.conf` sí). Lo más seguro es pasar a `swanctl.conf`.")
                p.a_mano = True
        if p.a_mano:
            p.avisos.append("Requiere " + _AVISO_SS)
        return p
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = _SWANCTL.match(c)
        if not m:
            continue
        valor = m.group(2).strip()
        comillas = valor[:1] if valor[:1] in "\"'" and valor[-1:] == valor[:1] else ""
        interior = valor.strip("\"'")
        props = [x.strip() for x in interior.split(",")]
        cambio = False

        def _una(mm):
            nonlocal cambio
            x = mm.group(0)
            n = _agregar_ke(x.strip())
            if not n:
                return x
            cambio = True
            return x.replace(x.strip(), n)
        nuevo = re.sub(r"[^,]+", _una, interior)
        for x in props:
            if x.lower() in ("default", ""):
                continue
            if _agregar_ke(x) is None and not any(t in _CLASICOS for t in x.lower().rstrip("!").split("-")) and not re.search(r"mlkem", x, re.I):
                p.avisos.append(f"línea {i + 1}: la propuesta «{x}» no trae un grupo clásico reconocible: no la toco.")
        if "default" in [x.lower() for x in props]:
            p.avisos.append(f"línea {i + 1}: `default` usa las propuestas de fábrica de tu strongSwan: no se cambia solo. Escribe tus propuestas con `-ke1_{ML_KEM_SS}` si las quieres explícitas.")
        if not cambio:
            continue
        lineas[i] = f"{m.group(1)}{comillas}{nuevo}{comillas}{m.group(3)}{s}"
        p.cambios.append(f"proposals (línea {i + 1}): «{interior}» → «{nuevo}»")
        if any(t in _DEBILES for x in props for t in x.lower().rstrip("!").split("-")):
            p.avisos.append(f"línea {i + 1}: hay un grupo modp de menos de 2048 bits (rojo). Agregar ML-KEM NO lo quita: cámbialo tú por `x25519` o `ecp256` cuando el otro extremo lo acepte.")
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Requiere " + _AVISO_SS)
        p.avisos.append("`esp_proposals` no se toca (solo `proposals` de IKE).")
    return p


# ---------------------------------------------------------------- OpenVPN
_OV = re.compile(r"^(\s*)(tls-version-min|tls-groups|cipher|data-ciphers|ncp-ciphers|data-ciphers-fallback)(\s+)(.*?)(\s*)$", re.I)
_MALO = re.compile(r"^(?:BF-CBC|BF-CFB|BF-OFB|DES-[A-Z0-9-]+|DESX-CBC)$", re.I)
_PQ = re.compile(r"ML[-_]?KEM", re.I)


def proponer_openvpn(texto: str) -> Propuesta:
    p = Propuesta("openvpn", texto, texto)
    lineas = texto.splitlines(keepends=True)
    dentro = False
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        if c.lstrip().startswith(("#", ";")):
            continue
        mt = re.match(r"^\s*<(/?)([a-z0-9\-]+)>\s*$", c, re.I)
        if mt:
            dentro = not mt.group(1)
            continue
        if dentro:
            continue
        m = _OV.match(c)
        if not m:
            continue
        clave, valor = m.group(2).lower(), m.group(4)
        q = valor[:1] if valor[:1] in "\"'" and valor[-1:] == valor[:1] and len(valor) > 1 else ""
        v = valor.strip("\"'")
        nuevo = None
        if clave == "tls-version-min":
            partes = v.split()
            if partes and partes[0] in ("1.0", "1.1"):
                nuevo = " ".join(["1.2"] + partes[1:])
        elif clave == "tls-groups":
            if not (_PQ.search(v) or re.search(r"X25519(?:MLKEM|_ML_KEM)", v, re.I)):
                nuevo = f"{ML_KEM_OVPN}:{v}" if v else ML_KEM_OVPN
        elif clave in ("data-ciphers", "ncp-ciphers"):
            toks = [t for t in v.split(":") if t]
            if any(_MALO.match(t) for t in toks):
                bien = [t for t in toks if not _MALO.match(t)]
                nuevo = ":".join(bien) if bien else CIFRADOS_OVPN
        else:   # cipher, data-ciphers-fallback: un solo cifrado
            if _MALO.match(v.split()[0] if v.split() else ""):
                nuevo = "AES-256-GCM" if clave == "cipher" else "AES-256-CBC"
        if nuevo is None or nuevo == v:
            continue
        lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{q}{nuevo}{q}{m.group(5)}{s}"
        p.cambios.append(f"{clave} (línea {i + 1}): «{v}» → «{nuevo}»")
        if clave == "tls-groups":
            p.avisos.append("`tls-groups` con X25519MLKEM768 necesita OpenSSL 3.5+ en AMBOS extremos (con otra biblioteca TLS el nombre cambia: wolfSSL usa "
                            "`X25519_ML_KEM_768`); si tu OpenVPN no lo conoce, no arranca o descarta el grupo. Revisa con `openvpn --show-groups`. "
                            "La versión de OpenVPN que lo acepta: por confirmar (POR-CONFIRMAR §28, V5).")
        if clave in ("cipher", "data-ciphers", "ncp-ciphers", "data-ciphers-fallback"):
            p.avisos.append(f"línea {i + 1}: quitar BF-CBC/DES puede dejar fuera a clientes o servidores viejos que solo lo hablen: actualiza esos extremos o pruébalo antes con `--copia`.")
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Si `tls-groups` no está en el archivo, no lo agrego: qué lista usa tu OpenVPN por defecto con OpenSSL 3.5 está por confirmar (V4); "
                        f"para fijarlo a mano: `tls-groups {ML_KEM_OVPN}:X25519:secp256r1`. `tls-version-min` ausente ya vale 1.2 desde OpenVPN 2.6.0.")
        p.avisos.append("OpenVPN lee el archivo al arrancar: reinicia tú el servicio o el cliente (no lo hago yo).")
    return p
