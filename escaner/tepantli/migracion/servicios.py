"""Arreglos de servicios (R15.4, R16.2): PostgreSQL, Redis, Postfix, Dovecot y MariaDB (edición mínima del texto, línea por línea).

Solo se escriben las opciones confirmadas en project docs (entrada «2026-12-12 — Confirmar R14.3»):
- PostgreSQL `postgresql.conf`: `ssl_min_protocol_version = 'TLSv1.2'` (o TLSv1.3 si se pide) cuando falta (con `ssl` encendido) o es menor.
- Redis `redis.conf`: `tls-protocols "TLSv1.2 TLSv1.3"` cuando la lista incluye TLSv1 o TLSv1.1 (si no está, el valor por defecto ya es ese).
- Postfix `main.cf`: `smtpd_tls_protocols` y `smtpd_tls_mandatory_protocols`. La sintaxis `>=TLSv1.2` existe desde Postfix 3.6;
  antes se usa la forma `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1`. Se usa la que el archivo ya use; si no hay pista, la forma con `!`
  (vale en todas las versiones) y se explican las dos.
- Dovecot: `ssl_min_protocol = TLSv1.2` (por defecto en 2.3 es TLSv1).
- MariaDB (R16.2): `tls_version = TLSv1.2,TLSv1.3` (el valor por defecto de MariaDB ya es TLSv1.2 y TLSv1.3; DECISIONES R14.3, MariaDB/server
  `sql/sys_vars.cc`) solo cuando la lista permite TLSv1/TLSv1.1, y solo en las secciones del servidor (`[mysqld]`, `[mariadb]`, `[mariadbd]`,
  `[server]`). MySQL NO se arregla: el nombre/valores de `tls_version` de MySQL no constan en R14.3 y `require_secure_transport` (solo MySQL,
  default false) es decisión a mano: nunca se escribe.
NO se escribe como arreglo (solo aviso «a mano / por confirmar»): `ssl_groups` de PostgreSQL (versión por confirmar), `tls-groups`
de Redis (versión por confirmar) y el nombre del ajuste de curvas/grupos de Dovecot (por confirmar).
Se conservan comentarios, sangría, orden y LF/CRLF. Idempotente. Nada se escribe aquí: eso lo hace `aplicar.py` con confirmación.
"""
from __future__ import annotations

import re

from .tls import Propuesta, _insertar_despues, _partir, _salto

TIPOS_SERVICIO = ("postgresql", "redis", "postfix", "dovecot", "mariadb", "java")
AVISO_RECARGA = "Recarga tú el servicio (no lo recargo yo) y prueba con un cliente viejo en un ambiente de pruebas: quien solo hable TLS 1.0/1.1 dejará de conectar."

_RANGO = {"sslv2": -2, "sslv3": -1, "tlsv1": 0, "tlsv1.0": 0, "tlsv1.1": 1, "tlsv1.2": 2, "tlsv1.3": 3}
VIEJOS = {k for k, v in _RANGO.items() if v < 2}


def _limpio(v: str) -> str:
    return v.strip().strip("'\"").strip()


# ---------------------------------------------------------------- PostgreSQL
_PG = re.compile(r"^(\s*)(ssl_min_protocol_version)(\s*=\s*|\s+)('[^']*'|\"[^\"]*\"|[^\s#]+)(.*)$", re.I)
_PG_SSL = re.compile(r"^(\s*)ssl(\s*=\s*|\s+)('?)(\w+)\3", re.I)


def proponer_postgresql(texto: str, minimo: str = "TLSv1.2") -> Propuesta:
    if minimo.lower() not in ("tlsv1.2", "tlsv1.3"):
        raise ValueError("el mínimo de PostgreSQL solo puede ser TLSv1.2 o TLSv1.3")
    meta = "TLSv1.2" if minimo.lower() == "tlsv1.2" else "TLSv1.3"
    p = Propuesta("postgresql", texto, texto)
    lineas = texto.splitlines(keepends=True)
    vistas, ssl_on, ssl_off = 0, None, False
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = _PG.match(c)
        if m:
            vistas += 1
            v = _limpio(m.group(4))
            r = _RANGO.get(v.lower())
            if r is None:
                p.avisos.append(f"línea {i + 1}: `ssl_min_protocol_version` tiene un valor que no reconozco («{v}»): revísalo a mano.")
                p.a_mano = True
            elif r < _RANGO[meta.lower()]:
                lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}'{meta}'{m.group(5)}{s}"
                p.cambios.append(f"ssl_min_protocol_version (línea {i + 1}): «{v}» → «{meta}»")
            continue
        ms = _PG_SSL.match(c)
        if ms:
            on = ms.group(4).lower() in ("on", "true", "yes", "1")
            ssl_on = i if on else ssl_on
            ssl_off = ssl_off or not on
    if not vistas:
        if ssl_on is not None and not ssl_off:
            _insertar_despues(lineas, ssl_on, [f"ssl_min_protocol_version = '{meta}'"])
            p.cambios.append(f"ssl_min_protocol_version: (nuevo) «{meta}» junto a `ssl = on`")
        elif ssl_off:
            p.avisos.append("`ssl` está apagado: primero activa TLS (certificado y llave del servidor); no agrego nada solo.")
        else:
            p.avisos.append("No encontré `ssl = on` ni `ssl_min_protocol_version`: no agrego nada. (El valor por defecto de PostgreSQL es TLSv1.2.)")
    p.nuevo = "".join(lineas)
    if p.hay_cambios or p.a_mano:
        p.avisos.append("Recarga con la herramienta de tu instalación (los cambios de TLS en PostgreSQL pueden pedir reinicio: revisa la documentación de tu versión).")
        p.avisos.append("`ssl_groups` (grupos híbridos) existe en la rama de desarrollo y su versión está por confirmar: no se escribe solo; a mano.")
        p.avisos.append(AVISO_RECARGA)
    return p


# ---------------------------------------------------------------- Redis
_REDIS = re.compile(r"^(\s*)(tls-protocols)(\s+)(.*?)(\s*)$", re.I)


def proponer_redis(texto: str) -> Propuesta:
    p = Propuesta("redis", texto, texto)
    lineas = texto.splitlines(keepends=True)
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = _REDIS.match(c)
        if not m:
            continue
        toks = [t for t in re.split(r"[\s,:;]+", _limpio(m.group(4))) if t]
        if {t.lower() for t in toks} & VIEJOS:
            lineas[i] = f'{m.group(1)}{m.group(2)}{m.group(3)}"TLSv1.2 TLSv1.3"{m.group(5)}{s}'
            p.cambios.append(f'tls-protocols (línea {i + 1}): «{m.group(4).strip()}» → «"TLSv1.2 TLSv1.3"»')
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append("Redis solo lee `tls-protocols` al arrancar: reinicia tú el servicio; los clientes que solo hablen TLS 1.0/1.1 dejarán de conectar.")
        p.avisos.append("`tls-groups` (grupos híbridos): la versión de Redis que lo introdujo está por confirmar; no se escribe solo, a mano.")
    return p


# ---------------------------------------------------------------- Postfix
_PF = re.compile(r"^(smtpd_tls_protocols|smtpd_tls_mandatory_protocols)(\s*=\s*)(.*?)\s*$", re.I)
_PF_NIVEL = re.compile(r"^smtpd_tls_security_level\s*=\s*(\w+)", re.I)
_PF_MODERNO = ">=TLSv1.2"
_PF_BANG = "!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
_PF_CLAVES = ("smtpd_tls_protocols", "smtpd_tls_mandatory_protocols")


def _pf_tokens(valor: str) -> list[str]:
    return [t for t in re.split(r"[\s,:]+", valor.strip()) if t]


def _pf_estado(valor: str) -> str:
    """'ok' | 'mal' | 'raro' (no sé juzgarlo: se deja a mano)."""
    toks = _pf_tokens(valor)
    if not toks:
        return "raro"
    if any(t.startswith("<=") for t in toks):
        return "raro"
    ge = [t for t in toks if t.startswith(">=")]
    if ge:
        r = _RANGO.get(ge[0][2:].lower())
        return "raro" if r is None else ("ok" if r >= 2 else "mal")
    incl = [t.lower() for t in toks if not t.startswith("!")]
    excl = {t[1:].lower() for t in toks if t.startswith("!")}
    if any(_RANGO.get(t) is None for t in incl):
        return "raro"
    if any(_RANGO[t] < 2 for t in incl):
        return "mal"
    if incl:
        return "ok"
    return "ok" if {"sslv2", "sslv3", "tlsv1", "tlsv1.1"} <= excl else "mal"


def _pf_estilo(lineas: list[str]) -> str | None:
    """Qué sintaxis usa ya el archivo: 'moderno' (>=) o 'bang' (!), o None si no hay pista."""
    for l in lineas:
        m = _PF.match(_partir(l)[0])
        if m:
            if ">=" in m.group(3) or "<=" in m.group(3):
                return "moderno"
    for l in lineas:
        m = _PF.match(_partir(l)[0])
        if m and "!" in m.group(3):
            return "bang"
    return None


def proponer_postfix(texto: str) -> Propuesta:
    p = Propuesta("postfix", texto, texto)
    lineas = texto.splitlines(keepends=True)
    estilo = _pf_estilo(lineas)
    # bloques lógicos de cada clave (una línea y sus continuaciones que empiezan con espacio)
    bloques: list[tuple[int, int, str, str]] = []   # (inicio, fin_exclusivo, clave, valor)
    i = 0
    while i < len(lineas):
        c, _ = _partir(lineas[i])
        m = _PF.match(c)
        if m:
            j, valor = i + 1, m.group(3)
            while j < len(lineas):
                cj = _partir(lineas[j])[0]
                if cj[:1] in (" ", "\t") and cj.strip():
                    valor += " " + cj.strip()
                    j += 1
                else:
                    break
            bloques.append((i, j, m.group(1).lower(), valor.strip()))
            i = j
        else:
            i += 1
    eol = _salto(lineas)
    hubo_raro = False
    for ini, fin, clave, valor in reversed(bloques):
        est = _pf_estado(valor)
        if est == "ok":
            continue
        if est == "raro":
            hubo_raro = True
            p.avisos.append(f"línea {ini + 1}: `{clave}` tiene un valor que no sé juzgar («{valor}»): revísalo a mano.")
            continue
        nuevo = _PF_MODERNO if (estilo == "moderno" or (estilo is None and ">=" in valor)) else _PF_BANG
        s = _partir(lineas[fin - 1])[1] or eol
        lineas[ini:fin] = [f"{clave} = {nuevo}{s}"]
        p.cambios.append(f"{clave} (línea {ini + 1}): «{valor}» → «{nuevo}»")
    p.cambios.reverse()
    # claves que faltan: solo si el servidor ya tiene TLS (smtpd_tls_security_level may/encrypt)
    presentes = {b[2] for b in bloques}
    nivel = next((m.group(1).lower() for l in lineas if (m := _PF_NIVEL.match(_partir(l)[0]))), None)
    faltan = [k for k in _PF_CLAVES if k not in presentes]
    if faltan and nivel in ("may", "encrypt"):
        nuevo = _PF_MODERNO if estilo == "moderno" else _PF_BANG
        if lineas and not _partir(lineas[-1])[1]:
            lineas[-1] += eol
        for k in faltan:
            lineas.append(f"{k} = {nuevo}{eol}")
            p.cambios.append(f"{k}: (nuevo) «{nuevo}»")
    elif faltan and nivel is None and not bloques:
        p.avisos.append("No encontré `smtpd_tls_security_level` ni las opciones de protocolos: no agrego nada. ¿Este main.cf tiene TLS de entrada?")
    p.nuevo = "".join(lineas)
    if hubo_raro and not p.hay_cambios:
        p.a_mano = True
    if p.hay_cambios or p.a_mano:
        p.avisos.append("Sintaxis: `>=TLSv1.2` existe desde Postfix 3.6; en versiones anteriores se usa la forma `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1`. "
                        + ("Usé la que ya usa tu archivo (`>=`)." if estilo == "moderno" else
                           "Usé la forma con `!`, que vale en todas las versiones; si tu Postfix es 3.6 o más nuevo puedes escribir `>=TLSv1.2`."))
        p.avisos.append("Si `master.cf` tiene `-o smtpd_tls_protocols=...` (o `-o smtpd_tls_mandatory_protocols=...`), eso manda sobre este archivo y aquí no se toca: revísalo. "
                        "Prueba con `postfix check` antes de recargar.")
        p.avisos.append("Curvas/grupos híbridos (`tls_eecdh_auto_curves`, desde Postfix 3.10 con OpenSSL 3.0+ acepta KEMs): depende de tu OpenSSL; no se escribe solo, a mano.")
        p.avisos.append(AVISO_RECARGA)
    return p


# ---------------------------------------------------------------- Dovecot
_DV = re.compile(r"^(\s*)(ssl_min_protocol)(\s*=\s*)('[^']*'|\"[^\"]*\"|[^\s#]+)(.*)$", re.I)
_DV_SSL = re.compile(r"^(\s*)ssl\s*=\s*(yes|required)\b", re.I)
_DV_VIEJO = re.compile(r"^\s*ssl_protocols\s*=", re.I)


def proponer_dovecot(texto: str) -> Propuesta:
    p = Propuesta("dovecot", texto, texto)
    lineas = texto.splitlines(keepends=True)
    vistas, ssl_on = 0, None
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        m = _DV.match(c)
        if m:
            vistas += 1
            v = _limpio(m.group(4))
            r = _RANGO.get(v.lower())
            if r is None:
                p.avisos.append(f"línea {i + 1}: `ssl_min_protocol` tiene un valor que no reconozco («{v}»): revísalo a mano.")
                p.a_mano = True
            elif r < 2:
                lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}TLSv1.2{m.group(5)}{s}"
                p.cambios.append(f"ssl_min_protocol (línea {i + 1}): «{v}» → «TLSv1.2»")
            continue
        if _DV_VIEJO.match(c):
            p.avisos.append(f"línea {i + 1}: `ssl_protocols` es el nombre viejo (Dovecot lo reemplazó por `ssl_min_protocol` en 2.3): revísalo a mano.")
        if ssl_on is None and _DV_SSL.match(c):
            ssl_on = i
    if not vistas and ssl_on is not None:
        _insertar_despues(lineas, ssl_on, ["ssl_min_protocol = TLSv1.2"])
        p.cambios.append("ssl_min_protocol: (nuevo) «TLSv1.2» junto a `ssl` (en Dovecot 2.3 el valor por defecto es TLSv1)")
    p.nuevo = "".join(lineas)
    if p.hay_cambios or p.a_mano:
        p.avisos.append("Prueba con `doveconf -n` antes de recargar. El ajuste de curvas/grupos de Dovecot está por confirmar: no se escribe solo, a mano.")
        p.avisos.append(AVISO_RECARGA)
    return p


# ---------------------------------------------------------------- MariaDB (R16.2)
_MDB_SECCION = re.compile(r"^\s*\[([^\]]*)\]")
_MDB_SERVIDOR = re.compile(r"^(mysqld|mariadb|mariadbd|server)(-\d[\w.\-]*)?$", re.I)   # secciones del servidor (con o sin versión)
_MDB_TLS = re.compile(r"^(\s*)(tls[_-]version)(\s*=\s*)('[^']*'|\"[^\"]*\"|[^#;\s][^#;]*?)(\s*(?:[#;].*)?)$", re.I)
_MDB_RST = re.compile(r"^\s*require[_-]secure[_-]transport\s*=", re.I)
_MDB_NUEVO = "TLSv1.2,TLSv1.3"


def proponer_mariadb(texto: str) -> Propuesta:
    p = Propuesta("mariadb", texto, texto)
    lineas = texto.splitlines(keepends=True)
    seccion = None          # None = antes de cualquier [sección]
    for i, l in enumerate(lineas):
        c, s = _partir(l)
        ms = _MDB_SECCION.match(c)
        if ms:
            seccion = ms.group(1).strip()
            continue
        if _MDB_RST.match(c):
            p.avisos.append(f"línea {i + 1}: `require_secure_transport` no existe en MariaDB (es de MySQL): no obliga a usar TLS. "
                            "En MariaDB exige TLS por usuario (`REQUIRE SSL` en `CREATE USER`/`ALTER USER`); es decisión a mano y no se escribe aquí.")
            continue
        m = _MDB_TLS.match(c)
        if not m:
            continue
        v = _limpio(m.group(4))
        toks = [t for t in re.split(r"[\s,:;]+", v) if t]
        viejos = bool({t.lower() for t in toks} & VIEJOS)
        if seccion is None or not _MDB_SERVIDOR.match(seccion):
            if viejos:
                donde = f"[{seccion}]" if seccion else "antes de cualquier sección"
                p.avisos.append(f"línea {i + 1}: `tls_version` con «{v}» está {donde}, que no es una sección del servidor ([mysqld], [mariadb], [mariadbd], [server]): no lo toco.")
            continue
        if not toks or any(t.lower() not in _RANGO for t in toks):
            p.avisos.append(f"línea {i + 1}: `tls_version` tiene un valor que no reconozco («{v}»): revísalo a mano.")
            p.a_mano = True
            continue
        if not viejos:
            continue
        crudo = m.group(4)
        nuevo = f"'{_MDB_NUEVO}'" if crudo.startswith("'") else f'"{_MDB_NUEVO}"' if crudo.startswith('"') else _MDB_NUEVO
        lineas[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{nuevo}{m.group(5)}{s}"
        p.cambios.append(f"tls_version (línea {i + 1}): «{crudo.strip()}» → «{nuevo}»")
    p.nuevo = "".join(lineas)
    if p.hay_cambios or p.a_mano:
        p.avisos.append("MariaDB lee `tls_version` al arrancar: reinicia tú el servicio. Si no pones `tls_version`, MariaDB ya usa TLSv1.2 y TLSv1.3 por defecto (por eso no se agrega la línea).")
        p.avisos.append("Solo para MariaDB. Si tu servidor es MySQL, no uses este arreglo: el nombre y los valores de `tls_version` de MySQL no están confirmados "
                        "en este proyecto y `require_secure_transport` (solo MySQL) es decisión a mano.")
        p.avisos.append(AVISO_RECARGA)
    return p


# ---------------------------------------------------------------- Java `java.security` (R17.6)
# Fuente (project docs, entrada R14.3 y R17.6; openjdk/jdk, `src/java.base/share/conf/security/java.security`, etiqueta jdk-27-ga):
# `jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, ...` y `jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer,
# RSA keySize < 1024, ...`: lista separada por comas, con continuaciones `\` (formato `java.util.Properties`: los comentarios son
# líneas que empiezan con `#` o `!`; no hay comentarios al final de la línea).
# Si la propiedad NO está en el archivo no se agrega: un archivo de reemplazo con solo esas entradas quitaría todo lo demás
# del valor por defecto del JDK. Solo se completa una lista que ya existe. Si la propiedad aparece varias veces vale la última.
_J_CLAVE = re.compile(r"^\s*(jdk\.tls\.disabledAlgorithms|jdk\.certpath\.disabledAlgorithms)\s*[=:]?\s*(.*)$")
_J_RSA = re.compile(r"^RSA\s+keySize\s*(<=?)\s*(\d+)$", re.I)


def _j_continua(linea: str) -> bool:
    """¿La línea física sigue en la siguiente? (cantidad impar de `\\` al final, sin contar el salto de línea)."""
    c = linea.rstrip("\r\n")
    return (len(c) - len(c.rstrip("\\"))) % 2 == 1


def _j_logicas(lineas: list[str]) -> list[tuple[int, int]]:
    """(primera, última) línea física de cada línea lógica."""
    out, i = [], 0
    while i < len(lineas):
        j = i
        while j + 1 < len(lineas) and _j_continua(lineas[j]):
            j += 1
        out.append((i, j))
        i = j + 1
    return out


def _j_valor(lineas: list[str], i: int, j: int, resto: str) -> list[str]:
    """Entradas de la lista (separadas por comas) de la línea lógica i..j."""
    partes = [resto.rstrip("\r\n")]
    for k in range(i + 1, j + 1):
        partes.append(lineas[k].rstrip("\r\n").lstrip(" \t\f"))
    txt = ""
    for n, p in enumerate(partes):
        txt += p[:-1] if n < len(partes) - 1 else p
    return [t.strip() for t in txt.split(",") if t.strip()]


def _j_tiene_sha1(entradas: list[str]) -> bool:
    return any(e.lower() == "sha1" or (e.lower().startswith("sha1 ") and "signedjar" not in e.lower()) for e in entradas)


def proponer_java(texto: str) -> Propuesta:
    p = Propuesta("java", texto, texto)
    lineas = texto.splitlines(keepends=True)
    ultima: dict[str, tuple[int, int, str]] = {}
    veces: dict[str, int] = {}
    for i, j in _j_logicas(lineas):
        c = lineas[i].lstrip(" \t\f")
        if c.startswith(("#", "!")):
            continue
        m = _J_CLAVE.match(lineas[i].rstrip("\r\n"))
        if m:
            ultima[m.group(1)] = (i, j, m.group(2))
            veces[m.group(1)] = veces.get(m.group(1), 0) + 1
    edits: list[tuple[int, int, str, list[str], str]] = []   # (i, j, clave, a_agregar, valor_tras_el_=)
    for clave, necesarios in (("jdk.tls.disabledAlgorithms", ("TLSv1", "TLSv1.1")),
                              ("jdk.certpath.disabledAlgorithms", ("SHA1", "RSA keySize < 2048"))):
        if clave not in ultima:
            p.avisos.append(f"`{clave}` no está en este archivo: no la agrego (un valor nuevo REEMPLAZA la lista completa del JDK y quitaría el resto "
                            "de las entradas). Si la quieres, cópiala desde el `java.security` de tu JDK y vuelve a correr `arreglar java`.")
            p.a_mano = True
            continue
        i, j, resto = ultima[clave]
        entradas = _j_valor(lineas, i, j, resto)
        bajos = {e.lower() for e in entradas}
        falta: list[str] = []
        for n in necesarios:
            if n == "RSA keySize < 2048":
                rsa = [(_J_RSA.match(e), e) for e in entradas if _J_RSA.match(e)]
                if any(int(m.group(2)) >= 2048 for m, _ in rsa):
                    continue
                if rsa:   # ya hay un límite menor: se sube el número en su sitio (edición mínima)
                    for k in range(i, j + 1):
                        nuevo_k = re.sub(r"(RSA\s+keySize\s*<=?\s*)(\d+)", lambda mm: mm.group(1) + "2048" if int(mm.group(2)) < 2048 else mm.group(0),
                                         lineas[k], flags=re.I)
                        if nuevo_k != lineas[k]:
                            lineas[k] = nuevo_k
                            p.cambios.append(f"{clave} (línea {k + 1}): «RSA keySize < {rsa[-1][0].group(2)}» → «RSA keySize < 2048»")
                    continue
                falta.append(n)
            elif n == "SHA1":
                if not _j_tiene_sha1(entradas):
                    falta.append(n)
            elif n.lower() not in bajos:
                falta.append(n)
        if veces[clave] > 1:
            p.avisos.append(f"`{clave}` aparece {veces[clave]} veces: en java.security vale la última; solo se revisa y cambia esa.")
        if falta:
            edits.append((i, j, clave, falta, resto))
    for i, j, clave, falta, resto in sorted(edits, reverse=True):
        ult = lineas[j]
        eol = ult[len(ult.rstrip("\r\n")):]
        cuerpo = ult.rstrip("\r\n")
        agregado = ", ".join(falta)
        if _j_valor(lineas, i, j, resto):
            if j > i:   # lista en varias líneas: las nuevas entradas van en una línea nueva con la misma sangría
                sangria = re.match(r"^[ \t]*", cuerpo).group(0)
                lineas[j] = cuerpo.rstrip() + ", \\" + (eol or "\n") + sangria + agregado + eol
            else:
                lineas[j] = cuerpo.rstrip() + ", " + agregado + eol
        else:
            lineas[j] = cuerpo.rstrip() + ("" if re.search(r"[=:]\s*$", cuerpo) else "=") + agregado + eol
        p.cambios.append(f"{clave} (línea {j + 1}): agrega {', '.join(falta)}")
    p.nuevo = "".join(lineas)
    if p.hay_cambios or p.a_mano:
        p.avisos.append("Puede romper conexiones con sistemas viejos: quien solo hable TLS 1.0/1.1 o presente certificados con SHA-1 o llaves RSA "
                        "menores de 2048 bits dejará de conectar. Pruébalo primero con `--copia` en un ambiente de pruebas.")
        p.avisos.append("Java lee `java.security` al arrancar la máquina virtual: reinicia tú las aplicaciones (no lo hago yo). "
                        "Si usas `-Djava.security.properties=...`, ese archivo puede reemplazar o sumar a esta lista.")
    return p
