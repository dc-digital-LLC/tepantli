"""Tomcat `server.xml`: protocolos TLS en los `<SSLHostConfig>` (edición mínima del texto XML).

- `protocols` con versiones viejas (SSLv2Hello, SSLv3, TLSv1, TLSv1.1) o `all` -> `TLSv1.2+TLSv1.3`.
  Solo se cambia el valor del atributo: se conservan comentarios, orden, atributos, comillas, sangría y LF/CRLF.
  Si el `<SSLHostConfig>` no trae `protocols` no se agrega nada (el valor por defecto de tu versión: por confirmar).
- Grupos (R14.3, confirmado): atributo `groups` de `<SSLHostConfig>`, lista separada por comas y con mayúsculas/minúsculas
  exactas; se agrega `X25519MLKEM768,x25519,secp256r1` o se antepone `X25519MLKEM768` a la lista que ya haya.
  Fuente y versiones (Tomcat 9.0.110 / 10.1.47 / 11.0.12 en adelante): project docs, entrada R14.3.
- JDK / OpenSSL: con los conectores NIO/NIO2 (JSSE) manda el JDK (X25519MLKEM768 en JSSE desde JDK 27); con el conector OpenSSL
  hace falta OpenSSL 3.5+.
Los `<SSLHostConfig>` dentro de comentarios `<!-- -->` se ignoran. No se usa biblioteca XML para no reescribir el archivo.
"""
from __future__ import annotations

import re

from .tls import Propuesta

PROTOCOLOS = "TLSv1.2+TLSv1.3"
GRUPOS_TOMCAT = "X25519MLKEM768,x25519,secp256r1"
PQ = "x25519mlkem768"
VIEJOS = {"sslv2hello", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "all"}
_TAG = re.compile(r"<SSLHostConfig\b[^>]*>", re.S)
_COMENTARIO = re.compile(r"<!--.*?-->", re.S)
_GROUPS = re.compile(r"(\bgroups\s*=\s*)([\"'])(.*?)\2", re.S)
_PROTOCOLS = re.compile(r"(\bprotocols\s*=\s*)([\"'])(.*?)\2", re.S)


def _tokens(valor: str) -> list[str]:
    return [t for t in re.split(r"[+,\s]+", valor) if t]


def proponer_tomcat(texto: str) -> Propuesta:
    p = Propuesta("tomcat", texto, texto)
    comentarios = [(m.start(), m.end()) for m in _COMENTARIO.finditer(texto)]
    activos = [m for m in _TAG.finditer(texto) if not any(a <= m.start() < b for a, b in comentarios)]
    nuevo = texto
    sin_protocols = 0
    for m in reversed(activos):          # de atrás hacia adelante: los índices anteriores no se mueven
        tag = m.group(0)
        linea = texto.count("\n", 0, m.start()) + 1
        nuevo_tag = tag
        mg = _GROUPS.search(nuevo_tag)
        if mg and PQ not in mg.group(3).lower():
            viejo = mg.group(3).strip()
            valor = "X25519MLKEM768" + ("," + viejo if viejo else "")
            nuevo_tag = nuevo_tag[:mg.start(3)] + valor + nuevo_tag[mg.end(3):]
            p.cambios.append(f"SSLHostConfig (línea {linea}) groups: «{viejo}» → «{valor}»")
        elif not mg:
            nuevo_tag = nuevo_tag.replace("<SSLHostConfig", f'<SSLHostConfig groups="{GRUPOS_TOMCAT}"', 1)
            p.cambios.append(f"SSLHostConfig (línea {linea}) groups: (nuevo) «{GRUPOS_TOMCAT}»")
        mp = _PROTOCOLS.search(nuevo_tag)
        if mp:
            valor = mp.group(3)
            if {t.lower() for t in _tokens(valor)} & VIEJOS:
                nuevo_tag = nuevo_tag[:mp.start(3)] + PROTOCOLOS + nuevo_tag[mp.end(3):]
                p.cambios.append(f"SSLHostConfig (línea {linea}) protocols: «{valor}» → «{PROTOCOLOS}»")
        else:
            sin_protocols += 1
        if nuevo_tag != tag:
            nuevo = nuevo[:m.start()] + nuevo_tag + nuevo[m.end():]
    p.cambios.reverse()
    p.nuevo = nuevo
    if activos:
        p.avisos.append("`groups` (confirmado en la documentación de Tomcat): existe desde Tomcat 9.0.110, 10.1.47 y 11.0.12; en una "
                        "versión más vieja no se aplica: actualiza antes. Los nombres distinguen mayúsculas y minúsculas. Si no se "
                        "define, vale la propiedad de sistema `jdk.tls.namedGroups`.")
        p.avisos.append("Qué librería manda: con los conectores NIO/NIO2 (JSSE) decide el JDK; X25519MLKEM768 está en JSSE desde JDK 27 "
                        "(con un JDK anterior el grupo se ignora y se usan los clásicos). Con el conector OpenSSL hace falta OpenSSL 3.5 "
                        "o más nuevo. Comprueba después con `pqc-scan red HOST:8443`.")
        p.avisos.append("Los nombres clásicos de la lista (`x25519`, `secp256r1`) son los de JSSE; con el conector OpenSSL el nombre "
                        "equivalente puede ser otro: por confirmar. Valida la copia y prueba en un Tomcat de pruebas antes de reiniciar "
                        "(lo reinicias tú).")
        if sin_protocols:
            p.avisos.append(f"{sin_protocols} `<SSLHostConfig>` sin `protocols`: no agrego nada solo; sin él Tomcat usa `all` "
                            "(incluye TLS 1.0 y 1.1): decide tú el valor.")
            if not p.hay_cambios:
                p.a_mano = True
    return p
