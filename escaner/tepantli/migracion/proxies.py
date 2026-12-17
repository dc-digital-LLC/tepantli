"""R19.48: `arreglar tls` para Envoy (`ecdh_curves`) y Traefik (`curvePreferences`).

Solo se hace un cambio con fuente: AGREGAR X25519MLKEM768 a la lista que la persona ya escribió, dejando las
curvas clásicas (los clientes viejos siguen entrando). No se toca nada más. Si la lista no se reconoce, no se
cambia y queda como guía (`a_mano`).

Fuentes (repos oficiales, Apache-2.0, solo lectura; detalle en project docs):
- Envoy: `api/envoy/extensions/transport_sockets/tls/v3/common.proto` y `changelogs/1.40.0.yaml`.
- Traefik: `CHANGELOG.md` (v3.5.0) y `docs/content/migrate/v3.md` (v3.8.1).
"""
from __future__ import annotations

import re

from .tls import Propuesta, _partir

NOMBRE = "X25519MLKEM768"

AV_ENVOY = ("Envoy 1.40.0 o más nuevo ya ofrece X25519MLKEM768 por defecto (changelogs/1.40.0.yaml); una lista "
            "`ecdh_curves` escrita a mano reemplaza ese valor por defecto. Desde qué versión de Envoy se puede "
            "escribir X25519MLKEM768 en la lista: por confirmar. Envoy tiene que estar compilado con BoringSSL "
            "reciente. Valida con `envoy --mode validate -c ARCHIVO` antes de recargar.")
AV_TRAEFIK = ("Traefik incorporó X25519MLKEM768 en v3.5.0 (que se pueda escribir en `curvePreferences` desde esa versión: por confirmar) y los demás nombres postcuánticos "
              "(SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024) desde v3.8.1 (CHANGELOG.md y "
              "docs/content/migrate/v3.md de traefik/traefik). Si no escribes `curvePreferences`, Traefik usa los "
              "valores por defecto de Go, que ya traen el híbrido. Las opciones TLS no se pueden poner en etiquetas "
              "(labels); solo `serversTransports`. Prueba con una copia de la configuración antes de aplicar.")
AV_SIN_LISTA = "No se encontró una lista de curvas que se pueda cambiar con seguridad; sigue la guía de la ficha."


def _lista(lineas: list[str], i: int, inline_re: re.Pattern, bloque_re: re.Pattern, valor: str, primero: bool) -> bool:
    """Agrega `valor` a la lista que empieza en la línea i. Devuelve si cambió algo."""
    c, s = _partir(lineas[i])
    m = inline_re.search(c)
    if m:   # [a, b] en la misma línea
        items = m.group(2).strip()
        if valor.lower() in items.lower():
            return False
        comilla = '"' if '"' in items else ("'" if "'" in items else "")
        nuevo = f"{comilla}{valor}{comilla}"
        items2 = f"{nuevo}, {items}" if primero and items else (f"{items}, {nuevo}" if items else nuevo)
        lineas[i] = c[:m.start(2)] + items2 + c[m.end(2):] + s
        return True
    if c.rstrip().endswith(":") or re.search(r":\s*$", c):   # bloque YAML con "- x"
        j = i + 1
        primero_j = None
        ultimo = None
        while j < len(lineas):
            mb = bloque_re.match(lineas[j])
            if not mb:
                if lineas[j].strip() and not lineas[j].lstrip().startswith("#"):
                    break
                j += 1
                continue
            if primero_j is None:
                primero_j = j
            ultimo = j
            if valor.lower() in mb.group(3).lower():
                return False
            j += 1
        if primero_j is None:
            return False
        mb = bloque_re.match(lineas[primero_j])
        sal = "\r\n" if lineas[primero_j].endswith("\r\n") else "\n"
        nueva = f"{mb.group(1)}- {valor}{sal}"
        lineas.insert(primero_j if primero else ultimo + 1, nueva)
        return True
    return False


_BLOQUE = re.compile(r"^(\s*)-(\s+)(.*?)\s*$")


def proponer_envoy(texto: str) -> Propuesta:
    p = Propuesta("envoy", texto, texto)
    lineas = texto.splitlines(keepends=True)
    inline = re.compile(r"(ecdh_?[cC]urves\s*:\s*\[)([^\]]*)(\])")
    i = 0
    while i < len(lineas):
        c, _ = _partir(lineas[i])
        if re.match(r"^\s*(?:-\s+)?ecdh_?[cC]urves\s*:", c):
            if _lista(lineas, i, inline, _BLOQUE, NOMBRE, primero=True):
                p.cambios.append("se agrega X25519MLKEM768 a ecdh_curves")
        i += 1
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append(AV_ENVOY)
    else:
        p.avisos.append(AV_SIN_LISTA)
    p.a_mano = not p.hay_cambios and bool(re.search(r"ecdh_?curves", texto, re.I))
    return p


def proponer_traefik(texto: str) -> Propuesta:
    p = Propuesta("traefik", texto, texto)
    lineas = texto.splitlines(keepends=True)
    yaml_inline = re.compile(r"(curvePreferences\s*:\s*\[)([^\]]*)(\])")
    toml = re.compile(r"(curvePreferences\s*=\s*\[)([^\]]*)(\])")
    i = 0
    while i < len(lineas):
        c, s = _partir(lineas[i])
        hecho = False
        if re.match(r"^\s*curvePreferences\s*[:=]", c):
            hecho = _lista(lineas, i, toml if "=" in c.split("[")[0] else yaml_inline, _BLOQUE, NOMBRE, primero=False)
        elif re.search(r"traefik\.(?:http|tcp)\.serverstransports\.[\w.-]+\.curvepreferences", c, re.I):
            m = re.search(r"(curvepreferences\s*[=:]\s*[\"']?)([^\"'\s]+)", c, re.I)
            if m and NOMBRE.lower() not in m.group(2).lower():
                lineas[i] = c[:m.end(2)] + "," + NOMBRE + c[m.end(2):] + s
                hecho = True
        if hecho:
            p.cambios.append("se agrega X25519MLKEM768 a curvePreferences")
        i += 1
    p.nuevo = "".join(lineas)
    if p.hay_cambios:
        p.avisos.append(AV_TRAEFIK)
    else:
        p.avisos.append(AV_SIN_LISTA)
    p.a_mano = not p.hay_cambios and bool(re.search(r"curvepreferences", texto, re.I))
    return p
