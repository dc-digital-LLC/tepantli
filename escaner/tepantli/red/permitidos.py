"""Lista de servidores propios de la empresa (`--permitidos ARCHIVO`).

Un host por línea: nombre exacto (`web.ejemplo.com`), comodín `*.ejemplo.com` (solo subdominios; no el dominio
solo), una IP (`10.0.0.5`) o una red CIDR (`10.0.0.0/24`). Las líneas vacías y las que empiezan con `#` se ignoran.

Regla de seguridad: se compara contra el host TAL COMO LO ESCRIBIÓ LA PERSONA. Aquí nunca se resuelve DNS: un
nombre no pasa por una red CIDR aunque al resolverse caiga dentro, ni una IP pasa por un nombre.
Solo biblioteca estándar; no abre ninguna conexión.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

MAX_BYTES = 1_000_000
_ETIQUETA = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$")


class PermitidosInvalido(ValueError):
    pass


def _normal(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _nombre_valido(n: str) -> bool:
    return bool(n) and len(n) <= 253 and all(_ETIQUETA.match(e) for e in n.split("."))


def _ip(texto: str):
    try:
        return ipaddress.ip_address(texto)
    except ValueError:
        return None


@dataclass
class Permitidos:
    ruta: str = ""
    nombres: set[str] = field(default_factory=set)
    comodines: list[str] = field(default_factory=list)       # base sin "*." (ya en minúsculas)
    ips: set = field(default_factory=set)
    redes: list = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.nombres) + len(self.comodines) + len(self.ips) + len(self.redes)

    def permite(self, host: str) -> bool:
        h = _normal(host)
        if not h:
            return False
        ip = _ip(h)
        if ip is not None:
            return ip in self.ips or any(ip in r for r in self.redes if r.version == ip.version)
        if h in self.nombres:
            return True
        # comodín: solo subdominios. "ejemplo.com.evil.com" y "evilejemplo.com" no terminan en ".ejemplo.com".
        return any(h.endswith("." + base) and len(h) > len(base) + 1 and _nombre_valido(h) for base in self.comodines)

    def fuera(self, hosts) -> list[str]:
        return [h for h in hosts if not self.permite(h)]


def cargar(ruta: str) -> Permitidos:
    try:
        with open(ruta, "rb") as f:
            crudo = f.read(MAX_BYTES + 1)
    except OSError as e:
        raise PermitidosInvalido(f"no se pudo leer la lista de permitidos {ruta}: {e.strerror or e}. "
                                 "No se escaneó nada.") from None
    if len(crudo) > MAX_BYTES:
        raise PermitidosInvalido(f"la lista de permitidos {ruta} es demasiado grande (máximo {MAX_BYTES} bytes). "
                                 "No se escaneó nada.")
    try:
        texto = crudo.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise PermitidosInvalido(f"la lista de permitidos {ruta} no es texto UTF-8. No se escaneó nada.") from None
    p = Permitidos(ruta=ruta)
    for n, linea in enumerate(texto.splitlines(), 1):
        t = linea.split("#", 1)[0].strip()
        if not t:
            continue
        if len(t.split()) > 1:
            raise PermitidosInvalido(f"{ruta}, línea {n}: un solo host por línea (se encontró «{t}»). No se escaneó nada.")
        low = t.lower()
        try:
            if "/" in low:
                p.redes.append(ipaddress.ip_network(low, strict=False))
            elif low.startswith("*."):
                base = _normal(low[2:])
                if not _nombre_valido(base) or "." not in base:
                    raise ValueError
                p.comodines.append(base)
            elif _ip(low) is not None:
                p.ips.add(_ip(low))
            elif _nombre_valido(_normal(low)):
                p.nombres.add(_normal(low))
            else:
                raise ValueError
        except ValueError:
            raise PermitidosInvalido(
                f"{ruta}, línea {n}: entrada no válida «{t}». Usa un host (web.ejemplo.com), un comodín "
                "(*.ejemplo.com), una IP o una red CIDR (10.0.0.0/24), sin puerto. No se escaneó nada.") from None
    if not len(p):
        raise PermitidosInvalido(f"la lista de permitidos {ruta} está vacía (sin hosts, solo comentarios o líneas en blanco). "
                                 "No se escaneó nada.")
    return p


def verificar(p: Permitidos, objetivos: list[str]) -> None:
    """Rechaza, antes de conectar, todo objetivo (host tal como se escribió) que no esté en la lista."""
    malos = []
    for h in objetivos:
        if h not in malos and not p.permite(h):
            malos.append(h)
    if malos:
        raise PermitidosInvalido(
            f"{len(malos)} objetivo(s) fuera de la lista de permitidos ({p.ruta}), no se escaneó nada: "
            f"{', '.join(malos)}. Motivo: no coinciden con ninguna entrada de la lista (nombre exacto, *.dominio, "
            "IP o red CIDR); el nombre se compara tal como lo escribiste, sin resolver DNS.")
