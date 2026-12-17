"""Reglas de malla de servicios y proxys (PQC-MALLA-*): Istio, Envoy, Linkerd, Traefik y Caddy.

Solo lee texto, sin red. Archivos: YAML, JSON, TOML, `.conf`/plantillas y `Caddyfile`. Las llaves se
buscan al principio de la línea (un texto de ejemplo dentro de una cadena o un comentario no marca).

Nombres de opciones y valores confirmados en las fuentes oficiales (R14.6; ver project docs y
the pending-items list §19): istio/api, envoyproxy/envoy, linkerd/website, traefik/traefik y caddyserver/caddy.

Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import re
from typing import Optional

from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .reglas import _HIBRIDO_RE, IGNORAR

# Traefik acepta también `MLKEM1024` (solo postcuántico); cuenta como grupo ML-KEM igual que los híbridos.
_PQ_RE = re.compile(r"MLKEM[-_]?(?:512|768|1024)", re.I)


def _con_pq(items: list[str]) -> bool:
    return any(_HIBRIDO_RE.search(x) or _PQ_RE.search(x) for x in items)


T: dict[str, tuple[str, str, str, str]] = {
    "MTLS_DISABLE": (
        "{d} está en `DISABLE`: el tráfico entre servicios de la malla viaja sin cifrar y sin identidad, así que quien tenga acceso a la red del clúster lo puede leer o cambiar.",
        "Usa `STRICT`. `PERMISSIVE` solo mientras migras cargas que aún no tienen el proxy; prueba tus servicios antes de aplicarlo.",
        "{d} is `DISABLE`: traffic between mesh services travels unencrypted and without identity, so anyone with access to the cluster network can read or change it.",
        "Use `STRICT`. Use `PERMISSIVE` only while you migrate workloads that do not have the proxy yet; test your services before applying it.",
    ),
    "MTLS_PERMISSIVE": (
        "{d} está en `PERMISSIVE`: el servicio acepta tráfico cifrado y también sin cifrar, y un atacante dentro del clúster puede usar la vía sin cifrar.",
        "Cuando todas las cargas ya tengan el proxy, pasa a `STRICT`.",
        "{d} is `PERMISSIVE`: the service accepts both encrypted and plaintext traffic, and an attacker inside the cluster can use the plaintext path.",
        "Once every workload has the proxy, move to `STRICT`.",
    ),
    "DR_DISABLE": (
        "{d} está en `DISABLE`: los clientes que usan esta regla hablan con el servicio sin cifrar, aunque la malla pueda cifrar.",
        "Usa `ISTIO_MUTUAL` (la malla pone los certificados) o `SIMPLE`/`MUTUAL` si el destino es externo.",
        "{d} is `DISABLE`: clients using this rule talk to the service unencrypted, even though the mesh could encrypt.",
        "Use `ISTIO_MUTUAL` (the mesh provides the certificates) or `SIMPLE`/`MUTUAL` if the destination is external.",
    ),
    "AUTO_MTLS_OFF": (
        "{d} está en `false`: la malla ya no elige sola el cifrado mutuo entre servicios, y cada destino que no lo pida a mano puede quedar sin cifrar.",
        "Quita la línea (el valor normal es activado) o revisa que cada regla de destino pida `ISTIO_MUTUAL`.",
        "{d} is `false`: the mesh no longer picks mutual TLS between services by itself, and any destination that does not ask for it by hand can end up unencrypted.",
        "Remove the line (the normal value is on) or check that every destination rule asks for `ISTIO_MUTUAL`.",
    ),
    "PROTO_VIEJO": (
        "{d} permite {v} como versión mínima: protocolo viejo con fallas conocidas que además no puede usar intercambio postcuántico.",
        "Pon TLS 1.2 como mínimo (ideal: 1.3) y prueba tus clientes y servicios.",
        "{d} allows {v} as the minimum version: a legacy protocol with known flaws that also cannot use post-quantum key exchange.",
        "Set TLS 1.2 as the minimum (ideally 1.3) and test your clients and services.",
    ),
    "PROTO_MAXIMO": (
        "{d} limita el máximo a {v}: sin TLS 1.3 no hay intercambio de llaves postcuántico (ML-KEM híbrido), y el tráfico grabado hoy podría descifrarse después.",
        "Quita el máximo o súbelo a TLS 1.3.",
        "{d} caps the maximum at {v}: without TLS 1.3 there is no post-quantum key exchange (hybrid ML-KEM), and traffic recorded today could be decrypted later.",
        "Remove the maximum or raise it to TLS 1.3.",
    ),
    "CURVAS_SIN_PQ": (
        "{d} fija las curvas de TLS sin el híbrido X25519MLKEM768: al fijar la lista a mano se pierde el intercambio postcuántico y el tráfico grabado hoy podría descifrarse después con una computadora cuántica.",
        "Agrega un grupo híbrido con ML-KEM (por ejemplo `X25519MLKEM768`) a la lista y deja el respaldo clásico para clientes viejos (requiere una versión del programa que lo acepte), o quita la línea para usar los valores por defecto del programa.{nota_es}",
        "{d} sets the TLS curves without the X25519MLKEM768 hybrid: pinning the list by hand drops post-quantum key exchange, and traffic recorded today could be decrypted later by a quantum computer.",
        "Add a hybrid ML-KEM group (for example `X25519MLKEM768`) to the list and keep the classical fallback for old clients (needs a program version that accepts it), or remove the line to use the program's defaults.{nota_en}",
    ),
    "CIFRADOS_DEBILES": (
        "{d} incluye cifrados débiles ({v}): CBC con SHA-1, 3DES, RC4 o NULL. No es un problema cuántico, es de hoy, y aplica a TLS 1.2 o menor.",
        "Deja solo cifrados AEAD (`ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`) o quita la lista para usar los valores por defecto del programa; prueba antes con clientes viejos.",
        "{d} includes weak ciphers ({v}): CBC with SHA-1, 3DES, RC4 or NULL. It is not a quantum problem, it is a problem today, and applies to TLS 1.2 or below.",
        "Keep only AEAD ciphers (`ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`) or remove the list to use the program's defaults; test with old clients first.",
    ),
    "ISTIO_PQC": (
        "{d} está en `pqc`: Istio exige TLS 1.3 y el intercambio híbrido `X25519MLKEM768` en el tráfico entre proxies, en el TLS normal de los gateways y en el servidor xDS de Istiod (desde Istio 1.27; en modo ambient debe ponerse en pilot y en el ztunnel). Bien hecho.",
        "Nada que cambiar. Los clientes que no hablen TLS 1.3 con el híbrido van a fallar: pruébalo antes de usarlo en producción.",
        "{d} is `pqc`: Istio enforces TLS 1.3 and the `X25519MLKEM768` hybrid exchange for traffic between proxies, regular TLS on gateways and the Istiod xDS server (since Istio 1.27; in ambient mode it must be set on pilot and on ztunnel). Well done.",
        "Nothing to change. Clients that do not speak TLS 1.3 with the hybrid will fail: test before using it in production.",
    ),
    "GRUPO_PQ": (
        "{d} incluye un grupo híbrido con ML-KEM. Bien hecho.",
        "Nada que cambiar. Mantén el respaldo clásico mientras lo necesiten los clientes viejos.",
        "{d} includes a hybrid ML-KEM group. Well done.",
        "Nothing to change. Keep the classical fallback while legacy clients need it.",
    ),
    "CADDY_VIEJO": (
        "{d} pide {v} de mínimo, pero Caddy ya no acepta ese valor: la configuración falla al cargar (`unsupported protocol_min`). Es un resto de una configuración vieja o una intención equivocada.",
        "Quita el valor o pon `tls1.2` (el predeterminado) o `tls1.3`. Revisa que quien pidió TLS viejo para un cliente antiguo no dependa de eso.",
        "{d} asks for {v} as the minimum, but Caddy no longer accepts that value: the configuration fails to load (`unsupported protocol_min`). It is a leftover of an old configuration or a wrong intention.",
        "Remove the value or use `tls1.2` (the default) or `tls1.3`. Check that nobody asked for old TLS for a legacy client and still depends on it.",
    ),
    "LINKERD_FUERA": (
        "{d} está en `disabled`: esta carga queda fuera de la malla y su tráfico no lleva el cifrado mutuo automático.",
        "Quita la anotación (o ponla en `enabled`) para que el proxy cifre el tráfico, y revisa que la carga no necesite estar fuera.",
        "{d} is `disabled`: this workload stays out of the mesh and its traffic does not get automatic mutual TLS.",
        "Remove the annotation (or set it to `enabled`) so the proxy encrypts the traffic, and check the workload really needs to stay out.",
    ),
    "LINKERD_SKIP": (
        "{d} hace que el tráfico de esos puertos se salte el proxy: viaja sin el cifrado mutuo de la malla.",
        "Quita los puertos de la lista siempre que se pueda. Si deben quedar, que el propio servicio cifre ese tráfico (TLS propio).",
        "{d} makes traffic on those ports bypass the proxy: it travels without the mesh's mutual TLS.",
        "Remove the ports from the list whenever possible. If they must stay, make the service itself encrypt that traffic (its own TLS).",
    ),
    "LINKERD_ABIERTA": (
        "{d} permite tráfico de cualquier dirección (`0.0.0.0/0`) sin exigir identidad: acepta clientes sin cifrado mutuo.",
        "Limita las redes a las que de verdad deben entrar, o exige identidades con `MeshTLSAuthentication`.",
        "{d} allows traffic from any address (`0.0.0.0/0`) without requiring identity: it accepts clients without mutual TLS.",
        "Limit the networks to those that really must connect, or require identities with `MeshTLSAuthentication`.",
    ),
}


NOTAS = {   # lo confirmado en los repos oficiales de cada programa (R14.6 y R19.48; ver project docs)
    "envoy": (" En Envoy el híbrido es parte de los valores por defecto desde la versión 1.40.0 (changelogs/1.40.0.yaml); una lista `ecdh_curves` fija los reemplaza. Desde qué versión se puede escribir a mano en la lista: por confirmar.",
              " In Envoy the hybrid is part of the defaults since version 1.40.0 (changelogs/1.40.0.yaml); a fixed `ecdh_curves` list replaces them. Since which version it can be written by hand in the list: to be confirmed."),
    "traefik": (" En Traefik, fijar `curvePreferences` reemplaza los valores por defecto de Go (que ya traen el híbrido para clientes TLS 1.3); Go ignora el orden de la lista. `X25519MLKEM768` llegó en Traefik v3.5.0 y los nombres postcuánticos se aceptan en `curvePreferences` desde v3.8.1.",
                " In Traefik, setting `curvePreferences` replaces the Go defaults (which already include the hybrid for TLS 1.3 clients); Go ignores the order of the list. `X25519MLKEM768` arrived in Traefik v3.5.0 and the post-quantum names are accepted in `curvePreferences` since v3.8.1."),
    "istio": (" En Istio, `COMPLIANCE_POLICY=pqc` (desde 1.27) fuerza TLS 1.3 y `X25519MLKEM768` en los proxies Envoy y el ztunnel; `ecdhCurves` de un Gateway existe desde 1.32.0 y el de `meshConfig.tlsDefaults` solo cuenta para tráfico que no es ISTIO_MUTUAL (`meshMTLS` no lo respeta).",
              " In Istio, `COMPLIANCE_POLICY=pqc` (since 1.27) enforces TLS 1.3 and `X25519MLKEM768` in the Envoy proxies and ztunnel; a Gateway's `ecdhCurves` exists since 1.32.0 and the one in `meshConfig.tlsDefaults` only applies to non-ISTIO_MUTUAL traffic (`meshMTLS` does not respect it)."),
    "consul": (" En Consul, `ecdh_curves` del config entry `mesh` (`TLS.Incoming` y `TLS.Outgoing`) existe desde la versión 2.1.0 y acepta `X25519MLKEM768`, `X25519`, `P-256`, `P-384` y `P-521`; si puede negociarse TLS 1.2, deja `P-256` en la lista (los certificados de la malla son ECDSA P-256).",
               " In Consul, `ecdh_curves` of the `mesh` config entry (`TLS.Incoming` and `TLS.Outgoing`) exists since version 2.1.0 and accepts `X25519MLKEM768`, `X25519`, `P-256`, `P-384` and `P-521`; if TLS 1.2 can be negotiated, keep `P-256` in the list (mesh certificates are ECDSA P-256)."),
    "caddy": (" En Caddy el valor por defecto de `curves` ya incluye `x25519mlkem768` desde la versión 2.10.0 (Go 1.24); la 2.9.1 no lo traía.",
              " In Caddy the default for `curves` already includes `x25519mlkem768` since version 2.10.0 (Go 1.24); 2.9.1 did not have it."),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    if clave == "CURVAS_SIN_PQ":
        nota = NOTAS.get(fmt.pop("prog", ""), ("", ""))
        fmt.setdefault("nota_es", nota[0])
        fmt.setdefault("nota_en", nota[1])
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- utilidades
_EXT = (".yaml", ".yml", ".json", ".toml", ".hcl", ".conf", ".cfg", ".tpl", ".tmpl", ".j2", ".caddyfile", ".txt", ".config")
_PISTAS = ("mtls", "mode:", "minprotocolversion", "enableautomtls", "tls_minimum_protocol_version", "tls_maximum_protocol_version",
           "tlsminimumprotocolversion", "tlsmaximumprotocolversion", "ecdh_curves", "ecdhcurves", "linkerd.io", "networkauthentication",
           "minversion", "maxversion", "curvepreferences", "protocols", "curves", "cipher_suites", "ciphersuites",
           "compliance_policy", "tls_min_version", "tlsminversion", "maxprotocolversion", "max_protocol_version", "tls_max_version")


def es_candidato(rel: str, texto: str) -> bool:
    n = rel.lower().rsplit("/", 1)[-1]
    if not (n.endswith(_EXT) or "." not in n or n.startswith("caddyfile")):
        return False
    low = texto.lower()
    return any(p in low for p in _PISTAS)


def _clave(nombre: str, valor: str = r"(.*?)") -> re.Pattern:
    """`clave: valor`, `"clave": "valor"` o `clave = "valor"` al principio de la línea (o tras un `- `)."""
    return re.compile(r"^\s*(?:-\s+)?[\"']?(" + nombre + r")[\"']?\s*[:=]\s*" + valor + r"\s*,?\s*$", re.I)


def _valor(v: str) -> str:
    return v.strip().strip(",").strip("\"'").strip()


def _lista(lineas: list[str], i: int, valor_inline: str) -> tuple[list[str], list[int]]:
    """Elementos de una lista YAML/JSON/TOML que empieza en la línea `i` (0-based)."""
    texto = valor_inline.strip()
    ocupa = [i + 1]
    if texto and not texto.startswith("["):
        return [_valor(x) for x in re.split(r"[,\s]+", texto) if _valor(x)], ocupa
    corriente = texto
    if "[" in texto and "]" not in texto:
        j = i + 1
        while j < len(lineas) and j < i + 200:
            corriente += " " + lineas[j]
            ocupa.append(j + 1)
            if "]" in lineas[j]:
                break
            j += 1
    elif not texto:
        base = len(lineas[i]) - len(lineas[i].lstrip())
        j = i + 1
        while j < len(lineas):
            l = lineas[j]
            if not l.strip():
                j += 1
                continue
            if re.match(r"^\s*-\s+", l) and len(l) - len(l.lstrip()) >= base:
                corriente += " " + re.sub(r"^\s*-\s+", "", l)
                ocupa.append(j + 1)
                j += 1
                continue
            break
    items = [_valor(x) for x in re.split(r"[\s,\[\]]+", corriente) if _valor(x)]
    return items, ocupa


def _s(s: _Salida, num: int, regla: str, nivel: str, alg: str, fam: str, textos: dict, formato: str,
       clave: str, ocupa: list[int], cubiertas: set[int]) -> None:
    prim = "kem" if fam == "PQ" else ("mtls" if fam == "MTLS" else "protocol")
    s.add(num, regla, nivel, alg, fam, prim, textos, formato, directiva=clave)
    cubiertas.update(ocupa)


def _docs(lineas: list[str]) -> list[tuple[int, int]]:
    """Rangos (inicio, fin) de los documentos YAML separados por `---` (índices de línea, fin exclusivo)."""
    cortes = [i for i, l in enumerate(lineas) if l.startswith("---")]
    lim = [0] + cortes + [len(lineas)]
    return [(a, b) for a, b in zip(lim, lim[1:]) if b > a]


_KIND = re.compile(r"^\s*[\"']?kind[\"']?\s*:\s*[\"']?([A-Za-z]+)", re.I)


def _tipo_doc(lineas: list[str], a: int, b: int) -> str:
    for l in lineas[a:b]:
        m = _KIND.match(l)
        if m:
            return m.group(1)
    return ""


# --------------------------------------------------------------------------- Istio
_MODE = _clave("mode", r"[\"']?(\w+)[\"']?")
_MIN_ISTIO = _clave("minProtocolVersion", r"[\"']?(\w+)[\"']?")
_AUTO_MTLS = _clave("enableAutoMtls", r"[\"']?(\w+)[\"']?")
_ISTIO_VIEJO = {"tlsv1_0": "TLS 1.0", "tlsv1_1": "TLS 1.1"}


def _istio(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for a, b in _docs(lineas):
        tipo = _tipo_doc(lineas, a, b)
        for i in range(a, b):
            m = _MODE.match(lineas[i])
            if not m:
                continue
            v = m.group(2).upper()
            if tipo == "PeerAuthentication":
                if v == "DISABLE":
                    _s(s, i + 1, "PQC-MALLA-001", "rojo", "mTLS apagado (Istio)", "MTLS",
                       _t("MTLS_DISABLE", d="`mtls.mode`"), "istio", "mtls.mode", [i + 1], cub)
                elif v == "PERMISSIVE":
                    _s(s, i + 1, "PQC-MALLA-002", "amarillo", "mTLS permisivo (Istio)", "MTLS",
                       _t("MTLS_PERMISSIVE", d="`mtls.mode`"), "istio", "mtls.mode", [i + 1], cub)
            elif tipo == "DestinationRule" and v == "DISABLE":
                _s(s, i + 1, "PQC-MALLA-003", "rojo", "TLS apagado en DestinationRule", "MTLS",
                   _t("DR_DISABLE", d="`trafficPolicy.tls.mode`"), "istio", "tls.mode", [i + 1], cub)
    for i, l in enumerate(lineas):
        m = _MIN_ISTIO.match(l)
        if m and m.group(2).lower() in _ISTIO_VIEJO:
            _s(s, i + 1, "PQC-MALLA-004", "rojo", _ISTIO_VIEJO[m.group(2).lower()], "TLS",
               _t("PROTO_VIEJO", d="`minProtocolVersion`", v=_ISTIO_VIEJO[m.group(2).lower()]), "istio", "minProtocolVersion", [i + 1], cub)
        m = _AUTO_MTLS.match(l)
        if m and m.group(2).lower() == "false":
            _s(s, i + 1, "PQC-MALLA-005", "amarillo", "enableAutoMtls apagado", "MTLS",
               _t("AUTO_MTLS_OFF", d="`enableAutoMtls`"), "istio", "enableAutoMtls", [i + 1], cub)


# --------------------------------------------------------------------------- Envoy (y ecdhCurves de Istio)
_ENVOY_MIN = _clave("tls_minimum_protocol_version|tlsMinimumProtocolVersion|tls_min_version|TLSMinVersion", r"[\"']?(\w+)[\"']?")
_ENVOY_MAX = _clave("tls_maximum_protocol_version|tlsMaximumProtocolVersion|maxProtocolVersion|max_protocol_version|tls_max_version|TLSMaxVersion", r"[\"']?(\w+)[\"']?")
_ENVOY_CURVAS = _clave("ecdh_curves|ecdhCurves", r"(.*?)")
_CIFRADOS = _clave("cipher_suites|cipherSuites|CipherSuites", r"(.*?)")
_DEBIL_CS = re.compile(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5|-SHA1?$|_SHA$|-SHA\b(?!\d)", re.I)
_COMPLIANCE = re.compile(r"COMPLIANCE_POLICY[\"']?\s*[:=]\s*[\"']?([\w\-]+)", re.I)


def _contexto(lineas: list[str]) -> str:
    t = "\n".join(lineas)
    if re.search(r"istio|meshConfig|tlsDefaults", t, re.I):
        return "istio"
    if re.search(r"consul|^\s*[\"']?kind[\"']?\s*[:=]\s*[\"']?mesh\b|^\s*[\"']?(?:incoming|outgoing)[\"']?\s*[:={]", t, re.I | re.M):
        return "consul"
    return "envoy"
_ENVOY_VIEJO = {"tlsv1_0": "TLS 1.0", "tlsv1_1": "TLS 1.1"}
_ENVOY_SIN13 = {"tlsv1_0": "TLS 1.0", "tlsv1_1": "TLS 1.1", "tlsv1_2": "TLS 1.2"}


def _envoy(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    ctx = _contexto(lineas)
    for i, l in enumerate(lineas):
        m = _ENVOY_MIN.match(l)
        if m and m.group(2).lower() in _ENVOY_VIEJO:
            v = _ENVOY_VIEJO[m.group(2).lower()]
            _s(s, i + 1, "PQC-MALLA-010", "rojo", v, "TLS", _t("PROTO_VIEJO", d=f"`{m.group(1)}`", v=v), "envoy", m.group(1), [i + 1], cub)
            continue
        m = _ENVOY_MAX.match(l)
        if m and m.group(2).lower() in _ENVOY_SIN13:
            v = _ENVOY_SIN13[m.group(2).lower()]
            _s(s, i + 1, "PQC-MALLA-011", _uso.nivel(_uso.SECRETO), f"Máximo {v}", "TLS", _t("PROTO_MAXIMO", d=f"`{m.group(1)}`", v=v), "envoy", m.group(1), [i + 1], cub)
            continue
        m = _ENVOY_CURVAS.match(l)
        if m:
            items, ocupa = _lista(lineas, i, m.group(2))
            if not items:
                continue
            d = f"`{m.group(1)}`"
            if _con_pq(items):
                _s(s, i + 1, "PQC-MALLA-013", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d=d), "envoy", m.group(1), ocupa, cub)
            else:
                _s(s, i + 1, "PQC-MALLA-012", _uso.nivel(_uso.SECRETO), "Curvas sin híbrido (Envoy/Istio)", "TLS", _t("CURVAS_SIN_PQ", d=d, prog=ctx),
                   "envoy", m.group(1), ocupa, cub)
            continue
        m = _CIFRADOS.match(l)
        if m:
            items, ocupa = _lista(lineas, i, m.group(2))
            malos = [x for x in items if _DEBIL_CS.search(x)]
            if malos:
                _s(s, i + 1, "PQC-MALLA-014", "amarillo", "Cifrados débiles (malla)", "TLS",
                   _t("CIFRADOS_DEBILES", d=f"`{m.group(1)}`", v=", ".join(malos[:4])), "envoy", m.group(1), ocupa, cub)
            continue
        val = None
        m = _COMPLIANCE.search(l)
        if m:
            val = m.group(1)
        elif re.match(r"^\s*(?:-\s*)?name\s*:\s*[\"']?COMPLIANCE_POLICY[\"']?\s*$", l, re.I):   # `- name: ...` y `value: pqc` debajo
            for j in range(i + 1, min(i + 3, len(lineas))):
                mv = re.match(r"^\s*value\s*:\s*[\"']?([\w\-]+)", lineas[j], re.I)
                if mv:
                    val = mv.group(1)
                    break
        if val and val.lower() == "pqc":
            _s(s, i + 1, "PQC-MALLA-008", "verde", "COMPLIANCE_POLICY=pqc", "PQ", _t("ISTIO_PQC", d="`COMPLIANCE_POLICY`"),
               "istio", "COMPLIANCE_POLICY", [i + 1], cub)


# --------------------------------------------------------------------------- Linkerd
_LK_INJECT = re.compile(r"^\s*[\"']?linkerd\.io/inject[\"']?\s*[:=]\s*[\"']?(\w+)", re.I)
_LK_SKIP = re.compile(r"^\s*[\"']?config\.linkerd\.io/skip-(?:inbound|outbound)-ports[\"']?\s*[:=]\s*[\"']?([^\"'\s][^\"']*)", re.I)
_LK_CIDR = re.compile(r"^\s*(?:-\s*)?[\"']?cidr[\"']?\s*[:=]\s*[\"']?(0\.0\.0\.0/0|::/0)[\"']?\s*,?\s*$", re.I)


def _linkerd(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = _LK_INJECT.match(l)
        if m and m.group(1).lower() == "disabled":
            _s(s, i + 1, "PQC-MALLA-020", "amarillo", "Linkerd: carga fuera de la malla", "MTLS",
               _t("LINKERD_FUERA", d="`linkerd.io/inject`"), "linkerd", "linkerd.io/inject", [i + 1], cub)
            continue
        m = _LK_SKIP.match(l)
        if m:
            d = "`" + l.strip().lstrip("-").strip().split(":")[0].strip("\"' ") + "`"
            _s(s, i + 1, "PQC-MALLA-021", "amarillo", "Linkerd: puertos fuera del proxy", "MTLS",
               _t("LINKERD_SKIP", d=d), "linkerd", "skip-ports", [i + 1], cub)
    for a, b in _docs(lineas):
        if _tipo_doc(lineas, a, b) != "NetworkAuthentication":
            continue
        for i in range(a, b):
            if _LK_CIDR.match(lineas[i]):
                _s(s, i + 1, "PQC-MALLA-022", "amarillo", "Linkerd: NetworkAuthentication abierta", "MTLS",
                   _t("LINKERD_ABIERTA", d="`NetworkAuthentication`"), "linkerd", "NetworkAuthentication", [i + 1], cub)


# --------------------------------------------------------------------------- Traefik
_TR_MIN = _clave("minVersion", r"[\"']?(VersionTLS1[0-3])[\"']?")
_TR_MAX = _clave("maxVersion", r"[\"']?(VersionTLS1[0-3])[\"']?")
_TR_CURVAS = _clave("curvePreferences", r"(.*?)")
_TR_VIEJO = {"versiontls10": "TLS 1.0", "versiontls11": "TLS 1.1"}
_TR_SIN13 = {**_TR_VIEJO, "versiontls12": "TLS 1.2"}


# Etiquetas (labels) de Docker/Compose/ECS: solo `traefik.http|tcp|udp.*` se leen de las etiquetas (label.go de Traefik),
# así que los `tls.options` NO se pueden poner en etiquetas; sí `serversTransports.<n>.curvePreferences` (conexión al backend).
_TR_ETIQUETA = re.compile(r"^\s*(?:-\s+)?[\"']?(?:LABEL\s+|--label\s+)?[\"']?"
                          r"(traefik\.(?:http|tcp)\.serverstransports\.[^.=:\s\"']+\.curvepreferences(?:\[\d+\])?)"
                          r"[\"']?\s*[=:]\s*[\"']?([^\"'\n]*?)[\"']?\s*,?\s*$", re.I)


def _traefik(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = _TR_ETIQUETA.match(l)
        if m:
            items = [x for x in re.split(r"[,\s]+", m.group(2)) if x]
            if not items:
                continue
            d = f"`{m.group(1)}`"
            if _con_pq(items):
                _s(s, i + 1, "PQC-MALLA-032", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d=d), "traefik-etiqueta", m.group(1), [i + 1], cub)
            else:
                _s(s, i + 1, "PQC-MALLA-031", _uso.nivel(_uso.SECRETO), "Curvas sin híbrido (Traefik)", "TLS", _t("CURVAS_SIN_PQ", d=d, prog="traefik"),
                   "traefik-etiqueta", m.group(1), [i + 1], cub)
            continue
        m = _TR_MIN.match(l)
        if m and m.group(2).lower() in _TR_VIEJO:
            v = _TR_VIEJO[m.group(2).lower()]
            _s(s, i + 1, "PQC-MALLA-030", "rojo", v, "TLS", _t("PROTO_VIEJO", d="`minVersion`", v=v), "traefik", "minVersion", [i + 1], cub)
            continue
        m = _TR_MAX.match(l)
        if m and m.group(2).lower() in _TR_SIN13:
            v = _TR_SIN13[m.group(2).lower()]
            _s(s, i + 1, "PQC-MALLA-033", _uso.nivel(_uso.SECRETO), f"Máximo {v}", "TLS", _t("PROTO_MAXIMO", d="`maxVersion`", v=v), "traefik", "maxVersion", [i + 1], cub)
            continue
        m = _TR_CURVAS.match(l)
        if m:
            items, ocupa = _lista(lineas, i, m.group(2))
            if not items:
                continue
            if _con_pq(items):
                _s(s, i + 1, "PQC-MALLA-032", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d="`curvePreferences`"), "traefik",
                   "curvePreferences", ocupa, cub)
            else:
                _s(s, i + 1, "PQC-MALLA-031", _uso.nivel(_uso.SECRETO), "Curvas sin híbrido (Traefik)", "TLS", _t("CURVAS_SIN_PQ", d="`curvePreferences`", prog="traefik"),
                   "traefik", "curvePreferences", ocupa, cub)


# --------------------------------------------------------------------------- Caddy
_CD_PROTO = re.compile(r"^\s*protocols\s+(tls\S*(?:\s+tls\S*)?)\s*(?:\{|$)", re.I)
_CD_CURVAS = re.compile(r"^\s*curves\s+(\S.*?)\s*$", re.I)
_CD_VIEJO = {"tls1.0": "TLS 1.0", "tls1.1": "TLS 1.1"}
_CD_SIN13 = {**_CD_VIEJO, "tls1.2": "TLS 1.2"}


def _caddy(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    for i, l in enumerate(lineas):
        m = _CD_PROTO.match(l)
        if m:
            toks = [t.lower() for t in m.group(1).split()]
            if toks[0] in _CD_VIEJO:
                v = _CD_VIEJO[toks[0]]
                _s(s, i + 1, "PQC-MALLA-040", "amarillo", v, "TLS", _t("CADDY_VIEJO", d="`protocols`", v=v), "caddy", "protocols", [i + 1], cub)
            elif len(toks) == 2 and toks[1] in _CD_SIN13:
                v = _CD_SIN13[toks[1]]
                _s(s, i + 1, "PQC-MALLA-043", _uso.nivel(_uso.SECRETO), f"Máximo {v}", "TLS", _t("PROTO_MAXIMO", d="`protocols`", v=v), "caddy", "protocols", [i + 1], cub)
            continue
        m = _CD_CURVAS.match(l)
        if m and not l.lstrip().lower().startswith("curves {"):
            if _con_pq([m.group(1)]):
                _s(s, i + 1, "PQC-MALLA-042", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d="`curves`"), "caddy", "curves", [i + 1], cub)
            else:
                _s(s, i + 1, "PQC-MALLA-041", _uso.nivel(_uso.SECRETO), "Curvas sin híbrido (Caddy)", "TLS", _t("CURVAS_SIN_PQ", d="`curves`", prog="caddy"),
                   "caddy", "curves", [i + 1], cub)


_CD_JSON_CURVAS = _clave("curves", r"(.*?)")


def _caddy_json(lineas: list[str], s: _Salida, cub: set[int]) -> None:
    """`curves` dentro de `connection_policies` del JSON de Caddy (lista de textos, por ejemplo ["x25519", "secp256r1"])."""
    for i, l in enumerate(lineas):
        m = _CD_JSON_CURVAS.match(l)
        if not m:
            continue
        items, ocupa = _lista(lineas, i, m.group(2))
        if not items:
            continue
        if _con_pq(items):
            _s(s, i + 1, "PQC-MALLA-042", "verde", "X25519MLKEM768", "PQ", _t("GRUPO_PQ", d="`curves`"), "caddy-json", "curves", ocupa, cub)
        else:
            _s(s, i + 1, "PQC-MALLA-041", _uso.nivel(_uso.SECRETO), "Curvas sin híbrido (Caddy)", "TLS", _t("CURVAS_SIN_PQ", d="`curves`", prog="caddy"),
               "caddy-json", "curves", ocupa, cub)


# --------------------------------------------------------------------------- entrada
def es_caddyfile(rel: str) -> bool:
    n = rel.lower().rsplit("/", 1)[-1]
    return n == "caddyfile" or n.startswith("caddyfile.") or n.endswith(".caddyfile")


def revisar(texto: str, rel: str) -> tuple[list[Hallazgo], set[int]]:
    """(hallazgos PQC-MALLA-*, líneas que cubren las reglas: el motor no les aplica las genéricas)."""
    if not es_candidato(rel, texto):
        return [], set()
    crudas = texto.splitlines()
    s = _Salida(rel, crudas)
    cub: set[int] = set()
    lineas = limpiar_comentarios(texto, "hash")
    if es_caddyfile(rel):
        _caddy(lineas, s, cub)
    else:
        _istio(lineas, s, cub)
        _envoy(lineas, s, cub)
        _linkerd(lineas, s, cub)
        if re.search(r"traefik|VersionTLS1|curvePreferences|kind\s*:\s*(?:TLSOption|ServersTransport)", texto, re.I):
            _traefik(lineas, s, cub)
        if rel.lower().endswith(".json") and "connection_policies" in texto:
            _caddy_json(lineas, s, cub)
    hs = [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]
    return hs, cub
