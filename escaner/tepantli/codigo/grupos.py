"""Reglas de grupos de intercambio de llaves TLS fijados en el código (PQC-TLS-GRP-*).

Una lista EXPLÍCITA de grupos/curvas TLS reemplaza la que trae el lenguaje por defecto; si no incluye un
híbrido con ML-KEM (X25519MLKEM768), el tráfico de esa conexión no queda protegido contra "guardar hoy,
descifrar después", aunque la versión del lenguaje ya lo traiga.

- Go: `CurvePreferences` (lista de `tls.CurveID`). Go 1.24 trae `tls.X25519MLKEM768` y lo usa por defecto.
- Node: `ecdhCurve` (cadena con dos puntos). `'auto'` es el valor por defecto. OpenSSL 3.5 llega en Node 22.20.0,
  24.5.0 y 25.0.0 (la línea 20 sigue en OpenSSL 3.0).
- Python: `set_ecdh_curve` fija UNA curva clásica (no admite híbridos); `set_groups` (Python 3.15) acepta la lista.
- Java: `jdk.tls.namedGroups` como `System.setProperty(...)` y `SSLParameters.setNamedGroups(...)`. El híbrido es
  parte de los grupos por defecto desde JDK 27 (JEP 527). La forma `jdk.tls.namedGroups=...` / `-D...` en
  archivos de texto la revisa `servicios.py` (PQC-SVC-060/061).

Fuentes: project docs (R19.16 y R19.22). Solo lee texto, sin red. Rust (rustls `kx_groups`) y .NET no se tocan aquí.
Escrito desde cero para Tepantli.
"""
from __future__ import annotations

from .. import semaforo_uso as _uso   # O-076: grupos sin ML-KEM = intercambio sin PQ = rojo «alto»
import dataclasses
import re
from typing import Optional

from ..modelo import Hallazgo
from .iac import _Salida, limpiar_comentarios
from .lenguajes import sin_comentarios
from .reglas import _HIBRIDO_RE, IGNORAR

_APUNTA_ES = " Para ver el cambio exacto en tu archivo: `pqc-scan arreglar codigo ARCHIVO:LINEA` (solo sugiere, no escribe el original)."
_APUNTA_EN = " To see the exact change in your file: `pqc-scan arreglar codigo FILE:LINE` (it only suggests, it never writes the original)."

T: dict[str, tuple[str, str, str, str]] = {
    "GO": (
        "`CurvePreferences` fija una lista de curvas TLS sin `tls.X25519MLKEM768`: esa lista reemplaza la de Go, así que estas conexiones no usan el intercambio híbrido postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Con Go 1.24 o más nuevo, agrega `tls.X25519MLKEM768` al inicio de la lista y deja las curvas clásicas como respaldo, o borra `CurvePreferences` para usar el valor por defecto de Go (que ya lo incluye)." + _APUNTA_ES,
        "`CurvePreferences` sets a TLS curve list without `tls.X25519MLKEM768`: that list replaces Go's default, so these connections do not use the post-quantum hybrid exchange and traffic recorded today could be decrypted later.",
        "With Go 1.24 or newer, add `tls.X25519MLKEM768` at the start of the list and keep the classical curves as fallback, or remove `CurvePreferences` to use Go's default (which already includes it)." + _APUNTA_EN,
    ),
    "NODE": (
        "`ecdhCurve` fija una lista de curvas distinta de `'auto'` y sin `X25519MLKEM768`: reemplaza la lista por defecto de Node, así que estas conexiones no usan el intercambio híbrido postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Usa Node 22.20.0, 24.5.0, 25.0.0 o más nuevo (traen OpenSSL 3.5; la línea 20 sigue en OpenSSL 3.0) y pon `X25519MLKEM768` al inicio de la lista con las curvas clásicas como respaldo (`'X25519MLKEM768:X25519:prime256v1'`), o usa `'auto'`." + _APUNTA_ES,
        "`ecdhCurve` sets a curve list other than `'auto'` and without `X25519MLKEM768`: it replaces Node's default list, so these connections do not use the post-quantum hybrid exchange and traffic recorded today could be decrypted later.",
        "Use Node 22.20.0, 24.5.0, 25.0.0 or newer (they ship OpenSSL 3.5; the 20 line stays on OpenSSL 3.0) and put `X25519MLKEM768` first in the list with the classical curves as fallback (`'X25519MLKEM768:X25519:prime256v1'`), or use `'auto'`." + _APUNTA_EN,
    ),
    "PY_ECDH": (
        "`set_ecdh_curve` fija UNA sola curva clásica: no admite un grupo híbrido con ML-KEM, así que estas conexiones no usan el intercambio postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Con Python 3.15 o más nuevo y OpenSSL 3.5, cambia a `contexto.set_groups('X25519MLKEM768:X25519:prime256v1')` (en Python 3.14 solo existe `set_ecdh_curve`; ahí no hay forma de elegir el híbrido, y lo mejor es no fijar la curva) y quita `set_ecdh_curve`." + _APUNTA_ES,
        "`set_ecdh_curve` sets a SINGLE classical curve: it does not accept a hybrid ML-KEM group, so these connections do not use the post-quantum exchange and traffic recorded today could be decrypted later.",
        "With Python 3.15 or newer and OpenSSL 3.5, switch to `context.set_groups('X25519MLKEM768:X25519:prime256v1')` (Python 3.14 only has `set_ecdh_curve`; there is no way to pick the hybrid there, so it is best not to pin the curve) and remove `set_ecdh_curve`." + _APUNTA_EN,
    ),
    "PY_GROUPS": (
        "`set_groups` fija una lista de grupos TLS sin un híbrido con ML-KEM: estas conexiones no usan el intercambio postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Pon `X25519MLKEM768` al inicio de la lista y deja las clásicas como respaldo (requiere Python 3.15 u más nuevo, donde existe `set_groups`, y OpenSSL 3.5)." + _APUNTA_ES,
        "`set_groups` sets a TLS group list without a hybrid ML-KEM group: these connections do not use the post-quantum exchange and traffic recorded today could be decrypted later.",
        "Put `X25519MLKEM768` first in the list and keep the classical ones as fallback (needs Python 3.15 or newer, where `set_groups` exists, and OpenSSL 3.5)." + _APUNTA_EN,
    ),
    "JAVA": (
        "{d} fija la lista de grupos TLS de Java sin `X25519MLKEM768`: reemplaza la lista por defecto, así que estas conexiones no usan el intercambio híbrido postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Con JDK 27 o más nuevo (JEP 527 pone `X25519MLKEM768` primero en la lista por defecto), quita la lista fija; si necesitas fijarla, incluye `X25519MLKEM768` al inicio y deja las clásicas como respaldo. En versiones anteriores del JDK confirma que tu proveedor TLS soporta el híbrido." + _APUNTA_ES,
        "{d} sets Java's TLS group list without `X25519MLKEM768`: it replaces the default list, so these connections do not use the post-quantum hybrid exchange and traffic recorded today could be decrypted later.",
        "With JDK 27 or newer (JEP 527 puts `X25519MLKEM768` first in the default list), remove the pinned list; if you must pin it, include `X25519MLKEM768` first and keep the classical ones as fallback. On older JDKs confirm that your TLS provider supports the hybrid." + _APUNTA_EN,
    ),
    "RUBY": (
        "`{d}` fija la lista de grupos TLS de Ruby sin `X25519MLKEM768`: reemplaza la lista por defecto de OpenSSL, así que estas conexiones no usan el intercambio híbrido postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Con OpenSSL 3.5 o más nuevo en el sistema, pon `X25519MLKEM768` al inicio de la lista y deja las clásicas como respaldo (`'X25519MLKEM768:X25519:prime256v1'`), o quita la línea para usar el valor por defecto de OpenSSL. En la gema openssl 4.0.0 o más nueva `ecdh_curves=` es solo un alias viejo de `groups=` (ruby/openssl, History.md)." + _APUNTA_ES,
        "`{d}` sets Ruby's TLS group list without `X25519MLKEM768`: it replaces OpenSSL's default list, so these connections do not use the post-quantum hybrid exchange and traffic recorded today could be decrypted later.",
        "With OpenSSL 3.5 or newer on the system, put `X25519MLKEM768` first in the list and keep the classical ones as fallback (`'X25519MLKEM768:X25519:prime256v1'`), or remove the line to use OpenSSL's default. In the openssl gem 4.0.0 or newer `ecdh_curves=` is only an old alias of `groups=` (ruby/openssl, History.md)." + _APUNTA_EN,
    ),
    "ERL_GRUPOS": (
        "`supported_groups` fija la lista de grupos de TLS 1.3 sin un híbrido con ML-KEM: reemplaza la lista por defecto de Erlang/OTP (`ssl:groups(default)`), que desde OTP 28.3 incluye `x25519mlkem768` (`lib/ssl/src/tls_v1.erl`), así que estas conexiones no usan el intercambio híbrido postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Con OTP 28.3 o más nuevo, agrega `x25519mlkem768` al inicio de la lista y deja `x25519` y `secp256r1` como respaldo, o quita `supported_groups` para usar el valor por defecto de OTP. En OTP anterior a 28.3 no existe el híbrido: actualiza OTP primero." + _APUNTA_ES,
        "`supported_groups` sets the TLS 1.3 group list without a hybrid ML-KEM group: it replaces Erlang/OTP's default list (`ssl:groups(default)`), which since OTP 28.3 includes `x25519mlkem768` (`lib/ssl/src/tls_v1.erl`), so these connections do not use the post-quantum hybrid exchange and traffic recorded today could be decrypted later.",
        "With OTP 28.3 or newer, add `x25519mlkem768` at the start of the list and keep `x25519` and `secp256r1` as fallback, or remove `supported_groups` to use OTP's default. Before OTP 28.3 the hybrid does not exist: upgrade OTP first." + _APUNTA_EN,
    ),
    "ERL_ECCS": (
        "`eccs` fija las curvas de TLS 1.2 y anteriores (en `ssl.erl` es una opción de antes de TLS 1.3, `common_option_pre_tls13`): son solo curvas clásicas y no admite un híbrido con ML-KEM, así que estas conexiones no usan el intercambio postcuántico y el tráfico grabado hoy podría descifrarse después.",
        "Pasa las conexiones a TLS 1.3 (`{{versions, ['tlsv1.3']}}`) y, con OTP 28.3 o más nuevo, deja que use el valor por defecto de `supported_groups` (incluye `x25519mlkem768`) o ponlo al inicio de tu lista." + _APUNTA_ES,
        "`eccs` sets the curves for TLS 1.2 and older (in `ssl.erl` it is a pre-TLS 1.3 option, `common_option_pre_tls13`): they are classical curves only and it does not accept a hybrid ML-KEM group, so these connections do not use the post-quantum exchange and traffic recorded today could be decrypted later.",
        "Move the connections to TLS 1.3 (`{{versions, ['tlsv1.3']}}`) and, with OTP 28.3 or newer, let it use the default `supported_groups` (it includes `x25519mlkem768`) or put it first in your list." + _APUNTA_EN,
    ),
    "PQ": (
        "{d} incluye un grupo híbrido con ML-KEM. Bien hecho.",
        "Nada que cambiar. Mantén el respaldo clásico mientras lo necesiten los clientes viejos, y confirma que tu versión del lenguaje y OpenSSL 3.5 lo soportan (si no, la conexión puede fallar).",
        "{d} includes a hybrid ML-KEM group. Well done.",
        "Nothing to change. Keep the classical fallback while legacy clients need it, and confirm your language version and OpenSSL 3.5 support it (otherwise the connection may fail).",
    ),
    "NODE_AUTO": (
        "`ecdhCurve: 'auto'` es el valor por defecto de Node: en las versiones con OpenSSL 3.5 (22.20.0, 24.5.0, 25.0.0 y más nuevas) ya incluye el híbrido `X25519MLKEM768`.",
        "Nada que cambiar en esta línea. Confirma que corres Node 22.20.0, 24.5.0, 25.0.0 o más nuevo (la línea 20 sigue en OpenSSL 3.0 y no lo trae).",
        "`ecdhCurve: 'auto'` is Node's default: on versions with OpenSSL 3.5 (22.20.0, 24.5.0, 25.0.0 and newer) it already includes the `X25519MLKEM768` hybrid.",
        "Nothing to change on this line. Confirm you run Node 22.20.0, 24.5.0, 25.0.0 or newer (the 20 line stays on OpenSSL 3.0 and does not have it).",
    ),
    # Resumen para la ficha de la página de cobertura (REGLAS.md).
    "FICHA_SIN_PQ": (
        "Una lista EXPLÍCITA de grupos TLS reemplaza la del lenguaje y no incluye un híbrido con ML-KEM: Go `CurvePreferences` (Go 1.24 trae `tls.X25519MLKEM768`), Node `ecdhCurve` distinto de `'auto'` (OpenSSL 3.5 en 22.20.0, 24.5.0, 25.0.0), Python `set_ecdh_curve` o `set_groups` (3.15), Java `jdk.tls.namedGroups` o `setNamedGroups` (JEP 527, JDK 27), Ruby `groups=` o `ecdh_curves=` (OpenSSL 3.5) y Erlang/Elixir `supported_groups` o `eccs` (OTP 28.3).",
        "Pon `X25519MLKEM768` al inicio de la lista con las clásicas de respaldo, o quita la lista para usar el valor por defecto de versiones que lo traen. Usa `pqc-scan arreglar codigo ARCHIVO:LINEA`.",
        "An EXPLICIT TLS group list replaces the language default and has no hybrid ML-KEM group: Go `CurvePreferences` (Go 1.24 ships `tls.X25519MLKEM768`), Node `ecdhCurve` other than `'auto'` (OpenSSL 3.5 in 22.20.0, 24.5.0, 25.0.0), Python `set_ecdh_curve` or `set_groups` (3.15), Java `jdk.tls.namedGroups` or `setNamedGroups` (JEP 527, JDK 27), Ruby `groups=` or `ecdh_curves=` (OpenSSL 3.5) and Erlang/Elixir `supported_groups` or `eccs` (OTP 28.3).",
        "Put `X25519MLKEM768` first in the list with the classical ones as fallback, or remove the list to use the default of versions that ship it. Use `pqc-scan arreglar codigo FILE:LINE`.",
    ),
}


def _t(clave: str, **fmt) -> dict:
    es, arr_es, en, arr_en = T[clave]
    return {"explicacion_es": es.format(**fmt), "arreglo_es": arr_es.format(**fmt),
            "explicacion_en": en.format(**fmt), "arreglo_en": arr_en.format(**fmt)}


# --------------------------------------------------------------------------- extracción
_GO = re.compile(r"\bCurvePreferences\s*(?::|=)(?!=)")
_NODE = re.compile(r"""\becdhCurve\s*[:=]\s*(["'`])([^"'`\n]*)\1""")
_PY_ECDH = re.compile(r"""\.set_ecdh_curve\s*\(\s*(?:curve_name\s*=\s*)?(["'])([^"'\n]*)\1""")
_PY_GRP = re.compile(r"""\.set_groups\s*\(\s*(?:groups\s*=\s*)?(["'])([^"'\n]*)\1""")
_J_PROP = re.compile(r"""\bsetProperty\s*\(\s*"jdk\.tls\.namedGroups"\s*,\s*"([^"\n]*)\"""")
_J_SET = re.compile(r"\.setNamedGroups\s*\(")
_RB = re.compile(r"""\.(?P<api>groups|ecdh_curves)\s*=\s*(?:(?P<q>["'])(?P<s>[^"'\n]*)(?P=q)|%w[\[(](?P<w>[^\])\n]*)[\])]|\[(?P<a>[^\]\n]*)\])""")
_ERL = re.compile(r"""(?<![A-Za-z0-9_])(?P<api>supported_groups|eccs)\s*(?:,|:)\s*\[""")
_J_SYS = re.compile(r"""\bsetProperty\s*\(\s*"jdk\.tls\.namedGroups"\s*,""")


def _balanceado(lineas: list[str], i: int, desde: int, abre: str, cierra: str, tope: int = 20) -> Optional[tuple[str, int]]:
    """Texto entre `abre` y su `cierra` (balanceado) empezando en la línea i, columna `desde`; (texto, última línea)."""
    nivel, buf = 0, []
    for j in range(i, min(i + tope, len(lineas))):
        t = lineas[j][desde:] if j == i else lineas[j]
        for c in t:
            if c == abre:
                nivel += 1
                if nivel == 1:
                    continue
            elif c == cierra:
                nivel -= 1
                if nivel == 0:
                    return "".join(buf), j
            if nivel >= 1:
                buf.append(c)
        if nivel >= 1:
            buf.append("\n")
        elif j == i and nivel == 0 and not buf:
            return None  # el valor no es una lista literal (es una variable)
    return None


def _hit(s: _Salida, num: int, fin: int, regla: str, nivel: str, alg: str, fam: str, textos: dict, lenguaje: str,
         api: str) -> None:
    s.add(num, regla, nivel, alg, fam, "kem" if fam == "PQ" else "protocol", textos, lenguaje, api=api, hasta=fin)


# Nombres de grupos/curvas TLS que se ven en una lista real (R38: `x.groups = ["foo"]` de Arel/SQL no es TLS).
_NOMBRE_GRUPO = re.compile(r"x25519|x448|secp\d|prime\d|sect\d|brainpool|ffdhe|mlkem|kyber|\bP-?(?:256|384|521)\b|"
                           r"\bcurve\d|nist", re.IGNORECASE)


def _lista(s: _Salida, num: int, fin: int, valor: str, lenguaje: str, api: str, clave: str, **fmt) -> None:
    if lenguaje == "ruby" and not _NOMBRE_GRUPO.search(valor):
        return  # `.groups = [...]` genérico (SQL, permisos): sin nombres de grupos TLS no es una lista TLS
    if _HIBRIDO_RE.search(valor):
        _hit(s, num, fin, "PQC-TLS-GRP-002", "verde", "X25519MLKEM768", "PQ", _t("PQ", d=f"`{api}`"), lenguaje, api)
    else:
        _hit(s, num, fin, "PQC-TLS-GRP-001", _uso.nivel(_uso.SECRETO), "Grupos TLS sin híbrido ML-KEM", "TLS", _t(clave, **fmt),
             lenguaje, api)


def _go(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas):
        m = _GO.search(l)
        if not m:
            continue
        resto = l[m.end():]
        if "{" not in resto:
            continue  # variable o función: no se ve la lista
        r = _balanceado(lineas, i, m.end() + resto.index("{"), "{", "}")
        if r is None:
            continue
        _lista(s, i + 1, r[1] + 1, r[0], "go", "CurvePreferences", "GO")


def _node(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas):
        m = _NODE.search(l)
        if not m:
            continue
        v = m.group(2).strip()
        if v.lower() == "auto":
            _hit(s, i + 1, i + 1, "PQC-TLS-GRP-003", "verde", "ecdhCurve auto (por defecto)", "PQ", _t("NODE_AUTO"),
                 "js", "ecdhCurve")
        else:
            _lista(s, i + 1, i + 1, v, "js", "ecdhCurve", "NODE")


def _python(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas):
        m = _PY_GRP.search(l)
        if m:
            _lista(s, i + 1, i + 1, m.group(2), "python", "set_groups", "PY_GROUPS")
            continue
        m = _PY_ECDH.search(l)
        if m:
            _hit(s, i + 1, i + 1, "PQC-TLS-GRP-001", _uso.nivel(_uso.SECRETO), "Grupos TLS sin híbrido ML-KEM", "TLS",
                 _t("PY_ECDH"), "python", "set_ecdh_curve")


def _java(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas):
        m = _J_PROP.search(l)
        if m:
            _lista(s, i + 1, i + 1, m.group(1), "java", "jdk.tls.namedGroups", "JAVA", d="`jdk.tls.namedGroups`")
            continue
        if _J_SYS.search(l):
            continue  # el valor no es un literal (variable): no se ve la lista
        m = _J_SET.search(l)
        if m:
            r = _balanceado(lineas, i, m.end() - 1, "(", ")")
            if r is not None:
                _lista(s, i + 1, r[1] + 1, r[0], "java", "setNamedGroups", "JAVA", d="`setNamedGroups`")


def _ruby(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas):
        m = _RB.search(l)
        if not m:
            continue
        valor = next((m.group(g) for g in ("s", "w", "a") if m.group(g) is not None), "")
        _lista(s, i + 1, i + 1, valor, "ruby", m.group("api") + "=", "RUBY", d=m.group("api") + "=")


def _erlang(lineas: list[str], s: _Salida) -> None:
    for i, l in enumerate(lineas):
        for m in _ERL.finditer(l):
            if l.count('"', 0, m.start()) % 2:
                continue      # va dentro de un texto entre comillas
            r = _balanceado(lineas, i, m.end() - 1, "[", "]")
            if r is None:
                continue
            api = m.group("api")
            if api == "eccs":
                # eccs solo existe antes de TLS 1.3: nunca lleva un híbrido, así que siempre se avisa
                _hit(s, i + 1, r[1] + 1, "PQC-TLS-GRP-001", _uso.nivel(_uso.SECRETO), "Grupos TLS sin híbrido ML-KEM", "TLS",
                     _t("ERL_ECCS"), "erlang", "eccs")
            else:
                _lista(s, i + 1, r[1] + 1, r[0], "erlang", "supported_groups", "ERL_GRUPOS")


_PISTA = re.compile(r"CurvePreferences|ecdhCurve|set_ecdh_curve|set_groups|namedGroups|setNamedGroups"
                    r"|\.groups\s*=|\.ecdh_curves\s*=|supported_groups|eccs")
_PROPIAS = {".go": ("tf", _go), ".js": ("tf", _node), ".mjs": ("tf", _node), ".cjs": ("tf", _node),
            ".jsx": ("tf", _node), ".ts": ("tf", _node), ".tsx": ("tf", _node), ".mts": ("tf", _node),
            ".cts": ("tf", _node), ".py": ("hash", _python), ".pyw": ("hash", _python),
            ".java": ("tf", _java), ".kt": ("tf", _java), ".kts": ("tf", _java), ".scala": ("tf", _java),
            ".groovy": ("tf", _java), ".gradle": ("tf", _java),
            ".rb": ("hash", _ruby), ".rake": ("hash", _ruby),
            ".ex": ("hash", _erlang), ".exs": ("hash", _erlang), ".erl": ("erl", _erlang), ".hrl": ("erl", _erlang),
            ".escript": ("erl", _erlang)}


def revisar(texto: str, rel: str) -> list[Hallazgo]:
    """Hallazgos PQC-TLS-GRP-*. Cada uno lleva en `evidencia["hasta"]` la última línea de la lista."""
    n = rel.lower()
    i = n.rfind(".")
    estilo_f = _PROPIAS.get(n[i:]) if i >= 0 else None
    if estilo_f is None or not _PISTA.search(texto):
        return []
    estilo, f = estilo_f
    crudas = texto.splitlines()
    lineas = sin_comentarios(texto, "erlang") if estilo == "erl" else limpiar_comentarios(texto, estilo)
    s = _Salida(rel, crudas)
    f(lineas, s)
    return [h for h in s.hallazgos if not IGNORAR.search(crudas[(h.linea or 1) - 1])]


def combinar(salida: list[Hallazgo], grupos: list[Hallazgo]) -> list[Hallazgo]:
    """Suma los PQC-TLS-GRP-* a la lista sin repetir lo que las reglas genéricas ya dicen.

    - Si en la lista (de su primera a su última línea) ya hay un PQC-ECC-001/002 (rojo, curva clásica) o un
      PQC-PQ-001 (verde, híbrido), el hallazgo nuevo NO se agrega: se le suma su explicación a los existentes
      (`evidencia["grupos_tls"]` = id de la regla nueva) para que el lector vea el contexto completo.
    - En una lista que SÍ incluye el híbrido, las curvas clásicas de respaldo (ECC-001/002) no se marcan en rojo:
      ese es justo el arreglo recomendado. `ecdhCurve: 'auto'` tampoco se marca como ECDH suelto (ECC-003).
    """
    if not grupos:
        return salida
    nuevos: list[Hallazgo] = []
    for g in grupos:
        a, b = g.linea or 0, g.evidencia.get("hasta", g.linea) or 0
        en_rango = lambda h: h.archivo == g.archivo and a <= (h.linea or 0) <= b  # noqa: E731
        previos = [h for h in salida if en_rango(h) and h.regla in ("PQC-ECC-001", "PQC-ECC-002", "PQC-PQ-001")]
        g.evidencia.pop("hasta", None)
        if g.nivel == "verde":
            quitar = ("PQC-ECC-001", "PQC-ECC-002") + (("PQC-ECC-003",) if g.regla == "PQC-TLS-GRP-003" else ())
            salida = [h for h in salida if not (en_rango(h) and h.regla in quitar)]
            previos = [h for h in previos if h.regla == "PQC-PQ-001"]
        else:
            previos = [h for h in previos if h.regla != "PQC-PQ-001"]
        if not previos:
            nuevos.append(g)
            continue
        ids = {id(h) for h in previos}
        extra_es, extra_en = " " + g.explicacion_es, " " + g.explicacion_en
        salida = [dataclasses.replace(
            h, explicacion_es=h.explicacion_es + extra_es, explicacion_en=(h.explicacion_en or "") + extra_en,
            arreglo_es=h.arreglo_es + " " + g.arreglo_es, arreglo_en=(h.arreglo_en or "") + " " + g.arreglo_en,
            evidencia={**h.evidencia, "grupos_tls": g.regla}) if id(h) in ids else h for h in salida]
    return salida + nuevos
