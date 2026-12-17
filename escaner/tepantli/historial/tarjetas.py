"""Tarjetas del panel (R35, O-063; project docs): tres arriba del semáforo y una de salud del escaneo.

1. «Tu criptografía ya postcuántica»: porcentaje con su tendencia (sale del historial que ya existe).
2. «Cobertura»: qué se revisó y qué no (y cuánto se saltó o no se pudo leer).
3. «Anti-patrones y listo para cambiar»: patrones que vuelven cara la próxima migración, y un eje aparte
   «sí / no / no se sabe» según las versiones de OpenSSL, OpenSSH y Java.
4. «Salud del escaneo» (va después del semáforo): qué falló al leer, qué se saltó, cuánto duró y qué tan viejo es el último escaneo bueno.

Todo local: solo lee lo que ya está en el historial (y, si existe, un `versiones.json` que escribe la propia empresa).
Sin red, sin JavaScript, sin código del cliente (solo regla, algoritmo, ruta y línea). No es una certificación:
«no se sabe» siempre gana sobre una suposición. Solo biblioteca estándar.
"""
from __future__ import annotations

import datetime as _dt
import html
import re

from . import estado_actual, normalizar
from ..texto_seguro import controles

DIAS_VIEJO = 30   # un escaneo bueno de más de 30 días hace que el semáforo se vea mejor de lo que está
MAX_PUNTOS = 12
MAX_EJEMPLOS = 3
MAX_VERSION = 40

# Algoritmos postcuánticos (NIST FIPS 203/204/205) y los híbridos que ya existen en OpenSSH/TLS.
_PQ = re.compile(r"ml[-_ ]?kem|ml[-_ ]?dsa|slh[-_ ]?dsa|kyber|dilithium|sphincs|sntrup", re.I)

# Anti-patrones: (clave, reglas exactas, familias). Solo cuentan los que siguen pendientes (no verdes) y son de producción.
ANTIPATRONES = (
    ("grupos_fijos", {"PQC-TLS-GRP-001", "PQC-IAC-002"}, set()),
    ("hash_roto", set(), {"MD5", "SHA1"}),
    ("openssl_fijo", {"PQC-DEP-003"}, set()),
    ("llaves_scripts", set(), {"OSSL", "SCR"}),
)

# Umbrales de «listo para cambiar»; fuentes y estado «por confirmar» en project docs.
UMBRALES = {"openssl": (3, 5), "openssh": (9, 0), "java": (27,)}
NO_APLICA = {"n/a", "na", "no aplica", "ninguno", "none", "not applicable"}

T = {
    "es": {
        "tarjetas": "Resumen rápido",
        "pq_t": "Tu criptografía ya postcuántica",
        "pq_pct": "{pct}% ya postcuántica", "pq_base": "{pq} de {base} usos de criptografía revisados en producción",
        "pq_sin": "Todavía no hay usos de criptografía revisados: no se sabe.",
        "pq_nota": "Cuenta solo lo que el escáner reconoce como ML-KEM, ML-DSA, SLH-DSA o un híbrido; lo verde que sigue siendo clásico no suma.",
        "pq_sube": "▲ subió {n} puntos desde {fecha}", "pq_baja": "▼ bajó {n} puntos desde {fecha}",
        "pq_igual": "■ sin cambio desde {fecha}", "pq_un": "Primer punto del historial: aún no hay tendencia.",
        "pq_hist": "Historial (fecha: %)",
        "cob_t": "Cobertura: qué se revisó y qué no",
        "cob_rev": "Revisado", "cob_no": "Sin revisar", "cob_ninguno": "(nada todavía)",
        "tipos": {"codigo": "Código y dependencias", "red": "Servidores, certificados y dominios", "proveedores": "Proveedores de México"},
        "cob_falta": "Falta: {x}", "cob_completo": "No falta ningún tipo de revisión.",
        "cob_saltado": "{n} archivo(s) o capa(s) se saltaron sin leerse.",
        "cob_fallo": "{n} cosa(s) no se pudieron leer.",
        "cob_obj": "{tipo}: {obj} ({fecha})",
        "ap_t": "Anti-patrones y listo para cambiar",
        "ap_lista": "Anti-patrones encontrados",
        "ap_ninguno": "Ninguno de los anti-patrones que buscamos.",
        "ap": {"grupos_fijos": "Grupos de TLS fijados sin híbrido ML-KEM", "hash_roto": "Huellas MD5 o SHA-1 en el código",
               "openssl_fijo": "OpenSSL anterior a 3.5 fijado en el proyecto", "llaves_scripts": "Llaves o protocolos viejos escritos en scripts"},
        "ap_n": "{n} hallazgo(s)",
        "listo_t": "Listo para cambiar",
        "listo": {"si": "SÍ", "no": "NO", "no_se_sabe": "NO SE SABE"},
        "ver_archivo": "Estas versiones las dice un archivo del propio proyecto (.pqc/versiones.json); Tepantli no las midió. Revísalas antes de cambiar.",
        "listo_exp": {"si": "Las versiones que declaraste ya traen intercambio postcuántico.",
                      "no": "Alguna versión es anterior a la mínima: primero hay que actualizarla.",
                      "no_se_sabe": "Falta conocer alguna versión: escríbela en .pqc/versiones.json (por ejemplo {\"openssl\": \"3.5\", \"openssh\": \"9.9\", \"java\": \"n/a\"})."},
        "comp": {"openssl": "OpenSSL", "openssh": "OpenSSH", "java": "Java"},
        "comp_estado": {"si": "sí", "no": "no", "no_se_sabe": "no se sabe", "no_aplica": "no aplica"},
        "comp_min": "mínimo {v}", "comp_ver": "versión {v}", "comp_sin": "sin dato",
        "listo_nota": "Es una guía por versión, no una promesa: confirma cada una con tu proveedor.",
        "sal_t": "Salud del escaneo",
        "sal_sub": "Qué tan al día y completo está lo que ves en el semáforo.",
        "sal_cols": ["Objetivo", "Último escaneo", "Último escaneo bueno", "Estado", "No se pudo leer", "Se saltó", "Duración"],
        "sal_ok": "al día", "sal_viejo": "viejo (más de {n} días)", "sal_fallo": "sin escaneo bueno",
        "sal_aviso": "El semáforo puede verse mejor de lo que está: {n} objetivo(s) con datos viejos o incompletos.",
        "sal_todo": "Todos los escaneos están al día y completos.",
        "sal_sin": "Todavía no hay escaneos: no se sabe.",
        "seg": "{s} s", "desconocida": "—",
    },
    "en": {
        "tarjetas": "Quick summary",
        "pq_t": "Your cryptography that is already post-quantum",
        "pq_pct": "{pct}% already post-quantum", "pq_base": "{pq} of {base} cryptography uses reviewed in production",
        "pq_sin": "No cryptography uses reviewed yet: unknown.",
        "pq_nota": "It counts only what the scanner recognizes as ML-KEM, ML-DSA, SLH-DSA or a hybrid; green items that are still classical do not add up.",
        "pq_sube": "▲ up {n} points since {fecha}", "pq_baja": "▼ down {n} points since {fecha}",
        "pq_igual": "■ no change since {fecha}", "pq_un": "First point in the history: no trend yet.",
        "pq_hist": "History (date: %)",
        "cob_t": "Coverage: what was reviewed and what was not",
        "cob_rev": "Reviewed", "cob_no": "Not reviewed", "cob_ninguno": "(nothing yet)",
        "tipos": {"codigo": "Code and dependencies", "red": "Servers, certificates and domains", "proveedores": "Mexican providers"},
        "cob_falta": "Missing: {x}", "cob_completo": "No kind of review is missing.",
        "cob_saltado": "{n} file(s) or layer(s) were skipped without being read.",
        "cob_fallo": "{n} item(s) could not be read.",
        "cob_obj": "{tipo}: {obj} ({fecha})",
        "ap_t": "Anti-patterns and ready to switch",
        "ap_lista": "Anti-patterns found",
        "ap_ninguno": "None of the anti-patterns we look for.",
        "ap": {"grupos_fijos": "Pinned TLS groups without a hybrid ML-KEM group", "hash_roto": "MD5 or SHA-1 hashes in the code",
               "openssl_fijo": "OpenSSL older than 3.5 pinned in the project", "llaves_scripts": "Old keys or protocols written in scripts"},
        "ap_n": "{n} finding(s)",
        "listo_t": "Ready to switch",
        "listo": {"si": "YES", "no": "NO", "no_se_sabe": "UNKNOWN"},
        "ver_archivo": "These versions come from a file in the project itself (.pqc/versiones.json); Tepantli did not measure them. Check them before changing anything.",
        "listo_exp": {"si": "The versions you declared already include post-quantum key exchange.",
                      "no": "Some version is older than the minimum: update it first.",
                      "no_se_sabe": "A version is missing: write it in .pqc/versiones.json (for example {\"openssl\": \"3.5\", \"openssh\": \"9.9\", \"java\": \"n/a\"})."},
        "comp": {"openssl": "OpenSSL", "openssh": "OpenSSH", "java": "Java"},
        "comp_estado": {"si": "yes", "no": "no", "no_se_sabe": "unknown", "no_aplica": "not applicable"},
        "comp_min": "minimum {v}", "comp_ver": "version {v}", "comp_sin": "no data",
        "listo_nota": "This is a per-version guide, not a promise: confirm each one with your vendor.",
        "sal_t": "Scan health",
        "sal_sub": "How current and complete what you see in the traffic light is.",
        "sal_cols": ["Target", "Last scan", "Last good scan", "Status", "Could not read", "Skipped", "Duration"],
        "sal_ok": "up to date", "sal_viejo": "old (more than {n} days)", "sal_fallo": "no good scan",
        "sal_aviso": "The traffic light may look better than it is: {n} target(s) with old or incomplete data.",
        "sal_todo": "All scans are up to date and complete.",
        "sal_sin": "There are no scans yet: unknown.",
        "seg": "{s} s", "desconocida": "—",
    },
}


def _t(idioma: str) -> dict:
    return T["en" if idioma == "en" else "es"]


def _e(x) -> str:
    return html.escape(controles(str(x)), quote=True)


# --- criterios sobre hallazgos -------------------------------------------------------------------------------------
def _ev(h: dict) -> dict:
    ev = h.get("evidencia")
    return ev if isinstance(ev, dict) else {}


def _produccion(h: dict) -> bool:
    return h.get("contexto", "produccion") == "produccion"


def _saltado(h: dict) -> bool:
    return _ev(h).get("saltado") is True or str(h.get("regla", "")).startswith("PQC-INFO-")


def _fallo_lectura(h: dict) -> bool:
    """No se pudo leer: llave o certificado ilegible, error al conectar/leer o una capa de imagen dañada."""
    ev = _ev(h)
    return (h.get("algoritmo") == "ilegible" or str(h.get("regla", "")) in ("PQC-CERT-000", "PQC-PGP-011")
            or "error" in ev or ev.get("motivo") == "capa_ilegible")


def _cuantos(h: dict) -> int:
    n = _ev(h).get("cuantos")
    return n if isinstance(n, int) and not isinstance(n, bool) and 0 < n < 10_000_000 else 1


def es_pq(h: dict) -> bool:
    from ..reportes.plan import familia_hallazgo
    return h.get("nivel") == "verde" and (familia_hallazgo(h) == "PQ" or bool(_PQ.search(f"{h.get('algoritmo', '')} {h.get('regla', '')}")))


def _usos(hs: list[dict]) -> list[dict]:
    """Usos de criptografía en producción (sin los avisos del propio escaneo)."""
    return [h for h in hs if _produccion(h) and not _saltado(h) and not _fallo_lectura(h)
            and h.get("nivel") in ("rojo", "amarillo", "verde")]


def _hallazgos(escaneos: list[dict]) -> list[dict]:
    return [h for e in escaneos for h in e.get("hallazgos", [])]


# --- 1. porcentaje ya postcuántico y su tendencia ------------------------------------------------------------------
def porcentaje(hs: list[dict]) -> tuple[int, int] | None:
    """(postcuánticos, total de usos) o None si no hay usos revisados."""
    usos = _usos(hs)
    return (sum(1 for h in usos if es_pq(h)), len(usos)) if usos else None


def _estado_en(escaneos: list[dict], t: str) -> list[dict]:
    ultimo: dict[tuple, dict] = {}
    for e in escaneos:
        if e["fecha"] <= t and e.get("tipo") != "proveedores":
            ultimo[(e["tipo"], e["objetivo"])] = e
    return _hallazgos(list(ultimo.values()))


def tendencia(escaneos: list[dict]) -> list[dict]:
    """[{fecha, pct, pq, base}] por fecha de escaneo (los últimos MAX_PUNTOS), con el último escaneo de cada objetivo hasta ese día."""
    esc = [normalizar(e) for e in escaneos]
    fechas = sorted({e["fecha"] for e in esc if e.get("tipo") != "proveedores"})[-MAX_PUNTOS:]
    salida = []
    for t in fechas:
        r = porcentaje(_estado_en(esc, t))
        if r:
            salida.append({"fecha": t[:10], "pct": round(100 * r[0] / r[1]), "pq": r[0], "base": r[1]})
    return salida


# --- 2. cobertura -------------------------------------------------------------------------------------------------
def cobertura(escaneos: list[dict], seguimiento: dict | None = None) -> dict:
    esc = [normalizar(e) for e in escaneos]
    actuales = estado_actual(esc)
    objetivos = [(e["tipo"], e["objetivo"], str(e["fecha"])[:10]) for e in actuales if e.get("tipo") != "proveedores"]
    tipos = {t for t, _, _ in objetivos}
    if isinstance(seguimiento, dict) and seguimiento.get("proveedores") or any(e.get("tipo") == "proveedores" for e in esc):
        tipos.add("proveedores")
    hs = _hallazgos(actuales)
    return {"objetivos": objetivos, "revisado": [k for k in T["es"]["tipos"] if k in tipos],
            "falta": [k for k in T["es"]["tipos"] if k not in tipos],
            "saltado": sum(_cuantos(h) for h in hs if _saltado(h)), "fallo": sum(_cuantos(h) for h in hs if _fallo_lectura(h))}


# --- 3. anti-patrones y «listo para cambiar» ----------------------------------------------------------------------
def antipatrones(actuales: list[dict]) -> list[dict]:
    from ..reportes.plan import familia
    salida = []
    for clave, reglas, familias in ANTIPATRONES:
        hits = [h for h in _usos(_hallazgos(actuales)) if h.get("nivel") != "verde"
                and (str(h.get("regla")) in reglas or familia(str(h.get("regla", ""))) in familias)]
        if hits:
            ej = []
            for h in hits[:MAX_EJEMPLOS]:
                ej.append(f"{h['archivo']}:{h['linea']}" if h.get("archivo") and h.get("linea") else (h.get("archivo") or h.get("objetivo") or ""))
            salida.append({"clave": clave, "cantidad": len(hits), "ejemplos": [x for x in ej if x]})
    return salida


def _numeros(texto: str, java: bool = False) -> tuple[int, ...] | None:
    """«3.5.1» -> (3, 5, 1); con `java`, «1.8.0_352» (Java 8) -> (8, 0, 352); None si no hay número."""
    t = str(texto).strip()
    t = t[2:] if java and re.match(r"^1\.\d", t) else t
    m = re.match(r"^v?(\d+(?:[._]\d+){0,3})", t)
    return tuple(int(x) for x in re.split(r"[._]", m.group(1))) if m else None


def _versiones_ssh(actuales: list[dict]) -> str | None:
    """La OpenSSH más vieja que mostró un banner SSH en el escaneo (la que decide si todo está listo)."""
    peor = None
    for h in _hallazgos(actuales):
        m = re.search(r"OpenSSH[_-](\d+(?:\.\d+)?)", str(_ev(h).get("banner", "")))
        if m:
            v = _numeros(m.group(1))
            if v and (peor is None or v < peor[0]):
                peor = (v, m.group(1))
    return peor[1] if peor else None


def listo_para_cambiar(actuales: list[dict], versiones: dict | None = None) -> dict:
    """{"estado": si|no|no_se_sabe, "componentes": {nombre: {estado, version, minimo}}}. Una versión que no se entiende cuenta como «no se sabe»."""
    dados = {}
    for k, v in (versiones or {}).items():
        if k in UMBRALES and isinstance(v, (str, int, float)) and not isinstance(v, bool):
            dados[k] = str(v).strip()[:MAX_VERSION]
    origen = "archivo_del_repo" if dados else None   # R40.3 (S38-10): lo dice un archivo del repo, Tepantli no lo midió
    if "openssh" not in dados:
        v = _versiones_ssh(actuales)
        if v:
            dados["openssh"] = v
    comp = {}
    for k, minimo in UMBRALES.items():
        txt = dados.get(k)
        num = _numeros(txt, k == "java") if txt else None
        if txt and txt.lower() in NO_APLICA:
            est = "no_aplica"
        elif num is None:
            est = "no_se_sabe"
        else:
            est = "si" if num[:len(minimo)] >= minimo else "no"
        comp[k] = {"estado": est, "version": txt or None, "minimo": ".".join(map(str, minimo))}
    estados = [c["estado"] for c in comp.values()]
    if "no" in estados:
        g = "no"
    elif "no_se_sabe" in estados or all(e == "no_aplica" for e in estados):
        g = "no_se_sabe"
    else:
        g = "si"
    return {"estado": g, "componentes": comp, "versiones_origen": origen}


# --- 4. salud del escaneo -----------------------------------------------------------------------------------------
def salud(escaneos: list[dict], hoy: _dt.date | None = None, dias: int = DIAS_VIEJO) -> list[dict]:
    """Una fila por (tipo, objetivo): último escaneo, último escaneo sin fallos de lectura, qué falló, qué se saltó, cuánto duró."""
    hoy = hoy or _dt.date.today()
    esc = sorted((normalizar(e) for e in escaneos if e.get("tipo") != "proveedores"), key=lambda e: e["fecha"])
    por: dict[tuple, list[dict]] = {}
    for e in esc:
        por.setdefault((e["tipo"], e["objetivo"]), []).append(e)
    filas = []
    for (tipo, obj), lista in sorted(por.items()):
        ultimo = lista[-1]
        buenos = [e for e in lista if not any(_fallo_lectura(h) for h in e["hallazgos"])]
        bueno = buenos[-1]["fecha"][:10] if buenos else None
        try:
            edad = (hoy - _dt.date.fromisoformat(bueno)).days if bueno else None
        except ValueError:
            edad = None
        d = ultimo.get("duracion_s")
        estado = "fallo" if bueno is None or edad is None else "viejo" if edad > dias else "ok"
        filas.append({"tipo": tipo, "objetivo": obj, "ultimo": ultimo["fecha"][:10], "bueno": bueno, "edad": edad,
                      "estado": estado, "fallo": sum(_cuantos(h) for h in ultimo["hallazgos"] if _fallo_lectura(h)),
                      "saltado": sum(_cuantos(h) for h in ultimo["hallazgos"] if _saltado(h)),
                      "duracion": float(d) if isinstance(d, (int, float)) and not isinstance(d, bool) and 0 <= d < 10**7 else None})
    return filas


# --- HTML ---------------------------------------------------------------------------------------------------------
CSS = """
.tarjetas{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1rem;margin-bottom:1.5rem}
.tarjeta{border:1px solid var(--linea);border-radius:12px;padding:.75rem 1.1rem} .tarjeta h2{font-size:1rem;margin:.1rem 0 .4rem}
.tarjeta .grande{font-size:1.9rem;font-weight:700;margin:.1rem 0} .tarjeta p,.tarjeta ul{margin:.3rem 0} .tarjeta ul{padding-left:1.1rem}
.tarjeta .chico{color:var(--suave);font-size:.82rem} .listo{display:inline-block;border:2px solid var(--texto);border-radius:8px;padding:.1rem .6rem;font-weight:700}
.listo.si::before{content:"● "} .listo.no::before{content:"▲ "} .listo.no_se_sabe::before{content:"◆ "}
.ver-aviso{border:2px solid var(--amarillo);border-radius:12px;padding:.4rem 1rem}
.salud-aviso{border:2px solid var(--amarillo);border-radius:12px;padding:.4rem 1rem}
"""


def tres_tarjetas(escaneos: list[dict], seguimiento: dict | None = None, idioma: str = "es",
                  versiones: dict | None = None) -> str:
    L = _t(idioma)
    esc = [normalizar(e) for e in escaneos]
    actuales = estado_actual(esc)
    # 1
    tend = tendencia(esc)
    if tend:
        u = tend[-1]
        c1 = [f"<p class='grande'>{_e(L['pq_pct'].format(pct=u['pct']))}</p>",
              f"<p>{_e(L['pq_base'].format(pq=u['pq'], base=u['base']))}</p>"]
        if len(tend) > 1:
            d = u["pct"] - tend[0]["pct"]
            clave = "pq_sube" if d > 0 else "pq_baja" if d < 0 else "pq_igual"
            c1.append(f"<p>{_e(L[clave].format(n=abs(d), fecha=tend[0]['fecha']))}</p>")
            filas = "".join(f"<li>{_e(p['fecha'])}: {p['pct']}%</li>" for p in tend)
            c1.append(f"<details><summary>{_e(L['pq_hist'])}</summary><ul>{filas}</ul></details>")
        else:
            c1.append(f"<p class='chico'>{_e(L['pq_un'])}</p>")
        c1.append(f"<p class='chico'>{_e(L['pq_nota'])}</p>")
    else:
        c1 = [f"<p>{_e(L['pq_sin'])}</p>"]
    # 2
    cob = cobertura(esc, seguimiento)
    nombres = L["tipos"]
    rev = "".join(f"<li>{_e(nombres[k])}</li>" for k in cob["revisado"]) or f"<li>{_e(L['cob_ninguno'])}</li>"
    c2 = [f"<p><b>{_e(L['cob_rev'])}</b></p><ul>{rev}</ul>"]
    if cob["falta"]:
        c2.append(f"<p><b>{_e(L['cob_no'])}</b></p><ul>" + "".join(f"<li>{_e(nombres[k])}</li>" for k in cob["falta"]) + "</ul>")
    else:
        c2.append(f"<p>{_e(L['cob_completo'])}</p>")
    if cob["saltado"]:
        c2.append(f"<p>{_e(L['cob_saltado'].format(n=cob['saltado']))}</p>")
    if cob["fallo"]:
        c2.append(f"<p>{_e(L['cob_fallo'].format(n=cob['fallo']))}</p>")
    # 3
    ap = antipatrones(actuales)
    if ap:
        lis = "".join(f"<li>{_e(L['ap'][a['clave']])}: {_e(L['ap_n'].format(n=a['cantidad']))}"
                      + (f" <span class='chico'>({_e(', '.join(a['ejemplos']))})</span>" if a["ejemplos"] else "") + "</li>" for a in ap)
        c3 = [f"<p><b>{_e(L['ap_lista'])}</b></p><ul>{lis}</ul>"]
    else:
        c3 = [f"<p>{_e(L['ap_ninguno'])}</p>"]
    lp = listo_para_cambiar(actuales, versiones)
    comps = "".join(
        f"<li>{_e(L['comp'][k])}: {_e(L['comp_estado'][c['estado']])} "
        f"<span class='chico'>({_e(L['comp_ver'].format(v=c['version']) if c['version'] else L['comp_sin'])}; {_e(L['comp_min'].format(v=c['minimo']))})</span></li>"
        for k, c in lp["componentes"].items())
    c3.append(f"<p><b>{_e(L['listo_t'])}:</b> <span class='listo {lp['estado']}'>{_e(L['listo'][lp['estado']])}</span></p>"
              f"<p class='chico'>{_e(L['listo_exp'][lp['estado']])}</p><ul>{comps}</ul>"
              + (f"<p class='ver-aviso' role='note'>▲ {_e(L['ver_archivo'])}</p>" if lp["versiones_origen"] else "")
              + f"<p class='chico'>{_e(L['listo_nota'])}</p>")

    def tarjeta(ident, titulo, cuerpo):
        return f"<article class='tarjeta' aria-labelledby='{ident}'><h2 id='{ident}'>{_e(titulo)}</h2>{''.join(cuerpo)}</article>"
    return (f"<section class='tarjetas' aria-label='{_e(L['tarjetas'])}'>"
            + tarjeta("tj-pq", L["pq_t"], c1) + tarjeta("tj-cob", L["cob_t"], c2) + tarjeta("tj-ap", L["ap_t"], c3) + "</section>")


def tarjeta_salud(escaneos: list[dict], hoy: _dt.date | None = None, idioma: str = "es", dias: int = DIAS_VIEJO) -> str:
    L = _t(idioma)
    filas = salud(escaneos, hoy, dias)
    if not filas:
        cuerpo = f"<p class='vacio'>{_e(L['sal_sin'])}</p>"
    else:
        malos = sum(1 for f in filas if f["estado"] != "ok" or f["fallo"])
        aviso = (f"<p class='salud-aviso' role='note'>▲ {_e(L['sal_aviso'].format(n=malos))}</p>" if malos else f"<p>● {_e(L['sal_todo'])}</p>")
        marca = {"ok": "● " + L["sal_ok"], "viejo": "◆ " + L["sal_viejo"].format(n=dias), "fallo": "▲ " + L["sal_fallo"]}
        cab = "".join(f"<th scope='col'>{_e(c)}</th>" for c in L["sal_cols"])
        cuerpo = aviso + f"<table><thead><tr>{cab}</tr></thead><tbody>" + "".join(
            f"<tr><th scope='row'>{_e(f['tipo'])}: {_e(f['objetivo'])}</th><td>{_e(f['ultimo'])}</td>"
            f"<td>{_e(f['bueno'] or L['desconocida'])}</td><td>{_e(marca[f['estado']])}</td><td>{f['fallo']}</td><td>{f['saltado']}</td>"
            f"<td>{_e(L['seg'].format(s=round(f['duracion'], 1)) if f['duracion'] is not None else L['desconocida'])}</td></tr>" for f in filas) + "</tbody></table>"
    return (f"<section id='salud-escaneo' aria-labelledby='salud-h'><h2 id='salud-h'>{_e(L['sal_t'])}</h2>"
            f"<p class='sub'>{_e(L['sal_sub'])}</p>{cuerpo}</section>")
