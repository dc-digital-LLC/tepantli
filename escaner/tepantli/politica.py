"""Política editable (`tepantli-politica.yml`), etiquetas y sistemas (`tepantli-sistemas.yml`). O-059 / R35.

Escrito desde cero para Tepantli (las ideas vienen de la lectura pública de qScan y qscout, que no se copian).
Todo local, solo biblioteca estándar. Solo LEE: no cambia el nivel de ninguna regla; agrega anotaciones en
`evidencia` y, cuando toca, hallazgos PQC-POL-001/002/003.

Las plantillas (NIST IR 8547, CNSA 2.0, PCI DSS 4.0 12.3.3) son una GUÍA de calendario: no dicen que alguien
«cumple» y no sustituyen a tu auditor. Las fechas salen de `datos/normas-eua.json` (con sus fuentes y fecha de
consulta); donde la fuente no trae día exacto se usa el 31 de diciembre del año y se dice en la nota.

Cada hallazgo de familia clásica se marca:
  debil_hoy      -> ya es débil hoy (SHA-1, MD5, RSA corta, TLS viejo, o lo que tu política prohíbe);
  debil_cuantica -> sirve hoy, pero lo rompería una computadora cuántica (RSA, curvas elípticas, DH, DSA).
"""
from __future__ import annotations

import datetime as _dt
import fnmatch
import re
from pathlib import Path

from . import yaml_min
from .modelo import Hallazgo

ARCHIVO_POLITICA = "tepantli-politica.yml"
ARCHIVO_SISTEMAS = "tepantli-sistemas.yml"
FAMILIAS_CUANTICAS = ("RSA", "ECC", "DH", "DSA")
FAMILIAS_DEBILES_HOY = ("SHA1", "MD5")
EXPOSICIONES = ("internet", "socio", "interno")

REGLAS_POL = ("PQC-POL-001", "PQC-POL-002", "PQC-POL-003")

# Plantillas: «guía». `plazos`: familia -> fecha (AAAA-MM-DD).
PLANTILLAS: dict[str, dict] = {
    "nist-ir-8547": {
        "nombre_es": "NIST IR 8547 (guía de calendario)", "nombre_en": "NIST IR 8547 (timeline guide)",
        "plazos": {"RSA": "2030-12-31", "ECC": "2030-12-31", "DH": "2030-12-31"},
        "nota_es": "RSA, ECDSA, EdDSA, DH y ECDH: «deprecated after 2030» y «disallowed after 2035» (el PDF no trae día; "
                   "se usa el 31 de diciembre de 2030 como primer plazo). DSA no está en esa tabla: por confirmar.",
        "nota_en": "RSA, ECDSA, EdDSA, DH and ECDH: 'deprecated after 2030' and 'disallowed after 2035' (the PDF has no day; "
                   "31 December 2030 is used as the first deadline). DSA is not in that table: to be confirmed.",
        "fuente": "https://csrc.nist.gov/pubs/ir/8547/final (consultada 2026-12-11; ver datos/normas-eua.json)",
    },
    "cnsa-2.0": {
        "nombre_es": "CNSA 2.0 de la NSA (guía de calendario)", "nombre_en": "NSA CNSA 2.0 (timeline guide)",
        "plazos": {"RSA": "2030-12-31", "ECC": "2030-12-31", "DH": "2030-12-31", "DSA": "2030-12-31"},
        "nota_es": "El plazo depende del tipo de sistema: uso exclusivo en 2030 (firma de software/firmware y equipo de red) "
                   "o 2033 (navegadores, servidores, nube, sistemas operativos, nicho). Se usa el más cercano; si tu "
                   "sistema es de los de 2033, escribe su fecha en `migrando` de tu política.",
        "nota_en": "The deadline depends on the system type: exclusive use by 2030 (software/firmware signing and network "
                   "equipment) or 2033 (browsers, servers, cloud, operating systems, niche). The nearest one is used; if "
                   "your system is a 2033 one, write its date under `migrando` in your policy.",
        "fuente": "NSA CNSA 2.0 (versión 2.0, abril 2024; ver datos/normas-eua.json)",
    },
    "pci-dss-12.3.3": {
        "nombre_es": "PCI DSS 4.0, requisito 12.3.3 (guía de inventario)",
        "nombre_en": "PCI DSS 4.0, requirement 12.3.3 (inventory guide)",
        "plazos": {},
        "nota_es": "Pide tener documentados y revisar con regularidad los protocolos y suites de cifrado en uso (por confirmar "
                   "el texto exacto y la frecuencia, que se cree de 12 meses, en el documento oficial). No trae fechas de "
                   "migración: esta plantilla solo deja constancia del inventario que genera el escaneo.",
        "nota_en": "It asks that the cipher suites and protocols in use be documented and reviewed regularly (the exact text "
                   "and frequency, believed to be 12 months, are to be confirmed in the official document). It has no "
                   "migration dates: this template only records the inventory the scan produces.",
        "fuente": "por confirmar en el documento oficial de PCI SSC",
    },
}


class PoliticaInvalida(ValueError):
    pass


def _fecha(v, donde: str) -> _dt.date:
    try:
        return _dt.date.fromisoformat(str(v))
    except ValueError:
        raise PoliticaInvalida(f"{donde}: «{v}» no es una fecha AAAA-MM-DD / is not a YYYY-MM-DD date") from None


def _rol(v, donde: str) -> str:
    """Un ROL (área o puesto), nunca el nombre de una persona ni un correo."""
    s = "" if v is None else str(v).strip()
    if len(s) > 80 or "@" in s or re.search(r"[<>\\/]|https?:", s):
        raise PoliticaInvalida(f"{donde}: escribe un ROL (p. ej. «Dirección de TI»), no un correo, enlace ni nombre de "
                               f"persona / write a ROLE (e.g. 'IT Director'), not an email, link or a person's name")
    return s


def leer_yaml(ruta) -> dict:
    from .seguro import leer_sin_enlaces
    datos = leer_sin_enlaces(ruta, yaml_min.MAX_BYTES + 1)
    try:
        return yaml_min.leer(datos.decode("utf-8"))
    except UnicodeDecodeError:
        raise PoliticaInvalida(f"{ruta}: no es UTF-8 / is not UTF-8") from None
    except yaml_min.YamlInvalido as e:
        raise PoliticaInvalida(f"{ruta}: {e}") from None


def _lista(v, donde: str) -> list:
    if v is None:
        return []
    if not isinstance(v, list):
        raise PoliticaInvalida(f"{donde}: debe ser una lista / must be a list")
    return v


def cargar_politica(ruta=None, raiz=None, norma: str | None = None) -> dict | None:
    """Política lista para usar o None si no hay archivo ni norma. `ruta` explícita gana; si no, `raiz`/tepantli-politica.yml."""
    doc: dict = {}
    origen = None
    if ruta is None and raiz is not None:
        cand = Path(raiz) / ARCHIVO_POLITICA
        if cand.is_file() and not cand.is_symlink():
            ruta = cand
    if ruta is not None:
        doc = leer_yaml(ruta)
        origen = str(ruta)
    if not doc and not norma:
        return None
    desconocidas = set(doc) - {"version", "plantilla", "minimos", "migrando", "avisar_meses", "fallar_ya"}
    if desconocidas:
        raise PoliticaInvalida(f"llaves desconocidas en la política: {sorted(desconocidas)} / unknown policy keys")
    plantilla = norma or doc.get("plantilla")
    if plantilla is not None and plantilla not in PLANTILLAS:
        raise PoliticaInvalida(f"plantilla «{plantilla}» desconocida; opciones: {', '.join(PLANTILLAS)} / unknown template")
    minimos = doc.get("minimos") or {}
    if not isinstance(minimos, dict) or set(minimos) - {"rsa_bits", "ecc_bits", "tls", "prohibidos"}:
        raise PoliticaInvalida("minimos solo admite rsa_bits, ecc_bits, tls y prohibidos / minimos only accepts rsa_bits, ecc_bits, tls and prohibidos")
    for k in ("rsa_bits", "ecc_bits"):
        if k in minimos and (not isinstance(minimos[k], int) or isinstance(minimos[k], bool) or minimos[k] < 0):
            raise PoliticaInvalida(f"minimos.{k} debe ser un número entero / must be an integer")
    tls = str(minimos.get("tls", "1.2"))
    if tls not in ("1.0", "1.1", "1.2", "1.3"):
        raise PoliticaInvalida("minimos.tls debe ser 1.0, 1.1, 1.2 o 1.3 / must be 1.0, 1.1, 1.2 or 1.3")
    prohibidos = [str(x).upper() for x in _lista(minimos.get("prohibidos"), "minimos.prohibidos")]
    migrando = {}
    for i, m in enumerate(_lista(doc.get("migrando"), "migrando"), 1):
        if not isinstance(m, dict) or set(m) - {"familia", "rol", "fecha"} or not m.get("familia"):
            raise PoliticaInvalida(f"migrando[{i}] necesita familia y opcionalmente rol y fecha / needs familia and optionally rol and fecha")
        fam = str(m["familia"]).upper()
        migrando[fam] = {"rol": _rol(m.get("rol"), f"migrando[{i}].rol"),
                         "fecha": _fecha(m["fecha"], f"migrando[{i}].fecha") if m.get("fecha") else None}
    meses = doc.get("avisar_meses")
    if meses is not None and (not isinstance(meses, int) or isinstance(meses, bool) or meses < 0):
        raise PoliticaInvalida("avisar_meses debe ser un entero >= 0 / must be an integer >= 0")
    plazos = {f: _dt.date.fromisoformat(d) for f, d in (PLANTILLAS[plantilla]["plazos"] if plantilla else {}).items()}
    return {"origen": origen, "plantilla": plantilla, "minimos": {**minimos, "tls": tls, "prohibidos": prohibidos},
            "migrando": migrando, "plazos_plantilla": plazos, "avisar_meses": meses,
            "fallar_ya": bool(doc.get("fallar_ya", False))}


# --- clasificación --------------------------------------------------------------------
def _version_tls(algoritmo: str) -> float | None:
    a = algoritmo.upper()
    if a.startswith("SSL"):
        return 0.0
    m = re.match(r"TLS\s*(\d)\.(\d)", a)
    return float(f"{m.group(1)}.{m.group(2)}") if m else None


def clasificar(h: Hallazgo, pol: dict) -> str | None:
    """`debil_hoy`, `debil_cuantica` o None (verde, avisos y lo que no es criptografía clásica)."""
    if h.nivel == "verde":
        return None
    ev = h.evidencia or {}
    fam = str(ev.get("familia", "")).upper()
    mins = pol["minimos"]
    if fam in FAMILIAS_DEBILES_HOY or fam in mins["prohibidos"]:
        return "debil_hoy"
    tam = ev.get("tamano")
    if isinstance(tam, int):
        if fam == "RSA" and tam < max(2048, mins.get("rsa_bits", 0)):
            return "debil_hoy"
        if fam == "ECC" and tam < mins.get("ecc_bits", 0):
            return "debil_hoy"
    if fam == "TLS":
        v = _version_tls(h.algoritmo or "")
        if v is not None and v < max(1.2, float(mins["tls"])):
            return "debil_hoy"
        return None
    return "debil_cuantica" if fam in FAMILIAS_CUANTICAS else None


def _meses_hasta(hoy: _dt.date, fin: _dt.date) -> int:
    m = (fin.year - hoy.year) * 12 + fin.month - hoy.month
    return m - 1 if fin.day < hoy.day else m


def aplicar(hallazgos: list[Hallazgo], pol: dict, hoy: _dt.date | None = None, avisar_meses: int | None = None,
            fallar_ya: bool | None = None) -> tuple[list[Hallazgo], dict]:
    """Anota los hallazgos y devuelve (hallazgos + los de política, resumen de la política). Lo de pruebas no cuenta para plazos."""
    hoy = hoy or _dt.date.today()
    meses = avisar_meses if avisar_meses is not None else (pol["avisar_meses"] if pol["avisar_meses"] is not None else 12)
    ya = pol["fallar_ya"] if fallar_ya is None else fallar_ya
    por_fam: dict[str, dict] = {}
    cuenta = {"debil_hoy": 0, "debil_cuantica": 0}
    sin_nivel_rojo_hoy = 0
    for h in hallazgos:
        clase = clasificar(h, pol)
        if not clase:
            continue
        cuenta[clase] += 1
        fam = str((h.evidencia or {}).get("familia", "")).upper()
        h.evidencia = {**(h.evidencia or {}), "politica": {"clase": clase}}
        if h.contexto != "produccion":
            continue
        if clase == "debil_hoy" and h.nivel != "rojo":
            sin_nivel_rojo_hoy += 1
        if clase == "debil_cuantica":
            mig = pol["migrando"].get(fam)
            plazo = (mig or {}).get("fecha") or pol["plazos_plantilla"].get(fam)
            if mig:
                h.evidencia["politica"].update({"en_migracion": True, **({"rol": mig["rol"]} if mig["rol"] else {})})
            if plazo:
                h.evidencia["politica"]["plazo"] = plazo.isoformat()
                g = por_fam.setdefault(fam, {"plazo": plazo, "rol": (mig or {}).get("rol", ""), "n": 0})
                g["n"] += 1
    nuevos: list[Hallazgo] = []
    for fam, g in sorted(por_fam.items()):
        restantes = _meses_hasta(hoy, g["plazo"])
        vencido = hoy > g["plazo"]
        if not vencido and restantes > meses:
            continue
        rol_es = f" Responsable: {g['rol']}." if g["rol"] else ""
        rol_en = f" Owner: {g['rol']}." if g["rol"] else ""
        if vencido:
            es = f"El plazo para dejar {fam} ({g['plazo'].isoformat()}) ya pasó y quedan {g['n']} hallazgo(s) de esa familia.{rol_es}"
            en = f"The deadline to move off {fam} ({g['plazo'].isoformat()}) has passed and {g['n']} finding(s) of that family remain.{rol_en}"
        else:
            es = f"Faltan unos {max(restantes, 0)} mes(es) para el plazo de {fam} ({g['plazo'].isoformat()}) y quedan {g['n']} hallazgo(s).{rol_es}"
            en = f"About {max(restantes, 0)} month(s) remain until the {fam} deadline ({g['plazo'].isoformat()}) and {g['n']} finding(s) remain.{rol_en}"
        nuevos.append(Hallazgo(
            regla="PQC-POL-002" if vencido else "PQC-POL-001", nivel="rojo" if (vencido and ya) else "amarillo",
            categoria="alerta", algoritmo=f"Política: plazo {fam}", objetivo=ARCHIVO_POLITICA,
            explicacion_es=es, explicacion_en=en,
            arreglo_es="Planea el cambio a ML-KEM / ML-DSA / SLH-DSA, o ajusta la fecha en `migrando` de tu política si ya hay un plan aprobado.",
            arreglo_en="Plan the move to ML-KEM / ML-DSA / SLH-DSA, or adjust the date under `migrando` in your policy if a plan is already approved.",
            evidencia={"familia": fam, "plazo": g["plazo"].isoformat(), "hallazgos": g["n"], "vencido": vencido,
                       **({"rol": g["rol"]} if g["rol"] else {}), **({"plantilla": pol["plantilla"]} if pol["plantilla"] else {})}))
    if ya and sin_nivel_rojo_hoy:
        nuevos.append(Hallazgo(
            regla="PQC-POL-003", nivel="rojo", categoria="alerta", algoritmo="Política: mínimos", objetivo=ARCHIVO_POLITICA,
            explicacion_es=f"{sin_nivel_rojo_hoy} hallazgo(s) no llegan a los mínimos de tu política y con --fallar-ya cuentan como rojo.",
            explicacion_en=f"{sin_nivel_rojo_hoy} finding(s) fall below your policy minimums and count as red with --fallar-ya.",
            arreglo_es="Sube la llave o el protocolo al mínimo de la política, o cambia el mínimo en tepantli-politica.yml si lo decide tu responsable.",
            arreglo_en="Raise the key or protocol to the policy minimum, or change the minimum in tepantli-politica.yml if your owner decides so.",
            evidencia={"hallazgos": sin_nivel_rojo_hoy}))
    resumen = {"origen": pol["origen"], "plantilla": pol["plantilla"], "guia": True, "avisar_meses": meses, "fallar_ya": ya,
               "debil_hoy": cuenta["debil_hoy"], "debil_cuantica": cuenta["debil_cuantica"]}
    if pol["plantilla"]:
        t = PLANTILLAS[pol["plantilla"]]
        resumen.update({"nombre_es": t["nombre_es"], "nombre_en": t["nombre_en"], "nota_es": t["nota_es"], "nota_en": t["nota_en"],
                        "aviso_es": "Es una guía de calendario, no una constancia de cumplimiento.",
                        "aviso_en": "This is a timeline guide, not proof of compliance."})
    return hallazgos + nuevos, resumen


# --- etiquetas y sistemas --------------------------------------------------------------
_CLAVE = re.compile(r"^[a-z][a-z0-9_.-]{0,30}$")


def parsear_etiquetas(items: list[str] | None) -> dict[str, str]:
    """`--etiqueta env=produccion` repetible. Las llaves van en minúsculas; los valores son roles o categorías, no personas."""
    out: dict[str, str] = {}
    for it in items or []:
        k, sep, v = it.partition("=")
        k = k.strip().lower()
        if not sep or not _CLAVE.match(k) or not v.strip():
            raise PoliticaInvalida(f"etiqueta «{it}»: usa llave=valor (llave en minúsculas, p. ej. env=produccion) / use key=value")
        out[k] = _rol(v, f"etiqueta {k}")
    return out


def cargar_sistemas(ruta=None, raiz=None) -> list[dict] | None:
    if ruta is None and raiz is not None:
        cand = Path(raiz) / ARCHIVO_SISTEMAS
        if cand.is_file() and not cand.is_symlink():
            ruta = cand
    if ruta is None:
        return None
    doc = leer_yaml(ruta)
    if set(doc) - {"version", "sistemas"}:
        raise PoliticaInvalida("tepantli-sistemas.yml solo admite version y sistemas / only accepts version and sistemas")
    out = []
    for i, s in enumerate(_lista(doc.get("sistemas"), "sistemas"), 1):
        if not isinstance(s, dict) or set(s) - {"ruta", "nombre", "criticidad", "exposicion", "rol", "area"} or not s.get("ruta"):
            raise PoliticaInvalida(f"sistemas[{i}] necesita ruta; admite nombre, criticidad, exposicion, rol y area / needs ruta")
        crit = s.get("criticidad")
        if crit is not None and (not isinstance(crit, int) or isinstance(crit, bool) or not 1 <= crit <= 5):
            raise PoliticaInvalida(f"sistemas[{i}].criticidad debe ser de 1 a 5 / must be 1 to 5")
        exp = s.get("exposicion")
        if exp is not None and exp not in EXPOSICIONES:
            raise PoliticaInvalida(f"sistemas[{i}].exposicion debe ser {'|'.join(EXPOSICIONES)} / must be one of those")
        ruta_s = _sin_punto(str(s["ruta"])) or "*"
        if ".." in ruta_s.split("/"):
            raise PoliticaInvalida(f"sistemas[{i}].ruta no puede salir de la raíz / cannot leave the root")
        ficha = {"ruta": ruta_s}
        for k in ("nombre", "area"):
            if s.get(k) is not None:
                ficha[k] = _rol(s[k], f"sistemas[{i}].{k}")
        if s.get("rol") is not None:
            ficha["rol"] = _rol(s["rol"], f"sistemas[{i}].rol")
        if crit is not None:
            ficha["criticidad"] = crit
        if exp is not None:
            ficha["exposicion"] = exp
        out.append(ficha)
    return out


def _sin_punto(ruta: str) -> str:
    ruta = ruta.replace("\\", "/")
    while ruta.startswith("./"):
        ruta = ruta[2:]
    return ruta.lstrip("/")


def _coincide(patron: str, archivo: str) -> bool:
    """Con `*` o `?` se compara como glob (el `*` también cruza carpetas); sin ellos, archivo exacto o carpeta."""
    if any(c in patron for c in "*?["):
        return fnmatch.fnmatchcase(archivo, patron)
    base = patron.rstrip("/")
    return archivo == base or archivo.startswith(base + "/")


def aplicar_sistemas(hallazgos: list[Hallazgo], sistemas: list[dict]) -> int:
    """Anota `evidencia.sistema` con el primer sistema cuya ruta coincide (más específico primero). Devuelve cuántos."""
    orden = sorted(sistemas, key=lambda s: -len(s["ruta"]))
    n = 0
    for h in hallazgos:
        if not h.archivo:
            continue
        a = _sin_punto(h.archivo)
        for s in orden:
            if _coincide(s["ruta"], a):
                h.evidencia = {**(h.evidencia or {}), "sistema": {k: v for k, v in s.items() if k != "ruta"}}
                n += 1
                break
    return n
