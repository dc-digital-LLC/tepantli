"""Cálculo común de la matriz de riesgo (Mosca), la hoja de ruta (etapas S0–S4) y el avance.

Lo usan el reporte en inglés (`eua.py`) y los reportes en español (`resumen.py`, `pagina.py`
y `tecnico.py`). Aquí no hay textos para el lector final: solo números, fechas, ids y reglas.
Cada reporte pone sus palabras en su idioma encima de lo que devuelve `analizar()`.

Riesgo de cada hallazgo:
    puntos = sensibilidad (1-3) × criticidad (1-3) × factor de Mosca (1-3)
    Mosca: X (años que el dato debe seguir secreto) + Y (años que tarda migrar) contra
    Z (años hasta una computadora cuántica útil, supuesto de planeación editable).
    Factor 3 si X+Y >= Z; 2 si falta 3 años o menos; 1 en otro caso o si X = 0.
    La dificultad no multiplica: decide Y y la etapa.

Todo lo editable vive en plan.json. Nunca se usa código del cliente: solo regla, ruta y línea.
Solo biblioteca estándar, sin red.
"""
from __future__ import annotations

import copy
import datetime as _dt
import os
import re

from ..modelo import aplicar_contexto
from . import textos as _tx

# --- Utilidades de hallazgos (las usa también resumen.py) -----------------------------------
def familia(regla: str) -> str:
    partes = regla.split("-")
    return partes[1] if len(partes) > 1 else regla


def familia_hallazgo(h: dict) -> str:
    """Código de familia de un hallazgo, igual que el panel (inventario): lo verde sin familia conocida es «PQ»."""
    cod = familia(str(h.get("regla") or ""))
    if cod not in _tx.NOMBRE_FAMILIA and h.get("nivel") == "verde":
        cod = "PQ"
    return cod


def coincide(clave: str, h: dict) -> bool:
    if clave == h.get("regla"):
        return True
    arch = h.get("archivo") or ""
    if arch and (arch == clave or arch.endswith("/" + clave.lstrip("/")) or os.path.basename(arch) == clave):
        return True
    return False


def donde(h: dict) -> str:
    if h.get("archivo"):
        return f"{h['archivo']}:{h['linea']}" if h.get("linea") else h["archivo"]
    return h.get("objetivo") or ""


def juntar(resultados: list[dict]) -> list[dict]:
    vistos, salida = set(), []
    for r in resultados:
        incluir = bool(r.get("incluir_pruebas_en_semaforo"))
        for h in r.get("hallazgos", []):
            k = (h.get("regla"), h.get("archivo"), h.get("linea"), h.get("objetivo"), h.get("algoritmo"))
            if k not in vistos:
                vistos.add(k)
                salida.append(aplicar_contexto(h, incluir))  # pruebas/ejemplos: como máximo amarillo
    return salida


# --- Valores por defecto por familia de regla ------------------------------------------------
# sens = sensibilidad (1-3), x = años que el dato debe seguir secreto o la firma válida (Mosca X),
# crit = criticidad (1-3), dif = dificultad (easy/medium/hard).
FAM_NUM: dict[str, dict] = {
    "RSA": dict(sens=3, x=7, crit=2, dif="hard"),
    "ECC": dict(sens=3, x=7, crit=2, dif="medium"),
    "DH": dict(sens=3, x=7, crit=2, dif="medium"),
    "DSA": dict(sens=2, x=2, crit=2, dif="medium"),
    "JWT": dict(sens=2, x=1, crit=2, dif="medium"),
    "SSH": dict(sens=3, x=2, crit=3, dif="easy"),
    "TLS": dict(sens=3, x=7, crit=3, dif="medium"),
    "NUBE": dict(sens=3, x=7, crit=3, dif="medium"),
    "CERT": dict(sens=2, x=1, crit=3, dif="easy"),
    "OSSL": dict(sens=1, x=1, crit=1, dif="easy"),
    "PEM": dict(sens=2, x=2, crit=2, dif="easy"),
    "MD5": dict(sens=1, x=0, crit=2, dif="easy"),
    "SHA1": dict(sens=1, x=0, crit=2, dif="easy"),
    "DEP": dict(sens=2, x=5, crit=2, dif="medium"),
    "PQ": dict(sens=2, x=5, crit=2, dif="medium"),
    "ALERTA": dict(sens=2, x=5, crit=2, dif="medium"),
    "SIM": dict(sens=3, x=5, crit=2, dif="medium"),
}
FAM_GEN = dict(sens=2, x=5, crit=2, dif="medium")
DIFICULTADES = ("easy", "medium", "hard")
RX_PRUEBA = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?)(/|$)|\.(test|spec)\.", re.I)

ROLES = {
    "security": "Security owner (CISO or equivalent)",
    "infra": "Infrastructure / DevOps lead",
    "eng": "Engineering lead",
    "vendor": "Vendor management / procurement",
}
ROLES_ES = {
    "security": "Responsable de seguridad (o quien haga ese papel)",
    "infra": "Responsable de infraestructura / DevOps",
    "eng": "Responsable de ingeniería",
    "vendor": "Responsable de proveedores / compras",
}

# Etapas: (id, rol, meses desde la fecha del reporte | fecha fija, depende de)
_ETAPAS = [
    ("S0", "security", 0, []),
    ("S1", "infra", 6, ["S0"]),
    ("S2", "eng", 18, ["S0"]),
    ("S3", "vendor", "2030-12-31", ["S0"]),
    ("S4", "security", "2035-12-31", ["S1", "S2", "S3"]),
]
_TEXTO_EN = _tx.ETAPAS["en"]
TEXTO_ES = _tx.ETAPAS["es"]


def sumar_meses(fecha: _dt.date, meses: int) -> _dt.date:
    m = fecha.month - 1 + meses
    a, m = fecha.year + m // 12, m % 12 + 1
    dias = [31, 29 if a % 4 == 0 and (a % 100 or a % 400 == 0) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return _dt.date(a, m, min(fecha.day, dias[m - 1]))


def plan_por_defecto(fecha_reporte: _dt.date) -> dict:
    """Plan con todos los valores editables (se escribe como plan-effective.json)."""
    etapas = []
    for sid, rol, cuando, dep in _ETAPAS:
        fecha = (sumar_meses(fecha_reporte, cuando).isoformat() if isinstance(cuando, int) else cuando)
        nombre, desc = _TEXTO_EN[sid]
        etapas.append({"id": sid, "name": nombre, "owner_role": ROLES[rol], "role": rol,
                       "target_date": fecha, "depends_on": list(dep), "description": desc})
    return {
        "organization": "The organization",
        "scope_note": "",
        "report_date": fecha_reporte.isoformat(),
        "quantum_threat_year": 2035,
        "migration_years": {"easy": 1, "medium": 2, "hard": 3},
        "risk_thresholds": {"high": 12, "medium": 6},
        "defaults": {fam: {"sensitivity": d["sens"], "secrecy_years": d["x"], "criticality": d["crit"],
                           "difficulty": d["dif"]} for fam, d in FAM_NUM.items()},
        "test_paths_lower_risk": True,
        "overrides": {},
        "exception_notes_en": {},
        "stages": etapas,
        "requirement_evidence": {},
    }


def _mezclar(base: dict, extra: dict) -> dict:
    for k, v in (extra or {}).items():
        if isinstance(v, dict) and isinstance(base.get(k), dict) and k not in ("overrides",):
            _mezclar(base[k], v)
        else:
            base[k] = copy.deepcopy(v)
    return base


def cargar_plan(plan: dict | None, fecha_reporte: _dt.date) -> dict:
    plan = plan or {}
    if plan.get("report_date"):
        fecha_reporte = _dt.date.fromisoformat(str(plan["report_date"])[:10])
    efectivo = _mezclar(plan_por_defecto(fecha_reporte), {k: v for k, v in plan.items() if k != "stages"})
    if "stages" in plan:   # las etapas se editan por id; si se mandan nuevas, se agregan
        por_id = {s["id"]: s for s in efectivo["stages"]}
        for s in plan["stages"]:
            if s.get("id") in por_id:
                por_id[s["id"]].update(s)
            else:
                efectivo["stages"].append(dict(s))
    for s in efectivo["stages"]:
        _dt.date.fromisoformat(str(s["target_date"])[:10])   # falla claro si la fecha no es válida
    return efectivo


def texto_etapa_es(etapa: dict) -> dict:
    """Nombre, descripción y responsable de una etapa en español.

    Se puede cambiar en plan.json con `name_es`, `description_es` y `owner_role_es`.
    """
    sid = etapa.get("id")
    nombre, desc = TEXTO_ES.get(sid, (etapa.get("name", sid), etapa.get("description", "")))
    rol = ROLES_ES.get(etapa.get("role", ""), etapa.get("owner_role", ""))
    return {"nombre": etapa.get("name_es") or nombre,
            "descripcion": etapa.get("description_es") or desc,
            "responsable": etapa.get("owner_role_es") or rol}


# --- Riesgo de un hallazgo ---------------------------------------------------------------------
def _override(h: dict, plan: dict) -> dict:
    o: dict = {}
    for clave, val in plan.get("overrides", {}).items():
        if coincide(clave, h) and isinstance(val, dict):
            o.update(val)
    return o


def mosca_factor(x: int, y: int, z: int) -> int:
    """Cuenta de Mosca: 3 = tarde (X + Y >= Z), 2 = justo (faltan 3 años o menos), 1 = a tiempo.

    Con X = 0 no hay secreto que cosechar hoy y abrir después: siempre 1.
    """
    margen = z - (x + y)
    if x == 0:
        return 1
    if margen <= 0:
        return 3
    return 2 if margen <= 3 else 1


def riesgo(h: dict, plan: dict, vendor: bool, anios_z: int) -> dict:
    fam = familia(h.get("regla", ""))
    d = dict(plan["defaults"].get(fam) or {"sensitivity": FAM_GEN["sens"], "secrecy_years": FAM_GEN["x"],
                                             "criticality": FAM_GEN["crit"], "difficulty": FAM_GEN["dif"]})
    publico = h.get("categoria") in ("tls", "certificado", "ssh") or bool(h.get("objetivo"))
    if publico:
        d["criticality"] = 3
    if plan.get("test_paths_lower_risk", True) and RX_PRUEBA.search(h.get("archivo") or ""):
        d["criticality"], d["sensitivity"] = 1, 1
    if vendor:
        d["difficulty"] = "hard"
    o = _override(h, plan)
    d.update({k: v for k, v in o.items() if k in ("sensitivity", "secrecy_years", "criticality", "difficulty")})
    sens = max(1, min(3, int(d["sensitivity"])))
    crit = max(1, min(3, int(d["criticality"])))
    x = max(0, int(d["secrecy_years"]))
    dif = d["difficulty"] if d["difficulty"] in DIFICULTADES else "medium"
    y = int(plan["migration_years"].get(dif, 2))
    margen = anios_z - (x + y)
    mosca = mosca_factor(x, y, anios_z)
    puntos = sens * crit * mosca
    u = plan["risk_thresholds"]
    nivel = "High" if puntos >= u["high"] else "Medium" if puntos >= u["medium"] else "Low"
    etapa = o.get("stage")
    if not etapa:
        etapa = "S3" if vendor else ("S1" if crit == 3 or dif == "easy" else "S2")
    return {"sensitivity": sens, "secrecy_years": x, "migration_years": y, "criticality": crit,
            "difficulty": dif, "mosca_margin_years": margen, "mosca_factor": mosca, "score": puntos,
            "risk": nivel, "stage": etapa, "public_facing": publico}


# --- Avance contra el primer escaneo del historial ---------------------------------------------
def _clave_avance(h: dict) -> tuple:
    return (h.get("regla"), h.get("archivo") or h.get("objetivo") or "", h.get("algoritmo"))


def avance(actuales: list[dict], historial: list[dict]) -> dict:
    """% de hallazgos (rojo/amarillo) del primer escaneo que ya no aparecen.

    Devuelve solo números; `con_historial` dice si había con qué comparar.
    """
    if not historial:
        return {"con_historial": False, "baseline_date": "", "baseline_open": None,
                "resolved": 0, "percent_resolved": 0.0}
    primeros: dict[tuple, dict] = {}
    for e in historial:                       # el más viejo de cada (tipo, objetivo)
        primeros.setdefault((e.get("tipo"), e.get("objetivo")), e)
    base: dict[tuple, int] = {}
    for e in primeros.values():
        for h in e.get("hallazgos", []):
            if h.get("nivel") in ("rojo", "amarillo") and h.get("categoria") != "proveedor":
                base[_clave_avance(h)] = base.get(_clave_avance(h), 0) + 1
    hoy: dict[tuple, int] = {}
    for h in actuales:
        hoy[_clave_avance(h)] = hoy.get(_clave_avance(h), 0) + 1
    total = sum(base.values())
    resueltos = sum(max(0, n - hoy.get(k, 0)) for k, n in base.items())
    return {"con_historial": True, "baseline_date": min(e.get("fecha", "") for e in primeros.values()),
            "baseline_open": total, "resolved": resueltos,
            "percent_resolved": round(100.0 * resueltos / total, 1) if total else 0.0}


# --- Análisis completo -----------------------------------------------------------------------------
def analizar(resultados: list[dict], excepciones: dict | None = None, plan: dict | None = None,
             historial: list[dict] | None = None, plan_cargado: dict | None = None,
             grupo_excepcion=None) -> dict:
    """Matriz de riesgo, etapas y avance, sin palabras para el lector.

    `plan_cargado`: si el llamador ya mezcló y limpió el plan (eua lo hace), se usa tal cual.
    Devuelve: plan, fecha_scan, anios_z, hallazgos, riesgos, claves (clave de excepción o None),
    filas (matriz; cada fila trae `_h`, el hallazgo de mayor puntaje), etapas, progreso, estado,
    siguiente y cuenta.

    `grupo_excepcion(clave)`: qué excepciones se juntan en una misma fila de la matriz (por defecto,
    las que tienen el mismo motivo).
    """
    excepciones = excepciones or {}
    grupo_excepcion = grupo_excepcion or (lambda c: str(excepciones[c]))
    fechas = [r.get("fecha") for r in resultados if r.get("fecha")]
    fecha_scan = max(fechas) if fechas else _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    if plan_cargado is None:
        plan_cargado = cargar_plan(plan, _dt.date.fromisoformat(fecha_scan[:10]))
    plan = plan_cargado
    fecha_rep = _dt.date.fromisoformat(plan["report_date"][:10])
    anios_z = int(plan["quantum_threat_year"]) - fecha_rep.year

    hallazgos = [h for h in juntar(resultados) if h.get("categoria") != "proveedor"]
    riesgos, claves = [], []
    for h in hallazgos:
        clave = next((k for k in excepciones if coincide(k, h)), None)
        riesgos.append(riesgo(h, plan, clave is not None, anios_z))
        claves.append(clave)

    matriz: dict[tuple, dict] = {}
    for h, r, clave in zip(hallazgos, riesgos, claves):
        if h.get("nivel") == "verde":
            continue
        k = (h.get("regla"), r["stage"], None if clave is None else grupo_excepcion(clave))
        g = matriz.get(k)
        if g is None or r["score"] > g["score"]:
            previo = g
            g = dict(r, rule=h.get("regla"), family=familia(h.get("regla", "")), _h=h, vendor_key=clave,
                     findings=0, locations=[])
            if previo:
                g["findings"], g["locations"] = previo["findings"], previo["locations"]
            matriz[k] = g
        g["findings"] += 1
        g["locations"].append(donde(h))
    orden_r = {"High": 0, "Medium": 1, "Low": 2}
    filas = sorted(matriz.values(), key=lambda g: (orden_r[g["risk"]], -g["score"], g["stage"], g["rule"] or ""))

    etapas = []
    for s in sorted(plan["stages"], key=lambda s: s["id"]):
        mias = [g for g in filas if g["stage"] == s["id"]]
        e = dict(s)
        e["open_findings"] = sum(g["findings"] for g in mias)
        e["items"] = [g["rule"] for g in mias]
        e["vendor_keys"] = sorted({g["vendor_key"] for g in mias if g["vendor_key"] is not None})
        etapas.append(e)

    activos = [h for h in hallazgos if h.get("nivel") in ("rojo", "amarillo")]
    prog = avance(activos, historial or [])
    prog["open_now"] = len(activos)
    if prog["baseline_open"] is None:
        prog["baseline_open"] = len(activos)

    altos = [g for g in filas if g["risk"] == "High"]
    propios_altos = [g for g in altos if g["vendor_key"] is None]
    estado = "High" if propios_altos or any(r["risk"] == "High" for r in riesgos) else (
        "Medium" if any(g["risk"] == "Medium" for g in filas) else "Low")
    siguiente = min((e for e in etapas if e["id"] != "S0" and e["open_findings"]),
                    key=lambda e: e["target_date"], default=None)
    cuenta = {n: sum(1 for h in hallazgos if h.get("nivel") == n) for n in ("rojo", "amarillo", "verde")}
    return {"plan": plan, "fecha_scan": fecha_scan, "fecha_reporte": fecha_rep, "anios_z": anios_z,
            "hallazgos": hallazgos, "riesgos": riesgos, "claves": claves, "filas": filas,
            "etapas": etapas, "progreso": prog, "estado": estado, "siguiente": siguiente,
            "altos": altos, "cuenta": cuenta}
