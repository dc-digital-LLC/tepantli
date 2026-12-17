"""Seguimiento de proveedores: quién contestó y quién no (tarea 2.5, agente 6).

Todo es local: se guarda en `.pqc/seguimiento.json`, en la computadora del cliente.
La app NUNCA manda correos ni lee el correo del cliente: el dueño manda cada correo
por su cuenta y aquí anota a mano qué pasó (cuándo lo mandó, qué contestaron).
Solo stdlib, sin red.
"""
from __future__ import annotations
from ..estado import crear_carpeta
from ..seguro import escribir_atomico, leer_estado

import datetime as _dt
import html
import json
import os
import pathlib

from ..reportes.proveedores import proveedores_de

RUTA = ".pqc/seguimiento.json"
DIAS_RECORDATORIO = 15
MAX_RESPUESTA = 1000

ESTADOS_RESPUESTA = ("listo", "en_camino", "sin_plan")
ETIQUETA_RESPUESTA = {"listo": "Dice estar listo", "en_camino": "Dice que va en camino",
                      "sin_plan": "Dice que no tiene plan"}
# Estados del correo (el último es solo de pantalla: proveedores que no llevan correo).
ETIQUETA_CORREO = {
    "borrador": "Borrador (sin mandar)",
    "enviado": "Enviado por el dueño",
    "contesto": "Contestó",
    "sin_respuesta": "Sin respuesta",
    "no_aplica": "No lleva correo",
}


def hoy_iso() -> str:
    return _dt.date.today().isoformat()


def _fecha(texto: str) -> _dt.date:
    try:
        return _dt.date.fromisoformat(str(texto))
    except ValueError:
        raise ValueError(f"Fecha no válida: «{texto}». Usa el formato AAAA-MM-DD, por ejemplo 2026-12-11.") from None


def _recordatorio(enviado: str, dias: int = DIAS_RECORDATORIO) -> str:
    return (_fecha(enviado) + _dt.timedelta(days=dias)).isoformat()


# ------------------------------------------------------------ archivo local

def vacio() -> dict:
    return {"version": 1, "nota": "Lo anota el dueño a mano. Esta app nunca manda ni lee correos.",
            "proveedores": {}}


def cargar(ruta: str | os.PathLike = RUTA) -> dict:
    p = pathlib.Path(ruta)
    if not os.path.lexists(p):
        return vacio()
    try:
        d = json.loads(leer_estado(p).decode("utf-8"))   # R27.9 (V-3): no lee a través de enlaces
    except (ValueError, OSError) as e:
        raise ValueError(f"{ruta} no se puede leer ({e}). Revisa el archivo o bórralo para empezar de cero.") from e
    if not isinstance(d, dict) or not isinstance(d.get("proveedores"), dict):
        raise ValueError(f"{ruta} no tiene el formato de seguimiento.")
    return d


def guardar(datos: dict, ruta: str | os.PathLike = RUTA) -> pathlib.Path:
    p = pathlib.Path(ruta)
    return escribir_atomico(p, json.dumps(datos, ensure_ascii=False, indent=2) + "\n")   # R27.9 (S-01): sin seguir enlaces


# ------------------------------------------------------------ operaciones

def sincronizar(datos: dict, provs: list[dict]) -> list[str]:
    """Agrega los proveedores detectados que todavía no están (como borrador). Devuelve los nuevos."""
    nuevos = []
    reg = datos.setdefault("proveedores", {})
    for p in provs:
        r = reg.get(p["id"])
        if r is None:
            r = reg[p["id"]] = {"estado_correo": "borrador", "fecha_enviado": None,
                                "respuesta": "", "respuesta_estado": None, "proximo_recordatorio": None}
            nuevos.append(p["id"])
        r.update({"nombre": p["nombre"], "tipo": p["tipo"], "semaforo": p["semaforo"],
                  "estado_pq": p["estado"]})
    return nuevos


def _reg(datos: dict, pid: str) -> dict:
    reg = datos.get("proveedores", {})
    if pid not in reg:
        conocidos = ", ".join(sorted(reg)) or "(ninguno todavía)"
        raise ValueError(f"No conozco al proveedor «{pid}». Los que hay son: {conocidos}.")
    return reg[pid]


def marcar_enviado(datos: dict, pid: str, fecha: str | None = None, hoy: str | None = None,
                   dias: int = DIAS_RECORDATORIO) -> dict:
    hoy = hoy or hoy_iso()
    fecha = fecha or hoy
    if _fecha(fecha) > _fecha(hoy):
        raise ValueError("La fecha de envío no puede ser futura.")
    r = _reg(datos, pid)
    r.update({"estado_correo": "enviado", "fecha_enviado": fecha,
              "proximo_recordatorio": _recordatorio(fecha, dias)})
    return r


def marcar_respuesta(datos: dict, pid: str, texto: str, estado: str, hoy: str | None = None) -> dict:
    if estado not in ESTADOS_RESPUESTA:
        raise ValueError("--estado debe ser: " + ", ".join(ESTADOS_RESPUESTA))
    texto = (texto or "").strip()
    if not texto:
        raise ValueError("Escribe un resumen corto de lo que contestó el proveedor.")
    r = _reg(datos, pid)
    r.update({"estado_correo": "contesto", "respuesta": texto[:MAX_RESPUESTA], "respuesta_estado": estado,
              "fecha_respuesta": hoy or hoy_iso(), "proximo_recordatorio": None})
    return r


def marcar_sin_respuesta(datos: dict, pid: str, hoy: str | None = None, dias: int = DIAS_RECORDATORIO) -> dict:
    """El dueño decide que ya no van a contestar; se sugiere otro recordatorio."""
    r = _reg(datos, pid)
    r.update({"estado_correo": "sin_respuesta",
              "proximo_recordatorio": (_fecha(hoy or hoy_iso()) + _dt.timedelta(days=dias)).isoformat()})
    return r


# ------------------------------------------------------------ vista unida

def proveedores_de_escaneos(escaneos: list[dict]) -> list[dict]:
    """Fichas de proveedores del último escaneo de tipo `proveedores`."""
    ultimos = [e for e in escaneos if isinstance(e, dict) and e.get("tipo") == "proveedores"]
    ultimos.sort(key=lambda e: str(e.get("fecha", "")))
    return proveedores_de(ultimos[-1:]) if ultimos else []


def _lleva_correo(p: dict, estado: str) -> bool:
    if estado != "borrador":
        return True
    return p.get("estado") != "listo" and p.get("tipo") != "gobierno"


def filas(provs: list[dict], datos: dict | None, hoy: str | None = None) -> list[dict]:
    """Una fila por proveedor con su estado de seguimiento ya calculado.

    Une los proveedores detectados con lo que anotó el dueño. Un correo «enviado» cuyo
    recordatorio ya venció se muestra como «sin respuesta» (toca recordarle).
    """
    hoy = hoy or hoy_iso()
    reg = (datos or {}).get("proveedores", {})
    base: dict[str, dict] = {}
    for pid, r in reg.items():  # primero lo guardado (por si ya no sale en el último escaneo)
        base[pid] = {"id": pid, "nombre": r.get("nombre", pid), "tipo": r.get("tipo", "otro"),
                     "semaforo": r.get("semaforo", "rojo"), "estado": r.get("estado_pq", "desconocido")}
    for p in provs:
        base[p["id"]] = p
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    salida = []
    for pid, p in base.items():
        r = reg.get(pid, {})
        estado = r.get("estado_correo", "borrador")
        recordatorio = r.get("proximo_recordatorio")
        lleva = _lleva_correo(p, estado)
        if not lleva:
            efectivo = "no_aplica"
        elif estado == "enviado" and recordatorio and _fecha(recordatorio) <= _fecha(hoy):
            efectivo = "sin_respuesta"
        else:
            efectivo = estado
        toca = bool(recordatorio) and efectivo in ("sin_respuesta", "enviado") and _fecha(recordatorio) <= _fecha(hoy)
        salida.append({
            "id": pid, "nombre": p["nombre"], "tipo": p["tipo"], "semaforo": p["semaforo"],
            "estado_pq": p.get("estado", "desconocido"),
            "estado_correo": efectivo, "etiqueta_correo": ETIQUETA_CORREO[efectivo],
            "fecha_enviado": r.get("fecha_enviado"), "proximo_recordatorio": recordatorio,
            "toca_recordar": toca,
            "respuesta": r.get("respuesta") or "", "respuesta_estado": r.get("respuesta_estado"),
            "pendiente": efectivo in ("borrador", "enviado", "sin_respuesta"),
        })
    salida.sort(key=lambda f: (orden.get(f["semaforo"], 0), f["nombre"].lower()))
    return salida


def pendientes(fs: list[dict]) -> list[dict]:
    """Los que faltan por contestar: sin mandar, mandados sin respuesta, o sin respuesta."""
    return [f for f in fs if f["pendiente"]]


def sin_mandar(fs: list[dict]) -> list[dict]:
    return [f for f in fs if f["estado_correo"] == "borrador"]


def sin_contestar(fs: list[dict]) -> list[dict]:
    """Ya los mandó el dueño y no han contestado."""
    return [f for f in fs if f["estado_correo"] in ("enviado", "sin_respuesta")]


def dias_desde(fecha: str | None, hoy: str | None = None) -> int | None:
    if not fecha:
        return None
    return (_fecha(hoy or hoy_iso()) - _fecha(fecha)).days


def linea(f: dict, hoy: str | None = None) -> str:
    """Texto corto de una fila, para la terminal y el asistente."""
    partes = [f"{f['nombre']} [{f['id']}] — {f['semaforo'].upper()} — {f['etiqueta_correo']}"]
    if f["fecha_enviado"]:
        n = dias_desde(f["fecha_enviado"], hoy)
        partes.append(f"mandado el {f['fecha_enviado']} (hace {n} días)")
    if f["proximo_recordatorio"] and f["pendiente"]:
        partes.append(("toca recordarle desde " if f["toca_recordar"] else "recordarle el ") + f["proximo_recordatorio"])
    if f["estado_correo"] == "contesto" and f["respuesta_estado"]:
        partes.append(f"{ETIQUETA_RESPUESTA[f['respuesta_estado']]}: {f['respuesta']}")
    return " · ".join(partes)


# ------------------------------------------------------------ HTML (sin red)

def seccion_html(fs: list[dict], idioma: str = "es") -> str:
    """Sección «Tus proveedores» del panel (textos en `historial/textos.py`): semáforo, seguimiento y quién falta."""
    from ..historial.textos import para
    L = para(idioma)
    if not fs:
        return f"<h2>{L['v_titulo']}</h2><p class='vacio'>{L['v_vacio']}</p>"
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    falta = pendientes(fs)
    if falta:
        resumen = L["v_faltan"].format(n=len(falta), lista=e(", ".join(f["nombre"] for f in falta)))
    else:
        resumen = L["v_todos"]
    filas_html = []
    for f in fs:
        resp = ""
        if f["estado_correo"] == "contesto":
            resp = f"<b>{e(L['v_resp'].get(f['respuesta_estado'], ''))}</b><br>{e(f['respuesta'])}"
        recordar = e(f["proximo_recordatorio"] or "—") + (L["v_ya_toca"] if f["toca_recordar"] else "")
        filas_html.append(
            f"<tr><td>{e(f['nombre'])}</td>"
            f"<td class='{e(f['semaforo'])}'><span class='bola b-{e(f['semaforo'])}'></span>{e(L['nivel'].get(f['semaforo'], f['semaforo']))}</td>"
            f"<td>{e(L['v_correo'].get(f['estado_correo'], f['etiqueta_correo']))}</td><td>{e(f['fecha_enviado'] or '—')}</td>"
            f"<td>{recordar}</td><td>{resp or '—'}</td></tr>")
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["v_cols"])
    return (f"<h2>{L['v_titulo']}</h2><p class='sub'>{L['v_sub']}</p>"
            f"{resumen}<table><thead><tr>{cols}</tr></thead><tbody>" + "".join(filas_html) + "</tbody></table>")
