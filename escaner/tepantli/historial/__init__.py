"""Historial local de escaneos y panel con semáforo (tarea 1.7, agente 6).

Todo se guarda en la computadora del cliente (por defecto `.pqc/historial/`).
Nada se manda a ningún servidor.
"""
from __future__ import annotations
from ..estado import crear_carpeta as _crear_carpeta

import datetime as _dt
import json
import os
import sys
import pathlib
import re

from ..modelo import aplicar_contexto
from ..seguro import (EscrituraInsegura, cargar_json_tope, escribir_atomico, leer_sin_enlaces, limpio, objetivo_fuera_de_raiz,
                      raiz_de_estado)

PESO = {"rojo": 3, "amarillo": 1, "verde": 0}


def guardar(resultado_json: str | pathlib.Path, carpeta: str | pathlib.Path = ".pqc/historial",
            incluir_fragmento: bool = False) -> pathlib.Path:
    """Copia un resultado JSON de pqc-scan al historial, con nombre por fecha.

    Por defecto quita el texto de la línea (`fragmento`) aunque el JSON lo traiga: el historial nunca guarda
    código salvo que se pida con `incluir_fragmento`."""
    datos = cargar_json_tope(resultado_json)
    if datos.get("herramienta") != "pqc-scan":
        raise ValueError("El archivo no es un resultado de pqc-scan")
    if not incluir_fragmento:
        datos = quitar_fragmentos(datos)
    carpeta = _crear_carpeta(carpeta)
    fecha = re.sub(r"[^0-9T]", "", datos["fecha"])[:15]
    destino = carpeta / f"{fecha}-{datos['tipo']}.json"
    n = 1
    while os.path.lexists(destino):
        destino = carpeta / f"{fecha}-{datos['tipo']}-{n}.json"
        n += 1
    escribir_atomico(destino, json.dumps(datos, ensure_ascii=False, indent=2))   # R27.9: sin seguir enlaces
    return destino


def quitar_fragmentos(datos: dict) -> dict:
    """Copia del resultado sin el texto de las líneas de código."""
    datos = dict(datos)
    datos.pop("incluir_fragmento", None)
    datos["hallazgos"] = [{k: v for k, v in h.items() if k != "fragmento"} if isinstance(h, dict) else h
                          for h in (datos.get("hallazgos") or [])]
    return datos


def normalizar(e: dict) -> dict:
    """Completa lo que falte en un resultado (p. ej. `resumen`, que se calcula de los hallazgos)."""
    e = quitar_fragmentos(e)  # el panel y la app nunca muestran el texto del código
    incluir = bool(e.get("incluir_pruebas_en_semaforo"))
    hs = [aplicar_contexto(h, incluir) for h in (e.get("hallazgos") or []) if isinstance(h, dict)]
    e["hallazgos"] = hs
    if not isinstance(e.get("resumen"), dict):
        r = {n: sum(1 for h in hs if h.get("nivel") == n) for n in PESO}
        r["semaforo"] = "rojo" if r["rojo"] else "amarillo" if r["amarillo"] else "verde"
        e["resumen"] = r
    elif "semaforo" not in e["resumen"]:
        r = dict(e["resumen"])
        r["semaforo"] = "rojo" if r.get("rojo") else "amarillo" if r.get("amarillo") else "verde"
        e["resumen"] = r
    if any(h.get("contexto", "produccion") != "produccion" for h in hs):
        # el semáforo del panel sale del mismo cálculo que `pqc-scan` (pruebas/ejemplos: máximo amarillo)
        r = dict(e["resumen"])
        r["semaforo"] = "rojo" if any(h["nivel"] == "rojo" for h in hs) else (
            "amarillo" if any(h["nivel"] == "amarillo" for h in hs) else "verde")
        e["resumen"] = r
    e.setdefault("tipo", "desconocido")
    e.setdefault("objetivo", "")
    e.setdefault("fecha", "1970-01-01T00:00:00")
    return e


TOLERANCIA_MIN = 10   # R29 (S-08): reloj algo adelantado sí; un escaneo "del futuro" no


def _es_futura(fecha: str, minutos: int = TOLERANCIA_MIN) -> bool:
    """True si `fecha` está más de `minutos` en el futuro (un historial hostil usa 2999 para ganar el orden)."""
    try:
        d = _dt.datetime.fromisoformat(str(fecha))
    except ValueError:
        return False
    ahora = _dt.datetime.now(d.tzinfo) if d.tzinfo else _dt.datetime.now()
    return d > ahora + _dt.timedelta(minutes=minutos)


def _aviso(es: str, en: str) -> None:
    print(f"Aviso: {es} / Warning: {en}", file=sys.stderr)


def versionado_en_git(carpeta: pathlib.Path) -> bool:
    """R29 (S-08): ¿el historial vive en un repo git y `.gitignore` no excluye `.pqc`? Entonces pudo venir del repo
    y no de esta máquina. Solo mira si existe `.git` y lee `.gitignore` (sin subprocess, sin seguir enlaces)."""
    raiz = raiz_de_estado(pathlib.Path(os.path.abspath(carpeta)))
    if not os.path.lexists(raiz / ".git"):
        return False
    try:
        lineas = leer_sin_enlaces(raiz / ".gitignore", 1 << 20).decode("utf-8", "replace").splitlines()
    except (OSError, ValueError, EscrituraInsegura):
        return True
    return not any(l.strip().strip("/").rstrip("*").rstrip("/") == ".pqc" for l in lineas if not l.lstrip().startswith("#"))


TOPE_ARCHIVO_HISTORIAL = 20 << 20   # S52-06: un escaneo guardado pesa KB o pocos MB; más de 20 MB no es un historial
TOPE_ARCHIVOS_HISTORIAL = 1000      # S52-06: máximo de escaneos que se leen (los más nuevos por nombre)


def _enlace_en_el_camino(carpeta: pathlib.Path, raiz: pathlib.Path | None) -> pathlib.Path | None:
    """S52-06: el primer componente que es enlace entre la raíz (o el `.pqc`) y la carpeta, o None."""
    absoluta = pathlib.Path(os.path.abspath(carpeta))
    partes = absoluta.parts
    if raiz is not None:
        base = pathlib.Path(os.path.abspath(raiz))
        try:
            rel = absoluta.relative_to(base)
        except ValueError:
            rel = None
        if rel is not None:
            actual = base
            for p in rel.parts:
                actual = actual / p
                if actual.is_symlink():
                    return actual
            return None
    if ".pqc" in partes:
        i = partes.index(".pqc")
        actual = pathlib.Path(*partes[:i + 1])
        for p in partes[i + 1:]:
            if actual.is_symlink():
                return actual
            actual = actual / p
        if actual.is_symlink():
            return actual
    return None


def cargar(carpeta: str | pathlib.Path = ".pqc/historial", raiz: str | pathlib.Path | None = None,
           avisos: dict | None = None) -> list[dict]:
    """Escaneos guardados, del más viejo al más nuevo. R27.9 (S-02, S-08) y R29: el historial puede venir en el repo
    (no es confiable), así que no se siguen enlaces (ni la carpeta ni los archivos), se ignoran con aviso los de fecha
    futura (tolerancia de unos minutos) y los de un `objetivo` (carpeta) fuera de la raíz del proyecto.
    La raíz es `raiz` o, si la carpeta está en un `.pqc`, la que lo contiene; si no, no se juzga el objetivo.
    R30: si se pasa `avisos` (dict), se llena con `ignorados` (cuántos escaneos se descartaron) y `git` (True si el
    historial pudo venir del repo), para que el panel los muestre; el semáforo y los números no cambian."""
    carpeta = pathlib.Path(carpeta)
    if avisos is not None:
        avisos.setdefault("ignorados", 0)
        avisos.setdefault("git", False)
    if raiz is None and ".pqc" in pathlib.Path(os.path.abspath(carpeta)).parts:
        raiz = raiz_de_estado(pathlib.Path(os.path.abspath(carpeta)))
    enlace = carpeta if carpeta.is_symlink() else _enlace_en_el_camino(carpeta, pathlib.Path(raiz) if raiz is not None else None)
    if enlace is not None:   # S52-06: tampoco si `.pqc` (o un componente) es un enlace
        if avisos is not None:
            avisos["ignorados"] += 1
        _aviso(f"ignoro el historial {limpio(carpeta)}: {limpio(enlace)} es un enlace.", f"I ignore the history {limpio(carpeta)}: {limpio(enlace)} is a link.")
        return []
    if not carpeta.exists():
        return []
    escaneos, futuros, ajenos, enlaces = [], 0, 0, 0
    todos = sorted(carpeta.glob("*.json"))
    if len(todos) > TOPE_ARCHIVOS_HISTORIAL:
        _aviso(f"el historial tiene {len(todos)} archivos; leo solo los {TOPE_ARCHIVOS_HISTORIAL} más nuevos ({limpio(carpeta)})",
               f"the history has {len(todos)} files; I read only the newest {TOPE_ARCHIVOS_HISTORIAL} ({limpio(carpeta)})")
        todos = todos[-TOPE_ARCHIVOS_HISTORIAL:]
    grandes = 0
    for f in todos:
        if f.is_symlink():
            enlaces += 1
            continue
        try:
            crudo = leer_sin_enlaces(f, TOPE_ARCHIVO_HISTORIAL + 1)
            if len(crudo) > TOPE_ARCHIVO_HISTORIAL:
                grandes += 1
                continue
            d = json.loads(crudo.decode("utf-8"))
        except (ValueError, OSError, EscrituraInsegura):
            continue
        if isinstance(d, dict) and d.get("herramienta") == "pqc-scan":
            d = normalizar(d)
            if _es_futura(d["fecha"]):
                futuros += 1
                continue
            if raiz is not None and objetivo_fuera_de_raiz(d["objetivo"], raiz):
                ajenos += 1
                continue
            escaneos.append(d)
    if avisos is not None:
        avisos["ignorados"] += futuros + ajenos + enlaces + grandes
        avisos["git"] = bool(escaneos) and versionado_en_git(carpeta)
    if grandes:
        _aviso(f"ignoré {grandes} archivo(s) del historial de más de {TOPE_ARCHIVO_HISTORIAL >> 20} MB ({limpio(carpeta)})",
               f"ignored {grandes} history file(s) larger than {TOPE_ARCHIVO_HISTORIAL >> 20} MB ({limpio(carpeta)})")
    if enlaces:
        _aviso(f"ignoré {enlaces} archivo(s) del historial que son enlaces ({limpio(carpeta)})",
               f"ignored {enlaces} history file(s) that are links ({limpio(carpeta)})")
    if futuros:
        print(f"Aviso: ignoré {futuros} escaneo(s) del historial con fecha futura / Warning: ignored {futuros} history "
              f"scan(s) with a future date ({carpeta})", file=sys.stderr)
    if ajenos:
        _aviso(f"rechazo este resultado: {ajenos} escaneo(s) del historial tienen un objetivo que no es esta carpeta de trabajo ({limpio(carpeta)})",
               f"I reject this result: {ajenos} history scan(s) have a target that is not this working folder ({limpio(carpeta)})")
    if escaneos and versionado_en_git(carpeta):
        _aviso("este historial está dentro de un repo git y `.pqc` no está en `.gitignore`: puede venir de otra parte, "
               "no de esta computadora; revísalo antes de confiar en él.",
               "this history is inside a git repo and `.pqc` is not in `.gitignore`: it may come from elsewhere, not "
               "from this computer; review it before trusting it.")
    escaneos.sort(key=lambda d: d["fecha"])
    return escaneos


def riesgo(escaneo: dict) -> int:
    r = escaneo.get("resumen", {})
    return sum(PESO[n] * int(r.get(n, 0)) for n in PESO)


def _mes(fecha: str) -> str:
    return _dt.datetime.fromisoformat(fecha).strftime("%Y-%m")


def por_mes(escaneos: list[dict]) -> list[dict]:
    """Riesgo de cada mes: para cada (tipo, objetivo) toma el último escaneo del mes y suma."""
    meses: dict[str, dict[tuple, dict]] = {}
    for e in escaneos:
        meses.setdefault(_mes(e["fecha"]), {})[(e["tipo"], e["objetivo"])] = e
    salida = []
    for mes in sorted(meses):
        ultimos = meses[mes].values()
        rojo = sum(int(e["resumen"].get("rojo", 0)) for e in ultimos)
        amarillo = sum(int(e["resumen"].get("amarillo", 0)) for e in ultimos)
        salida.append({"mes": mes, "rojo": rojo, "amarillo": amarillo,
                       "riesgo": sum(riesgo(e) for e in ultimos)})
    return salida


def estado_actual(escaneos: list[dict]) -> list[dict]:
    """Último escaneo de cada (tipo, objetivo)."""
    ultimo: dict[tuple, dict] = {}
    for e in escaneos:
        ultimo[(e["tipo"], e["objetivo"])] = e
    return list(ultimo.values())
