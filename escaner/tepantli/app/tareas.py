"""«Mi lista de pendientes» (R21.5): los hallazgos del escaneo convertidos en tareas con estado, responsable y fecha meta.

  pqc-scan tareas listar [--estado pendiente|en_curso|hecho|ya_no_aparece] [--idioma es|en]
  pqc-scan tareas cambiar ID [--estado ...] [--responsable "texto"] [--fecha-meta AAAA-MM-DD]
  pqc-scan tareas csv [--salida tareas.csv]

Todo es local y solo biblioteca estándar: las tareas viven en `.pqc/tareas.json` (junto al historial y al
seguimiento de proveedores), no se manda nada a ningún lado y no se guarda código, solo el resumen del hallazgo
(regla, nivel, algoritmo y archivo). Lo que ya existe se reutiliza: el texto sencillo es la ficha `dueno_*`
(`reportes/fichas_dueno.py`), las excepciones se aplican con `excepciones.preparar` y el CSV se protege con
`texto_seguro.celda_csv`.

Cómo se liga una tarea a su hallazgo: por una **huella estable** = regla + archivo (o equipo, en red) + algoritmo +
número de orden entre los hallazgos idénticos. La línea NO cuenta, así que si el código se mueve la tarea sigue
siendo la misma. Si el hallazgo ya no aparece en el escaneo nuevo, la tarea pasa a «ya no aparece (verifica)»:
la app nunca la marca «hecho» sola, eso lo decide el dueño después de comprobarlo. Solo entran rojos y amarillos
de producción (pruebas y ejemplos no generan tareas).
"""
from __future__ import annotations

import csv
import datetime as _dt
import hashlib
import html
import io
import json
import os
import pathlib

from ..estado import crear_carpeta
from ..seguro import escribir_atomico, leer_estado
from ..historial import cargar as cargar_historial
from ..historial import estado_actual, normalizar
from ..reportes.fichas_dueno import para_hallazgo
from ..texto_seguro import celda_csv, controles

RUTA = ".pqc/tareas.json"
ESTADOS = ("pendiente", "en_curso", "hecho")          # los que el dueño puede poner
AUTOMATICO = "ya_no_aparece"                           # solo lo pone la app, nunca es «hecho»
TODOS = ESTADOS + (AUTOMATICO,)
MAX_TEXTO = 100
MAX_FILAS_PANEL = 200
NOMBRE_HTML = {"es": "tareas.html", "en": "tasks.html"}
NOMBRE_CSV = {"es": "tareas.csv", "en": "tasks.csv"}

T = {
    "es": {
        "titulo": "Mi lista de pendientes",
        "enlace": "Mi lista de pendientes (tareas con responsable y fecha)",
        "sub": "Cada hallazgo importante es una tarea. Tú pones quién la lleva y para cuándo; la app no marca nada como hecho sola.",
        "vacio": "Todavía no hay tareas. Corre pqc-scan, guarda el resultado y vuelve a abrir esta página (o usa `pqc-scan tareas listar`).",
        "estado": {"pendiente": "Pendiente", "en_curso": "En curso", "hecho": "Hecho",
                   "ya_no_aparece": "Ya no aparece (verifica)"},
        "sigue": "Marcada como hecha, pero el escaneo todavía la ve: verifica",
        "cols": ["N.º", "Estado", "Nivel", "Qué pasa y quién lo arregla", "Dónde", "Responsable", "Fecha meta"],
        "csv_cols": ["numero", "estado", "nivel", "regla", "archivo_o_equipo", "que_pasa", "quien_lo_arregla",
                     "responsable", "fecha_meta", "actualizada"],
        "resumen": "{p} pendiente(s), {c} en curso, {h} hecha(s), {v} por verificar.",
        "corto": "Se muestran las primeras {n} de {total}; el CSV trae todas.",
        "corto_idx": "Se muestran {n} de {total}; la lista completa (con los mismos filtros) está en",
        "tot_resp": "Por responsable (todas las tareas): {lista}.", "tot_venc": "Vencidas (todas las tareas): {n}.",
        "tot_sin": "sin responsable",
        "nivel": {"rojo": "rojo", "amarillo": "amarillo", "verde": "verde"},
        "sin_ficha": "Hallazgo {regla}.",
        "quien": "Lo arregla",
        "csv_link": "Descargar la lista (CSV)",
        "f_resp": "Responsable", "f_todos": "Todos", "f_sin": "(sin responsable)",
        "f_venc": "Solo vencidos", "f_cuenta": "Se muestran {n} de {total} pendientes.",
        "f_aria": "Filtros de la lista de pendientes", "vencida": "Vencida",
        "f_nota": "El filtro solo oculta filas en esta página; el CSV siempre trae todas.",
        "ok_cambio": "Tarea {n} actualizada: {estado}.",
        "e_no_existe": "No existe la tarea «{id}». Mira los números con `pqc-scan tareas listar`.",
        "e_ambigua": "«{id}» coincide con más de una tarea; usa el número completo.",
        "e_nada": "No hay nada que cambiar: pon --estado, --responsable o --fecha-meta.",
        "e_estado": "Estado no válido: «{e}». Usa pendiente, en_curso o hecho.",
        "e_fecha": "Fecha no válida: «{f}». Usa el formato AAAA-MM-DD, por ejemplo 2026-12-31.",
        "e_archivo": "{ruta} no se puede leer ({m}). Revisa el archivo o bórralo para empezar de cero.",
        "listo_csv": "Lista escrita en {ruta} (sin código, solo el resumen de cada hallazgo).",
        "nada": "(nada)",
        "sin_datos": "Todavía no hay escaneos: la lista se arma al correr pqc-scan.",
    },
    "en": {
        "titulo": "My to-do list",
        "enlace": "My to-do list (tasks with owner and date)",
        "sub": "Each important finding is a task. You choose who owns it and by when; the app never marks anything as done by itself.",
        "vacio": "There are no tasks yet. Run pqc-scan, save the result and open this page again (or use `pqc-scan tareas listar`).",
        "estado": {"pendiente": "To do", "en_curso": "In progress", "hecho": "Done",
                   "ya_no_aparece": "No longer appears (verify)"},
        "sigue": "Marked as done, but the scan still sees it: verify",
        "cols": ["No.", "Status", "Level", "What it means and who fixes it", "Where", "Owner", "Target date"],
        "csv_cols": ["number", "status", "level", "rule", "file_or_host", "what_it_means", "who_fixes_it",
                     "owner", "target_date", "updated"],
        "resumen": "{p} to do, {c} in progress, {h} done, {v} to verify.",
        "corto": "Showing the first {n} of {total}; the CSV has all of them.",
        "corto_idx": "Showing {n} of {total}; the full list (with the same filters) is in",
        "tot_resp": "By owner (all tasks): {lista}.", "tot_venc": "Overdue (all tasks): {n}.",
        "tot_sin": "no owner",
        "nivel": {"rojo": "red", "amarillo": "yellow", "verde": "green"},
        "sin_ficha": "Finding {regla}.",
        "quien": "Fixed by",
        "csv_link": "Download the list (CSV)",
        "f_resp": "Owner", "f_todos": "All", "f_sin": "(no owner)",
        "f_venc": "Overdue only", "f_cuenta": "Showing {n} of {total} tasks.",
        "f_aria": "To-do list filters", "vencida": "Overdue",
        "f_nota": "The filter only hides rows on this page; the CSV always has all of them.",
        "ok_cambio": "Task {n} updated: {estado}.",
        "e_no_existe": "There is no task “{id}”. See the numbers with `pqc-scan tareas listar`.",
        "e_ambigua": "“{id}” matches more than one task; use the full number.",
        "e_nada": "Nothing to change: pass --estado, --responsable or --fecha-meta.",
        "e_estado": "Invalid status: “{e}”. Use pendiente, en_curso or hecho.",
        "e_fecha": "Invalid date: “{f}”. Use the format YYYY-MM-DD, for example 2026-12-31.",
        "e_archivo": "{ruta} cannot be read ({m}). Check the file or delete it to start over.",
        "listo_csv": "List written to {ruta} (no code, only the summary of each finding).",
        "nada": "(nothing)",
        "sin_datos": "There are no scans yet: the list is built when you run pqc-scan.",
    },
}


def _t(idioma: str) -> dict:
    return T["en" if idioma == "en" else "es"]


class ErrorTareas(ValueError):
    """Error con el mensaje ya escrito en el idioma elegido."""


# ------------------------------------------------------------------ archivo local
def vacio() -> dict:
    return {"version": 1, "nota": "Lista de pendientes del dueño. Solo el resumen de cada hallazgo; nunca código.",
            "siguiente": 1, "tareas": {}}


def cargar(ruta: str | os.PathLike = RUTA, idioma: str = "es") -> dict:
    p = pathlib.Path(ruta)
    if not os.path.lexists(p):
        return vacio()
    try:
        d = json.loads(leer_estado(p).decode("utf-8"))   # R27.9 (V-3): no lee a través de enlaces
        if not isinstance(d, dict) or not isinstance(d.get("tareas"), dict):
            raise ValueError("formato")
    except (OSError, ValueError) as e:
        raise ErrorTareas(_t(idioma)["e_archivo"].format(ruta=ruta, m=e)) from e
    d.setdefault("siguiente", 1 + max((int(t.get("numero", 0)) for t in d["tareas"].values()
                                       if isinstance(t, dict)), default=0))
    return d


def guardar(datos: dict, ruta: str | os.PathLike = RUTA) -> pathlib.Path:
    p = pathlib.Path(ruta)
    return escribir_atomico(p, json.dumps(datos, ensure_ascii=False, indent=2) + "\n")   # R27.9 (S-01): sin seguir enlaces


# ------------------------------------------------------------------ huella estable
def _lugar(e: dict, h: dict) -> str:
    return str(h.get("archivo") or h.get("objetivo") or e.get("objetivo") or "")


def huellas(escaneos: list[dict]) -> list[tuple[str, dict, dict]]:
    """[(huella, hallazgo, escaneo)] de los rojos y amarillos de producción del estado actual.

    La huella NO usa la línea; los hallazgos idénticos (misma regla, lugar y algoritmo) se numeran en el orden
    en que aparecen en el archivo (por línea), así un cambio de línea no los confunde.
    """
    grupos: dict[tuple, list[tuple[dict, dict]]] = {}
    for e in estado_actual([normalizar(x) for x in escaneos]):
        for h in e["hallazgos"]:
            if h.get("nivel") not in ("rojo", "amarillo") or h.get("contexto", "produccion") != "produccion":
                continue
            grupos.setdefault((h.get("regla"), _lugar(e, h), h.get("algoritmo")), []).append((h, e))
    salida = []
    for (regla, lugar, alg), lista in grupos.items():
        lista.sort(key=lambda t: (t[0].get("linea") or 0))
        for n, (h, e) in enumerate(lista):
            clave = "|".join((str(regla), lugar, str(alg or ""), str(n)))
            salida.append((hashlib.sha256(clave.encode("utf-8")).hexdigest()[:12], h, e))
    return salida


def _hoy(hoy) -> str:
    if isinstance(hoy, _dt.date):
        return hoy.isoformat()
    return str(hoy) if hoy else _dt.date.today().isoformat()


def sincronizar(datos: dict, escaneos: list[dict], hoy=None) -> dict:
    """Crea las tareas de los hallazgos nuevos y marca «ya no aparece» las que ya no se ven. Modifica `datos`."""
    hoy = _hoy(hoy)
    tareas = datos.setdefault("tareas", {})
    vistas = huellas(escaneos)
    if not escaneos:                      # sin escaneos no se concluye nada: no se marca nada como desaparecido
        return datos
    presentes = set()
    for hu, h, e in vistas:
        presentes.add(hu)
        t = tareas.get(hu)
        if t is None:
            n = int(datos.get("siguiente", 1))
            datos["siguiente"] = n + 1
            t = tareas[hu] = {"numero": n, "estado": "pendiente", "responsable": "", "fecha_meta": "",
                              "creada": hoy}
        t.update(regla=str(h.get("regla")), nivel=h.get("nivel"), algoritmo=str(h.get("algoritmo") or ""),
                 archivo=_lugar(e, h), aparece=True)
        if t.get("estado") == AUTOMATICO:   # volvió a verse: regresa a lo que tenía
            t["estado"] = t.pop("antes", None) if t.get("antes") in ESTADOS else "pendiente"
            t.pop("antes", None)
            t["actualizada"] = hoy
    for hu, t in tareas.items():
        if hu in presentes or not isinstance(t, dict):
            continue
        t["aparece"] = False
        if t.get("estado") in ESTADOS and t.get("estado") != "hecho":
            t["antes"], t["estado"], t["actualizada"] = t["estado"], AUTOMATICO, hoy
    return datos


# ------------------------------------------------------------------ cambios a mano
def _limpio(texto) -> str:
    return " ".join(controles(str(texto or ""), permitidos="").split())[:MAX_TEXTO]


def buscar(datos: dict, ident: str, idioma: str = "es") -> tuple[str, dict]:
    """La tarea por su número (`3` o `T3`) o por el comienzo de su huella."""
    L = _t(idioma)
    q = str(ident).strip().lower()
    num = q[1:] if q.startswith("t") and q[1:].isdigit() else q
    hallo = [(hu, t) for hu, t in datos["tareas"].items()
             if isinstance(t, dict) and (str(t.get("numero")) == num or (len(q) >= 4 and hu.startswith(q)))]
    if not hallo:
        raise ErrorTareas(L["e_no_existe"].format(id=ident))
    if len(hallo) > 1:
        raise ErrorTareas(L["e_ambigua"].format(id=ident))
    return hallo[0]


def cambiar(datos: dict, ident: str, *, estado: str | None = None, responsable: str | None = None,
            fecha_meta: str | None = None, hoy=None, idioma: str = "es") -> dict:
    L = _t(idioma)
    if estado is None and responsable is None and fecha_meta is None:
        raise ErrorTareas(L["e_nada"])
    if estado is not None and estado not in ESTADOS:
        raise ErrorTareas(L["e_estado"].format(e=_limpio(estado)))
    if fecha_meta:
        try:
            fecha_meta = _dt.date.fromisoformat(fecha_meta).isoformat()
        except ValueError:
            raise ErrorTareas(L["e_fecha"].format(f=_limpio(fecha_meta))) from None
    _, t = buscar(datos, ident, idioma)
    if estado is not None:
        t["estado"] = estado
        t.pop("antes", None)
    if responsable is not None:
        t["responsable"] = _limpio(responsable)
    if fecha_meta is not None:
        t["fecha_meta"] = fecha_meta            # cadena vacía = quitar la fecha
    t["actualizada"] = _hoy(hoy)
    return t


# ------------------------------------------------------------------ filas para mostrar
def filas(datos: dict, idioma: str = "es", estado: str | None = None, hoy=None) -> list[dict]:
    """Tareas ordenadas (rojas primero, luego por número) con el texto sencillo `dueno_*` de su regla."""
    L = _t(idioma)
    hoy = _hoy(hoy)
    salida = []
    for hu, t in datos.get("tareas", {}).items():
        if not isinstance(t, dict) or (estado and t.get("estado") != estado):
            continue
        f = para_hallazgo(str(t.get("regla")), str(t.get("nivel")), "en" if idioma == "en" else "es")
        est = t.get("estado") if t.get("estado") in TODOS else "pendiente"
        salida.append({"huella": hu, "numero": int(t.get("numero") or 0), "estado": est, "estado_txt": L["estado"][est],
                       "nivel": t.get("nivel", ""), "regla": t.get("regla", ""), "archivo": t.get("archivo", ""),
                       "que_pasa": f["texto"] if f else L["sin_ficha"].format(regla=t.get("regla", "")),
                       "quien": f["quien"] if f else "", "responsable": t.get("responsable", ""),
                       "fecha_meta": t.get("fecha_meta", ""), "actualizada": t.get("actualizada", t.get("creada", "")),
                       "sigue": est == "hecho" and t.get("aparece") is True,
                       "vencida": est != "hecho" and bool(t.get("fecha_meta")) and str(t.get("fecha_meta")) < hoy})
    salida.sort(key=lambda r: (r["nivel"] != "rojo", r["numero"]))
    return salida


def conteo(fs: list[dict]) -> dict:
    return {k: sum(1 for f in fs if f["estado"] == k) for k in TODOS}


# ------------------------------------------------------------------ CSV
def a_csv(datos: dict, idioma: str = "es") -> str:
    """CSV de la lista: sin código fuente y con cada celda protegida contra fórmulas (`celda_csv`)."""
    L = _t(idioma)
    out = io.StringIO(newline="")
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(L["csv_cols"])
    for f in filas(datos, idioma):
        estado = f["estado_txt"] + (" — " + L["sigue"] if f["sigue"] else "")
        w.writerow([celda_csv(c) for c in (f["numero"], estado, L["nivel"].get(f["nivel"], f["nivel"]), f["regla"],
                                           f["archivo"], f["que_pasa"], f["quien"], f["responsable"],
                                           f["fecha_meta"], f["actualizada"])])
    return out.getvalue()


def escribir_csv(ruta, datos: dict, idioma: str = "es") -> pathlib.Path:
    p = pathlib.Path(ruta)
    return escribir_atomico(p, ("\ufeff" + a_csv(datos, idioma)).encode("utf-8"), 0o644)   # BOM: Excel lee bien los acentos


# ------------------------------------------------------------------ sección para el panel / la app

# JavaScript en línea y sin recursos externos (la CSP lo permite por su huella SHA-256). Sin JavaScript los controles
# siguen ocultos (`hidden`) y la lista completa se ve igual. Nunca eval ni Function.
_JS_FILTROS = """<script>(function(){var c=document.getElementById('filtros-pend');if(!c)return;
var t=document.querySelector('table.pend-tabla');if(!t)return;
var s=document.getElementById('filtro-resp'),v=document.getElementById('filtro-venc'),m=document.getElementById('filtro-cuenta');
var f=t.tBodies[0].rows;
function a(){var r=s.value,o=v.checked,n=0;
for(var i=0;i<f.length;i++){var d=f[i].dataset,ok=(r==='t'||(r==='s'&&d.resp==='')||(r.charAt(0)==='r'&&d.resp===r.slice(1)))&&(!o||d.vencida==='1');
f[i].hidden=!ok;if(ok)n++;}
m.textContent=c.dataset.cuenta.replace('{n}',n).replace('{total}',f.length);}
s.addEventListener('change',a);v.addEventListener('change',a);c.hidden=false;a();})();</script>"""


def _filtros_html(fs: list[dict], L: dict) -> str:
    """Controles con etiqueta (responsable y «solo vencidos»); ocultos hasta que el JavaScript propio los activa."""
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    resp = sorted({f["responsable"] for f in fs if f["responsable"]}, key=str.casefold)
    ops = [f"<option value='t'>{e(L['f_todos'])}</option>"]
    if any(not f["responsable"] for f in fs):
        ops.append(f"<option value='s'>{e(L['f_sin'])}</option>")
    ops += [f"<option value='r{e(r)}'>{e(r)}</option>" for r in resp]
    return (f"<div id='filtros-pend' class='filtros' role='group' aria-label='{e(L['f_aria'])}' hidden "
            f"data-cuenta='{e(L['f_cuenta'])}'>"
            f"<label for='filtro-resp'>{e(L['f_resp'])}</label> <select id='filtro-resp'>{''.join(ops)}</select> "
            f"<input type='checkbox' id='filtro-venc'> <label for='filtro-venc'>{e(L['f_venc'])}</label>"
            f"<p class='sub' id='filtro-cuenta' role='status' aria-live='polite'></p>"
            f"<p class='sub'>{e(L['f_nota'])}</p></div>")

def seccion_html(datos: dict | None, idioma: str = "es", csv_href: str | None = None,
                 max_filas: int = MAX_FILAS_PANEL, mas_href: str | None = None, hoy=None) -> str:
    """Cuerpo HTML (sin recursos externos): resumen, tabla y enlace relativo al CSV."""
    L = _t(idioma)
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    fs = filas(datos or vacio(), idioma, hoy=hoy)
    if not fs:
        return f"<p class='sub'>{e(L['sub'])}</p><p class='vacio'>{e(L['vacio'])}</p>"
    c = conteo(fs)
    cuerpo = [f"<p class='sub'>{e(L['sub'])}</p>",
              f"<p>{e(L['resumen'].format(p=c['pendiente'], c=c['en_curso'], h=c['hecho'], v=c[AUTOMATICO]))}</p>"]
    if len(fs) > max_filas:
        if mas_href:
            cuerpo.append(f"<p class='sub' role='note'>{e(L['corto_idx'].format(n=max_filas, total=len(fs)))} "
                          f"<a href='{e(mas_href)}'>{e(mas_href)}</a>.</p>")
        else:
            cuerpo.append(f"<p class='sub' role='note'>{e(L['corto'].format(n=max_filas, total=len(fs)))}</p>")
    # Conteos sobre TODAS las tareas (no solo las filas que caben en esta página)
    por = {}
    for f in fs:
        por[f["responsable"]] = por.get(f["responsable"], 0) + 1
    lista = ", ".join(f"{r or L['tot_sin']}: {n}" for r, n in sorted(por.items(), key=lambda x: (x[0] == "", x[0].casefold())))
    cuerpo.append(f"<p class='sub'>{e(L['tot_resp'].format(lista=lista))} "
                  f"{e(L['tot_venc'].format(n=sum(1 for f in fs if f['vencida'])))}</p>")
    cols = "".join(f"<th scope='col'>{e(x)}</th>" for x in L["cols"])
    filas_h = []
    visibles = fs[:max_filas]
    cuerpo.append(_filtros_html(visibles, L))
    for f in visibles:
        estado = (e(f["estado_txt"]) + (f"<br><small>{e(L['sigue'])}</small>" if f["sigue"] else "")
                  + (f"<br><small><strong>{e(L['vencida'])}</strong></small>" if f["vencida"] else ""))
        quien = f"<br><small>{e(L['quien'])}: {e(f['quien'])}</small>" if f["quien"] else ""
        filas_h.append(
            f"<tr data-resp='{e(f['responsable'])}' data-vencida='{1 if f['vencida'] else 0}'><td>T{f['numero']}</td><td>{estado}</td>"
            f"<td class='{e(f['nivel'])}'><span class='bola b-{e(f['nivel'])}'></span>{e(L['nivel'].get(f['nivel'], f['nivel']))}</td>"
            f"<td>{e(f['que_pasa'])}{quien}</td><td>{e(f['archivo'] or '—')}</td>"
            f"<td>{e(f['responsable'] or '—')}</td><td>{e(f['fecha_meta'] or '—')}</td></tr>")
    cuerpo.append(f"<table class='pend-tabla'><thead><tr>{cols}</tr></thead><tbody>{''.join(filas_h)}</tbody></table>")
    cuerpo.append(_JS_FILTROS)
    if csv_href:
        cuerpo.append(f"<p><a href='{e(csv_href)}' download>{e(L['csv_link'])}</a></p>")
    return "".join(cuerpo)


# ------------------------------------------------------------------ comando
def _escaneos(args) -> list[dict]:
    from ..excepciones import preparar
    esc = cargar_historial(args.historial)
    return preparar(args.excepciones, esc)[1] if args.excepciones else esc


def _preparar(args) -> dict:
    datos = cargar(args.archivo, args.idioma)
    esc = _escaneos(args)
    sincronizar(datos, esc, getattr(args, "hoy", None))
    return datos


def ejecutar(args) -> int:
    L = _t(args.idioma)
    try:
        if args.accion == "cambiar":
            datos = _preparar(args)
            t = cambiar(datos, args.id, estado=args.estado, responsable=args.responsable,
                        fecha_meta=args.fecha_meta, hoy=getattr(args, "hoy", None), idioma=args.idioma)
            guardar(datos, args.archivo)
            print(L["ok_cambio"].format(n=f"T{t['numero']}", estado=L["estado"][t["estado"]]))
            return 0
        datos = _preparar(args)
        guardar(datos, args.archivo)
        if args.accion == "csv":
            ruta = escribir_csv(args.salida or NOMBRE_CSV[args.idioma], datos, args.idioma)
            print(L["listo_csv"].format(ruta=ruta))
            return 0
        fs = filas(datos, args.idioma, args.estado)
        if not fs:
            print(L["nada"] if datos["tareas"] else L["sin_datos"])
            return 0
        print(f"{L['titulo']}:")
        for f in fs:
            extra = (" — " + L["sigue"]) if f["sigue"] else ""
            resp = f" · {f['responsable']}" if f["responsable"] else ""
            meta = f" · {f['fecha_meta']}" if f["fecha_meta"] else ""
            print(f"  T{f['numero']} [{f['estado_txt']}] ({L['nivel'].get(f['nivel'], f['nivel'])}) "
                  f"{f['regla']} {f['archivo']}{resp}{meta}{extra}")
            print(f"      {f['que_pasa']}")
        return 0
    except ErrorTareas as e:
        print(str(e))
        return 2


def registrar(sub) -> None:
    s = sub.add_parser("tareas", help="Mi lista de pendientes: tus hallazgos como tareas con responsable y fecha (todo local)")
    ss = s.add_subparsers(dest="accion", required=True)

    def comunes(p):
        p.add_argument("--historial", default=".pqc/historial")
        p.add_argument("--archivo", default=RUTA, help="dónde se guarda la lista de pendientes")
        p.add_argument("--excepciones", help="excepciones.json (lo aprobado no genera tareas)")
        p.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma de la lista")
        p.add_argument("--hoy", help=argparse_suppress(), default=None)

    p = ss.add_parser("listar", help="Todas las tareas con su estado")
    p.add_argument("--estado", choices=TODOS, help="solo las de este estado")
    comunes(p)
    p.set_defaults(ejecutar=ejecutar)
    p = ss.add_parser("cambiar", help="Cambia el estado, el responsable o la fecha meta de una tarea")
    p.add_argument("id", help="número de la tarea (míralo con `tareas listar`), por ejemplo 3 o T3")
    p.add_argument("--estado", help="pendiente | en_curso | hecho")
    p.add_argument("--responsable", help="quién la lleva (texto libre)")
    p.add_argument("--fecha-meta", help="para cuándo, AAAA-MM-DD (vacío para quitarla)")
    comunes(p)
    p.set_defaults(ejecutar=ejecutar)
    p = ss.add_parser("csv", help="Escribe la lista en un CSV (sin código) para abrir en Excel")
    p.add_argument("--salida", help="archivo CSV (por defecto tareas.csv, o tasks.csv con --idioma en)")
    comunes(p)
    p.set_defaults(ejecutar=ejecutar)


def argparse_suppress() -> str:
    import argparse
    return argparse.SUPPRESS
