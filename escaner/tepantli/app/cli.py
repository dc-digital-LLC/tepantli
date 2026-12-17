"""`pqc-scan app [--resultados A.json ...] [--historial .pqc/historial] [--salida .pqc/app]`.

Con `--aprobar` no arma la carpeta: abre la pantalla local para aprobar arreglos (ver `servidor.py`).

Arma una carpeta que se abre con doble clic (index.html), sin internet y sin servidor:
  index.html            panel de las 6 etapas
  asistente.html        preguntas frecuentes del dueño, ya contestadas con sus datos
  resumen-dueno.html    resumen de una página para el dueño
  avance.html           qué mejoró desde la última vez (progress.html en inglés)
  reporte-tecnico.html  (technical-report.html en inglés) inventario y arquitectura para el equipo técnico
  tareas.html           mi lista de pendientes (tasks.html en inglés) y tareas.csv; la tabla también va dentro de index.html
  cuestionario.html     respuestas para el cuestionario de seguridad (questionnaire.html en inglés); que un experto las revise antes de enviarlas
  eua/report.html       reporte en inglés (inventario y plan de migración), si hay datos
Todo se genera con los módulos que ya existen. Los enlaces son relativos. Nada sale de la computadora.
"""
from __future__ import annotations
from ..estado import crear_carpeta
from ..texto_seguro import asegurar_html

import html
from ..seguro import JsonDemasiado, cargar_json_tope, escribir_atomico, verificar_salida
import json
import pathlib
import re

from ..historial import cargar, estado_actual, normalizar
from ..historial import etapas as ET
from ..historial import panel as P
from ..historial import decisiones as DEC
from ..historial.textos import para



def _json(ruta, defecto):
    if not ruta or not pathlib.Path(ruta).exists():
        return defecto
    try:
        return cargar_json_tope(ruta)
    except JsonDemasiado:   # R42 (O-088): se avisa, no se ignora en silencio
        raise
    except (OSError, ValueError):
        return defecto


def _escribir(ruta: pathlib.Path, texto: str) -> None:
    crear_carpeta(ruta.parent)
    if ruta.suffix.lower() == ".html":
        texto = asegurar_html(texto)  # R19.47: CSP estricta aunque la página se haya armado a mano
    escribir_atomico(ruta, texto, 0o644)   # R27.10 (V-2): sin seguir enlaces


def _resumen_dueno(escaneos, excepciones, plan, idioma: str = "es", marca: str = "") -> str:
    """Resumen del dueño: el mismo generador de `pqc-scan resumen` (`--idioma es|en`)."""
    L = para(idioma)
    from ..reportes.pagina import a_html
    from ..reportes.resumen import resumen_dueno
    if not escaneos:
        return P.pagina_simple(L["app_resumen_t"], f"<p class='vacio'>{L['sin_datos_app']}</p>", idioma=idioma)
    try:
        r = resumen_dueno(estado_actual(escaneos), excepciones, plan or None, idioma)
    except (ValueError, KeyError, TypeError, AttributeError):   # plan.json mal escrito
        r = resumen_dueno(estado_actual(escaneos), excepciones, None, idioma)
    pagina = a_html(r)
    if marca:   # modo despacho (R36): nombre y logo del despacho también en el resumen del dueño
        pagina = pagina.replace("<main>", "<main>" + marca, 1) if "<main>" in pagina else marca + pagina
    return pagina


def _avance(historial, excepciones, seguimiento, plan, idioma) -> str:
    """Página «qué mejoró desde la última vez» (reportes/avance.py): misma comparación que el conector y la Action."""
    from ..reportes import avance
    try:
        d = avance.datos(historial, None, seguimiento, plan or None, excepciones, idioma)
    except (ValueError, KeyError, TypeError, AttributeError):   # plan.json mal escrito
        d = avance.datos(historial, None, seguimiento, None, excepciones, idioma)
    return avance.a_html(d, volver="index.html")


def _md_a_html(md: str) -> str:
    """Convierte el Markdown sencillo del reporte técnico (títulos, tablas, listas, negritas) a HTML."""
    def en_linea(t: str) -> str:
        t = html.escape(t)
        t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
        t = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)
        return re.sub(r"(?<![\w])_([^_]+)_(?![\w])", r"<i>\1</i>", t)

    salida, tabla, lista = [], [], []

    def cerrar():
        nonlocal tabla, lista
        if tabla:
            filas = [[c.strip() for c in l.strip().strip("|").split("|")] for l in tabla if not re.match(r"^\|[-| ]+\|$", l.strip())]
            cab, cuerpo = filas[0], filas[1:]
            salida.append("<table><thead><tr>" + "".join(f"<th scope='col'>{en_linea(c)}</th>" for c in cab) + "</tr></thead><tbody>"
                          + "".join("<tr>" + "".join(f"<td>{en_linea(c)}</td>" for c in f) + "</tr>" for f in cuerpo)
                          + "</tbody></table>")
            tabla = []
        if lista:
            salida.append("<ul>" + "".join(lista) + "</ul>")
            lista = []

    for l in md.splitlines():
        if l.startswith("|"):
            tabla.append(l)
            continue
        m = re.match(r"^\s*- (.*)", l)
        if m:
            if tabla:
                cerrar()
            lista.append(f"<li>{en_linea(m.group(1))}</li>")
            continue
        cerrar()
        h = re.match(r"^(#{2,4}) (.*)", l)
        if h:
            n = len(h.group(1))
            salida.append(f"<h{n}>{en_linea(h.group(2))}</h{n}>")
        elif l.startswith("# ") or l.strip() in ("", "---"):
            continue
        else:
            salida.append(f"<p>{en_linea(l)}</p>")
    cerrar()
    return "".join(salida)


MAX_PASOS = 200      # pasos del plan de cambio que muestra la app (con 10 000 hallazgos la página sería de varios MB)


def _plan_cambio(escaneos, ruta_md: pathlib.Path, idioma: str, hoy: str | None) -> str:
    """Plan de cambio (migracion/plan.py): solo texto; no aplica nada. Se escribe también el .md."""
    from ..migracion import plan as _pl
    L = para(idioma)
    con = [e for e in escaneos if e.get("hallazgos")]
    if not con:
        return P.pagina_simple(L["app_plan"], f"<p class='vacio'>{L['sin_datos_app']}</p>", idioma=idioma)
    d = _pl.construir(con[-1], idioma, hoy)
    total = len(d["pasos"])
    if total > MAX_PASOS:    # con miles de hallazgos, la página muestra los primeros pasos (el plan completo sale con `pqc-scan plan`)
        d["pasos"] = d["pasos"][:MAX_PASOS]
        md = _pl.a_markdown(d)
        antes, sep, resto = md.rpartition("\n---\n")
        md = antes + "\n" + L["app_plan_corto"].format(n=MAX_PASOS, total=total) + "\n" + sep + resto
    else:
        md = _pl.a_markdown(d)
    _escribir(ruta_md, md)
    return P.pagina_simple(L["app_plan"], _md_a_html(md) + f"<p><a href='{ruta_md.name}'>{L['app_md']}</a></p>", idioma=idioma)


def _tecnico(escaneos, excepciones, plan, historial, rutas_md: pathlib.Path, idioma: str = "es") -> str:
    SIN_DATOS = para(idioma)["sin_datos_app"]
    """Reporte técnico: el generador real de reportes/tecnico.py (se escribe también el .md)."""
    from ..reportes import tecnico
    if not escaneos:
        return P.pagina_simple(para(idioma)["app_tecnico"], f"<p class='vacio'>{SIN_DATOS}</p>", idioma=idioma)
    d = ET.datos_plan(estado_actual(escaneos), excepciones, plan, historial, idioma)
    md = tecnico.a_markdown(d)
    _escribir(rutas_md, md)
    return P.pagina_simple(d["titulo"], _md_a_html(md) + f"<p><a href='{rutas_md.name}'>{para(idioma)['app_md']}</a></p>",
                           idioma=idioma)


def _calendario(escaneos, carpeta: pathlib.Path, excepciones, plan, idioma) -> tuple[str, str] | None:
    """Escribe la hoja de ruta como .ics y .csv (solo archivos locales); devuelve los nombres, o None sin datos."""
    if not escaneos:
        return None
    from ..reportes import calendario
    actuales = estado_actual(escaneos)
    try:
        d = calendario.datos(actuales, excepciones, plan or None, idioma)
    except (ValueError, KeyError, TypeError, AttributeError):   # plan.json mal escrito
        d = calendario.datos(actuales, excepciones, None, idioma)
    base = "roadmap" if idioma == "en" else "hoja-de-ruta"
    calendario.escribir(str(carpeta / f"{base}.ics"), calendario.a_ics(d))
    calendario.escribir(str(carpeta / f"{base}.csv"), calendario.a_csv(d), csv_=True)
    return f"{base}.ics", f"{base}.csv"


def _tareas_datos(escaneos, carpeta: pathlib.Path, guardadas, idioma: str, hoy) -> tuple[dict, str]:
    """Las tareas guardadas (`.pqc/tareas.json`) al día con el último escaneo (solo se lee) y su CSV al lado."""
    import copy
    from . import tareas as TA
    datos = copy.deepcopy(guardadas) if isinstance(guardadas, dict) and isinstance(guardadas.get("tareas"), dict) else TA.vacio()
    TA.sincronizar(datos, escaneos, hoy)
    nombre = TA.NOMBRE_CSV[idioma]
    TA.escribir_csv(carpeta / nombre, datos, idioma)
    return datos, nombre


def _tareas(escaneos, carpeta: pathlib.Path, guardadas, idioma: str, hoy) -> str:
    """Página aparte «Mi lista de pendientes»."""
    from . import tareas as TA
    datos, nombre = _tareas_datos(escaneos, carpeta, guardadas, idioma, hoy)
    return P.pagina_simple(TA._t(idioma)["titulo"], TA.seccion_html(datos, idioma, nombre, hoy=hoy), idioma=idioma)


MAX_PENDIENTES_INDEX = 25   # el panel muestra las primeras; la lista completa está en tareas.html y en el CSV


def _pendientes_incrustados(datos: dict, csv_nombre: str, idioma: str, hoy=None) -> str:
    """La misma tabla, dentro del index.html del panel (R22.2): título, tabla accesible y enlace al CSV."""
    from . import tareas as TA
    titulo = para(idioma)["pend_titulo"]
    return (f"<section id='pendientes' aria-labelledby='pendientes-h'><h2 id='pendientes-h'>{html.escape(titulo)}</h2>"
            f"{TA.seccion_html(datos, idioma, csv_nombre, MAX_PENDIENTES_INDEX, TA.NOMBRE_HTML[idioma], hoy)}</section>")


def _cuestionario(escaneos, plan, historial, idioma: str) -> str:
    """Respuestas del cuestionario (R21.6) como página de la carpeta; solo resumen, nunca código."""
    from ..reportes import cuestionario as CU
    L = para(idioma)
    actuales = estado_actual(escaneos)
    try:
        d = CU.datos(actuales, plan or None, None, historial, idioma)
    except (ValueError, KeyError, TypeError, AttributeError):   # plan.json mal escrito
        d = CU.datos(actuales, None, None, historial, idioma)
    return CU.a_html(d, nota=L["cu_aviso"], volver=(L["volver"], "index.html"))


def _eua(escaneos, carpeta: pathlib.Path, excepciones, plan_crudo, historial) -> str | None:
    """Devuelve el enlace relativo, o None si no hay datos o el reporte no está disponible."""
    if not escaneos:
        return None
    try:
        from ..reportes import eua
    except ImportError:
        return None
    ruta_normas = eua.buscar_normas(None)
    eua.generar(estado_actual(escaneos), str(carpeta / "eua"), excepciones=excepciones, plan=plan_crudo or None,
                historial=historial, normas=cargar_json_tope(ruta_normas) if ruta_normas else None,
                entradas=[])
    return "eua/report.html"


def construir(escaneos: list[dict], salida, *, excepciones=None, seguimiento=None, plan=None, arreglos=None,
              historial=None, hoy: str | None = None, idioma: str = "es",
              portada: tuple[str, str] | None = None, fecha_excepciones: str = "",
              excepciones_crudas: dict | None = None, tareas: dict | None = None,
              avisos_historial: dict | None = None, versiones: dict | None = None,
              marca: str = "") -> dict[str, pathlib.Path]:
    en = idioma == "en"
    L = para(idioma)
    salida = pathlib.Path(salida)
    verificar_salida(salida)   # R27.10 (V-2): toda la carpeta se comprueba antes de escribir el primer archivo
    escaneos = [normalizar(e) for e in escaneos]
    import datetime as _dt
    hoy_f = _dt.date.fromisoformat(hoy) if hoy else _dt.date.today()
    general = "verde"
    niveles = [e["resumen"]["semaforo"] for e in estado_actual(escaneos)]
    if "rojo" in niveles:
        general = "rojo"
    elif "amarillo" in niveles:
        general = "amarillo"
    hist = historial if historial is not None else escaneos
    n = {"index": "index.html", "asis": "assistant.html" if en else "asistente.html",
         "resumen": "owner-summary.html" if en else "resumen-dueno.html",
         "tecnico": "technical-report.html" if en else "reporte-tecnico.html",
         "avance": "progress.html" if en else "avance.html",
         "decisiones": "decisions.html" if en else "decisiones.html",
         "plan": "change-plan.html" if en else "plan-de-cambio.html"}
    rutas: dict[str, pathlib.Path] = {}
    enlaces = ([portada] if portada else []) + [(L["app_asistente"], n["asis"]), (L["app_resumen"], n["resumen"])]
    enlaces.append((L["app_tecnico"], n["tecnico"]))
    enlaces.append((L["app_avance"], n["avance"]))
    enlaces.append((L["dec_enlace"], n["decisiones"]))
    enlaces.append((L["app_plan"], n["plan"]))
    from . import junta
    n["junta"] = junta.NOMBRE_ARCHIVO[idioma]
    enlaces.append((L["jt_enlace"], n["junta"]))
    from . import tareas as TA
    n["tareas"] = TA.NOMBRE_HTML[idioma]
    enlaces.append((TA._t(idioma)["enlace"], n["tareas"]))
    n["cuestionario"] = "questionnaire.html" if en else "cuestionario.html"
    enlaces.append((L["cu_enlace"], n["cuestionario"]))
    cal = _calendario(escaneos, salida, excepciones, plan, idioma)
    if cal:
        enlaces += [(L["app_calendario"], cal[0]), (L["app_calendario_csv"], cal[1])]
        rutas["calendario"], rutas["calendario_csv"] = salida / cal[0], salida / cal[1]
    eua_href = _eua(escaneos, salida, excepciones, plan, hist)
    if eua_href:
        enlaces.append((L["app_eua"], eua_href))
        rutas["eua"] = salida / eua_href
    datos_t, csv_t = _tareas_datos(escaneos, salida, tareas, idioma, hoy)
    _escribir(salida / n["index"], P.generar(escaneos, excepciones, seguimiento, hoy, plan, arreglos, enlaces,
                                              historial, idioma, pendientes=_pendientes_incrustados(datos_t, csv_t, idioma, hoy),
                                              avisos_historial=avisos_historial, versiones=versiones, marca=marca))
    if escaneos:
        asis = P.seccion_asistente_i(escaneos, excepciones, seguimiento, hoy, idioma, plan)
    else:
        asis = f"<p class='vacio'>{L['sin_datos_app']}</p>"
    _escribir(salida / n["asis"], P.pagina_simple(L["as_titulo"], asis, general, idioma=idioma))
    _escribir(salida / n["resumen"], _resumen_dueno(escaneos, excepciones, plan, idioma, marca))
    _escribir(salida / n["tecnico"], _tecnico(escaneos, excepciones, plan, hist,
                                               salida / n["tecnico"].replace(".html", ".md"), idioma))
    _escribir(salida / n["avance"], _avance(hist, excepciones, seguimiento, plan, idioma))
    rutas["avance"] = salida / n["avance"]
    _escribir(salida / n["decisiones"], P.pagina_simple(
        L["dec_titulo"], DEC.cuerpo(excepciones_crudas if excepciones_crudas is not None else excepciones, fecha_excepciones, arreglos,
                   estado_actual(escaneos), idioma),
        general, idioma=idioma))
    rutas["decisiones"] = salida / n["decisiones"]
    _escribir(salida / n["junta"], junta.a_html({**junta.datos(
        escaneos, seguimiento=seguimiento, plan=plan, excepciones=excepciones, historial=hist, hoy=hoy, idioma=idioma,
        excepciones_crudas=excepciones_crudas), "avisos_historial": avisos_historial}))
    rutas["junta"] = salida / n["junta"]
    _escribir(salida / n["tareas"], _tareas(escaneos, salida, tareas, idioma, hoy))
    rutas["tareas"] = salida / n["tareas"]
    _escribir(salida / n["cuestionario"], _cuestionario(escaneos, plan, hist, idioma))
    rutas["cuestionario"] = salida / n["cuestionario"]
    _escribir(salida / n["plan"], _plan_cambio(escaneos, salida / n["plan"].replace(".html", ".md"), idioma, hoy))
    rutas["plan"] = salida / n["plan"]
    for k in ("index", "asis", "resumen", "tecnico"):
        rutas[k] = salida / n[k]
    from ..reportes import manifiesto
    rutas["manifiesto"] = manifiesto.escribir(salida)
    return rutas


def cargar_versiones(ruta) -> dict | None:
    """`.pqc/versiones.json` ({"openssl": "3.5", "openssh": "9.9", "java": "n/a"}): lo escribe la propia empresa.
    Se lee sin seguir enlaces y con tope; si no existe o no es un objeto, es None («no se sabe»)."""
    from ..seguro import EscrituraInsegura, leer_estado_tope
    if not ruta or not pathlib.Path(ruta).is_file():
        return None
    try:
        # S38-10: ningún tramo desde la raíz del `.pqc` puede ser un enlace (como S38-04); tope de 16 KB
        datos = json.loads(leer_estado_tope(ruta, 16 * 1024).decode("utf-8"))
    except (OSError, ValueError, EscrituraInsegura):
        return None
    return datos if isinstance(datos, dict) else None


def ejecutar(args) -> int:
    if getattr(args, "aprobar", False):   # R27.4: pantalla local para aprobar o rechazar arreglos (solo 127.0.0.1)
        from . import servidor
        return servidor.ejecutar(args)
    if args.proyectos:
        from . import empresa
        L = para(args.idioma)
        try:
            r = empresa.construir_empresa(args.proyectos, args.salida, idioma=args.idioma,
                                          despacho=getattr(args, "despacho", None), logo=getattr(args, "logo", None))
        except empresa.ErrorDespacho as e:
            print(e)
            return 2
        texto = empresa._DESP["en" if args.idioma == "en" else "es"]["lista"] if r.get("despacho") else L["emp_lista"]
        print(texto.format(ruta=pathlib.Path(args.salida), n=len(r["proyectos"])))
        return _zip(args, L)
    if getattr(args, "despacho", None) or getattr(args, "logo", None):
        print("--despacho y --logo se usan con --proyectos." if args.idioma != "en" else "--despacho and --logo are used with --proyectos.")
        return 2
    avisos_h: dict = {}
    if args.resultados:
        escaneos = [_json(r, None) for r in args.resultados]
        escaneos = [e for e in escaneos if isinstance(e, dict) and e.get("herramienta") == "pqc-scan"]
        historial = cargar(args.historial, avisos=avisos_h)
    else:
        escaneos = cargar(args.historial, avisos=avisos_h)
        historial = escaneos
    if getattr(args, "historial_ajeno", False):
        avisos_h["ajeno"] = True
    seg = None
    if pathlib.Path(args.seguimiento).exists():
        from ..seguimiento import cargar as cargar_seg
        seg = cargar_seg(args.seguimiento)
    arreglos = ET._carga_lista(args.arreglos)
    from . import tareas as TA
    try:
        tareas = TA.cargar(args.tareas, args.idioma) if pathlib.Path(args.tareas).exists() else None
    except TA.ErrorTareas as e:
        print(e)
        return 2
    from ..excepciones import leer, preparar
    crudas = leer(args.excepciones) if args.excepciones else None
    mismo = historial is escaneos
    exc_vigentes, escaneos = preparar(args.excepciones, escaneos)
    historial = escaneos if mismo else preparar(args.excepciones, historial)[1]
    rutas = construir(escaneos, args.salida, excepciones=exc_vigentes, excepciones_crudas=crudas, fecha_excepciones=(DEC.fecha_de_archivo(args.excepciones) if args.excepciones else ""), seguimiento=seg,
                      plan=ET.cargar_plan(args.plan), arreglos=arreglos, historial=historial, idioma=args.idioma, tareas=tareas, avisos_historial=avisos_h,
                      versiones=cargar_versiones(getattr(args, "versiones", None)))
    L = para(args.idioma)
    print(L["app_lista"].format(ruta=pathlib.Path(args.salida)))
    if not escaneos:
        print(L["app_sin"])
    for r in rutas.values():
        print(f"  {r}")
    return _zip(args, L)


def _zip(args, L) -> int:
    """`--zip [ARCHIVO.zip]`: además de la carpeta, un .zip local con el manifiesto. Nunca se manda solo."""
    if args.zip is None:
        return 0
    from ..reportes import manifiesto
    salida = pathlib.Path(args.salida)
    destino = pathlib.Path(args.zip) if args.zip else salida.with_name(salida.name + ".zip")
    try:
        manifiesto.escribir_zip(salida, destino)
    except ValueError as e:
        print(L["zip_error"].format(motivo=e))
        return 1
    print(L["zip_lista"].format(ruta=destino))
    return 0


def registrar(sub) -> None:
    p = sub.add_parser("app", help="Carpeta local con el panel, los reportes y el asistente (sin internet)")
    p.add_argument("--resultados", nargs="*", help="JSON de pqc-scan (si no, se usa el historial)")
    p.add_argument("--historial", default=".pqc/historial")
    p.add_argument("--salida", default=".pqc/app")
    p.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    p.add_argument("--seguimiento", default=".pqc/seguimiento.json")
    p.add_argument("--plan", default=".pqc/plan.json")
    p.add_argument("--arreglos", default=".pqc/arreglos.json")
    p.add_argument("--tareas", default=".pqc/tareas.json", help="lista de pendientes (`pqc-scan tareas`)")
    p.add_argument("--historial-ajeno", action="store_true", help="marca el panel con un aviso: el historial ya estaba en la carpeta y no lo generó esta computadora (lo pone la app de escritorio)")
    p.add_argument("--proyectos", nargs="+", metavar="NOMBRE=CARPETA",
                   help="varios proyectos (NOMBRE=CARPETA ... o un proyectos.json): portada de la empresa y un panel por proyecto")
    p.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma del panel y las páginas")
    p.add_argument("--versiones", default=".pqc/versiones.json",
                   help="versiones de OpenSSL, OpenSSH y Java que usas, para la tarjeta «listo para cambiar» "
                        '(por ejemplo {"openssl": "3.5", "openssh": "9.9", "java": "n/a"}); sin el archivo sale «no se sabe»')
    p.add_argument("--despacho", metavar="NOMBRE",
                   help="modo despacho de TI: con --proyectos, un espacio aparte por cliente (sin mezclar sus datos) y el nombre del despacho en la portada y en cada panel")
    p.add_argument("--logo", metavar="ARCHIVO",
                   help="con --despacho: logo del despacho (PNG, JPEG, GIF o WebP de hasta 256 KB); queda dentro de las páginas, no se sube a ningún lado")
    p.add_argument("--zip", nargs="?", const="", default=None, metavar="ARCHIVO.zip",
                   help="además de la carpeta, escribe un .zip reproducible con su MANIFIESTO.sha256 (por defecto SALIDA.zip); "
                        "queda en tu computadora y no se manda solo")
    p.add_argument("--aprobar", action="store_true",
                   help="abre una pantalla solo en tu propia computadora (dirección local 127.x.x.x al azar, puerto al azar) para aprobar o rechazar los "
                        "arreglos pendientes uno por uno; aprobar es lo mismo que `arreglar pendientes --aplicar N` y rechazar solo "
                        "lo anota en --arreglos. Imprime en la terminal una dirección que sirve una sola vez; no abre el navegador")
    p.add_argument("--raiz", default=".", help="con --aprobar: carpeta del proyecto; solo se tocan archivos dentro de ella, sin enlaces simbólicos")
    p.add_argument("--minutos", type=int, default=10, help="con --aprobar: se cierra sola tras estos minutos sin uso (1 a 60; por defecto 10)")
    p.set_defaults(ejecutar=ejecutar)
