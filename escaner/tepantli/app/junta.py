"""`pqc-scan junta`: «Carta para la junta», una sola hoja tamaño carta para presentar a la dirección (R10.5).

Trae: semáforo de producción, las últimas 3 revisiones, avance de la hoja de ruta, las 3 decisiones que se
piden a la dirección y las próximas fechas. Sin palabras técnicas, sin código y con el aviso fijo.
Reusa `reportes.avance` (avance y etapa), `reportes.calendario` (fechas), `historial.tendencia` (revisiones)
y `excepciones` (excepciones por vencer). Todo es local: un solo HTML sin recursos externos que se imprime.
"""
from __future__ import annotations

import datetime as _dt
import html
from ..seguro import JsonDemasiado, cargar_json_tope, escribir_atomico, verificar_salida
import json
import pathlib

from ..estado import crear_carpeta
from ..historial import cargar, estado_actual, normalizar
from ..historial import tendencia as TD
from ..historial.textos import aviso, para
from ..reportes import imprimir as _imprimir
from ..reportes.resumen import sin_promesas

N_REVISIONES = 3        # revisiones que se muestran
N_DECISIONES = 3        # siempre exactamente tres
N_FECHAS = 4            # límite de fechas para que quepa en una hoja
MAX_TEXTO = 110         # límite de caracteres de lo que escribe el usuario (motivo, nombre)

NOMBRE_ARCHIVO = {"es": "carta-junta.html", "en": "board-letter.html"}
_PRIORIDAD_PROV = {"sin_respuesta": 0, "enviado": 1, "borrador": 2}


def _corto(t, n: int = MAX_TEXTO) -> str:
    t = " ".join(str(t or "").split())
    return t if len(t) <= n else t[: n - 1].rstrip() + "…"


def _fecha_txt(f: str, idioma: str) -> str:
    from ..reportes.avance import _f
    try:
        return _f(f, idioma)
    except ValueError:
        return str(f)


def _produccion(actuales: list[dict]) -> dict[str, int]:
    c = {"rojo": 0, "amarillo": 0, "verde": 0}
    for e in actuales:
        for h in e["hallazgos"]:
            if h.get("contexto", "produccion") == "produccion" and h.get("nivel") in c:
                c[h["nivel"]] += 1
    return c


def _proveedor_pendiente(seguimiento: dict | None) -> str | None:
    cand = []
    for pid, r in ((seguimiento or {}).get("proveedores") or {}).items():
        est = r.get("estado_correo", "borrador")
        if est in _PRIORIDAD_PROV:
            cand.append((_PRIORIDAD_PROV[est], str(r.get("nombre") or pid)))
    return sorted(cand)[0][1] if cand else None


def datos(escaneos: list[dict], *, grupos: list[tuple[list[dict], dict | None]] | None = None,
          seguimiento: dict | None = None, plan: dict | None = None, excepciones: dict | None = None,
          excepciones_crudas: dict | None = None, historial: list[dict] | None = None,
          hoy: str | None = None, idioma: str = "es", proyectos: int | None = None) -> dict:
    """Todo lo que lleva la carta, ya en palabras sencillas. `grupos` = [(escaneos, seguimiento)] por proyecto."""
    from ..excepciones import fichas
    from ..reportes import avance, calendario
    if idioma not in ("es", "en"):
        raise ValueError("idioma debe ser 'es' o 'en'")
    L = para(idioma)
    hoy_f = _dt.date.fromisoformat(hoy) if hoy else _dt.date.today()
    esc = [normalizar(e) for e in escaneos]
    hist = [normalizar(e) for e in (historial if historial is not None else escaneos)]
    actuales = estado_actual(esc)
    d: dict = {"idioma": idioma, "hoy": hoy_f.isoformat(), "proyectos": proyectos, "aviso": aviso(idioma)}
    cuenta = _produccion(actuales)
    d["cuenta"] = cuenta
    d["hay_datos"] = bool(actuales)
    d["semaforo"] = (("rojo" if cuenta["rojo"] else "amarillo" if cuenta["amarillo"] else "verde")
                     if actuales else None)
    # Últimas revisiones
    pts = TD.puntos(grupos if grupos is not None else [(hist, seguimiento)])
    d["revisiones"] = pts[-N_REVISIONES:]
    # Avance y etapa (misma comparación que `pqc-scan avance`)
    av = None
    if hist:
        try:
            av = avance.datos(hist, None, seguimiento, plan or None, excepciones, idioma)
        except (ValueError, KeyError, TypeError, AttributeError):   # plan.json mal escrito
            av = avance.datos(hist, None, seguimiento, None, excepciones, idioma)
    d["progreso"] = (av or {}).get("progreso")
    d["etapa"] = (av or {}).get("etapa")
    # Fechas de la hoja de ruta
    etapas = []
    if actuales:
        try:
            cal = calendario.datos(actuales, excepciones, plan or None, idioma)
        except (ValueError, KeyError, TypeError, AttributeError):
            cal = calendario.datos(actuales, excepciones, None, idioma)
        etapas = [e for e in cal["etapas"] if e["fecha"] >= hoy_f.isoformat() and e["pendientes"] > 0]
    fch = fichas(excepciones_crudas, hoy_f)
    exc = sorted((f for f in fch if f["estado"] in ("por_vencer", "vencida")), key=lambda f: f["vence"])
    # Las tres decisiones (siempre tres: si falta el dato, se pide el paso que lo deja listo)
    dec = []
    et = d["etapa"]
    if et and et.get("meta"):
        dec.append(L["jt_d_ventana"].format(nombre=_corto(et["nombre"], 60), meta=_fecha_txt(et["meta"], idioma)))
    else:
        dec.append(L["jt_d_ventana_sin"])
    prov = _proveedor_pendiente(seguimiento if grupos is None else _unir_seguimientos(grupos))
    dec.append(L["jt_d_prov"].format(nombre=_corto(prov, 60)) if prov else L["jt_d_prov_sin"])
    if exc:
        f = exc[0]
        clave = "jt_d_exc_vencida" if f["estado"] == "vencida" else "jt_d_exc"
        dec.append(L[clave].format(motivo=_corto(f["motivo"] or f["clave"], 80), vence=_fecha_txt(f["vence"], idioma)))
    else:
        dec.append(L["jt_d_exc_sin"])
    d["decisiones"] = [sin_promesas(x) if idioma == "es" else x for x in dec[:N_DECISIONES]]
    # Próximas fechas (mezcla de metas de etapa y vencimientos), ordenadas
    fechas = [(e["fecha"], L["jt_f_etapa"].format(nombre=_corto(e["nombre"], 60))) for e in etapas]
    fechas += [(f["vence"], L["jt_f_exc"]) for f in fch if f["estado"] == "por_vencer"]
    d["fechas"] = [{"fecha": f, "texto": t, "fecha_txt": _fecha_txt(f, idioma)} for f, t in sorted(fechas)[:N_FECHAS]]
    return d


def _unir_seguimientos(grupos) -> dict | None:
    prov: dict = {}
    for i, (_, seg) in enumerate(grupos):
        for k, v in ((seg or {}).get("proveedores") or {}).items():
            prov[f"{i}:{k}"] = v
    return {"proveedores": prov} if prov else None


_CSS = """
:root{--texto:#1d1d1b;--suave:#4d4d49;--linea:#c9c7c0;--rojo:#b3261e;--amarillo:#7a5200;--verde:#1b6e34}
.aviso-historial{border:2px solid var(--amarillo);padding:.3rem .8rem;margin:.6rem 0}
*{box-sizing:border-box}
body{font:11pt/1.35 system-ui,sans-serif;color:var(--texto);background:#fff;margin:0}
.hoja{width:7.5in;max-width:100%;margin:.4in auto;padding:0}
h1{font-size:19pt;margin:0 0 .1in} h2{font-size:12pt;margin:.14in 0 .05in;border-bottom:1px solid var(--linea);padding-bottom:2px}
.sub{color:var(--suave);margin:0 0 .1in}
.sem{display:flex;align-items:center;gap:.12in;font-weight:700;font-size:13pt;margin:.04in 0}
.bola{display:inline-block;width:.28in;height:.28in;flex:none;border:2px solid currentColor}
.b-rojo{color:var(--rojo);background:var(--rojo);border-radius:0}
.b-amarillo{color:var(--amarillo);background:var(--amarillo);border-radius:50%}
.b-verde{color:var(--verde);background:var(--verde);border-radius:50% 50% 0 0 / 60% 60% 0 0;height:.2in}
.s-rojo{color:var(--rojo)} .s-amarillo{color:var(--amarillo)} .s-verde{color:var(--verde)}
table{border-collapse:collapse;width:100%;font-size:10pt} th,td{border:1px solid var(--linea);padding:2px 6px;text-align:left}
ol,ul{margin:.03in 0;padding-left:.25in} li{margin:.04in 0}
.chico{color:var(--suave);font-size:9.5pt;margin:.02in 0}
.vacio{color:var(--suave);font-style:italic}
footer{margin-top:.15in;border-top:1px solid var(--linea);padding-top:.06in;font-size:9pt;color:var(--suave)}
.acciones{margin:0 0 .1in} button{font:inherit;padding:.05in .14in}
@media print{.acciones{display:none} .hoja{margin:0;width:auto} h2,li,tr{break-inside:avoid} body{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""

_NOMBRE_NIVEL = {"es": {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"},
                 "en": {"rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN"}}


def a_html(d: dict) -> str:
    idioma = d["idioma"]
    L = para(idioma)
    e = html.escape
    sub = L["jt_sub"].format(fecha=_fecha_txt(d["hoy"], idioma))
    if d.get("proyectos"):
        sub += " " + L["jt_empresa"].format(n=d["proyectos"])
    o = [f"<h1>{e(L['jt_titulo'])}</h1><p class='sub'>{e(sub)}</p>"]
    from ..historial.panel import franja_historial
    o.append(franja_historial(d.get("avisos_historial"), idioma))   # R30: vacío si no hay problemas
    # Semáforo
    o.append(f"<h2>{e(L['jt_semaforo'])}</h2>")
    if d["semaforo"]:
        s, c = d["semaforo"], d["cuenta"]
        o.append(f"<p class='sem s-{s}'><span class='bola b-{s}' aria-hidden='true'></span>{e(L['jt_sem'][s])}</p>")
        o.append(f"<p class='chico'>{e(L['jt_cuenta'].format(ro=c['rojo'], am=c['amarillo'], ve=c['verde']))} "
                 f"{e(L['jt_prod'])}</p>")
    else:
        o.append(f"<p class='vacio'>{e(L['jt_sem_vacio'])} {e(L['jt_sin'])}</p>")
    # Últimas revisiones
    rev = d["revisiones"]
    if len(rev) >= 2:
        cab = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["jt_tend_cols"])
        filas = "".join(f"<tr><th scope='row'>{e(_fecha_txt(p['fecha'], idioma))}</th><td>{p['rojo']}</td>"
                        f"<td>{p['amarillo']}</td><td>{p['verde']}</td></tr>" for p in rev)
        o.append(f"<h2>{e(L['jt_tend'].format(n=len(rev)))}</h2><table><thead><tr>{cab}</tr></thead>"
                 f"<tbody>{filas}</tbody></table>")
    else:
        o.append(f"<h2>{e(L['jt_tend'].format(n=N_REVISIONES))}</h2><p class='vacio'>{e(L['jt_tend_vacio'])}</p>")
    # Avance
    o.append(f"<h2>{e(L['jt_avance'])}</h2>")
    p = d["progreso"]
    if p and p.get("hay") and p.get("antes"):
        o.append(f"<p>{e(L['jt_avance_txt'].format(p=p['porcentaje'], a=p['antes'] - p['ahora'], b=p['antes']))}</p>")
    else:
        o.append(f"<p class='vacio'>{e(L['jt_avance_sin'])}</p>")
    et = d["etapa"]
    if et:
        t = (L["jt_etapa"].format(nombre=et["nombre"], meta=_fecha_txt(et["meta"], idioma)) if et.get("meta")
             else L["jt_etapa_fin"].format(nombre=et["nombre"]))
        o.append(f"<p>{e(t)}</p>")
    # Decisiones
    o.append(f"<h2>{e(L['jt_decisiones'])}</h2><ol>" + "".join(f"<li>{e(x)}</li>" for x in d["decisiones"]) + "</ol>")
    # Fechas
    o.append(f"<h2>{e(L['jt_fechas'])}</h2>")
    if d["fechas"]:
        o.append("<ul>" + "".join(f"<li><b>{e(f['fecha_txt'])}</b>: {e(f['texto'])}</li>" for f in d["fechas"]) + "</ul>")
    else:
        o.append(f"<p class='vacio'>{e(L['jt_fechas_sin'])}</p>")
    cuerpo = "".join(o)
    doc = (f"<!DOCTYPE html>\n<html lang=\"{L['lang']}\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{e(L['jt_titulo'])}</title><style>{_CSS}</style></head><body><div class='hoja'>"
            f"<p class='acciones'><button type='button' id='imprimir'>{e(L['jt_imprimir'])}</button></p>"
            f"<main id='contenido'>{cuerpo}</main>"
            f"<footer>{e(d['aviso'])} {e(L['jt_pie'])}</footer></div>"
            "<script>document.getElementById('imprimir').addEventListener('click',function(){window.print();});</script>"
            "</body></html>\n")
    return _imprimir.preparar(doc, L["jt_titulo"], d.get("hoy"), idioma)


def _json(ruta):
    try:
        return cargar_json_tope(ruta) if ruta and pathlib.Path(ruta).exists() else None
    except JsonDemasiado:   # R42 (O-088)
        raise
    except (OSError, ValueError):
        return None


def escribir(ruta, texto: str) -> None:
    ruta = pathlib.Path(ruta)
    verificar_salida(ruta.parent, arbol=False)   # R27.10 (V-2)
    crear_carpeta(ruta.parent)
    escribir_atomico(ruta, texto, 0o644)


def desde_proyectos(entradas: list[str], *, idioma: str = "es", hoy: str | None = None) -> dict:
    """Junta todos los proyectos que cuentan como producción en una sola carta."""
    from . import empresa
    proy = [empresa._datos_proyecto(p) for p in empresa.leer_proyectos(entradas) if p.get("produccion", True)]
    esc = [normalizar(e) for p in proy for e in p["historial"]]
    grupos = [([normalizar(e) for e in p["historial"]], p["seguimiento"]) for p in proy]
    plan = next((p["plan"] for p in proy if p["plan"]), None)
    return datos(esc, grupos=grupos, plan=plan, hoy=hoy, idioma=idioma, proyectos=len(proy))


def desde_carpeta(*, resultados=None, historial=".pqc/historial", seguimiento=".pqc/seguimiento.json",
                  plan=".pqc/plan.json", excepciones=None, idioma: str = "es", hoy: str | None = None) -> dict:
    from ..historial import etapas as ET
    from ..excepciones import leer, preparar
    if resultados:
        esc = [_json(r) for r in resultados]
        esc = [x for x in esc if isinstance(x, dict) and x.get("herramienta") == "pqc-scan"]
        hist = cargar(historial)
    else:
        esc = cargar(historial)
        hist = esc
    seg = None
    if seguimiento and pathlib.Path(seguimiento).exists():
        from ..seguimiento import cargar as cargar_seg
        seg = cargar_seg(seguimiento)
    mismo = hist is esc
    vig, esc = preparar(excepciones, esc, hoy)
    hist = esc if mismo else preparar(excepciones, hist, hoy)[1]
    return datos(esc, seguimiento=seg, plan=ET.cargar_plan(plan), excepciones=vig,
                 excepciones_crudas=leer(excepciones) if excepciones else None, historial=hist, hoy=hoy, idioma=idioma)


def ejecutar(args) -> int:
    L = para(args.idioma)
    if args.proyectos:
        d = desde_proyectos(args.proyectos, idioma=args.idioma)
    else:
        d = desde_carpeta(resultados=args.resultados, historial=args.historial, seguimiento=args.seguimiento,
                          plan=args.plan, excepciones=args.excepciones, idioma=args.idioma)
    salida = pathlib.Path(args.salida) if args.salida else pathlib.Path(".pqc") / NOMBRE_ARCHIVO[args.idioma]
    escribir(salida, a_html(d))
    print(L["jt_lista"].format(ruta=salida))
    if not d["hay_datos"]:
        print(L["jt_sin"])
    return 0


def registrar(sub) -> None:
    p = sub.add_parser("junta", help="Carta para la junta: una hoja tamaño carta para imprimir (sin internet)")
    p.add_argument("--resultados", nargs="*", help="JSON de pqc-scan (si no, se usa el historial)")
    p.add_argument("--historial", default=".pqc/historial")
    p.add_argument("--proyectos", nargs="+", metavar="NOMBRE=CARPETA",
                   help="varios proyectos (NOMBRE=CARPETA ... o un proyectos.json): una sola carta de la empresa")
    p.add_argument("--excepciones", help="excepciones.json (para avisar de las que están por vencer)")
    p.add_argument("--seguimiento", default=".pqc/seguimiento.json")
    p.add_argument("--plan", default=".pqc/plan.json")
    p.add_argument("--salida", help="archivo HTML (por defecto .pqc/carta-junta.html)")
    p.add_argument("--idioma", choices=("es", "en"), default="es", help="idioma de la carta")
    p.set_defaults(ejecutar=ejecutar)
