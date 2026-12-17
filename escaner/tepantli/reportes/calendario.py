"""`pqc-scan hoja-de-ruta`: la hoja de ruta (etapas S0 a S4 de plan.py) como CSV o como calendario .ics (R8.6).

Las fechas son las mismas de plan.py (las mismas del reporte técnico y del resumen del dueño). Cada etapa es un
evento de día completo; opcionalmente van los problemas principales con su «cuándo». Solo se escribe un archivo en
la computadora del dueño: nunca se manda ni se sube a ningún calendario. Sin código del cliente, solo
el nombre del problema, la etapa y la fecha. Solo biblioteca estándar.
"""
from __future__ import annotations

import csv
import datetime as _dt
import io

from ..texto_seguro import celda_csv, controles
from . import plan as _plan
from . import textos as _tx
from .resumen import AVISO, resumen_dueno, sin_promesas
from .resumen_en import AVISO as AVISO_EN

MAX_PROBLEMAS = 5
PRODID = "-//Postcuantica//pqc-scan hoja-de-ruta//ES"
DOMINIO = "tepantli.local"

_T = _tx.CALENDARIO                      # textos ES/EN en el catálogo único (textos.py)


def datos(resultados: list[dict], excepciones: dict | None = None, plan: dict | None = None,
          idioma: str = "es", max_problemas: int = 3) -> dict:
    """Etapas y problemas principales con sus fechas, sin palabras técnicas y sin código."""
    if idioma not in _T:
        raise ValueError("idioma debe ser 'es' o 'en'")
    if not 0 <= max_problemas <= MAX_PROBLEMAS:
        raise ValueError(f"problemas debe estar entre 0 y {MAX_PROBLEMAS}")
    en = idioma == "en"
    an = _plan.analizar(resultados, excepciones, plan)
    etapas = []
    for e in an["etapas"]:
        if en:
            nombre, desc, resp = e.get("name", e["id"]), e.get("description", ""), e.get("owner_role", "")
        else:
            x = _plan.texto_etapa_es(e)
            nombre, desc, resp = x["nombre"], x["descripcion"], x["responsable"]
        etapas.append({"id": e["id"], "nombre": sin_promesas(nombre), "descripcion": sin_promesas(desc),
                       "responsable": sin_promesas(resp), "fecha": str(e["target_date"])[:10],
                       "pendientes": e["open_findings"]})
    problemas = []
    if max_problemas:
        r = resumen_dueno(resultados, excepciones, plan, idioma, max_problemas)
        for p in r["problemas"]:
            if p.get("fecha_objetivo"):
                problemas.append({"regla": p["regla"], "titulo": sin_promesas(p["titulo"]), "etapa": p.get("etapa", ""),
                                  "fecha": p["fecha_objetivo"], "cuando": p.get("cuando", ""), "nivel": p["nivel"]})
    return {"idioma": idioma, "etapas": etapas, "problemas": problemas, "aviso": AVISO_EN if en else AVISO,
            "sello": str(an["fecha_scan"])[:10]}


# --- CSV ---------------------------------------------------------------------------------------------
def a_csv(d: dict) -> str:
    t = _T[d["idioma"]]
    out = io.StringIO(newline="")
    w = csv.writer(out, lineterminator="\r\n")
    def fila(*celdas):  # R19.47: Excel/LibreOffice no deben ejecutar una celda que empiece con = + - @ o tabulador
        w.writerow([celda_csv(c) for c in celdas])
    fila(*t["cols"])
    for e in d["etapas"]:
        fila(t["etapa"], e["id"], e["nombre"], e["fecha"], e["responsable"], e["pendientes"], e["descripcion"])
    for p in d["problemas"]:
        fila(t["problema"], p["etapa"], p["titulo"], p["fecha"], "", "", p["cuando"])
    fila(t["aviso"], "", d["aviso"], "", "", "", "")
    return out.getvalue()


# --- iCalendar (RFC 5545) ------------------------------------------------------------------------------
def escapar(texto: str) -> str:
    """Escapa un valor TEXT: \\, ; , y saltos de línea."""
    t = controles(texto, permitidos="\r\n").replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,")
    return t.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")


def plegar(linea: str) -> list[str]:
    """Parte una línea en trozos de máximo 75 octetos UTF-8 (sin cortar un carácter); los siguientes empiezan con un espacio."""
    trozos, actual, n, limite = [], "", 0, 75
    for c in linea:
        b = len(c.encode("utf-8"))
        if n + b > limite:
            trozos.append(actual)
            actual, n, limite = " ", 1, 75
        actual += c
        n += b
    trozos.append(actual)
    return trozos


def _fecha(f: str) -> str:
    return f.replace("-", "")


def _evento(uid: str, sello: str, fecha: str, resumen: str, descripcion: str) -> list[str]:
    ini = _dt.date.fromisoformat(fecha)
    fin = ini + _dt.timedelta(days=1)          # DTEND de un evento de día completo es exclusivo
    return ["BEGIN:VEVENT", f"UID:{uid}@{DOMINIO}", f"DTSTAMP:{_fecha(sello)}T000000Z",
            f"DTSTART;VALUE=DATE:{_fecha(ini.isoformat())}", f"DTEND;VALUE=DATE:{_fecha(fin.isoformat())}",
            f"SUMMARY:{escapar(resumen)}", f"DESCRIPTION:{escapar(descripcion)}", "TRANSP:TRANSPARENT", "END:VEVENT"]


def a_ics(d: dict) -> str:
    t = _T[d["idioma"]]
    L = ["BEGIN:VCALENDAR", "VERSION:2.0", f"PRODID:{PRODID}", "CALSCALE:GREGORIAN",
         f"X-WR-CALNAME:{escapar(t['nombre_cal'])}"]
    for e in d["etapas"]:
        desc = f"{e['descripcion']} {t['resp']}: {e['responsable']}. {t['pendientes'].format(n=e['pendientes'])}. {d['aviso']}"
        L += _evento(f"pqc-etapa-{e['id']}", d["sello"], e["fecha"], f"{e['id']}: {e['nombre']}", desc)
    for p in d["problemas"]:
        uid = f"pqc-problema-{p['regla']}-{p['etapa']}"
        L += _evento(uid, d["sello"], p["fecha"], p["titulo"], f"{p['cuando']} ({t['etapa']} {p['etapa']}). {d['aviso']}")
    L.append("END:VCALENDAR")
    return "".join(f"{trozo}\r\n" for linea in L for trozo in plegar(linea))


# --- Archivos y comando ---------------------------------------------------------------------------------
def escribir(ruta: str, contenido: str, csv_: bool = False) -> None:
    """Escribe con CRLF intacto; el CSV lleva BOM para que Excel lea bien los acentos."""
    from ..seguro import escribir_atomico
    escribir_atomico(ruta, contenido.encode("utf-8-sig" if csv_ else "utf-8"), 0o644)   # R27.10 (V-2)


def ejecutar(args) -> int:
    import sys

    from .cli import _leer
    d = datos([_leer(r) for r in args.resultados], _leer(args.excepciones) if args.excepciones else None,
              _leer(args.plan) if args.plan else None, args.idioma, args.problemas)
    texto = a_csv(d) if args.formato == "csv" else a_ics(d)
    if args.salida:
        escribir(args.salida, texto, args.formato == "csv")
        print((f"Hoja de ruta escrita en {args.salida}. No se mandó a ningún lado: usted la agrega a su calendario."
               if args.idioma == "es" else
               f"Roadmap written to {args.salida}. Nothing was sent anywhere: you add it to your calendar yourself."))
    else:
        sys.stdout.buffer.write(texto.encode("utf-8"))
    return 0


def registrar(sub) -> None:
    c = sub.add_parser("hoja-de-ruta", help="Exporta la hoja de ruta (etapas S0 a S4) como CSV o calendario .ics; solo escribe un archivo")
    c.add_argument("resultados", nargs="+", help="uno o más JSON de pqc-scan")
    c.add_argument("--formato", choices=("csv", "ics"), required=True)
    c.add_argument("--idioma", choices=("es", "en"), default="es")
    c.add_argument("--excepciones", help="JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor")
    c.add_argument("--plan", help="plan.json con fechas, roles y valores de riesgo editables")
    c.add_argument("--problemas", type=int, default=3, help="cuántos problemas principales con su «cuándo» (0 a 5; por defecto 3)")
    c.add_argument("--salida", help="archivo de salida (si no, se imprime)")
    c.set_defaults(ejecutar=ejecutar)
