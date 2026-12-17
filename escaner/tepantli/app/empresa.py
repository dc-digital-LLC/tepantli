"""`pqc-scan app --proyectos`: portada "Tu empresa" y un panel por proyecto, todo local y sin red.

Cada proyecto se indica como `NOMBRE=CARPETA`. La carpeta puede ser el historial (`.json` de pqc-scan)
o la raíz del proyecto (si tiene `.pqc/historial`; también se leen su `.pqc/plan.json`,
`seguimiento.json` y `arreglos.json`). O un `proyectos.json`: `{"nombre": "carpeta"}` o
`{"nombre": {"ruta": "carpeta", "produccion": false}}` (los que no son de producción se muestran,
pero no cambian el semáforo general).

No hay lógica nueva de riesgo: el semáforo sale de `historial.normalizar` (pruebas y ejemplos: máximo amarillo),
los problemas y su "cuándo" de `reportes.resumen.resumen_dueno` (que usa `reportes/plan.py`).
"""
from __future__ import annotations

import html
from ..seguro import cargar_json_tope, escribir_atomico, verificar_salida
import json
import pathlib
import re
import unicodedata

from ..historial import cargar, estado_actual, normalizar
from ..historial import etapas as ET
from ..historial import panel as P
from ..historial import tendencia as TD
from ..historial.textos import para
from ..texto_seguro import controles

NIVEL = {"verde": 0, "amarillo": 1, "rojo": 2}
MAX_EMPRESA = 5
MAX_LOGO = 256 * 1024
MAX_NOMBRE_DESPACHO = 80
_MAGIA_LOGO = ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif"))


class ErrorDespacho(ValueError):
    """Nombre o logo del despacho inválido (mensaje «español / inglés»)."""


_DESP = {
    "es": {"titulo": "Clientes de {n}", "sub": "Cada cliente tiene su propio espacio: sus datos, su panel y su carpeta no se mezclan con los de otro cliente.",
           "cols": ["Cliente", "Semáforo", "Rojo", "Amarillo", "Verde", "Último escaneo", "Abrir"], "abrir": "Abrir espacio del cliente",
           "logo_alt": "Logo de {n}", "sin": "todavía no hay datos", "lista": "Portada del despacho lista en {ruta} ({n} cliente(s), un espacio aparte cada uno). Abre index.html con doble clic; funciona sin internet.",
           "aviso": "Este panel es una guía técnica; no es una certificación ni una promesa de cumplimiento."},
    "en": {"titulo": "Clients of {n}", "sub": "Each client has its own space: their data, dashboard and folder are never mixed with another client's.",
           "cols": ["Client", "Status", "Red", "Yellow", "Green", "Last scan", "Open"], "abrir": "Open client space",
           "logo_alt": "Logo of {n}", "sin": "no data yet", "lista": "Firm home ready in {ruta} ({n} client(s), a separate space each). Open index.html with a double click; it works without internet.",
           "aviso": "This dashboard is a technical guide; it is not a certification or a promise of compliance."},
}


def _nombre_despacho(nombre) -> str:
    t = " ".join(controles(str(nombre or "")).split())
    if not t or len(t) > MAX_NOMBRE_DESPACHO:
        raise ErrorDespacho(f"El nombre del despacho va de 1 a {MAX_NOMBRE_DESPACHO} caracteres. / The firm name must be 1 to {MAX_NOMBRE_DESPACHO} characters.")
    return t


def _logo_uri(ruta) -> str:
    """Logo como `data:` (PNG, JPEG, GIF; sin SVG, que puede traer scripts), leído sin seguir enlaces y con tope."""
    import base64
    from ..seguro import EscrituraInsegura, leer_sin_enlaces
    try:
        datos = leer_sin_enlaces(ruta, MAX_LOGO + 1)
    except (OSError, EscrituraInsegura) as e:
        raise ErrorDespacho(f"No se pudo leer el logo: {e}. / Could not read the logo: {e}.") from e
    if len(datos) > MAX_LOGO:
        raise ErrorDespacho("El logo pesa más de 256 KB. / The logo is larger than 256 KB.")
    tipo = next((m for magia, m in _MAGIA_LOGO if datos.startswith(magia)), None)
    if tipo is None and datos[:4] == b"RIFF" and datos[8:12] == b"WEBP":
        tipo = "image/webp"
    if tipo is None:
        raise ErrorDespacho("El logo debe ser PNG, JPEG, GIF o WebP. / The logo must be PNG, JPEG, GIF or WebP.")
    return f"data:{tipo};base64," + base64.b64encode(datos).decode("ascii")


def marca_html(nombre: str, logo_uri: str | None, idioma: str = "es") -> str:
    """Encabezado con el logo y el nombre del despacho (para la portada y cada panel de cliente)."""
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    img = (f"<img class='marca-logo' src='{e(logo_uri)}' alt='{e(_DESP['en' if idioma == 'en' else 'es']['logo_alt'].format(n=nombre))}' "
           f"style='max-height:56px;max-width:200px'> ") if logo_uri else ""
    return f"<div class='marca' style='display:flex;align-items:center;gap:.75rem;margin-bottom:.5rem'>{img}<b>{e(nombre)}</b></div>"


def leer_proyectos(entradas: list[str]) -> list[dict]:
    """[{nombre, ruta, produccion}] desde `NOMBRE=CARPETA ...` o un proyectos.json."""
    salida: list[dict] = []
    if len(entradas) == 1 and "=" not in entradas[0] and entradas[0].endswith(".json"):
        ruta = pathlib.Path(entradas[0])
        datos = cargar_json_tope(ruta)
        if not isinstance(datos, dict):
            raise ValueError("proyectos.json debe ser un objeto {nombre: carpeta}")
        for nombre, v in datos.items():
            v = v if isinstance(v, dict) else {"ruta": v}
            r = pathlib.Path(str(v.get("ruta", "")))
            salida.append({"nombre": str(nombre), "ruta": r if r.is_absolute() else ruta.parent / r,
                           "produccion": v.get("produccion", True) is not False})
        return salida
    for e in entradas:
        nombre, sep, ruta = e.partition("=")
        if not sep or not nombre or not ruta:
            raise ValueError(f"proyecto mal escrito: {e!r} (usa NOMBRE=CARPETA)")
        salida.append({"nombre": nombre, "ruta": pathlib.Path(ruta), "produccion": True})
    return salida


def _slug(nombre: str, usados: set[str]) -> str:
    t = unicodedata.normalize("NFKD", nombre).encode("ascii", "ignore").decode()
    t = re.sub(r"[^a-zA-Z0-9]+", "-", t).strip("-").lower() or "proyecto"
    base, n = t, 2
    while t in usados:
        t, n = f"{base}-{n}", n + 1
    usados.add(t)
    return t


def _carpeta_historial(ruta: pathlib.Path) -> pathlib.Path:
    return ruta / ".pqc" / "historial" if (ruta / ".pqc" / "historial").is_dir() else ruta


def _datos_proyecto(p: dict) -> dict:
    ruta = p["ruta"]
    raiz = ruta if (ruta / ".pqc").is_dir() else None
    avisos_h: dict = {}
    d = {**p, "historial": cargar(_carpeta_historial(ruta), avisos=avisos_h), "avisos_historial": avisos_h}
    d.update(seguimiento=None, plan=None, arreglos=None, tareas=None, versiones=None)
    if raiz:
        from ..seguimiento import cargar as cargar_seg
        sg = raiz / ".pqc" / "seguimiento.json"
        d["seguimiento"] = cargar_seg(sg) if sg.exists() else None
        d["plan"] = ET.cargar_plan(raiz / ".pqc" / "plan.json") or None
        d["arreglos"] = ET._carga_lista(raiz / ".pqc" / "arreglos.json")
        from . import tareas as TA
        from .cli import cargar_versiones
        d["versiones"] = cargar_versiones(raiz / ".pqc" / "versiones.json")
        try:
            d["tareas"] = TA.cargar(raiz / ".pqc" / "tareas.json") if (raiz / ".pqc" / "tareas.json").exists() else None
        except TA.ErrorTareas:
            d["tareas"] = None
    return d


def _resumen_proyecto(d: dict, idioma: str) -> dict:
    from ..reportes.resumen import resumen_dueno
    esc = [normalizar(e) for e in d["historial"]]
    actuales = estado_actual(esc)
    sem = "verde"
    for e in actuales:
        if NIVEL[e["resumen"]["semaforo"]] > NIVEL[sem]:
            sem = e["resumen"]["semaforo"]
    cuenta = {n: sum(1 for e in actuales for h in e["hallazgos"] if h.get("nivel") == n) for n in NIVEL}
    r = None
    if actuales:
        try:
            r = resumen_dueno(actuales, None, d["plan"], idioma, MAX_EMPRESA)
        except (ValueError, KeyError, TypeError, AttributeError):
            r = resumen_dueno(actuales, None, None, idioma, MAX_EMPRESA)
    return {"semaforo": sem, "cuenta": cuenta, "hay_datos": bool(actuales), "resumen": r,
            "solo_pruebas": bool(r and r.get("nota_contexto"))}


def _portada(proyectos: list[dict], idioma: str) -> tuple[str, str]:
    """(HTML del cuerpo, semáforo general)."""
    L = para(idioma)
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    cuentan = [p for p in proyectos if p["produccion"] and p["info"]["hay_datos"]]
    general = "verde"
    for p in cuentan:
        if NIVEL[p["info"]["semaforo"]] > NIVEL[general]:
            general = p["info"]["semaforo"]
    if not any(p["info"]["hay_datos"] for p in proyectos):
        return f"<p class='vacio'>{e(L['emp_sin_datos'])}</p>", "verde"
    tot = {n: sum(p["info"]["cuenta"][n] for p in cuentan) for n in NIVEL}
    cuerpo = [f"<div class='semaforo' role='status'><div class='luz' aria-hidden='true'></div><div>"
              f"<b>{e(L['nivel'][general])}</b><br>{e(L['emp_general'])}</div></div>",
              f"<p>{e(L['emp_conteo'].format(p=len(cuentan), ro=tot['rojo'], am=tot['amarillo'], ve=tot['verde'], h=sum(tot.values())))}</p>",
              f"<p class='sub'>{e(L['emp_regla'])}</p>"]
    # problemas de toda la empresa: peor nivel, producción antes que pruebas, más lugares primero
    todos = []
    for p in cuentan:
        r = p["info"]["resumen"]
        for q in (r["problemas"] + r["otros"]) if r else []:
            todos.append((p, q))
    todos.sort(key=lambda t: (-NIVEL[t[1]["nivel"]], t[0]["info"]["solo_pruebas"], -t[1]["cantidad"], t[0]["nombre"]))
    top = todos[:MAX_EMPRESA]
    if top:
        filas = "".join(
            f"<tr><td><a href='{e(p['slug'])}/index.html'>{e(p['nombre'])}</a></td>"
            f"<td><span class='bola b-{e(q['nivel'])}'></span>{e(q['titulo'])}</td>"
            f"<td>{e(q['que_hacer'])}</td><td>{e(q.get('cuando', '—'))}</td></tr>" for p, q in top)
        cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["emp_top_cols"])
        cuerpo.append(f"<h2>{e(L['emp_top'].format(n=len(top)))}</h2>"
                      f"<table><thead><tr>{cols}</tr></thead><tbody>{filas}</tbody></table>")
    else:
        cuerpo.append(f"<p>{e(L['emp_sin_problemas'])}</p>")
    filas = []
    for p in proyectos:
        i = p["info"]
        nota = (L["emp_no_cuenta"] if not p["produccion"] else "") + (L["emp_solo_pruebas"] if i["solo_pruebas"] else "")
        if i["hay_datos"]:
            sem = (f"<span class='bola b-{e(i['semaforo'])}'></span>{e(L['nivel'][i['semaforo']])}{e(nota)}")
            nums = "".join(f"<td>{i['cuenta'][n]}</td>" for n in ("rojo", "amarillo", "verde"))
        else:
            sem, nums = e(L["emp_sin_proyecto"]), "<td>—</td>" * 3
        filas.append(f"<tr><th scope='row'>{e(p['nombre'])}</th><td>{sem}</td>{nums}"
                     f"<td><a href='{e(p['slug'])}/index.html'>{e(L['emp_abrir'])}</a></td></tr>")
    grupos = [(p["historial"], p["seguimiento"]) for p in cuentan]
    cuerpo.append(f"<h2>{e(L['tend_titulo_h'])}</h2>" + TD.grafica(TD.puntos(grupos), idioma, "empresa"))
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["emp_cols"])
    cuerpo.append(f"<h2>{e(L['emp_proyectos'])}</h2><table><thead><tr>{cols}</tr></thead><tbody>"
                  + "".join(filas) + "</tbody></table>")
    return "".join(cuerpo), general


def _cbom_empresa(proyectos: list[dict], salida: pathlib.Path) -> pathlib.Path | None:
    """Une el CBOM de cada proyecto (el de su reporte de EUA) en `cbom-empresa.cdx.json`; None si no hay ninguno."""
    from ..reportes import cbom_unir
    docs = []
    for d in proyectos:
        ruta = salida / d["slug"] / "eua" / "cbom.cdx.json"
        if ruta.is_file():
            docs.append((d["slug"], cargar_json_tope(ruta)))
    if not docs:
        return None
    doc = cbom_unir.unir(docs)
    cbom_unir.validar(doc)
    destino = salida / "cbom-empresa.cdx.json"
    escribir_atomico(destino, json.dumps(doc, ensure_ascii=False, indent=2), 0o644)   # R27.10 (V-2)
    return destino


def _portada_despacho(clientes: list[dict], nombre: str, logo: str | None, idioma: str) -> str:
    """Portada del despacho: solo la lista de clientes (semáforo y conteo de cada uno). No suma ni mezcla datos entre clientes."""
    D = _DESP["en" if idioma == "en" else "es"]
    L = para(idioma)
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    filas = []
    for p in clientes:
        i = p["info"]
        if i["hay_datos"]:
            ult = max((str(x["fecha"])[:10] for x in estado_actual([normalizar(x) for x in p["historial"]])), default="—")
            sem = f"<span class='bola b-{e(i['semaforo'])}'></span>{e(L['nivel'][i['semaforo']])}"
            nums = "".join(f"<td>{i['cuenta'][n]}</td>" for n in ("rojo", "amarillo", "verde"))
        else:
            ult, sem, nums = "—", e(D["sin"]), "<td>—</td>" * 3
        filas.append(f"<tr><th scope='row'>{e(p['nombre'])}</th><td>{sem}</td>{nums}<td>{e(ult)}</td>"
                     f"<td><a href='{e(p['slug'])}/index.html'>{e(D['abrir'])}</a></td></tr>")
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in D["cols"])
    return (f"<p class='sub'>{e(D['sub'])}</p><table><thead><tr>{cols}</tr></thead><tbody>" + "".join(filas)
            + f"</tbody></table><p class='sub'>{e(D['aviso'])}</p>")


def construir_empresa(entradas: list[str], salida, *, idioma: str = "es", hoy: str | None = None,
                      despacho: str | None = None, logo: str | None = None) -> dict:
    """Escribe `salida/index.html` (portada) y `salida/<proyecto>/` (el panel de siempre de cada uno).

    Con `despacho` (modo despacho/MSP, R35 #18) cada proyecto es un CLIENTE con su espacio aislado: la portada solo los
    lista (sin totales, sin gráfica ni CBOM ni carta de junta que mezclen clientes), cada carpeta lleva su propio
    MANIFIESTO y no enlaza a la portada ni a otro cliente, y el nombre y el logo del despacho salen en la portada y en
    cada panel. Sin precios ni condiciones comerciales: eso no vive aquí."""
    from . import cli as C
    salida = pathlib.Path(salida)
    verificar_salida(salida)   # R27.10 (V-2)
    if logo and not despacho:
        raise ErrorDespacho("--logo se usa con --despacho. / --logo is used with --despacho.")
    nombre_d = _nombre_despacho(despacho) if despacho is not None else None
    logo_uri = _logo_uri(logo) if logo else None
    marca = marca_html(nombre_d, logo_uri, idioma) if nombre_d else ""
    usados: set[str] = set()
    proyectos = []
    for p in leer_proyectos(entradas):
        d = _datos_proyecto(p)
        d["slug"] = _slug(d["nombre"], usados)
        d["info"] = _resumen_proyecto(d, idioma)
        proyectos.append(d)
    L = para(idioma)
    for d in proyectos:
        C.construir(d["historial"], salida / d["slug"], seguimiento=d["seguimiento"], plan=d["plan"],
                    arreglos=d["arreglos"], historial=d["historial"], hoy=hoy, idioma=idioma, tareas=d["tareas"],
                    portada=None if nombre_d else (L["emp_portada"], "../index.html"), avisos_historial=d["avisos_historial"],
                    versiones=d["versiones"], marca=marca)
    if nombre_d:
        from ..reportes import manifiesto
        D = _DESP["en" if idioma == "en" else "es"]
        for d in proyectos:
            manifiesto.escribir(salida / d["slug"])   # cada cliente se puede entregar solo, con su propia huella
        C._escribir(salida / "index.html", P.pagina_simple(D["titulo"].format(n=nombre_d), _portada_despacho(proyectos, nombre_d, logo_uri, idioma),
                                                           "verde", volver=None, idioma=idioma, marca=marca))
        huella = manifiesto.escribir(salida)
        return {"portada": salida / "index.html", "cbom": None, "manifiesto": huella, "general": None, "despacho": nombre_d,
                "proyectos": {d["nombre"]: salida / d["slug"] for d in proyectos}}
    cuerpo, general = _portada(proyectos, idioma)
    cbom = _cbom_empresa(proyectos, salida)
    if cbom:
        cuerpo += f"<p><a href='{html.escape(cbom.name)}'>{html.escape(L['emp_cbom'])}</a></p>"
    from . import junta
    carta = junta.NOMBRE_ARCHIVO[idioma]
    prod = [d for d in proyectos if d["produccion"]]
    grupos = [([normalizar(e) for e in d["historial"]], d["seguimiento"]) for d in prod]
    plan = next((d["plan"] for d in prod if d["plan"]), None)
    junta.escribir(salida / carta, junta.a_html(junta.datos(
        [e for g, _ in grupos for e in g], grupos=grupos, plan=plan, hoy=hoy, idioma=idioma, proyectos=len(prod))))
    cuerpo += f"<p><a href='{html.escape(carta)}'>{html.escape(L['jt_enlace'])}</a></p>"
    C._escribir(salida / "index.html", P.pagina_simple(L["emp_titulo"], cuerpo, general, volver=None, idioma=idioma))
    from ..reportes import manifiesto
    huella = manifiesto.escribir(salida)
    return {"portada": salida / "index.html", "cbom": cbom, "manifiesto": huella, "proyectos": {d["nombre"]: salida / d["slug"] for d in proyectos},
            "general": general}
