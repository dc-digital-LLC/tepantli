"""Las 6 etapas del panel: Inventario, Riesgo, Arquitectura, Integración, Pruebas y Hoja de ruta.

Todo se calcula en la computadora del cliente y se incrusta en el HTML. Sin red.
Los valores por defecto se pueden cambiar en `.pqc/plan.json` (ver `PLAN_EJEMPLO`).
Solo biblioteca estándar.
"""
from __future__ import annotations

import datetime as _dt
from ..seguro import cargar_json_tope
import html
import json
import pathlib

from ..reportes.plan import familia as _cod_familia
from ..reportes.textos import nombre_familia
from .textos import para

ANIO_CUANTICA = 2035   # año por defecto en que se supone que llega la computadora cuántica (editable)
VIDA_SECRETO = 10      # X por defecto de la calculadora
AÑOS_MIGRAR = 3        # Y por defecto de la calculadora

def e(t) -> str:
    return html.escape(str(t), quote=True)


# ---------- Plan editable (el mismo plan.json que usan los reportes: reportes/plan.py) ----------

def cargar_plan(ruta: str | pathlib.Path | None) -> dict:
    """Lee plan.json; si no existe o está mal, devuelve {} (se usan los valores por defecto)."""
    if not ruta:
        return {}
    try:
        d = cargar_json_tope(ruta)
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def mosca(x: int, y: int, z: int) -> str:
    """X = años que el secreto debe durar, Y = años para migrar, Z = años hasta la computadora cuántica.

    Misma cuenta que los reportes (`reportes.plan.mosca_factor`): X + Y >= Z es tarde; faltan 3 años o menos, justo.
    """
    from ..reportes import plan as _plan
    return {1: "a tiempo", 2: "justo", 3: "tarde"}[_plan.mosca_factor(x, y, z)]


def datos_plan(actuales: list[dict], excepciones: dict | None, plan: dict | None,
               historial: list[dict] | None, idioma: str = "es") -> dict | None:
    """Matriz de riesgo, etapas S0–S4 y avance: `reportes.tecnico` (mismos números en español e inglés)."""
    if not actuales:
        return None
    from ..reportes import tecnico
    try:
        return tecnico.datos(actuales, excepciones, plan or None, None, historial, idioma)
    except (ValueError, KeyError, TypeError, AttributeError):   # plan.json mal escrito: valores por defecto
        return tecnico.datos(actuales, excepciones, None, None, historial, idioma)


def _texto(h: dict, campo: str, idioma: str) -> str:
    """Explicación o arreglo del hallazgo en el idioma pedido (las reglas ya traen `_es` y `_en`)."""
    if idioma == "en":
        return h.get(f"{campo}_en") or ""
    return h.get(f"{campo}_es", "")


def _donde(h: dict) -> str:
    return h.get("archivo") or h.get("objetivo") or ""


# ---------- Secciones ----------

def _vacio(texto: str) -> str:
    return f"<p class='vacio'>{e(texto)}</p>"


PAGINA = 100          # hallazgos por página (en pantalla con JavaScript y en el HTML sin JavaScript)
MAX_ACTIVOS = 50      # filas de la tabla "por lugar"; el resto se resume en una fila
_ORDEN = {"rojo": 0, "amarillo": 1, "verde": 2}


def _nivel(h: dict) -> str:
    n = h.get("nivel", "verde")
    return n if n in _ORDEN else "verde"


def dueno(h: dict, idioma: str) -> tuple[str, str]:
    """(texto sencillo, quién lo arregla) del hallazgo: la ficha de su regla (R20.7); sin ficha, el texto de la regla y un guion."""
    from ..reportes.fichas_dueno import para_hallazgo
    f = para_hallazgo(str(h.get("regla") or ""), _nivel(h), idioma)
    if f:
        return f["texto"], f["quien"]
    return _texto(h, "explicacion", idioma), "—"


def _fila_html(h: dict, L: dict, idioma: str) -> str:
    n = _nivel(h)
    txt, quien = dueno(h, idioma)
    detalle = (f"<details><summary>{e(L['inv_detalle_tec'])}</summary><p>{e(_texto(h, 'explicacion', idioma))}</p>"
               f"<p>{e(_texto(h, 'arreglo', idioma))}</p></details>")
    return (f"<tr data-nivel='{n}'><td><span class='bola b-{n}'></span>{L['nivel'][n]}</td>"
            f"<td>{e(h.get('algoritmo', ''))}</td><td>{e(_familia(h, idioma)[1])}</td><td>{e(L['categorias'].get(h.get('categoria', ''), h.get('categoria', '')))}</td>"
            f"<td><code>{e((_donde(h) or L['sin_lugar']) + (':' + str(h['linea']) if h.get('linea') else ''))}</code></td>"
            f"<td>{e(txt)}{detalle}</td><td>{e(quien)}</td></tr>")


def seccion_inventario(actuales: list[dict], idioma: str = "es") -> str:
    L = para(idioma)
    hs = [h for esc in actuales for h in esc.get("hallazgos", [])]
    if not hs:
        return _vacio(L["sin_datos_inv"])
    if len(hs) > PAGINA:     # con muchos hallazgos, los más graves primero (estable); la página 1 es la que se ve sin JS
        hs = sorted(hs, key=lambda h: _ORDEN[_nivel(h)])
    por_activo: dict[str, dict] = {}
    por_familia: dict[str, dict] = {}
    for h in hs:
        n = _nivel(h)
        g = por_activo.setdefault(_donde(h), {"rojo": 0, "amarillo": 0, "verde": 0})
        g[n] += 1
        f = por_familia.setdefault(_familia(h, idioma)[1], {"rojo": 0, "amarillo": 0, "verde": 0})
        f[n] += 1
    orden = sorted(por_activo.items(), key=lambda kv: (-kv[1]["rojo"], -kv[1]["amarillo"], kv[0]))
    resumen = "".join(
        f"<tr><td><code>{e(d or L['sin_lugar'])}</code></td><td>{g['rojo']}</td><td>{g['amarillo']}</td><td>{g['verde']}</td></tr>"
        for d, g in orden[:MAX_ACTIVOS])
    if len(orden) > MAX_ACTIVOS:
        resto = orden[MAX_ACTIVOS:]
        resumen += (f"<tr><td>{e(L['inv_mas_activos'].format(n=len(resto)))}</td><td>{sum(g['rojo'] for _, g in resto)}</td>"
                    f"<td>{sum(g['amarillo'] for _, g in resto)}</td><td>{sum(g['verde'] for _, g in resto)}</td></tr>")
    fam = "".join(f"<tr><th scope='row'>{e(n)}</th><td>{g['rojo']}</td><td>{g['amarillo']}</td><td>{g['verde']}</td></tr>"
                  for n, g in sorted(por_familia.items(), key=lambda kv: (-kv[1]["rojo"], -kv[1]["amarillo"], kv[0].lower())))
    cf = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["inv_cols_fam"])
    filas = [_fila_html(h, L, idioma) for h in hs[:PAGINA]]
    nota = ""
    if len(hs) > PAGINA:
        nota = f"<p id='inv-truncado' class='sub'>{e(L['inv_truncado'].format(n=PAGINA, total=len(hs)))}</p>"
    botones = "".join(f"<button type='button' class='filtro' data-filtro='{k}' aria-pressed='false'>{t}</button>"
                      for k, t in L["filtros"])
    c1 = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["inv_cols1"])
    c2 = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["inv_cols2"])
    buscador = _buscador(hs, idioma)
    pag = (f"<div id='inv-paginas' class='acciones' hidden><button type='button' id='inv-ant'>{e(L['inv_ant'])}</button>"
           f"<span id='inv-pagina' role='status' aria-live='polite'></span>"
           f"<button type='button' id='inv-sig'>{e(L['inv_sig'])}</button></div>")
    return (f"<p class='sub'>{e(L['inv_sub'])}</p>"
            f"<h3>{e(L['inv_por_familia'])}</h3><table id='tabla-familias'><thead><tr>{cf}</tr></thead><tbody>{fam}</tbody></table>"
            f"<h3>{e(L['inv_por_activo'])}</h3><table><thead><tr>{c1}</tr></thead><tbody>{resumen}</tbody></table>"
            f"<h3>{e(L['inv_todos'])}</h3>{buscador}"
            f"<div class='filtros' role='group' aria-label='{e(L['inv_filtrar'])}'>{botones}</div>{nota}"
            f"<table id='tabla-inventario'><thead><tr>{c2}</tr></thead><tbody>" + "".join(filas) + f"</tbody></table>{pag}")


def _familia(h: dict, idioma: str) -> tuple[str, str]:
    """(código, nombre amable) de la familia del hallazgo; el nombre sale de `nombre_familia`."""
    from ..reportes.plan import familia_hallazgo
    cod = familia_hallazgo(h)
    return cod, nombre_familia(cod, idioma)


def _carpeta(h: dict, L: dict) -> str:
    a = h.get("archivo")
    if not a:
        return L["inv_servidores"]
    a = str(a).replace("\\", "/").lstrip("./")
    return a.split("/")[0] if "/" in a else L["inv_raiz"]


def comprimir(hs: list[dict], idioma: str) -> dict:
    """Los hallazgos una sola vez, en columnas: `S` (textos únicos), `N` (nombres de nivel), `F` (filas de índices).

    Un texto que se repite (la explicación de una regla, una carpeta) se guarda una vez. Nunca lleva el fragmento de código.
    """
    L = para(idioma)
    S: list[str] = []
    idx: dict[str, int] = {}

    def i(t) -> int:
        t = str(t)
        if t not in idx:
            idx[t] = len(S)
            S.append(t)
        return idx[t]

    filas = []
    for h in hs:
        n = _nivel(h)
        cod, fam = _familia(h, idioma)
        archivo = h.get("archivo") or h.get("objetivo") or ""
        filas.append([i(h.get("regla", "")), ("rojo", "amarillo", "verde").index(n), i(h.get("algoritmo", "")), i(archivo),
                      h.get("linea") or 0, i(h.get("contexto") or "produccion"), i(_carpeta(h, L)), i(cod), i(fam),
                      i(L["categorias"].get(h.get("categoria", ""), h.get("categoria", ""))),
                      i(_texto(h, "explicacion", idioma)), i(_texto(h, "arreglo", idioma))] + [i(x) for x in dueno(h, idioma)])
    return {"S": S, "N": [L["nivel"][k] for k in ("rojo", "amarillo", "verde")], "L": L["sin_lugar"], "T": L["inv_detalle_tec"], "F": filas}


def descomprimir(crudo: dict) -> list[dict]:
    """Inverso de `comprimir`: una lista de diccionarios (lo mismo que arma el JavaScript al abrir la página)."""
    S, N = crudo["S"], crudo["N"]
    niveles = ("rojo", "amarillo", "verde")
    return [{"regla": S[f[0]], "nivel": niveles[f[1]], "nivel_txt": N[f[1]], "algoritmo": S[f[2]], "archivo": S[f[3]],
             "linea": f[4] or "", "contexto": S[f[5]], "carpeta": S[f[6]], "familia_cod": S[f[7]], "familia": S[f[8]],
             "categoria": S[f[9]], "explicacion": S[f[10]], "arreglo": S[f[11]], "dueno": S[f[12]], "quien": S[f[13]]} for f in crudo["F"]]


def _buscador(hs: list[dict], idioma: str) -> str:
    """Buscador y filtros combinables + CSV. Sin JavaScript no se ve (la tabla completa queda como siempre).

    Los datos del CSV salen de este JSON (regla, nivel, algoritmo, archivo, línea, contexto, arreglo, familia):
    nunca el fragmento de código del hallazgo.
    """
    L = para(idioma)
    crudo_d = comprimir(hs, idioma)
    filas = descomprimir(crudo_d)
    crudo = json.dumps(crudo_d, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")

    def opciones(clave, etiquetas=None):
        vals = sorted({f[clave] for f in filas if f[clave] != ""})
        return f"<option value=''>{e(L['inv_todos_f'])}</option>" + "".join(
            f"<option value='{e(v)}'>{e((etiquetas or {}).get(v, v))}</option>" for v in vals)

    def campo(ident, texto, cuerpo):
        return f"<div class='campo'><label for='{ident}'>{e(texto)}</label>{cuerpo}</div>"

    fam_et = {f["familia_cod"]: f["familia"] for f in filas}
    opc_fam = f"<option value=''>{e(L['inv_todos_f'])}</option>" + "".join(
        f"<option value='{e(c)}'>{e(n)}</option>" for c, n in sorted(fam_et.items(), key=lambda kv: (kv[1].lower(), kv[0])))
    sel = lambda ident, clave, et=None: f"<select id='{ident}'>{opciones(clave, et)}</select>"   # noqa: E731
    return (f"<div id='inv-controles' class='buscador' hidden>"
            + campo("inv-q", L["inv_buscar"], f"<input id='inv-q' type='search' autocomplete='off' placeholder='{e(L['inv_buscar_ej'])}'>")
            + campo("inv-nivel", L["inv_f_nivel"], f"<select id='inv-nivel'><option value=''>{e(L['inv_todos_f'])}</option>"
                    + "".join(f"<option value='{k}'>{e(L['nivel'][k])}</option>" for k in ("rojo", "amarillo", "verde")) + "</select>")
            + campo("inv-contexto", L["inv_f_contexto"], sel("inv-contexto", "contexto", L["contextos"]))
            + campo("inv-regla", L["inv_f_regla"], sel("inv-regla", "regla"))
            + campo("inv-carpeta", L["inv_f_carpeta"], sel("inv-carpeta", "carpeta"))
            + campo("inv-familia", L["inv_f_familia"], f"<select id='inv-familia'>{opc_fam}</select>")
            + campo("inv-algoritmo", L["inv_f_algoritmo"], sel("inv-algoritmo", "algoritmo"))
            + f"<div class='acciones'><button type='button' id='inv-limpiar'>{e(L['inv_limpiar'])}</button>"
            f"<button type='button' id='inv-csv'>{e(L['inv_csv'])}</button></div>"
            f"<p id='inv-cuenta' role='status' aria-live='polite'></p>"
            f"<script type='application/json' id='inv-datos' data-cuenta=\"{e(L['inv_cuenta'])}\" data-pagina=\"{e(L['inv_pagina'])}\" data-pagina-tam=\"{PAGINA}\" "
            f"data-cols=\"{e(json.dumps(L['inv_csv_cols'], ensure_ascii=False))}\">{crudo}</script></div>")


def seccion_riesgo(d: dict | None, anio_reporte: int, idioma: str = "es") -> str:
    L = para(idioma)
    z_anio = d["metodo"]["anio_amenaza"] if d else ANIO_CUANTICA
    anio = int(d["fecha_reporte"][:4]) if d else anio_reporte
    calc = f"""<div class="mosca" id="mosca" data-anio="{anio}">
<h3>{e(L['m_titulo'])}</h3>
<p class="sub">{e(L['m_sub'])}</p>
<div class="mosca-campos">
<label>{e(L['m_x'])}<input id="mosca-x" type="number" min="0" max="100" value="{VIDA_SECRETO}"></label>
<label>{e(L['m_y'])}<input id="mosca-y" type="number" min="0" max="100" value="{AÑOS_MIGRAR}"></label>
<label>{e(L['m_z'])}<input id="mosca-z" type="number" min="{anio}" max="2200" value="{z_anio}"></label>
</div>
<p id="mosca-resultado" class="mosca-res" aria-live="polite"></p>
<p class="de-donde">{e(L['m_regla'])}</p>
</div>"""
    if not d or not d["matriz"]:
        return calc + f"<h3>{e(L['r_matriz_vacia'])}</h3>" + _vacio(L["sin_datos"])
    m = {(s, c): 0 for s in (3, 2, 1) for c in (1, 2, 3)}
    for f in d["matriz"]:
        m[(f["sensibilidad"], f["criticidad"])] += 1
    et3 = L["etiq3"]
    cab = "".join(f"<th scope='col'>{e(L['r_crit'].format(n=et3[c]))}</th>" for c in (1, 2, 3))
    cuerpo = "".join(f"<tr><th scope='row'>{e(L['r_sens'].format(n=et3[s]))}</th>"
                     + "".join(f"<td class='celda-{s * c}'>{m[(s, c)]}</td>" for c in (1, 2, 3)) + "</tr>"
                     for s in (3, 2, 1))
    tabla = "".join(
        f"<tr><td><b>{e(f['nivel'])}</b></td><td>{e(f['que'])}</td><td>{e(', '.join(f['donde']))}"
        f"{e(L['y_mas'].format(n=f['donde_mas'])) if f['donde_mas'] else ''}</td><td>{f['puntos']}</td>"
        f"<td>{f['anios_secreto']}</td><td>{f['anios_migrar']}</td><td>{f['margen_mosca']}</td>"
        f"<td>{e(f['etapa'])}</td></tr>" for f in d["matriz"][:25])
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["r_cols"])
    return (calc + f"<h3>{e(L['r_matriz'])}</h3>"
            f"<table class='matriz'><thead><tr><td></td>{cab}</tr></thead><tbody>{cuerpo}</tbody></table>"
            f"<h3>{e(L['r_primero'])}</h3><p class='sub'>{L['r_primero_sub']}</p>"
            f"<table><thead><tr>{cols}</tr></thead><tbody>" + tabla + "</tbody></table>")


def arquitectura(actuales: list[dict]) -> list[dict]:
    """Por algoritmo viejo: en cuántos lugares aparece. Muchos lugares = regado."""
    mapa: dict[str, set] = {}
    cuenta: dict[str, int] = {}
    for esc in actuales:
        for h in esc.get("hallazgos", []):
            if h.get("nivel") not in ("rojo", "amarillo"):
                continue
            a = h.get("algoritmo", "") or ""
            mapa.setdefault(a, set()).add(_donde(h))
            cuenta[a] = cuenta.get(a, 0) + 1
    filas = [{"algoritmo": a, "lugares": len(v), "hallazgos": cuenta[a],
              "estado": "regado" if len(v) >= 3 else "centralizado"} for a, v in mapa.items()]
    filas.sort(key=lambda f: (-f["lugares"], f["algoritmo"]))
    return filas


def seccion_arquitectura(actuales: list[dict], idioma: str = "es") -> str:
    L = para(idioma)
    filas = arquitectura(actuales)
    if not filas:
        return _vacio(L["a_vacio"])
    regados = [f for f in filas if f["estado"] == "regado"]
    cuerpo = "".join(
        f"<tr><td>{e(f['algoritmo'] or L['sin_nombre'])}</td><td>{f['lugares']}</td><td>{f['hallazgos']}</td>"
        f"<td>{e(L['a_regado'] if f['estado'] == 'regado' else L['a_concentrado'])}</td></tr>"
        for f in filas)
    if regados:
        rec = L["a_rec_regado"].format(algs=e(", ".join(f["algoritmo"] or L["sin_nombre"] for f in regados[:5])))
    else:
        rec = L["a_rec_ok"]
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["a_cols"])
    return rec + f"<table><thead><tr>{cols}</tr></thead><tbody>" + cuerpo + "</tbody></table>"


def _carga_lista(ruta) -> list[dict]:
    if not ruta:
        return []
    try:
        d = cargar_json_tope(ruta)
    except (OSError, ValueError):
        return []
    return [x for x in d if isinstance(x, dict)] if isinstance(d, list) else []


def verificar_arreglo(entrada: dict, actuales: list[dict]) -> str:
    """'sí' / 'no' / 'desconocido': ¿el último escaneo ya no muestra hallazgos en ese archivo?"""
    if entrada.get("deshecho") or entrada.get("modo") in ("propuesto", "copia", "rechazado"):
        return "desconocido"
    v = entrada.get("verificacion")
    if isinstance(v, dict) and v.get("resultado") in ("si", "no"):
        return "sí" if v["resultado"] == "si" else "no"
    if isinstance(entrada.get("verificado"), bool):
        return "sí" if entrada["verificado"] else "no"
    archivo = str(entrada.get("archivo", ""))
    if not archivo or not actuales:
        return "desconocido"
    escaneado = False
    for esc in actuales:
        for h in esc.get("hallazgos", []):
            a = h.get("archivo")
            if a and (archivo == a or archivo.replace("\\", "/").endswith("/" + str(a).replace("\\", "/"))):
                escaneado = True
                if h.get("nivel") in ("rojo", "amarillo"):
                    return "no"
    return "sí" if escaneado else "desconocido"


def datos_pendientes(escaneos: list[dict], arreglos: list[dict] | None) -> list[dict]:
    """Arreglos de configuración del último escaneo, con el estado que dice el registro local.

    Solo lee (el escaneo y los archivos de configuración): no ejecuta ni cambia nada. La numeración es la
    misma que usa `pqc-scan arreglar pendientes` con el historial.
    """
    con_hallazgos = [x for x in escaneos if x.get("hallazgos")]
    if not con_hallazgos:
        return []
    try:
        from ..migracion.pendientes import reunir
        items = reunir(con_hallazgos[-1])
    except (OSError, ValueError):
        return []
    salida = []
    for it in items:
        estado = "pendiente"
        ruta = it["ruta"]
        if ruta is None or it["tipo"] is None:
            continue
        clave = str(ruta.resolve())
        ultimo = next((a for a in reversed(arreglos or []) if a.get("archivo") == clave
                       and a.get("modo") != "copia"), None)
        if ultimo is not None:
            if ultimo.get("modo") == "propuesto":
                estado = "propuesto"
            elif ultimo.get("modo") == "rechazado":   # R27.4: rechazado en la pantalla `app --aprobar`
                estado = "rechazado"
            elif ultimo.get("deshecho"):
                estado = "deshecho"
            elif isinstance(ultimo.get("verificacion"), dict) and ultimo["verificacion"].get("resultado") == "si":
                estado = "verificado"
            else:
                estado = "aplicado"
        if estado == "pendiente" and it["estado"] == "a_mano":
            estado = "a_mano"
        elif estado == "pendiente" and it["estado"] != "pendiente":
            continue  # ya está al día y nadie lo aplicó con la herramienta
        salida.append({"n": it["n"], "archivo": it["archivo"], "tipo": it["tipo"], "reglas": it["reglas"],
                       "estado": estado})
    return salida


_PEND = {
    "es": {"titulo": "Arreglos pendientes",
           "sub": "Copia el comando y córrelo tú en tu terminal: primero <code>--uno N</code> (muestra el diff, no cambia "
                  "nada) y solo después <code>--aplicar N</code>. El panel no ejecuta nada.",
           "cols": ("N", "Archivo", "Tipo", "Estado", "Comandos"),
           "estados": {"pendiente": "Pendiente", "propuesto": "Propuesto", "deshecho": "Deshecho",
                       "aplicado": "Aplicado", "verificado": "Verificado", "rechazado": "Rechazado"},
           "reg": {"propuesto": "Propuesto (diff visto)", "copia": "Copia de prueba", "rechazado": "Rechazado"}},
    "en": {"titulo": "Pending fixes",
           "sub": "Copy the command and run it yourself in your terminal: first <code>--uno N</code> (shows the diff, "
                  "changes nothing) and only then <code>--aplicar N</code>. The dashboard runs nothing.",
           "cols": ("N", "File", "Type", "Status", "Commands"),
           "estados": {"pendiente": "Pending", "propuesto": "Proposed", "deshecho": "Undone",
                       "aplicado": "Applied", "verificado": "Verified", "rechazado": "Rejected"},
           "reg": {"propuesto": "Proposed (diff seen)", "copia": "Test copy", "rechazado": "Rejected"}},
}


def _pendientes_html(pendientes: list[dict] | None, idioma: str = "es") -> str:
    if not pendientes:
        return ""
    T = _PEND["en" if idioma == "en" else "es"]
    filas = []
    for p in pendientes:
        n = int(p["n"])
        cmds = [f"pqc-scan arreglar pendientes --uno {n}"]
        if p["estado"] in ("pendiente", "propuesto", "deshecho"):
            cmds.append(f"pqc-scan arreglar pendientes --aplicar {n}")
        if p["estado"] in ("aplicado", "verificado"):
            cmds.append(f"pqc-scan arreglar pendientes --deshacer {n}")
        celdas = "".join(f"<code class='cmd'>{e(c)}</code><br>" for c in cmds)
        filas.append(f"<tr><td>{n}</td><td><code>{e(p['archivo'])}</code></td><td>{e(p['tipo'])}</td>"
                     f"<td class='est-{e(p['estado'])}'>{e(T['estados'].get(p['estado'], p['estado']))}</td>"
                     f"<td>{celdas}</td></tr>")
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in T["cols"])
    return (f"<h3>{e(T['titulo'])}</h3><p class='sub'>{T['sub']}</p>"
            f"<table><thead><tr>{cols}</tr></thead><tbody>" + "".join(filas) + "</tbody></table>")


def seccion_pruebas(actuales: list[dict], arreglos: list[dict] | None, idioma: str = "es",
                    pendientes: list[dict] | None = None) -> str:
    L = para(idioma)
    previo = _pendientes_html(pendientes, idioma)
    reg = _PEND["en" if idioma == "en" else "es"]["reg"]
    if not arreglos:
        return previo + _vacio(L["p_vacio"])
    filas = []
    for a in arreglos:
        v = verificar_arreglo(a, actuales)
        cambios = a.get("cambios", [])
        cambios = cambios if isinstance(cambios, list) else [cambios]
        filas.append(
            f"<tr><td>{e(a.get('fecha', '—'))}</td><td><code>{e(a.get('archivo', '—'))}</code></td>"
            f"<td>{e(a.get('tipo', '—'))}</td><td>{e('; '.join(str(c) for c in cambios) or '—')}</td>"
            f"<td>{e(reg.get(a.get('modo'), '') or (L['p_deshecho'] if a.get('deshecho') else L['p_aplicado']))}</td>"
            f"<td class='ver-{ {'sí': 'si'}.get(v, v)}'>{e(L['p_ver'][v])}</td></tr>")
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["p_cols"])
    return (previo + f"<p class='sub'>{e(L['p_sub'])}</p>"
            f"<table><thead><tr>{cols}</tr></thead><tbody>" + "".join(filas) + "</tbody></table>")


def seccion_ruta(d: dict | None, hoy: _dt.date, idioma: str = "es") -> str:
    L = para(idioma)
    if not d:
        return _vacio(L["sin_datos"])
    filas = []
    for et in d["etapas"]:
        atrasada = et["pendientes"] and et["fecha_objetivo"] < hoy.isoformat()
        estado = L["h_atrasada"] if atrasada else et["estado"]
        filas.append(
            f"<tr><td><b>{e(et['id'])}</b></td><td>{e(et['nombre'])}</td><td>{e(et['descripcion'])}</td>"
            f"<td>{e(et['responsable'])}</td><td>{e(et['fecha_objetivo'])}</td><td>{e(', '.join(et['depende_de']) or '—')}</td>"
            f"<td>{et['pendientes']}</td><td class='{'ruta-atrasada' if atrasada else ''}'>{e(estado)}</td></tr>")
    a = d["avance"]
    avance = (L["h_avance"].format(r=a["resueltos"], t=a["pendientes_al_inicio"], p=a["porcentaje"])
              if a["hay_historial"] else f"<p class='vacio'>{e(L['h_sin_historial'])}</p>")
    cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["h_cols"])
    return (f"<p class='sub'>{L['h_sub']}</p>" + avance +
            f"<table><thead><tr>{cols}</tr></thead><tbody>" + "".join(filas) + "</tbody></table>")


_JS = r"""
(function(){
var b=document.body;b.className+=' con-js';
var secs=document.querySelectorAll('.etapa'),tabs=document.querySelectorAll('.tabs a');
function ir(){var h=(location.hash||'').replace('#','');var ok=false;secs.forEach(function(s){if(s.id===h)ok=true;});
 if(!ok)h=secs.length?secs[0].id:'';
 secs.forEach(function(s){s.style.display=(s.id===h)?'block':'none';});
 tabs.forEach(function(t){var a=t.getAttribute('href')==='#'+h;t.className=a?'activa':'';if(a)t.setAttribute('aria-current','page');else t.removeAttribute('aria-current');});}
window.addEventListener('hashchange',ir);ir();
var botonNivel='todos';
var tb=document.querySelector('#tabla-inventario tbody'),datosEl=document.getElementById('inv-datos'),inv=null,vis=[],pag=0,TAM=100;
if(datosEl){var raw=JSON.parse(datosEl.textContent),S=raw.S;TAM=parseInt(datosEl.getAttribute('data-pagina-tam'),10)||100;
 inv=raw.F.map(function(f){return {regla:S[f[0]],nivel:['rojo','amarillo','verde'][f[1]],nivel_txt:raw.N[f[1]],algoritmo:S[f[2]],archivo:S[f[3]],linea:f[4]||'',
  contexto:S[f[5]],carpeta:S[f[6]],familia_cod:S[f[7]],familia:S[f[8]],categoria:S[f[9]],explicacion:S[f[10]],arreglo:S[f[11]],dueno:S[f[12]],quien:S[f[13]]};});
 var ctl=document.getElementById('inv-controles');if(ctl)ctl.hidden=false;
 var pg=document.getElementById('inv-paginas');if(pg)pg.hidden=false;
 var tr0=document.getElementById('inv-truncado');if(tr0)tr0.hidden=true;}
function norm(t){return (t||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase();}
function val(i){var el=document.getElementById(i);return el?el.value:'';}
function celdaTxt(tr,t,cod){var td=document.createElement('td');if(cod){var c=document.createElement('code');c.textContent=t;td.appendChild(c);}else td.textContent=t;tr.appendChild(td);}
function fila(d){var tr=document.createElement('tr');tr.setAttribute('data-nivel',d.nivel);
 var td=document.createElement('td'),sp=document.createElement('span');sp.className='bola b-'+d.nivel;td.appendChild(sp);td.appendChild(document.createTextNode(d.nivel_txt));tr.appendChild(td);
 celdaTxt(tr,d.algoritmo);celdaTxt(tr,d.familia);celdaTxt(tr,d.categoria);celdaTxt(tr,(d.archivo||raw.L)+(d.linea?':'+d.linea:''),true);
 var tx=document.createElement('td');tx.appendChild(document.createTextNode(d.dueno));
 var dt=document.createElement('details'),sm=document.createElement('summary'),p1=document.createElement('p'),p2=document.createElement('p');
 sm.textContent=raw.T;p1.textContent=d.explicacion;p2.textContent=d.arreglo;dt.appendChild(sm);dt.appendChild(p1);dt.appendChild(p2);tx.appendChild(dt);tr.appendChild(tx);
 celdaTxt(tr,d.quien);return tr;}
function pintar(){if(!tb||!inv)return;var pags=Math.max(1,Math.ceil(vis.length/TAM));if(pag>=pags)pag=pags-1;if(pag<0)pag=0;
 while(tb.firstChild)tb.removeChild(tb.firstChild);
 vis.slice(pag*TAM,(pag+1)*TAM).forEach(function(i){tb.appendChild(fila(inv[i]));});
 var p=document.getElementById('inv-pagina');if(p)p.textContent=datosEl.getAttribute('data-pagina').replace('{p}',pag+1).replace('{t}',pags);
 var a=document.getElementById('inv-ant'),s=document.getElementById('inv-sig');if(a)a.disabled=pag<=0;if(s)s.disabled=pag>=pags-1;}
function aplicar(){if(!inv)return;var q=norm(val('inv-q')).split(/\s+/).filter(Boolean);vis=[];
 for(var i=0;i<inv.length;i++){var d=inv[i],ok=(botonNivel==='todos'||d.nivel===botonNivel);
  if(ok){ok=(!val('inv-nivel')||d.nivel===val('inv-nivel'))&&(!val('inv-contexto')||d.contexto===val('inv-contexto'))
   &&(!val('inv-regla')||d.regla===val('inv-regla'))&&(!val('inv-carpeta')||d.carpeta===val('inv-carpeta'))
   &&(!val('inv-familia')||d.familia_cod===val('inv-familia'))&&(!val('inv-algoritmo')||d.algoritmo===val('inv-algoritmo'));
   if(ok&&q.length){if(d._t===undefined)d._t=norm([d.nivel_txt,d.algoritmo,d.familia,d.categoria,d.archivo,d.linea,d.dueno,d.quien,d.explicacion,d.arreglo,d.regla,d.carpeta].join(' '));
    ok=q.every(function(w){return d._t.indexOf(w)>=0;});}}
  if(ok)vis.push(i);}
 pag=0;pintar();
 var c=document.getElementById('inv-cuenta');if(c&&datosEl)c.textContent=datosEl.getAttribute('data-cuenta').replace('{n}',vis.length).replace('{total}',inv.length);}
var ant=document.getElementById('inv-ant'),sig=document.getElementById('inv-sig');
if(ant)ant.addEventListener('click',function(){pag--;pintar();});if(sig)sig.addEventListener('click',function(){pag++;pintar();});
document.querySelectorAll('.filtro').forEach(function(bt){bt.addEventListener('click',function(){
 botonNivel=bt.getAttribute('data-filtro');
 document.querySelectorAll('.filtro').forEach(function(o){o.setAttribute('aria-pressed',o===bt?'true':'false');});aplicar();});});
['inv-q','inv-nivel','inv-contexto','inv-regla','inv-carpeta','inv-familia','inv-algoritmo'].forEach(function(i){var el=document.getElementById(i);
 if(el){el.addEventListener('input',aplicar);el.addEventListener('change',aplicar);}});
var q0=document.getElementById('inv-q');if(q0)q0.addEventListener('keydown',function(ev){if(ev.key==='Escape'){q0.value='';aplicar();}});
var lim=document.getElementById('inv-limpiar');if(lim)lim.addEventListener('click',function(){
 ['inv-q','inv-nivel','inv-contexto','inv-regla','inv-carpeta','inv-familia','inv-algoritmo'].forEach(function(i){var el=document.getElementById(i);if(el)el.value='';});
 botonNivel='todos';document.querySelectorAll('.filtro').forEach(function(o){o.setAttribute('aria-pressed',o.getAttribute('data-filtro')==='todos'?'true':'false');});aplicar();});
function celda(v){v=String(v==null?'':v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';}
var csv=document.getElementById('inv-csv');if(csv&&inv)csv.addEventListener('click',function(){
 var cols=JSON.parse(datosEl.getAttribute('data-cols')),out=[cols.map(celda).join(',')];
 vis.forEach(function(i){var d=inv[i];
  out.push([d.regla,d.nivel_txt,d.algoritmo,d.archivo,d.linea,d.contexto,d.arreglo,d.familia].map(celda).join(','));});
 var texto='\ufeff'+out.join('\r\n')+'\r\n',a=document.createElement('a');a.download='hallazgos.csv';
 var url;try{url=URL.createObjectURL(new Blob([texto],{type:'text/csv;charset=utf-8'}));}catch(x){url='data:text/csv;charset=utf-8,'+encodeURIComponent(texto);}a.setAttribute('href',url);
 document.body.appendChild(a);a.click();document.body.removeChild(a);});
aplicar();
var m=document.getElementById('mosca');
if(m){var anio=parseInt(m.getAttribute('data-anio'),10);
 var F=__FRASES__;
 function calc(){var x=parseInt(document.getElementById('mosca-x').value,10),y=parseInt(document.getElementById('mosca-y').value,10),
  za=parseInt(document.getElementById('mosca-z').value,10),r=document.getElementById('mosca-resultado');
 if(isNaN(x)||isNaN(y)||isNaN(za)||x<0||y<0){r.textContent=__ESCRIBE__;r.className='mosca-res';return;}
 var z=za-anio,k;if(x===0)k='a tiempo';else if(z-(x+y)<=0)k='tarde';else if(z-(x+y)<=3)k='justo';else k='a tiempo';
 r.textContent=F[k]+__RESUMEN__.replace('{s}',x+y).replace('{z}',z);r.className='mosca-res m-'+k.replace(' ','-');}
 ['mosca-x','mosca-y','mosca-z'].forEach(function(i){document.getElementById(i).addEventListener('input',calc);});calc();}
})();
"""



def js(idioma: str = "es") -> str:
    """JavaScript de las pestañas, el filtro y la calculadora, con los textos del idioma."""
    L = para(idioma)
    dump = lambda v: json.dumps(v, ensure_ascii=False).replace("<", "\\u003c")  # noqa: E731
    return (_JS.replace("__FRASES__", dump(L["m_frase"])).replace("__ESCRIBE__", dump(L["m_escribe"]))
            .replace("__RESUMEN__", dump(L["m_resumen"])))


JS = js("es")   # compatibilidad


CSS = """
.tabs{display:flex;flex-wrap:wrap;gap:.25rem;border-bottom:1px solid var(--linea);margin:1.5rem 0 1rem}
.tabs a{padding:.5rem .8rem;text-decoration:none;color:var(--suave);border-radius:8px 8px 0 0}
.tabs a.activa{color:var(--texto);font-weight:700;border:1px solid var(--linea);border-bottom-color:var(--fondo)}
.etapa{margin-bottom:1.5rem} h3{font-size:.95rem;margin:1rem 0 .4rem}
.buscador{border:1px solid var(--linea);border-radius:12px;padding:.75rem 1rem;margin:.5rem 0}
.buscador[hidden]{display:none}
.buscador .campo{display:inline-flex;flex-direction:column;font-size:.85rem;gap:.2rem;margin:0 .75rem .5rem 0}
.buscador input,.buscador select{padding:.4rem;font:inherit;border:1px solid var(--linea);border-radius:8px;background:var(--fondo);color:inherit;max-width:16rem}
.buscador .acciones{display:flex;gap:.5rem;flex-wrap:wrap;margin:.25rem 0}
.buscador button{padding:.4rem .9rem;font:inherit;border:1px solid var(--linea);border-radius:8px;background:transparent;color:inherit;cursor:pointer}
#inv-csv{background:#2a5bc0;color:#fff;border-color:#2a5bc0}
@media print{.buscador{display:none!important}}
.filtros{display:flex;gap:.4rem;margin:.4rem 0} .filtro{padding:.3rem .8rem;font:inherit;border:1px solid var(--linea);border-radius:8px;background:transparent;color:inherit;cursor:pointer}
.mosca{border:1px solid var(--linea);border-radius:12px;padding:1rem 1.25rem}
.mosca-campos{display:flex;flex-wrap:wrap;gap:1rem} .mosca-campos label{display:flex;flex-direction:column;font-size:.85rem;gap:.25rem}
.mosca-campos input{padding:.4rem;font:inherit;width:9rem;border:1px solid var(--linea);border-radius:8px;background:transparent;color:inherit}
.mosca-res{font-weight:700;padding:.5rem .75rem;border-radius:8px;border-left:6px solid var(--linea)}
.m-a-tiempo{border-left-color:var(--verde)}.m-justo{border-left-color:var(--amarillo)}.m-tarde{border-left-color:var(--rojo)}
.matriz td,.matriz th{text-align:center}
.ruta-hecha{color:var(--verde);font-weight:700}.ruta-atrasada{color:var(--rojo);font-weight:700}
"""


def seccion_etapas(actuales, arreglos, d: dict | None, hoy: _dt.date, html_proveedores: str,
                   idioma: str = "es", pendientes: list[dict] | None = None) -> str:
    """Barra de pestañas y las 6 secciones. Sin JavaScript se ven todas, una tras otra."""
    L = para(idioma)
    cuerpos = [seccion_inventario(actuales, idioma), seccion_riesgo(d, hoy.year, idioma),
               seccion_arquitectura(actuales, idioma), html_proveedores, seccion_pruebas(actuales, arreglos, idioma, pendientes),
               seccion_ruta(d, hoy, idioma)]
    ids = ["inventario", "riesgo", "arquitectura", "integracion", "pruebas", "ruta"]
    nav = "".join(f"<a href='#{i}'>{e(t)}</a>" for i, t in zip(ids, L["tabs"]))
    cuerpo = "".join(f"<section class='etapa' id='{i}'><h2>{e(t)}</h2>{c}</section>"
                     for i, t, c in zip(ids, L["tabs"], cuerpos))
    return f"<nav class='tabs' aria-label='{e(L['nav_aria'])}'>{nav}</nav>{cuerpo}<script>{js(idioma)}</script>"
