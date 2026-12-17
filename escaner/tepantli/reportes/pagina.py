"""HTML de una página (carta, claro/oscuro, sin recursos externos) y Markdown."""
from __future__ import annotations

import html

from ..texto_seguro import blindar_md
from . import guia_dueno as _guia_dueno
from . import imprimir as _imprimir
from . import proveedores as _prov
from .resumen import AVISO
from . import resumen as _resumen
from . import textos as _tx
from . import resumen_en as _en

_ETIQ = {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"}
_ICONO = {"rojo": "●", "amarillo": "●", "verde": "●"}


_ES = {
    "titulo": "Resumen para el dueño", "semaforo": "Semáforo general", "top3": "Los 3 problemas más importantes",
    "principales": "Problemas principales", "que_pasa": "Qué pasa", "importa": "Por qué importa",
    "hacer": "Qué hacer", "quien": "Quién lo hace", "dificil": "Dificultad", "donde": "Dónde",
    "cuando": _tx.ROTULO_CUANDO["es"], "de_quien": "De quién depende", "proveedor": "Depende de un proveedor",
    "proveedor_txt": "Estos temas no los puede resolver usted ni su equipo; no cuentan contra su semáforo, "
                     "pero hay que darles seguimiento.",
    "otros": "Otros pendientes de menor prioridad", "who": "Quién",
    "fecha": "Fecha del escaneo: {f}.", "y_mas": "y {n} más", "ext_dificil": "Qué tan difícil",
}
_ETIQ_ES = _ETIQ


_MEXICO_TITULO = "Lo que dicen las autoridades en México"


def _L(r: dict) -> dict:
    return _en.ROTULOS if r.get("idioma") == "en" else _ES


def _etiq(r: dict) -> dict:
    return _en.ETIQ if r.get("idioma") == "en" else _ETIQ


def _cambios_lineas(r: dict) -> list[str]:
    from ..historial import regreso
    return regreso.lineas_cambios(r.get("cambios"), r.get("idioma", "es"))


def _cambios_titulo(r: dict) -> str:
    from ..historial import regreso
    return regreso.titulo_cambios(r.get("idioma", "es"))


def _desde_lineas(r: dict) -> list[str]:
    from . import desde_inventario
    return desde_inventario.lineas(r.get("desde"), r.get("idioma", "es"))


def _desde_titulo(r: dict) -> str:
    from . import desde_inventario
    return desde_inventario.titulo(r.get("idioma", "es"))


def _tareas_lineas(r: dict) -> list[str]:
    from . import tareas_avance
    return tareas_avance.lineas(r.get("tareas"), r.get("idioma", "es"))


def _tareas_titulo(r: dict) -> str:
    from . import tareas_avance
    return tareas_avance.titulo(r.get("idioma", "es"))


def _letra_lineas(r: dict) -> list[str]:
    from . import letra
    return letra.lineas(r.get("letra"), r.get("idioma", "es"))


def _letra_titulo(r: dict) -> str:
    from . import letra
    return letra.titulo(r.get("idioma", "es"))


def _cert_lineas(r: dict) -> list[str]:
    from . import vencimientos
    return vencimientos.lineas(r.get("vencimientos"), r.get("idioma", "es")) if r.get("letra") else []


def _cert_titulo(r: dict) -> str:
    from . import vencimientos
    return vencimientos.titulo(r.get("idioma", "es"))


def _est_lineas(r: dict) -> list[str]:
    from . import estimacion
    return estimacion.lineas(r.get("estimacion"), r.get("idioma", "es"))


def _est_titulo(r: dict) -> str:
    from . import estimacion
    return estimacion.titulo(r.get("idioma", "es"))


def _donde_txt(p: dict, r: dict | None = None) -> str:
    if not p["donde"]:
        return ""
    t = "; ".join(p["donde"])
    if p["donde_mas"]:
        t += " " + _L(r or {})["y_mas"].format(n=p["donde_mas"])
    return t


def _prov_en(p: dict) -> tuple[str, str, str, str]:
    """(tipo, estado, por qué importa, fuente) en inglés para la tabla de proveedores."""
    if p["estado"] == "listo":
        why = _en.PROV_IMPORTA["listo"]
    else:
        why = _en.PROV_IMPORTA["ligado" if p["ligado"] else "otro"]
    if p["fuentes"]:
        f = p["fuentes"][0]
        fuente = f"{f.get('titulo') or f['url']} ({f['url']}" + (f", {f['fecha']}" if f.get("fecha") else "") + ")"
    else:
        fuente = _en.ROTULOS["sin_fuente"]
    return _en.TIPOS.get(p["tipo"], p["tipo"]), f"{p['semaforo'].upper()} — {p['label']}", why, fuente


def _prov_md(provs: list, en: bool) -> str:
    if not en:
        return _prov.tabla_markdown(provs)
    R = _en.ROTULOS
    L = [f"## {R['prov_titulo']}", "", R["prov_nota"], "", "| " + " | ".join(R["prov_cols"]) + " |", "|---|---|---|---|---|"]
    for p in provs:
        tipo, est, why, fuente = _prov_en(p)
        L.append(f"| {p['nombre']} | {tipo} | {est} | {why} | {fuente} |")
    return "\n".join(L) + "\n"


def _prov_html(provs: list, en: bool) -> str:
    if not en:
        return _prov.seccion_html(provs)
    R = _en.ROTULOS
    filas = "".join(
        f"<tr><td>{_e(p['nombre'])}</td><td>{_e(_prov_en(p)[0])}</td>"
        f"<td class=\"{p['semaforo']}\"><b>● {_e(p['label'])}</b></td>"
        f"<td>{_e(_prov_en(p)[2])}</td><td>{_e(_prov_en(p)[3])}</td></tr>" for p in provs)
    cols = "".join(f"<th scope='col'>{_e(c)}</th>" for c in R["prov_cols"])
    return (f"<h2>{_e(R['prov_titulo'])}</h2><p>{_e(R['prov_nota'])}</p><table><thead><tr>{cols}</tr></thead>"
            f"<tbody>{filas}</tbody></table>")


def a_markdown(r: dict, titulo: str | None = None, provs: list | None = None) -> str:
    r, provs = blindar_md(r), blindar_md(provs)  # R19.47: nada del repo se vuelve HTML crudo ni liga activa
    Lb, E = _L(r), _etiq(r)
    en = r.get("idioma") == "en"
    titulo = titulo or Lb["titulo"]
    L = [f"# {titulo}", ""]
    L.append(f"**{Lb['semaforo']}: {E[r['semaforo']]}**")
    L += ["", r["frase"], ""]
    ll = _letra_lineas(r)
    if ll:
        L += [f"## {_letra_titulo(r)}", ""] + [f"- {x}" for x in ll] + [""]
    if r["problemas"]:
        L += [f"## {Lb['top3'] if len(r['problemas']) >= 3 else Lb['principales']}", ""]
        for i, p in enumerate(r["problemas"], 1):
            L += [f"### {i}. {p['titulo']} ({E[p['nivel']]})", "",
                  f"- **{Lb['que_pasa']}:** {p['que_pasa']}",
                  f"- **{Lb['importa']}:** {p['por_que_importa']}",
                  f"- **{Lb['hacer']}:** {p['que_hacer']}",
                  f"- **{Lb['quien']}:** {p['quien']}",
                  f"- **{Lb['dificil']}:** {p['dificultad']}"]
            gf = _resumen.gravedad_fila(p, r)
            if gf:
                L.append(f"- **{gf[0]}:** {gf[1]}")
            if p.get("cuando"):
                L.append(f"- **{Lb['cuando']}:** {p['cuando']}")
            if _donde_txt(p, r):
                L.append(f"- **{Lb['donde']}:** {_donde_txt(p, r)}")
            L.append("")
    if r["proveedor"]:
        L += [f"## {Lb['proveedor']}", "", Lb["proveedor_txt"], ""]
        for p in r["proveedor"]:
            L += [f"### {p['titulo']}", "",
                  f"- **{Lb['que_pasa']}:** {p['que_pasa']}",
                  f"- **{Lb['de_quien']}:** {p['motivo']}",
                  f"- **{Lb['hacer']}:** {p['que_hacer']}",
                  f"- **{Lb['dificil']}:** {p['dificultad']}"]
            if _donde_txt(p, r):
                L.append(f"- **{Lb['donde']}:** {_donde_txt(p, r)}")
            L.append("")
    if r["otros"]:
        L += [f"## {Lb['otros']}", ""]
        for p in r["otros"]:
            L.append(f"- {p['titulo']} ({E[p['nivel']]}): {p['que_hacer']} {Lb['who']}: {p['quien']}.")
        L.append("")
    lq = _resumen.quien_arregla_lineas(r)
    if lq:
        L += [f"## {_resumen.quien_arregla_titulo(r)}", ""] + [f"- {x}" for x in lq] + [""]
    le = _est_lineas(r)
    if le:
        L += [f"## {_est_titulo(r)}", ""] + [f"- {x}" for x in le] + [""]
    lv = _cert_lineas(r)
    if lv:
        L += [f"## {_cert_titulo(r)}", ""] + [f"- {x}" for x in lv] + [""]
    lc = _cambios_lineas(r)
    if lc:
        L += [f"## {_cambios_titulo(r)}", ""] + [f"- {x}" for x in lc] + [""]
    ld = _desde_lineas(r)
    if ld:
        L += [f"## {_desde_titulo(r)}", ""] + [f"- {x}" for x in ld] + [""]
    lt = _tareas_lineas(r)
    if lt:
        L += [f"## {_tareas_titulo(r)}", ""] + [f"- {x}" for x in lt] + [""]
    if r.get("mexico"):
        L += [f"## {_MEXICO_TITULO}", "", r["mexico"], ""]
    if provs:
        L += [_prov_md(provs, en)]
    t = r["totales"]
    pie = _resumen.revisado(t, r.get("idioma", "es"))
    if r["fecha"]:
        pie += " " + Lb["fecha"].format(f=r["fecha"][:10])
    L += ["---", "", pie, "", f"_{r.get('aviso') or AVISO}_", ""]
    return "\n".join(L)


_CSS = """
:root{--bg:#fff;--fg:#1a1a1a;--mut:#555;--card:#f6f6f6;--bd:#d0d0d0;--rojo:#b00020;--amarillo:#8a6100;--verde:#1b7a3a}
@media (prefers-color-scheme:dark){:root{--bg:#15171a;--fg:#ececec;--mut:#aaa;--card:#202328;--bd:#3a3e45;--rojo:#ff7a8a;--amarillo:#f2c14e;--verde:#6fd391}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:8in;margin:0 auto;padding:.5in}
h1{font-size:22px;margin:0 0 8px}
h2{font-size:15px;margin:18px 0 6px;border-bottom:1px solid var(--bd);padding-bottom:3px}
.sem{display:flex;align-items:center;gap:10px;font-size:18px;font-weight:700}
.dot{font-size:30px;line-height:1}
.rojo{color:var(--rojo)}.amarillo{color:var(--amarillo)}.verde{color:var(--verde)}
.frase{margin:6px 0 4px;font-size:15px}
.p{background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:8px 12px;margin:8px 0;break-inside:avoid}
.p h3{font-size:14px;margin:0 0 4px}
.p dl{margin:0;display:grid;grid-template-columns:7.5em 1fr;gap:2px 8px}
.p dt{font-weight:700}.p dd{margin:0}
.chip{font-size:11px;font-weight:700;border:1px solid currentColor;border-radius:10px;padding:0 7px;margin-left:6px}
ul{margin:4px 0;padding-left:20px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{border:1px solid var(--bd);padding:4px 6px;text-align:left;vertical-align:top}
footer{margin-top:14px;font-size:12px;color:var(--mut)}
.aviso{margin-top:8px;font-weight:700;border:1px solid var(--bd);padding:6px 10px;border-radius:6px}
@media print{:root{--bg:#fff;--fg:#000;--mut:#333;--card:#fff;--bd:#999;--rojo:#b00020;--amarillo:#8a6100;--verde:#1b7a3a}main{padding:0;max-width:none}body{font-size:11pt}.p{padding:5px 9px;margin:5px 0}h1{font-size:19px}}
"""


def _e(t: str) -> str:
    return html.escape(t, quote=True)


def _bloque(p: dict, r: dict, proveedor: bool = False) -> str:
    Lb, E = _L(r), _etiq(r)
    filas = [(Lb["que_pasa"], p["que_pasa"])]
    if proveedor:
        filas.append((Lb["de_quien"], p["motivo"]))
    else:
        filas.append((Lb["importa"], p["por_que_importa"]))
    filas.append((Lb["hacer"], p["que_hacer"]))
    if not proveedor:
        filas.append((Lb["quien"], p["quien"]))
    filas.append((Lb["dificil"], p["dificultad"]))
    gf = None if proveedor else _resumen.gravedad_fila(p, r)
    if gf:
        filas.append(gf)
    if p.get("cuando"):
        filas.append((Lb["cuando"], p["cuando"]))
    if _donde_txt(p, r):
        filas.append((Lb["donde"], _donde_txt(p, r)))
    dl = "".join(f"<dt>{_e(a)}</dt><dd>{_e(b)}</dd>" for a, b in filas)
    chip = "" if proveedor else f'<span class="chip {p["nivel"]}">{E[p["nivel"]]}</span>'
    return f'<section class="p"><h3>{_e(p["titulo"])}{chip}</h3><dl>{dl}</dl></section>'


_CSS_MARCA = ".marca{margin:0 0 4px;font-size:15px;font-weight:700;letter-spacing:.08em;color:var(--fg)}\n"


def a_html(r: dict, titulo: str | None = None, provs: list | None = None, marca: str | None = None) -> str:
    Lb, E = _L(r), _etiq(r)
    en = r.get("idioma") == "en"
    titulo = titulo or Lb["titulo"]
    s = r["semaforo"]
    partes = ([f'<p class="marca">{_e(marca)}</p>'] if marca else []) + [f"<h1>{_e(titulo)}</h1>",
              f'<div class="sem {s}"><span class="dot" aria-hidden="true">{_ICONO[s]}</span>'
              f'<span>{_e(Lb["semaforo"])}: {E[s]}</span></div>',
              f'<p class="frase">{_e(r["frase"])}</p>']
    ll = _letra_lineas(r)
    if ll:
        partes.append(f"<h2>{_e(_letra_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in ll) + "</ul>")
    if r["problemas"]:
        enc = Lb["top3"] if len(r["problemas"]) >= 3 else Lb["principales"]
        partes.append(f"<h2>{_e(enc)}</h2>")
        for i, p in enumerate(r["problemas"], 1):
            partes.append(_bloque(p, r).replace("<h3>", f"<h3>{i}. ", 1))
    if r["proveedor"]:
        partes.append(f"<h2>{_e(Lb['proveedor'])}</h2><p>{_e(Lb['proveedor_txt'])}</p>")
        partes += [_bloque(p, r, True) for p in r["proveedor"]]
    if r["otros"]:
        li = "".join(f"<li><b>{_e(p['titulo'])}</b> ({E[p['nivel']]}): {_e(p['que_hacer'])} "
                     f"{_e(Lb['who'])}: {_e(p['quien'])}.</li>" for p in r["otros"])
        partes.append(f"<h2>{_e(Lb['otros'])}</h2><ul>{li}</ul>")
    lq = _resumen.quien_arregla_lineas(r)
    if lq:
        partes.append(f"<h2>{_e(_resumen.quien_arregla_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in lq) + "</ul>")
    le = _est_lineas(r)
    if le:
        partes.append(f"<h2>{_e(_est_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in le) + "</ul>")
    lv = _cert_lineas(r)
    if lv:
        partes.append(f"<h2>{_e(_cert_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in lv) + "</ul>")
    lc = _cambios_lineas(r)
    if lc:
        partes.append(f"<h2>{_e(_cambios_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in lc) + "</ul>")
    ld = _desde_lineas(r)
    if ld:
        partes.append(f"<h2>{_e(_desde_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in ld) + "</ul>")
    lt = _tareas_lineas(r)
    if lt:
        partes.append(f"<h2>{_e(_tareas_titulo(r))}</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in lt) + "</ul>")
    if r.get("mexico"):
        partes.append(f"<h2>{_e(_MEXICO_TITULO)}</h2><p>{_e(r['mexico'])}</p>")
    if provs:
        partes.append(_prov_html(provs, en))
    partes.append(_guia_dueno.seccion(r.get("idioma", "es")))   # R44 (O-094): «¿Qué significa esto?», dentro del mismo archivo
    t = r["totales"]
    pie = _e(_resumen.revisado(t, r.get("idioma", "es")))
    if r["fecha"]:
        pie += " " + _e(Lb["fecha"].format(f=r["fecha"][:10]))
    partes.append(f'<footer>{pie}<div class="aviso">{_e(r.get("aviso") or AVISO)}</div></footer>')
    doc = ("<!doctype html>\n<html lang=\"" + ("en" if en else "es") + "\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<meta name=\"color-scheme\" content=\"light dark\">"
            f"<title>{_e(titulo)}</title><style>{_CSS}{_CSS_MARCA if marca else ''}</style></head><body><main>"
            + "\n".join(partes) + "</main></body></html>\n")
    return _imprimir.preparar(doc, titulo, r["fecha"][:10] if r["fecha"] else None, "en" if en else "es")
