"""Página «Decisiones y excepciones»: lo que el dueño aprobó y lo que se cambió, con fechas. Solo lee; sin red."""
from __future__ import annotations

import datetime as _dt
import html
import pathlib

from . import etapas as ET
from .textos import para


def fecha_de_archivo(ruta) -> str:
    """Fecha de última modificación del archivo (la única fecha que tiene un excepciones.json sencillo)."""
    try:
        return _dt.date.fromtimestamp(pathlib.Path(ruta).stat().st_mtime).isoformat()
    except (OSError, TypeError, ValueError):
        return ""


def cuerpo(excepciones: dict | None, fecha_excepciones: str, arreglos: list[dict] | None, actuales: list[dict],
           idioma: str = "es") -> str:
    L = para(idioma)
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    partes = [f"<h2>{e(L['dec_exc'])}</h2>"]
    from ..excepciones import fichas
    fs = fichas(excepciones)
    if fs:
        filas = []
        for f in fs:
            est = L["dec_estado"][f["estado"]]
            if f["estado"] == "por_vencer":
                est = est.format(n=f["dias"])
            filas.append(
                f"<tr><th scope='row'><code>{e(f['clave'])}</code></th><td>{e(f['motivo'])}</td>"
                f"<td>{e(f['fecha'] or (fecha_excepciones and fecha_excepciones + L['dec_del_archivo']) or '—')}</td>"
                f"<td>{e(f['aprobo_rol'] or '—')}</td><td>{e(f['vence'] or '—')}</td>"
                f"<td class='exc-{e(f['estado'])}'>{e(est)}</td></tr>")
        cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["dec_exc_cols"])
        partes.append(f"<p class='sub'>{e(L['dec_exc_sub'])}</p><table><thead><tr>{cols}</tr></thead><tbody>{''.join(filas)}</tbody></table>")
    else:
        partes.append(f"<p class='vacio'>{e(L['dec_exc_vacio'])}</p>")
    partes.append(f"<details><summary>{e(L['dec_formato_t'])}</summary><p>{e(L['dec_formato'])}</p>"
                  f"<pre>{e(L['dec_formato_ej'])}</pre></details>")
    partes.append(f"<h2>{e(L['dec_arr'])}</h2>")
    if arreglos:
        filas = []
        for a in arreglos:
            modo = a.get("modo")
            estado = (L["dec_copia"] if modo == "copia" else L["dec_propuesto"] if modo == "propuesto" else
                      L["dec_rechazado"] if modo == "rechazado" else
                      L["dec_deshecho"] if a.get("deshecho") else L["dec_aplicado"])
            ver = a.get("verificacion")
            if isinstance(ver, dict):
                v = f"{ver.get('resultado', '')} {ver.get('motivo', '')}".strip()
                vtxt = e(v) + (f" ({e(str(ver['fecha'])[:10])})" if ver.get("fecha") else "")
            else:
                vtxt = e(L["p_ver"][ET.verificar_arreglo(a, actuales)])
            cambios = a.get("cambios", [])
            cambios = cambios if isinstance(cambios, list) else [cambios]
            filas.append(f"<tr><td>{e(str(a.get('fecha', '—'))[:10])}</td><td><code>{e(a.get('archivo', '—'))}</code></td>"
                         f"<td>{e(a.get('tipo', '—'))}</td><td>{e('; '.join(str(c) for c in cambios) or '—')}</td>"
                         f"<td>{e(estado)}</td><td>{e(str(a.get('fecha_deshecho', '—'))[:10])}</td><td>{vtxt}</td></tr>")
        cols = "".join(f"<th scope='col'>{e(c)}</th>" for c in L["dec_arr_cols"])
        partes.append(f"<table><thead><tr>{cols}</tr></thead><tbody>{''.join(filas)}</tbody></table>")
    else:
        partes.append(f"<p class='vacio'>{e(L['dec_arr_vacio'])}</p>")
    return "".join(partes)
