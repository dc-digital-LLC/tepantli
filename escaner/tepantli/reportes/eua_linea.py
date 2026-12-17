"""Línea de tiempo (SVG en línea) de las fechas públicas de EUA y resumen del CBOM por tipo de activo (R17.8).

- Las fechas salen de `datos/normas-eua.json` (cada norma con `fechas_clave`; el texto en inglés, de `que_en`).
- Marca sólida: fecha publicada en una fuente oficial. Marca hueca: «por confirmar» (la norma está por confirmar)
  o fecha calculada/aproximada (no es un día publicado tal cual).
- Debajo van las etapas S0 a S4 del plan de la empresa.
- Accesible: `role="img"` con título y descripción, y la misma información en una tabla equivalente (en eua_html.py).
- Sin recursos externos, sin scripts, sin promesas. Solo biblioteca estándar.
"""
from __future__ import annotations

import datetime as _dt
import html
import re

ANCHO, MARGEN_IZQ, MARGEN_DER, ALTO_CARRIL = 960, 120, 24, 24
_PQ = re.compile(r"ML-KEM|ML-DSA|SLH-DSA|KYBER|DILITHIUM|SPHINCS|MLKEM|FALCON|FN-DSA|XMSS|LMS|HQC", re.I)
_CALCULADA = re.compile(r"calculada|aprox|calculated|approximate", re.I)


def _e(t) -> str:
    return html.escape("" if t is None else str(t), quote=True)


def _plot(fecha: str) -> tuple[_dt.date, bool]:
    """(fecha para dibujar, solo_año). Un año solo se dibuja a mitad de año."""
    f = str(fecha)
    if re.fullmatch(r"\d{4}", f):
        return _dt.date(int(f), 7, 1), True
    return _dt.date.fromisoformat(f[:10]), False


def eventos(normas: dict | list | None) -> list[dict]:
    """Eventos con fecha de `normas-eua.json`: id, etiqueta, fecha, texto (inglés), confirmada y si es solo año."""
    if not normas:
        return []
    items = normas.get("requisitos", []) if isinstance(normas, dict) else normas
    out = []
    for r in items:
        if not isinstance(r, dict):
            continue
        rid = str(r.get("id", ""))
        etiqueta = str(r.get("etiqueta") or rid)
        por_confirmar = str(r.get("estado", "")).lower().replace(" ", "_") == "por_confirmar"
        for e in r.get("fechas_clave") or []:
            if not isinstance(e, dict) or not e.get("fecha"):
                continue
            try:
                f, solo_anio = _plot(e["fecha"])
            except ValueError:
                continue
            texto = str(e.get("que_en") or e.get("que") or "")
            origen = " ".join(str(e.get(k, "")) for k in ("que", "que_en"))
            out.append({"id": rid, "label": etiqueta, "date": str(e["fecha"]), "plot": f.isoformat(),
                        "year_only": solo_anio, "text": texto,
                        "confirmed": not por_confirmar and not _CALCULADA.search(origen)})
    return sorted(out, key=lambda x: (x["plot"], x["label"]))


def linea(normas, etapas: list[dict], fecha_reporte: str) -> dict:
    """Datos de la línea de tiempo (van tal cual a report-data.json)."""
    ev = eventos(normas)
    return {"events": ev,
            "stages": [{"id": s["id"], "name": s.get("name", ""), "date": str(s["target_date"])[:10]} for s in etapas],
            "report_date": str(fecha_reporte)[:10],
            "legend": {"solid": "Date published in an official source",
                       "hollow": "To be verified, or a calculated/approximate date (not a day published as such)"}}


def svg(t: dict) -> str:
    """SVG de la línea de tiempo: un carril por norma, marca sólida o hueca, y las etapas del plan debajo."""
    ev = t["events"]
    if not ev:
        return ""
    fechas = [_dt.date.fromisoformat(e["plot"]) for e in ev] + [_dt.date.fromisoformat(s["date"]) for s in t["stages"]]
    fechas.append(_dt.date.fromisoformat(t["report_date"]))
    a0, a1 = min(f.year for f in fechas), max(f.year for f in fechas) + 1
    ini, fin = _dt.date(a0, 1, 1), _dt.date(a1, 1, 1)
    util = ANCHO - MARGEN_IZQ - MARGEN_DER

    def x(f: _dt.date) -> float:
        return round(MARGEN_IZQ + util * (f - ini).days / (fin - ini).days, 1)

    carriles = []
    for e in ev:
        if e["label"] not in carriles:
            carriles.append(e["label"])
    y0 = 44
    y_etapas = y0 + ALTO_CARRIL * len(carriles) + 34
    alto = y_etapas + 46
    titulo = "Timeline of public U.S. post-quantum dates and your migration stages"
    n_h = sum(1 for e in ev if not e["confirmed"])
    desc = (f"{len(ev)} dated milestones from {len(carriles)} references between {a0} and {a1 - 1}. "
            f"{len(ev) - n_h} are shown with a solid marker (published date) and {n_h} with a hollow marker "
            "(to be verified or calculated). Below, your plan stages S0 to S4 with their target dates. "
            "The same information is in the table that follows.")
    P = [f'<svg xmlns="http://www.w3.org/2000/svg" class="timeline" viewBox="0 0 {ANCHO} {alto}" role="img" '
         f'aria-labelledby="tl-title tl-desc" width="100%" font-family="system-ui,Arial,sans-serif" font-size="11">',
         f'<title id="tl-title">{_e(titulo)}</title>', f'<desc id="tl-desc">{_e(desc)}</desc>',
         f'<rect x="0" y="0" width="{ANCHO}" height="{alto}" fill="#fff"/>']
    for a in range(a0, a1 + 1):
        xa = x(_dt.date(a, 1, 1))
        P.append(f'<line x1="{xa}" y1="{y0 - 8}" x2="{xa}" y2="{y_etapas + 30}" stroke="#ccc" stroke-width="1"/>')
        if a < a1:
            P.append(f'<text x="{xa + 2}" y="{y0 - 14}" fill="#333">{a}</text>')
    for i, c in enumerate(carriles):
        y = y0 + ALTO_CARRIL * i + ALTO_CARRIL / 2
        if i % 2 == 0:
            P.append(f'<rect x="0" y="{y - ALTO_CARRIL / 2}" width="{ANCHO}" height="{ALTO_CARRIL}" fill="#f4f4f4"/>')
        P.append(f'<text x="4" y="{y + 4}" fill="#111" font-weight="700">{_e(c)}</text>')
        for e in (e for e in ev if e["label"] == c):
            cx = x(_dt.date.fromisoformat(e["plot"]))
            estado = "published date" if e["confirmed"] else "to be verified or calculated"
            tip = f"{e['label']}, {e['date']}{' (year only)' if e['year_only'] else ''}: {e['text']} [{estado}]"
            relleno = "#111" if e["confirmed"] else "#fff"
            P.append(f'<circle cx="{cx}" cy="{y}" r="6" fill="{relleno}" stroke="#111" stroke-width="2" '
                     f'data-marker="{"solid" if e["confirmed"] else "hollow"}"><title>{_e(tip)}</title></circle>')
    xr = x(_dt.date.fromisoformat(t["report_date"]))
    P.append(f'<line x1="{xr}" y1="{y0 - 8}" x2="{xr}" y2="{y_etapas + 30}" stroke="#111" stroke-width="1.5" '
             f'stroke-dasharray="4 3"/><text x="{xr + 3}" y="{y_etapas - 20}" fill="#111">Report date</text>')
    P.append(f'<text x="4" y="{y_etapas + 4}" fill="#111" font-weight="700">Your plan</text>')
    P.append(f'<line x1="{MARGEN_IZQ}" y1="{y_etapas}" x2="{ANCHO - MARGEN_DER}" y2="{y_etapas}" stroke="#555" stroke-width="1"/>')
    for s in t["stages"]:
        sx = x(_dt.date.fromisoformat(s["date"]))
        P.append(f'<path d="M{sx} {y_etapas - 8} l8 8 l-8 8 l-8 -8 z" fill="#555" stroke="#111" stroke-width="1.5" '
                 f'data-stage="{_e(s["id"])}"><title>{_e(s["id"] + ": " + s["name"] + ", target " + s["date"])}</title></path>'
                 f'<text x="{sx}" y="{y_etapas + 26}" text-anchor="middle" fill="#111">{_e(s["id"])}</text>')
    # Leyenda dentro del dibujo: sólida / hueca / etapa
    ly = alto - 8
    P.append(f'<circle cx="{MARGEN_IZQ + 8}" cy="{ly - 4}" r="6" fill="#111" stroke="#111" stroke-width="2"/>'
             f'<text x="{MARGEN_IZQ + 20}" y="{ly}" fill="#111">published date</text>'
             f'<circle cx="{MARGEN_IZQ + 150}" cy="{ly - 4}" r="6" fill="#fff" stroke="#111" stroke-width="2"/>'
             f'<text x="{MARGEN_IZQ + 162}" y="{ly}" fill="#111">to be verified or calculated</text>'
             f'<path d="M{MARGEN_IZQ + 360} {ly - 12} l8 8 l-8 8 l-8 -8 z" fill="#555" stroke="#111" stroke-width="1.5"/>'
             f'<text x="{MARGEN_IZQ + 376}" y="{ly}" fill="#111">your plan stage (target date)</text>')
    P.append("</svg>")
    return "".join(P)


# --- Resumen del CBOM por tipo de activo ---------------------------------------------------------------
_TIPOS = (("algorithm", "Algorithm"), ("protocol", "Protocol"), ("certificate", "Certificate"),
          ("library", "Library"), ("related-crypto-material", "Key material"))


def _es_pq(c: dict) -> bool:
    cp = c.get("cryptoProperties") or {}
    alg = cp.get("algorithmProperties") or {}
    if (alg.get("nistQuantumSecurityLevel") or 0) >= 1:
        return True
    nombre = str(c.get("name", "")) + " " + str(alg.get("parameterSetIdentifier", ""))
    return bool(_PQ.search(nombre))


def resumen_cbom(cbom: dict) -> dict:
    """Conteo de componentes por tipo de activo y cuántos son postcuánticos (nombre o nivel NIST ≥ 1)."""
    cont = {k: [0, 0] for k, _ in _TIPOS}
    for c in cbom.get("components", []):
        cp = c.get("cryptoProperties") or {}
        tipo = cp.get("assetType") if c.get("type") == "cryptographic-asset" else ("library" if c.get("type") == "library" else None)
        if tipo not in cont:
            continue
        cont[tipo][0] += 1
        cont[tipo][1] += 1 if _es_pq(c) else 0
    filas = [{"type": rot, "count": cont[k][0], "post_quantum": cont[k][1],
              "not_post_quantum": cont[k][0] - cont[k][1]} for k, rot in _TIPOS if cont[k][0]]
    return {"rows": filas, "total": sum(f["count"] for f in filas),
            "post_quantum_total": sum(f["post_quantum"] for f in filas),
            "note": "Post-quantum = the name or the NIST quantum security level of the asset says so. "
                    "Libraries and certificates are counted as post-quantum only if their name says so."}
