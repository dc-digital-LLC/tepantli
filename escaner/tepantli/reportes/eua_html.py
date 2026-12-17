"""HTML imprimible del reporte en inglés (para "Save as PDF" desde el navegador).

Un solo archivo, sin recursos externos (ni fuentes, ni imágenes, ni scripts) y
con todo el texto escapado. Solo biblioteca estándar.
"""
from __future__ import annotations

import html

from ..texto_seguro import asegurar_html

from . import eua_linea

_CSS = """
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#111;font:13px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
main{max-width:9in;margin:0 auto;padding:.5in}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:16px;margin:22px 0 6px;border-bottom:2px solid #333;padding-bottom:3px;break-after:avoid}
h3{font-size:14px;margin:12px 0 4px;break-after:avoid}
.meta{color:#444;margin:0 0 10px}
.disclaimer{border:2px solid #111;padding:8px 12px;font-weight:700;margin:10px 0;break-inside:avoid}
table{width:100%;border-collapse:collapse;font-size:12px;margin:6px 0}
th,td{border:1px solid #999;padding:3px 6px;text-align:left;vertical-align:top}
th{background:#eee}
tr{break-inside:avoid}
.High{color:#9b0014;font-weight:700}.Medium{color:#7a5200;font-weight:700}.Low{color:#1b6b34;font-weight:700}
.kpi{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0}
.kpi div{border:1px solid #999;padding:6px 10px;min-width:8em}
.kpi b{display:block;font-size:18px}
.small{font-size:11px;color:#333}
code{font:11px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
.timeline{max-width:100%;height:auto;border:1px solid #999;margin:6px 0;break-inside:avoid}
.sign{border:1px solid #111;padding:12px;break-inside:avoid;margin-top:8px}
.sign .line{display:flex;gap:8px;margin:18px 0 4px;align-items:flex-end}
.sign .line span{min-width:7em;font-weight:700}
.sign .line i{flex:1;border-bottom:1px solid #111;min-height:1.4em;font-style:normal}
footer{margin-top:18px;font-size:11px;color:#333}
@page{margin:1.6cm 1.5cm}
.sr{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
caption{text-align:left;font-weight:700;padding:2px 0}
@media print{main{padding:0;max-width:none}body{font-size:11pt;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.pb{break-before:page}table,.kpi div,.sign{break-inside:avoid}h2,h3{break-after:avoid}thead{display:table-header-group}
.sr{position:static;width:auto;height:auto;overflow:visible}.High::before{content:"\25B2 "}.Low::before{content:"\2713 "}.Medium::before{content:"\25CF "}}
"""


def _e(t) -> str:
    return html.escape("" if t is None else str(t), quote=True)


_CAP = {
    ("Rule", "Asset"): "Top risks", ("Algorithm family", "Came back"): "Changes by algorithm family",
    ("Asset type", "Count"): "Inventory summary by asset type", ("Asset", "Type"): "Cryptographic inventory",
    ("Rule / asset", "Sensitivity"): "Mosca risk model by rule and asset", ("Stage", "Scope"): "Migration plan stages",
    ("Stage", "Rule / asset"): "Planned changes by item", ("Stage", "Dependency"): "Vendor dependencies by stage",
    ("Vendor", "Type"): "Vendors detected", ("Reference", "What it covers"): "Reference map to report evidence",
    ("Reference", "Date"): "Timeline as a table", ("Family", "Red"): "Findings by family",
    ("#", "Location"): "Findings", ("File", "SHA-256"): "Input files",
}


def _tabla(encabezados: list[str], filas: list[list], clases: dict[int, str] | None = None) -> str:
    th = "".join(f"<th scope='col'>{_e(h)}</th>" for h in encabezados)
    cap = _CAP.get(tuple(encabezados[:2]), "Table: " + ", ".join(encabezados[:3]))
    cuerpo = []
    for f in filas:
        celdas = []
        for i, c in enumerate(f):
            cls = ""
            if clases and i in clases:
                cls = f' class="{_e(c if clases[i] == "valor" else clases[i])}"'
            celdas.append(f"<td{cls}>{c if isinstance(c, _Crudo) else _e(c)}</td>")
        cuerpo.append("<tr>" + "".join(celdas) + "</tr>")
    return f"<table><caption class=sr>{_e(cap)}</caption><thead><tr>{th}</tr></thead><tbody>{''.join(cuerpo)}</tbody></table>"


class _Crudo(str):
    """HTML ya escapado por nosotros."""


def _codigos(lista: list[str], maximo: int = 6) -> _Crudo:
    vis = "<br>".join(f"<code>{_e(x)}</code>" for x in lista[:maximo])
    if len(lista) > maximo:
        vis += f"<br><span class=small>+{len(lista) - maximo} more (see appendix)</span>"
    return _Crudo(vis)


MAX_FILAS = 200     # tope de filas por tabla grande en report.html; el detalle completo va en report-data.json y el CBOM
_ORDEN_NIVEL = {"rojo": 0, "amarillo": 1, "verde": 2}
_ORDEN_RIESGO = {"High": 0, "Medium": 1, "Low": 2}


def _nota_tope(total: int, mostradas: int, que: str) -> str:
    if total <= mostradas:
        return ""
    return (f"<p class=small>Showing the {mostradas} most severe of {total} {que}. The complete detail is in "
            "<code>report-data.json</code> and in the CBOM <code>cbom.cdx.json</code>.</p>")


def _por_familia(hallazgos: list[dict]) -> list[list]:
    from . import plan as _plan, textos as _tx
    cuenta: dict[str, list] = {}
    for h in hallazgos:
        fam = _plan.familia(h.get("regla", ""))
        c = cuenta.setdefault(fam, [0, 0, 0, 0])
        c[3] += 1
        c[{"rojo": 0, "amarillo": 1}.get(h.get("nivel"), 2)] += 1
    return [[_tx.nombre_familia(f, "en"), c[0], c[1], c[2], c[3]]
            for f, c in sorted(cuenta.items(), key=lambda x: (-x[1][0], -x[1][1], -x[1][3], x[0]))]


_NIVEL = {"rojo": "Red (quantum-vulnerable or broken)", "amarillo": "Yellow (plan change)", "verde": "Green (PQ/hybrid)"}
_CAT = {"codigo": "source code", "dependencia": "dependency", "certificado": "certificate", "tls": "TLS",
        "ssh": "SSH", "alerta": "alert"}


def a_html(d: dict) -> str:
    es = d["executive_summary"]
    p = es["progress"]
    P: list[str] = []
    P.append(f"<h1>{_e(d['title'])}</h1>")
    P.append(f"<p class=meta><b>Organization:</b> {_e(d['organization'])} &middot; <b>Report date:</b> "
             f"{_e(d['report_date'])} &middot; <b>Scan date:</b> {_e(d['scan_date'][:10])} &middot; "
             f"<b>Generated by:</b> pqc-scan {_e(d['generator']['version'])} (open source, runs locally)</p>")
    if d.get("scope_note"):
        P.append(f"<p class=meta><b>Scope:</b> {_e(d['scope_note'])}</p>")
    P.append(f'<div class="disclaimer">{_e(d["disclaimer"])}</div>')

    # 1. Resumen ejecutivo
    f = es["findings"]
    P.append("<h2>1. Executive summary</h2>")
    P.append(f'<p>Overall migration priority: <span class="{_e(es["overall_priority"])}">'
             f'{_e(es["overall_priority"])}</span>. This inventory found <b>{f["total"]}</b> cryptographic '
             f'findings across <b>{es["assets"]}</b> distinct assets; <b>{es["high_risk_items"]}</b> risk items '
             f'are rated High and <b>{es["vendor_dependent_findings"]}</b> findings depend on an external vendor.</p>')
    P.append('<div class="kpi">'
             f'<div><b>{f["red"]}</b>red findings</div><div><b>{f["yellow"]}</b>yellow findings</div>'
             f'<div><b>{f["green"]}</b>green findings</div>'
             f'<div><b>{_e(p["percent_resolved"])}%</b>resolved vs. baseline</div></div>')
    if es["top_risks"]:
        P.append("<h3>Top risks</h3>" + _tabla(
            ["Rule", "Asset", "Risk", "Score", "Stage", "Findings"],
            [[t["rule"], t["asset"], t["risk"], t["score"], t["stage"], t["findings"]] for t in es["top_risks"]],
            {2: "valor"}))
    if es["next_milestone"]:
        m = es["next_milestone"]
        P.append(f"<p><b>Next milestone:</b> {_e(m['stage'])} &ndash; {_e(m['name'])}, target "
                 f"{_e(m['target_date'])}.</p>")
    P.append(f"<p class=small>Progress baseline: {_e(p['baseline'])}"
             + (f" ({_e(p['baseline_date'][:10])})" if p.get("baseline_date") else "")
             + f"; open findings at baseline: {_e(p['baseline_open'])}; open now: {_e(p['open_now'])}; "
               f"resolved: {_e(p['resolved'])}. {_e(p.get('note', ''))}</p>")
    ch = d.get("changes_since_last_scan")
    if ch:   # R25.8: solo conteos por familia (nunca archivos ni líneas)
        from .cambios import lineas_eua
        P.append("<h3>What changed since the last scan</h3>"
                 + "".join(f"<p>{_e(x)}</p>" for x in lineas_eua(ch)))
        if ch["by_family"]:
            P.append(_tabla(["Algorithm family", "Came back", "Fixed", "New"],
                            [[x["family"], x["came_back"], x["fixed"], x["new"]] for x in ch["by_family"]]))
        P.append(f"<p class=small>{_e(ch['context'])}</p>")

    # 2. Inventario
    P.append('<h2 class="pb">2. Cryptographic inventory</h2>')
    cb = d.get("cbom_summary") or {}
    if cb:
        P.append(f"<p>Machine-readable inventory attached: <code>{_e(cb['file'])}</code> ({_e(cb['format'])}, "
                 f"{_e(cb['components'])} components, SHA-256 <code>{_e(cb['sha256'])}</code>). "
                 "Audit data with every value in this report: <code>report-data.json</code>.</p>")
    cbt = d.get("cbom_by_type") or {}
    if cbt.get("rows"):
        P.append("<h3>Inventory summary by asset type</h3>" + _tabla(
            ["Asset type", "Count", "Post-quantum", "Not post-quantum"],
            [[r["type"], r["count"], r["post_quantum"], r["not_post_quantum"]] for r in cbt["rows"]]
            + [[_Crudo("<b>Total</b>"), cbt["total"], cbt["post_quantum_total"], cbt["total"] - cbt["post_quantum_total"]]]))
        P.append(f"<p class=small>{_e(cbt['note'])}</p>")
    inv = d["inventory"][:MAX_FILAS]
    P.append(_tabla(["Asset", "Type", "Rule", "Status", "Count", "Locations"],
                    [[a["asset"], _CAT.get(a["category"], a["category"]), a["rule"], _NIVEL.get(a["level"], a["level"]),
                      a["count"], _codigos(a["locations"])] for a in inv]))
    if len(d["inventory"]) > len(inv):
        P.append(_nota_tope(len(d["inventory"]), len(inv), "inventory assets"))
    sv = d.get("servers_seen_without_connecting")
    if sv:
        P.append(f"<h3>{_e(sv['title'])}</h3><ul>" + "".join(f"<li>{_e(x)}</li>" for x in sv["notes"]) + "</ul>")
    P.append("<p class=small>Only file paths, line numbers and algorithm names are recorded. No source code, "
             "keys or secrets are copied into this report.</p>")

    # 3. Riesgo
    rm = d["risk_method"]
    P.append('<h2 class="pb">3. Risk assessment</h2>')
    P.append(f"<p>{_e(rm['formula'])}.</p><p>{_e(rm['mosca'])} Planning assumption: Z = "
             f"{_e(rm['quantum_threat_year'])} &minus; {_e(d['report_date'][:4])} = {_e(rm['z_years'])} years. "
             f"Migration years (Y) by difficulty: "
             + ", ".join(f"{_e(k)} {_e(v)}" for k, v in rm["migration_years"].items())
             + f". Thresholds: High &ge; {_e(rm['thresholds']['high'])}, Medium &ge; "
               f"{_e(rm['thresholds']['medium'])}. {_e(rm['note'])}</p>")
    P.append(_tabla(["Rule / asset", "Sensitivity", "Years protected (X)", "Criticality", "Difficulty (Y)",
                     "Mosca X+Y vs Z", "Score", "Risk", "Stage", "Findings"],
                    [[_Crudo(f"<b>{_e(g['rule'])}</b><br>{_e(g['asset'])}"), g["sensitivity"], g["secrecy_years"],
                      g["criticality"], f"{g['difficulty']} ({g['migration_years']})",
                      f"{g['secrecy_years'] + g['migration_years']} vs {rm['z_years']} (factor {g['mosca_factor']})",
                      g["score"], g["risk"], g["stage"], g["findings"]] for g in d["risk_matrix"][:MAX_FILAS]],
                    {7: "valor"}))
    if len(d["risk_matrix"]) > MAX_FILAS:
        P.append(_nota_tope(len(d["risk_matrix"]), MAX_FILAS, "risk items"))

    # 4. Plan
    mp = d["migration_plan"]
    P.append('<h2 class="pb">4. Migration plan</h2>')
    P.append("<p>Target dates and owner roles are editable in <code>plan.json</code> (see "
             "<code>plan-effective.json</code> for every value used). Roles only; no personal names.</p>")
    P.append(_tabla(["Stage", "Scope", "Target date", "Owner (role)", "Depends on", "Open findings", "Status"],
                    [[e["id"], _Crudo(f"<b>{_e(e['name'])}</b><br><span class=small>{_e(e.get('description', ''))}"
                                      "</span>"), e["target_date"], e["owner_role"],
                      ", ".join(e.get("depends_on", [])) or "-", e["open_findings"], e["status"]]
                     for e in mp["stages"]]))
    P.append("<h3>Planned changes by item</h3>" + _tabla(
        ["Stage", "Rule / asset", "Target algorithm or action", "Locations"],
        [[g["stage"], _Crudo(f"<b>{_e(g['rule'])}</b><br>{_e(g['asset'])}"), g["target"], _codigos(g["locations"], 4)]
         for g in sorted(d["risk_matrix"][:MAX_FILAS], key=lambda g: g["stage"])]))
    deps = [(e["id"], v) for e in mp["stages"] for v in e["vendor_dependencies"]]
    if deps:
        P.append("<h3>Vendor dependencies</h3>" + _tabla(["Stage", "Dependency"], [[a, b] for a, b in deps]))
    if mp["vendors"]:
        P.append("<h3>Vendors detected</h3>" + _tabla(
            ["Vendor", "Type", "PQ status (public information)", "Linked to legacy crypto", "Public sources"],
            [[v["name"], v["type"], v["status"], "yes" if v["linked_to_legacy_crypto"] else "no",
              "; ".join(v["sources"]) or "-"] for v in mp["vendors"]]))
    P.append(f"<p><b>Progress:</b> {_e(p['percent_resolved'])}% of findings open at the baseline are resolved "
             f"({_e(p['resolved'])} of {_e(p['baseline_open'])}).</p>")

    # 5. Requisitos
    rq = d["requirements"]
    P.append('<h2 class="pb">5. Mapping to public U.S. requirements</h2>')
    P.append(f"<p>Source of this list: {_e(rq['source'])}. Items marked &ldquo;to be verified&rdquo; must be "
             "checked against the official publication before this report is relied upon. This section maps "
             "report evidence to each reference; it does not state that any requirement is met.</p>")
    P.append(_tabla(["Reference", "What it covers", "Published dates", "Evidence in this report", "Verification",
                     "Official source"],
                    [[_Crudo(f"<b>{_e(r['id'])}</b><br>{_e(r['title'])}"), r["requirement"], r["dates"] or "-",
                      r["evidence_in_report"], r["verification"], r["source"] or "-"] for r in rq["items"]]))

    tl = d.get("timeline") or {}
    if tl.get("events"):
        P.append("<h3>Timeline of public dates</h3>")
        P.append("<p class=small>Solid marker: date published in an official source. Hollow marker: to be verified, or a "
                 "calculated or approximate date (not a day published as such). The diamonds are the target dates of your "
                 "plan stages. This is a planning aid, not a statement that any requirement is met.</p>")
        P.append(eua_linea.svg(tl))
        filas = [[e["label"], e["date"] + (" (year only)" if e["year_only"] else ""), e["text"],
                  "solid (published)" if e["confirmed"] else "hollow (to be verified or calculated)"] for e in tl["events"]]
        filas += [[f"Your plan: {x['id']}", x["date"], x["name"], "plan stage (editable target date)"] for x in tl["stages"]]
        P.append("<p class=small>Table equivalent of the timeline:</p>"
                 + _tabla(["Reference", "Date", "What happens", "Marker"], filas))

    # 6. Firma
    P.append('<h2>6. Expert review and signature</h2>')
    P.append('<div class="sign"><p>Reviewed by a qualified security expert. Leave blank until the review is '
             'complete.</p>'
             + "".join(f'<div class="line"><span>{_e(k)}:</span><i data-field="{_e(c)}"></i></div>'
                       for k, c in (("Name", "name"), ("Title", "title"), ("Date", "date"), ("Signature", "signature")))
             + "</div>")

    # Apéndice
    todos = d["findings"]
    if len(todos) > MAX_FILAS:
        P.append('<h2 class="pb">Appendix A. Findings</h2>')
        P.append("<h3>Findings by family</h3>" + _tabla(["Family", "Red", "Yellow", "Green", "Total"], _por_familia(todos)))
        orden = sorted(range(len(todos)), key=lambda i: (_ORDEN_NIVEL.get(todos[i].get("nivel"), 3),
                                                         _ORDEN_RIESGO.get(todos[i]["risk"]["risk"], 3),
                                                         -todos[i]["risk"]["score"], i))[:MAX_FILAS]
        P.append(f"<h3>The {MAX_FILAS} most severe findings</h3>")
        P.append(_nota_tope(len(todos), MAX_FILAS, "findings")
                 + "<p class=small>The # column is the row number of the finding in <code>report-data.json</code>.</p>")
        mostrar = [(i + 1, todos[i]) for i in orden]
    else:
        P.append('<h2 class="pb">Appendix A. All findings</h2>')
        mostrar = list(enumerate(todos, 1))
    P.append(_tabla(["#", "Location", "Rule", "Algorithm", "Category", "Status", "Risk", "Stage", "Vendor dependency"],
                    [[i, _Crudo(f"<code>{_e((h.get('archivo') or h.get('objetivo') or '') + (':' + str(h['linea']) if h.get('linea') else ''))}</code>"),
                      h.get("regla", ""), h.get("algoritmo", ""), _CAT.get(h.get("categoria"), h.get("categoria")),
                      h.get("nivel", ""), h["risk"]["risk"], h["risk"]["stage"], h["risk"].get("vendor_dependency", "")]
                     for i, h in mostrar], {6: "valor"}))
    if d.get("inputs"):
        P.append("<h3>Input files</h3>" + _tabla(["File", "SHA-256"], [[x["file"], _Crudo(f"<code>{_e(x['sha256'])}</code>")]
                                                                     for x in d["inputs"]]))
    if d.get("sources"):
        P.append("<p class=small>Scanned sources: " + _e("; ".join(d["sources"])) + "</p>")
    P.append(f'<footer><div class="disclaimer">{_e(d["disclaimer"])}</div>'
             "Generated locally by pqc-scan. Nothing in this report was sent to any server.</footer>")
    return asegurar_html("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{_e(d['title'])} - {_e(d['organization'])}</title><style>{_CSS}</style></head><body><main>"
            + "\n".join(P) + "</main></body></html>\n")
