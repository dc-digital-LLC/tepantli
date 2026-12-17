"""Subcomando `pqc-scan guia-proveedores`: guía imprimible (ES/EN) de qué preguntarle a cada tipo de
proveedor de México, qué respuesta es buena, dudosa o mala y qué hacer si no contesta.

Se genera en la compu del cliente, sin red, y nunca se manda sola. Los datos de cada proveedor salen
de datos/proveedores-mx.json con su fuente; lo que no tiene fuente se dice «desconocido». Sin fechas ni
posturas inventadas, sin precios, y no es una certificación.
"""
from __future__ import annotations

import html
import json
import sys

from ..texto_seguro import blindar_md
from ..seguro import cargar_json_tope
from . import imprimir as _imprimir
from . import proveedores as prov
from . import textos as _tx
from .guia_fases import FASES, FUENTE_PQCA, GRUPOS_FASE, ORIENTACION_PQCA

AVISO_ES = _tx.AVISO["guia"]["es"]
AVISO_EN = _tx.AVISO["guia"]["en"]

# grupo -> tipos de la base que cubre
GRUPOS = {
    "efirma": ("gobierno",), "pac": ("pac",), "banco": ("banco", "pagos"), "correo": ("correo",),
    "software": ("erp",), "nube": ("hosting", "nube"),
}

_T = {
    "es": {
        "efirma": ("e.firma / SAT", [
            "¿El SAT ha publicado un plan para firmar con algoritmos postcuánticos (ML-DSA, SLH-DSA)?",
            "¿Qué cambiará para mi e.firma y mis sellos de facturas, y quién tiene que hacer el cambio?",
            "¿Dónde se anunciarán los cambios (sitio oficial, boletín) para enterarme a tiempo?",
        ], "Anuncio oficial en su sitio, con pasos para el contribuyente.",
            "Dicen que «se está revisando» sin documento ni sitio donde seguirlo.",
            "Nadie sabe decir quién avisará, o piden hacer algo no publicado oficialmente.",
            "Dato oficial (DOF 2015 y 2016): la normativa del SAT y de firma electrónica usa hoy RSA con SHA-256"
            "; el cambio lo decide el SAT, no usted. "
            "Vigile los comunicados oficiales del SAT en su sitio, pregunte a su contador "
            "o a su PAC, y anote la fecha de la última revisión."),
        "pac": ("PAC / facturación (CFDI)", [
            "¿Tienen un plan público para criptografía postcuántica en su servicio y sus conexiones?",
            "¿Su conexión con mi sistema (API, portal) ya ofrece intercambio de llaves postcuántico híbrido?",
            "¿Qué cambia para mis sellos y timbrado cuando el SAT cambie el esquema, y cómo me avisan?",
            "¿Tienen un documento o página donde puedo ver su avance?",
        ], "Plan por escrito, con pasos y un sitio donde ver avances.",
            "Contestan en general («lo estamos viendo») sin documento ni responsable.",
            "Dicen que no aplica, o no saben qué es ML-KEM / ML-DSA.",
            "Mande el correo de la guía a su contacto de soporte, anote la fecha, insista una vez más y "
            "pregunte a otro PAC su postura para comparar. Cambiar de PAC es decisión de usted, con calma."),
        "banco": ("Banco y pagos", [
            "¿Tienen un plan para pasar su banca en línea y su API a criptografía postcuántica?",
            "¿Su conexión TLS ya acepta intercambio híbrido con ML-KEM?",
            "¿Cambiará algo en mis llaves, firmas o integración (API, host-to-host)? ¿Con cuánto aviso?",
            "¿Quién es mi contacto para este tema (ejecutivo, soporte técnico)?",
        ], "Respuesta por escrito de su área técnica o de seguridad, con un plan o un documento público.",
            "Solo el ejecutivo de cuenta contesta de palabra, sin fuente.",
            "Se niegan a contestar o dicen que su seguridad «no se puede discutir».",
            "Pídalo por escrito por el canal oficial, y si sigue sin respuesta escale con el ejecutivo. "
            "Mientras, no cambie nada de su integración sin probarlo antes."),
        "correo": ("Correo y colaboración", [
            "¿Tienen una página o anuncio sobre protección postcuántica para el correo y las conexiones?",
            "¿La conexión de mi correo (SMTP, IMAP, web) ya usa intercambio híbrido con ML-KEM?",
            "¿Hay algo que yo deba activar en mi cuenta de administrador?",
        ], "Documento público del proveedor y una opción clara en el panel de administración.",
            "Hablan del tema pero sin fecha ni pasos para el cliente.",
            "No hay información pública y soporte no sabe contestar.",
            "Revise el centro de ayuda y el panel de administración, anote lo que encuentre y pregunte "
            "a soporte. Si no hay respuesta, vuelva a preguntar más adelante."),
        "software": ("Software administrativo / ERP", [
            "¿Su sistema guarda o firma algo con RSA o curvas elípticas (sellos, contraseñas, conexiones)?",
            "¿Tienen un plan para actualizar a algoritmos postcuánticos y una versión que lo traiga?",
            "¿Mi instalación se actualiza sola o yo debo actualizarla?",
            "¿Dónde se publican las notas de cada versión?",
        ], "Plan por escrito, notas de versión que lo mencionan y fecha de soporte de la versión que usted tiene.",
            "Dicen que «depende de las librerías» sin un plan propio.",
            "Su versión ya no tiene soporte o no saben qué cripto usan por dentro.",
            "Pregunte a su distribuidor o soporte, anote la versión que usa y pida la hoja de ruta. "
            "Si no contestan, mantenga la versión actualizada y vuelva a preguntar."),
        "nube": ("Hosting y nube", [
            "¿Su servicio ofrece intercambio de llaves postcuántico híbrido (ML-KEM) en TLS?",
            "¿Es una opción que yo activo (política de TLS) o ya viene activada?",
            "¿Qué servicios o versiones no lo soportan todavía?",
            "¿Dónde está su documentación pública sobre este tema?",
        ], "Documentación pública con la opción exacta que usted debe activar.",
            "Dicen que está «en desarrollo» o solo para algunos servicios, sin detalle.",
            "No hay documentación ni respuesta de soporte.",
            "Revise la documentación del servicio y pregunte a soporte con un ticket. "
            "Pruebe la opción primero en un ambiente de pruebas, nunca directo en producción."),
        "titulo": "Guía para hablar con sus proveedores", "subtitulo": "Criptografía postcuántica — México",
        "detectados": "Proveedores detectados en su empresa", "sin_det": "No se detectaron proveedores de la base.",
        "preguntas": "Qué preguntarle", "buena": "Respuesta buena", "dudosa": "Respuesta dudosa",
        "mala": "Respuesta mala", "sin_resp": "Si no contesta", "conocidos": "Proveedores de la base de este tipo",
        "fuente": "Fuente", "sin_fuente": "sin fuente pública", "estado": "Estado", "ligado": "ligado a su criptografía vieja",
        "desconocido": "desconocido", "en_camino": "en camino", "listo": "listo", "base": "Base de proveedores del",
        "tabla": ("Proveedor", "Tipo", "Semáforo", "Fuente pública"), "uso": "Cómo usarla",
        "uso_txt": "Haga estas preguntas por escrito, anote la fecha y la respuesta, y vuelva a preguntar de vez en cuando. "
                   "Puede usar `pqc-scan correos` para los borradores y `pqc-scan seguimiento` para anotar quién contestó. Guías cortas por caso (Windows, Google Workspace, Microsoft 365, celulares, banco y e.firma) en `pagina/guia-windows.html`, `pagina/guia-google-workspace.html`, `pagina/guia-microsoft-365.html`, `pagina/guia-celulares.html`, `pagina/guia-banco.html` y `pagina/guia-efirma.html`.",
        "fecha": "Datos al", "mas": "y {n} más",
        "pregunta": "Pregunta sugerida", "cita": "Cita",
        "fase": "Fase", "por_fase_nota": "Preguntas agrupadas por fase del marco LATICE (ASD/ACSC con CISA y NSA). "
        "Fases de ASD: Locate (ubicar), Assess (evaluar), Triage (priorizar), Implement (implementar), Communicate and educate (comunicar y capacitar). "
        "Las preguntas son nuestras. Empiece por la fase 1.",
        "pqca": "Orientación PQCA (Post-Quantum Cryptography Alliance, Linux Foundation; Apache-2.0, parafraseada, por confirmar contra la fuente)",
        "otros_tipos": "Otros tipos de proveedor (sin tabla por fase)", "ver_fases": "Las preguntas de este tipo están arriba, por fase.",
    },
    "en": {
        "efirma": ("e.firma / SAT (Mexican tax authority)", [
            "Has the SAT published a plan to sign with post-quantum algorithms (ML-DSA, SLH-DSA)?",
            "What will change for my e.firma and my invoice seals, and who has to make the change?",
            "Where will changes be announced (official site, bulletin) so I find out in time?",
        ], "An official announcement on its site, with steps for the taxpayer.",
            "They say it is \"under review\" with no document or place to follow it.",
            "Nobody can say who will announce changes, or they ask you to do something not officially published.",
            "Official data (DOF 2015 and 2016): SAT and electronic-signature rules use RSA with SHA-256 today"
            "; the SAT decides when it changes, not you. "
            "Follow the SAT's official notices on its site, ask your accountant or "
            "your PAC, and note the date of your last check."),
        "pac": ("PAC / e-invoicing (CFDI)", [
            "Do you have a public plan for post-quantum cryptography in your service and connections?",
            "Does your connection with my system (API, portal) already offer hybrid post-quantum key exchange?",
            "What changes for my seals and stamping when the SAT changes the scheme, and how will you tell me?",
            "Is there a document or page where I can follow your progress?",
        ], "A written plan, with steps and a place to follow progress.",
            "General answers (\"we are looking into it\") with no document or owner.",
            "They say it does not apply, or do not know what ML-KEM / ML-DSA are.",
            "Send the guide's email to your support contact, note the date, follow up once more, and "
            "ask another PAC for its position to compare. Switching PAC is your decision, made calmly."),
        "banco": ("Bank and payments", [
            "Do you have a plan to move your online banking and API to post-quantum cryptography?",
            "Does your TLS connection already accept hybrid key exchange with ML-KEM?",
            "Will anything change in my keys, signatures or integration (API, host-to-host)? With how much notice?",
            "Who is my contact for this topic (account manager, technical support)?",
        ], "A written answer from its technical or security team, with a plan or a public document.",
            "Only the account manager answers verbally, with no source.",
            "They refuse to answer or say their security \"cannot be discussed\".",
            "Ask in writing through the official channel, and if there is still no answer escalate with the "
            "account manager. Meanwhile, do not change your integration without testing it first."),
        "correo": ("Email and collaboration", [
            "Do you have a page or announcement about post-quantum protection for email and connections?",
            "Does my email connection (SMTP, IMAP, web) already use hybrid key exchange with ML-KEM?",
            "Is there anything I must turn on in my admin account?",
        ], "A public vendor document and a clear option in the admin panel.",
            "They discuss the topic but with no date or customer steps.",
            "No public information and support cannot answer.",
            "Check the help center and admin panel, note what you find, and ask support. "
            "If there is no answer, ask again later."),
        "software": ("Business software / ERP", [
            "Does your system store or sign anything with RSA or elliptic curves (seals, passwords, connections)?",
            "Do you have a plan to update to post-quantum algorithms, and a version that includes it?",
            "Does my installation update itself, or must I update it?",
            "Where are the release notes of each version published?",
        ], "A written plan, release notes that mention it, and a support date for the version you run.",
            "They say it \"depends on the libraries\" with no plan of their own.",
            "Your version is no longer supported, or they do not know what cryptography is inside.",
            "Ask your reseller or support, note the version you run, and request the roadmap. "
            "If there is no answer, keep the version up to date and ask again."),
        "nube": ("Hosting and cloud", [
            "Does your service offer hybrid post-quantum key exchange (ML-KEM) in TLS?",
            "Is it an option I turn on (TLS policy) or already on?",
            "Which services or versions do not support it yet?",
            "Where is your public documentation on this topic?",
        ], "Public documentation with the exact option you must turn on.",
            "They say it is \"in development\" or only for some services, with no detail.",
            "No documentation and no answer from support.",
            "Read the service documentation and ask support with a ticket. "
            "Try the option in a test environment first, never directly in production."),
        "titulo": "Guide to talk to your vendors", "subtitulo": "Post-quantum cryptography — Mexico",
        "detectados": "Vendors detected in your company", "sin_det": "No vendors from the database were detected.",
        "preguntas": "What to ask", "buena": "Good answer", "dudosa": "Doubtful answer",
        "mala": "Bad answer", "sin_resp": "If they do not answer", "conocidos": "Vendors in the database of this type",
        "fuente": "Source", "sin_fuente": "no public source", "estado": "Status", "ligado": "tied to your old cryptography",
        "desconocido": "unknown", "en_camino": "on its way", "listo": "ready", "base": "Vendor database of",
        "tabla": ("Vendor", "Type", "Traffic light", "Public source"), "uso": "How to use it",
        "uso_txt": "Ask these questions in writing, note the date and the answer, and ask again from time to time. "
                   "You can use `pqc-scan correos` for the drafts and `pqc-scan seguimiento` to track who answered. Short guides by case (Windows, Google Workspace, Microsoft 365, phones, bank and e.firma) in `pagina/en/guide-windows.html`, `pagina/en/guide-google-workspace.html`, `pagina/en/guide-microsoft-365.html`, `pagina/en/guide-phones.html`, `pagina/en/guide-bank.html` and `pagina/en/guide-efirma.html`.",
        "fecha": "Data as of", "mas": "and {n} more",
        "pregunta": "Suggested question", "cita": "Quote",
        "fase": "Phase", "por_fase_nota": "Questions grouped by phase of the LATICE framework (ASD/ACSC with CISA and NSA). "
        "ASD phases: Locate, Assess, Triage, Implement, Communicate and educate. "
        "The questions are ours. Start with phase 1.",
        "pqca": "PQCA guidance (Post-Quantum Cryptography Alliance, Linux Foundation; Apache-2.0, paraphrased, to be confirmed against the source)",
        "otros_tipos": "Other vendor types (no per-phase table)", "ver_fases": "This type's questions are above, by phase.",
    },
}
_SEM = {"es": {"rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE"},
        "en": {"rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN"}}
_TIPO = {"es": prov._TIPOS, "en": prov._TIPOS_EN}


def _grupo_de(tipo: str) -> str | None:
    for g, tipos in GRUPOS.items():
        if tipo in tipos:
            return g
    return None


def datos(base: dict, detectados: list[dict] | None, idioma: str = "es", por: str = "tipo") -> dict:
    """Arma los datos de la guía. `base` = JSON de proveedores-mx; `detectados` = proveedores_de(...) o None."""
    t = _T[idioma]
    por_grupo: dict[str, list[dict]] = {g: [] for g in GRUPOS}
    for p in base.get("proveedores", []):
        g = _grupo_de(p.get("tipo", ""))
        if g:
            fu = (p.get("fuentes") or [])
            estado = p.get("estado_pq", "desconocido")
            if estado in ("listo", "en_camino") and not fu:
                estado = "desconocido"
            por_grupo[g].append({"nombre": p["nombre"], "estado": estado,
                                 "fuente": fu[0]["url"] if fu else "",
                                 "cita": (fu[0].get("cita") or "") if fu else "",
                                 "pregunta": p.get("pregunta_sugerida_en" if idioma == "en" else "pregunta_sugerida") or ""})
    grupos = []
    for g in GRUPOS:
        nombre, preg, buena, dudosa, mala, sin = t[g]
        grupos.append({"id": g, "nombre": nombre, "preguntas": preg, "buena": buena, "dudosa": dudosa,
                       "mala": mala, "si_no_contesta": sin, "conocidos": por_grupo[g]})
    r = {"idioma": idioma, "titulo": t["titulo"], "aviso": AVISO_EN if idioma == "en" else AVISO_ES,
         "actualizado": base.get("actualizado", ""), "grupos": grupos,
         "detectados": detectados, "fases": None}
    if por == "fase":
        r["fases"] = [{"numero": n, "letras": let, "nombre": nom, "guia": q,
                       "preguntas": [{"grupo": t[gid][0], "texto": txt} for gid, txt in zip(GRUPOS_FASE, qs)],
                       "pqca": ORIENTACION_PQCA[idioma][n - 1], "pqca_url": FUENTE_PQCA}
                      for n, (let, nom, q, qs) in enumerate(FASES[idioma], 1)]
    return r


def _tipo_txt(p: dict, idioma: str) -> str:
    return _TIPO[idioma].get(p["tipo"], p["tipo"])


def _estado_txt(e: str, idioma: str) -> str:
    return _T[idioma].get(e, e)


def _fila_det(p: dict, idioma: str) -> tuple[str, str, str, str]:
    f = p["fuentes"][0]["url"] if p.get("fuentes") else _T[idioma]["sin_fuente"]
    return (p["nombre"], _tipo_txt(p, idioma),
            f"{_SEM[idioma][p['semaforo']]} — {_estado_txt(p['estado'], idioma)}", f)


def a_markdown(d: dict) -> str:
    d = blindar_md(d)
    i = d["idioma"]
    t = _T[i]
    L = [f"# {t['titulo']}", "", f"_{t['subtitulo']}_", "", f"> {d['aviso']}", "", f"## {t['uso']}", "", t["uso_txt"], ""]
    if d["detectados"] is not None:
        L += [f"## {t['detectados']}", ""]
        if d["detectados"]:
            L += ["| " + " | ".join(t["tabla"]) + " |", "|---|---|---|---|"]
            for p in d["detectados"]:
                L.append("| " + " | ".join(c.replace("|", "/") for c in _fila_det(p, i)) + " |")
            L.append("")
        else:
            L += [t["sin_det"], ""]
    if d.get("fases"):
        L += [f"> {t['por_fase_nota']}", ""]
        for f in d["fases"]:
            L += [f"## {t['fase']} {f['numero']} — {f['nombre']} ({f['letras']}): {f['guia']}", ""]
            L += [f"- **{q['grupo']}:** {q['texto']}" for q in f["preguntas"]]
            L += ["", f"> **{t['pqca']}:** {f['pqca']} ({f['pqca_url']})", ""]
        L += [f"## {t['otros_tipos']}", ""]
    for g in d["grupos"]:
        L += [f"## {g['nombre']}", ""]
        if d.get("fases") and g["id"] in GRUPOS_FASE:
            L += [t["ver_fases"], ""]
        else:
            L += [f"**{t['preguntas']}**", ""] + [f"{n}. {q}" for n, q in enumerate(g["preguntas"], 1)]
        L += ["", f"- **{t['buena']}:** {g['buena']}", f"- **{t['dudosa']}:** {g['dudosa']}",
              f"- **{t['mala']}:** {g['mala']}", f"- **{t['sin_resp']}:** {g['si_no_contesta']}", ""]
        if g["conocidos"]:
            L += [f"**{t['conocidos']}** ({t['base']} {d['actualizado']}):", ""]
            for c in g["conocidos"]:
                L.append(f"- {c['nombre']}: {_estado_txt(c['estado'], i)}"
                         f" ({t['fuente']}: {c['fuente'] or t['sin_fuente']})")
                if c.get("cita"):
                    L.append(f"  - {t['cita']}: {c['cita']}")
                if c.get("pregunta"):
                    L.append(f"  - {t['pregunta']}: {c['pregunta']}")
            L.append("")
    L += ["---", d["aviso"], ""]
    return "\n".join(L)


_CSS = """
body{margin:0;color:#1a1a1a;background:#fff;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:8in;margin:0 auto;padding:.5in}
h1{font-size:22px;margin:0}h2{font-size:15px;margin:18px 0 6px;border-bottom:1px solid #d0d0d0;padding-bottom:3px}
.sub{color:#555;margin:2px 0 8px}.aviso{font-weight:700;border:1px solid #999;padding:6px 10px;border-radius:6px}
section{break-inside:avoid;margin-bottom:6px}li{margin:2px 0}
dl{display:grid;grid-template-columns:9em 1fr;gap:2px 8px;margin:6px 0}dt{font-weight:700}dd{margin:0}
.b{color:#1b7a3a}.d{color:#8a6100}.m{color:#b00020}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{border:1px solid #999;padding:4px 6px;text-align:left;vertical-align:top}
.rojo{color:#b00020}.amarillo{color:#8a6100}.verde{color:#1b7a3a}
"""


def a_html(d: dict) -> str:
    e = lambda x: html.escape(str(x), quote=True)  # noqa: E731
    i = d["idioma"]
    t = _T[i]
    H = [f"<!DOCTYPE html><html lang=\"{i}\"><head><meta charset=\"utf-8\"><title>{e(t['titulo'])}</title>"
         f"<style>{_CSS}</style></head><body><main><h1>{e(t['titulo'])}</h1><p class=\"sub\">{e(t['subtitulo'])}</p>"
         f"<p class=\"aviso\">{e(d['aviso'])}</p><h2>{e(t['uso'])}</h2><p>{e(t['uso_txt'])}</p>"]
    if d["detectados"] is not None:
        H.append(f"<h2>{e(t['detectados'])}</h2>")
        if d["detectados"]:
            H.append("<table><thead><tr>" + "".join(f"<th>{e(c)}</th>" for c in t["tabla"]) + "</tr></thead><tbody>")
            for p in d["detectados"]:
                f = _fila_det(p, i)
                H.append(f"<tr><td>{e(f[0])}</td><td>{e(f[1])}</td><td class=\"{p['semaforo']}\"><b>{e(f[2])}</b></td>"
                         f"<td>{e(f[3])}</td></tr>")
            H.append("</tbody></table>")
        else:
            H.append(f"<p>{e(t['sin_det'])}</p>")
    if d.get("fases"):
        H.append(f"<p class=\"aviso\">{e(t['por_fase_nota'])}</p>")
        for f in d["fases"]:
            H.append(f"<section><h2>{e(t['fase'])} {f['numero']} — {e(f['nombre'])} ({e(f['letras'])}): {e(f['guia'])}</h2><ul>"
                     + "".join(f"<li><b>{e(q['grupo'])}:</b> {e(q['texto'])}</li>" for q in f["preguntas"])
                     + f"</ul><p class=\"aviso\"><b>{e(t['pqca'])}:</b> {e(f['pqca'])} ({e(f['pqca_url'])})</p></section>")
        H.append(f"<h2>{e(t['otros_tipos'])}</h2>")
    for g in d["grupos"]:
        if d.get("fases") and g["id"] in GRUPOS_FASE:
            preg = f"<p>{e(t['ver_fases'])}</p>"
        else:
            preg = (f"<b>{e(t['preguntas'])}</b><ol>" + "".join(f"<li>{e(q)}</li>" for q in g["preguntas"]) + "</ol>")
        H.append(f"<section><h2>{e(g['nombre'])}</h2>{preg}<dl>"
                 f"<dt class=\"b\">{e(t['buena'])}</dt><dd>{e(g['buena'])}</dd>"
                 f"<dt class=\"d\">{e(t['dudosa'])}</dt><dd>{e(g['dudosa'])}</dd>"
                 f"<dt class=\"m\">{e(t['mala'])}</dt><dd>{e(g['mala'])}</dd>"
                 f"<dt>{e(t['sin_resp'])}</dt><dd>{e(g['si_no_contesta'])}</dd></dl>")
        if g["conocidos"]:
            H.append(f"<p><b>{e(t['conocidos'])}</b> ({e(t['base'])} {e(d['actualizado'])}):</p><ul>"
                     + "".join(f"<li>{e(c['nombre'])}: {e(_estado_txt(c['estado'], i))} "
                               f"({e(t['fuente'])}: {e(c['fuente'] or t['sin_fuente'])})"
                               + (f"<br><i>{e(t['cita'])}:</i> {e(c['cita'])}" if c.get("cita") else "")
                               + (f"<br><i>{e(t['pregunta'])}:</i> {e(c['pregunta'])}" if c.get("pregunta") else "")
                               + "</li>" for c in g["conocidos"])
                     + "</ul>")
        H.append("</section>")
    H.append(f"<p class=\"aviso\">{e(d['aviso'])}</p></main></body></html>")
    return _imprimir.preparar("".join(H), t["titulo"], d["actualizado"] or None, i,
                              "Datos al: " if i == "es" else "Data as of: ")


def registrar(sub) -> None:
    g = sub.add_parser("guia-proveedores", help="Guía imprimible: qué preguntarle a cada tipo de proveedor de México")
    g.add_argument("--resultados", nargs="*", default=[], metavar="JSON",
                   help="JSON de `pqc-scan proveedores`: muestra primero los proveedores detectados de su empresa")
    g.add_argument("--base", help="datos/proveedores-mx.json (por defecto, el del repositorio)")
    g.add_argument("--idioma", choices=("es", "en"), default="es")
    g.add_argument("--por", choices=("tipo", "fase"), default="tipo",
                   help="cómo agrupar las preguntas: por tipo de proveedor (por defecto) o por fase LATICE (ES/EN, sin red)")
    g.add_argument("--md", help="archivo Markdown de salida (si no hay --md ni --html, se imprime)")
    g.add_argument("--html", help="archivo HTML imprimible de salida")
    g.set_defaults(ejecutar=ejecutar)


def ejecutar(args) -> int:
    from ..proveedores.base import buscar_base

    base = cargar_json_tope(buscar_base(args.base))
    det = None
    if args.resultados:
        res = []
        for r in args.resultados:
            res.append(cargar_json_tope(r))
        det = prov.proveedores_de(res, base)
    d = datos(base, det, args.idioma, args.por)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as f:
            f.write(a_html(d))
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(a_markdown(d))
    if not args.md and not args.html:
        sys.stdout.write(a_markdown(d))
    else:
        print("Guía lista." if args.idioma == "es" else "Guide ready.")
    return 0
