"""Asistente del dueño en inglés: las preguntas frecuentes contestadas con los datos del escaneo.

Mismo cálculo que el panel (matriz y etapas de `reportes/eua.py`, seguimiento de `seguimiento/`);
solo cambian las palabras. Nunca promete cumplimiento ni habla de precios. Sin red.
"""
from __future__ import annotations

from .. import seguimiento as SEG
from ..historial import estado_actual

PREGUNTAS = [
    "Am I safe?",
    "What do I need to do?",
    "How much risk do I have?",
    "What do I tell my vendor?",
    "Which vendors have not answered me?",
    "Are my servers safe?",
    "What is RSA?",
    "What is ML-KEM?",
    "When will quantum computers arrive?",
    "How much does it cost?",
]
GLOSARIO = {
    "RSA": ("RSA is a widely used digital lock for protecting information and signing documents. A large enough "
            "quantum computer could break it, so it has to be replaced with the new NIST standards "
            "(ML-KEM to protect, ML-DSA to sign)."),
    "ML-KEM": ("ML-KEM is the new lock approved by NIST (the US standards institute) for protecting information "
               "against quantum computers. It is usually used together with the old lock (a hybrid), so if one "
               "fails the other still protects."),
}
CUANDO = ("Nobody knows the exact date a quantum computer able to break RSA or elliptic curves will arrive, so be "
          "wary of anyone who gives you a certain date. What is known: someone can record your encrypted "
          "information today and keep it; when that computer exists, what was recorded can be decrypted. That is why "
          "it is best to start now, especially with data that must stay secret for many years.")
PRECIO = ("I do not know that: this tool does not handle prices, so I will not give you any figure or say whether "
          "something is free or paid. I only answer about what your scan found. For costs, ask whoever offers you "
          "the service directly.")
SIN_ESCANEO = ("I have not reviewed anything yet, so I cannot say. Ask your developer to run "
               "<pqc-scan CODE_FOLDER> and save the result in the history.")


def _fuentes(actuales: list[dict]) -> list[str]:
    salida = []
    for esc in actuales:
        for h in esc.get("hallazgos", []):
            if h.get("nivel") in ("rojo", "amarillo"):
                donde = h.get("archivo") or h.get("objetivo") or ""
                if h.get("linea"):
                    donde += f":{h['linea']}"
                salida.append(f"{donde} — {h.get('algoritmo', '')} ({ {'rojo': 'red', 'amarillo': 'yellow'}[h['nivel']] })")
    return salida


def responder(escaneos: list[dict], d: dict | None, seguimiento: dict | None, hoy: str | None = None) -> list[dict]:
    """Lista de {pregunta, texto, fuentes} para las preguntas frecuentes."""
    actuales = estado_actual(escaneos)
    fuentes = _fuentes(actuales)
    cuenta = {n: sum(1 for e in actuales for h in e.get("hallazgos", []) if h.get("nivel") == n)
              for n in ("rojo", "amarillo", "verde")}
    tipos = {e.get("tipo") for e in actuales}
    fs = SEG.filas(SEG.proveedores_de_escaneos(escaneos), seguimiento, hoy)
    R: dict[str, tuple[str, list[str]]] = {}

    if not actuales:
        for q in PREGUNTAS[:6]:
            R[q] = (SIN_ESCANEO, [])
    else:
        if cuenta["rojo"]:
            seguro = (f"Not yet. {cuenta['rojo']} item(s) use cryptography that quantum computers could break "
                      f"(and {cuenta['amarillo']} more to plan for).")
        elif cuenta["amarillo"]:
            seguro = f"Mostly. Nothing is broken today, but {cuenta['amarillo']} item(s) need planning."
        else:
            seguro = "Everything that was scanned looks protected: no old cryptography was found."
        R[PREGUNTAS[0]] = (seguro + " This only covers what was scanned, on the scan date; it is an inventory, "
                           "not an official seal.", fuentes)
        if d and d["matriz"]:
            pasos = [f"{i}. {f['que']} ({', '.join(f['donde'])}) — stage {f['etapa']}" for i, f in enumerate(d["matriz"][:3], 1)]
            sig = next((x for x in d["etapas"] if x["pendientes"] and x["id"] != "S0"), None)
            extra = f" Next milestone: {sig['id']} by {sig['fecha_objetivo']}." if sig else ""
            R[PREGUNTAS[1]] = ("Start with these, in order, and hand them to your technical team:\n" + "\n".join(pasos) + extra, fuentes)
            altos = sum(1 for f in d["matriz"] if f["nivel"] == "High")
            peor = "High" if altos else ("Medium" if any(f["nivel"] == "Medium" for f in d["matriz"]) else "Low")
            R[PREGUNTAS[2]] = (f"Overall priority: {peor}. {altos} group(s) of findings are high risk. Risk combines how "
                               "sensitive the data is, how critical the system is, and whether there is time left "
                               "to migrate before quantum computers arrive.", fuentes)
        else:
            R[PREGUNTAS[1]] = ("Nothing to change right now. Keep scanning on every change.", [])
            R[PREGUNTAS[2]] = ("Overall priority: Low. No old cryptography was found in what was scanned.", [])
        R[PREGUNTAS[5]] = (("Your servers were reviewed; see the Inventory tab for each finding."
                            if "red" in tipos else
                            "Not reviewed yet: your servers and website (the secure TLS connection). To review them your "
                            "developer runs: pqc-scan red YOUR-SITE.COM"), [])
    R[PREGUNTAS[3]] = ("Use the email drafts in English that pqc-scan creates for each vendor (pqc-scan correos). "
                       "They are only drafts: you read them and send them yourself. This app never sends or reads email.", [])
    pend = SEG.pendientes(fs)
    R[PREGUNTAS[4]] = ((("Still waiting for an answer: " + ", ".join(f["nombre"] for f in pend) + ".") if pend else
                        "No vendor is pending: all have answered or do not need an email.") if fs else
                       "No vendors detected yet. Run pqc-scan proveedores FOLDER and save the result.", [])
    R[PREGUNTAS[6]] = (GLOSARIO["RSA"], [])
    R[PREGUNTAS[7]] = (GLOSARIO["ML-KEM"], [])
    R[PREGUNTAS[8]] = (CUANDO, [])
    R[PREGUNTAS[9]] = (PRECIO, [])
    return [{"pregunta": q, "texto": R[q][0].replace("<", "").replace(">", ""), "fuentes": R[q][1]} for q in PREGUNTAS]


def seccion_html(respuestas: list[dict]) -> str:
    """Bloque HTML (sin JavaScript) con todas las respuestas, igual de claro que la versión en español."""
    import html
    bloques = []
    for r in respuestas:
        lis = "".join(f"<li><code>{html.escape(f)}</code></li>" for f in r["fuentes"][:8])
        if len(r["fuentes"]) > 8:
            lis += f"<li>… and {len(r['fuentes']) - 8} more</li>"
        fuentes = (f"<p class='de-donde'>Where this comes from:</p><ul class='fuentes'>{lis}</ul>" if lis else
                   "<p class='de-donde'>Where this comes from: no findings to cite.</p>")
        bloques.append(f"<details><summary>{html.escape(r['pregunta'])}</summary>"
                       f"<p class='resp'>{html.escape(r['texto'])}</p>{fuentes}</details>")
    return ("<h2>Ask the assistant</h2><p class='sub'>It answers only with what your scan found and tells you where each "
            "thing comes from. It works without internet: nothing leaves your computer.</p>"
            f"<div class='faq'>{''.join(bloques)}</div>")
