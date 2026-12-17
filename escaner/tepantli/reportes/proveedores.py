"""Semáforo por proveedor y borradores de correo (ES/EN). Solo stdlib, sin red.

Lee la salida de `pqc-scan proveedores` (hallazgos con categoria="proveedor").
NINGÚN correo se envía: solo se escriben textos que el dueño revisa y manda él.
"""
from __future__ import annotations

import html
import os
import re

ENCABEZADO_ES = "BORRADOR — lo revisa y lo manda el dueño. La app nunca envía correos."
ENCABEZADO_EN = ENCABEZADO_ES + "\nDRAFT — the owner reviews and sends it. The app never sends emails."

_ESTADOS = {
    "listo": ("verde", "Listo", "Ready"),
    "en_camino": ("amarillo", "En camino", "On its way"),
    "sin_plan": ("rojo", "Sin plan", "No plan"),
    "desconocido": ("rojo", "No sabemos", "Unknown"),
}
_TIPOS = {"pac": "facturación (PAC)", "banco": "banco", "erp": "sistema administrativo", "hosting": "hosting",
          "correo": "correo", "nube": "nube", "gobierno": "gobierno", "pagos": "pagos", "otro": "otro"}
_TIPOS_EN = {"pac": "e-invoicing (PAC)", "banco": "bank", "erp": "business software", "hosting": "hosting",
             "correo": "email", "nube": "cloud", "gobierno": "government", "pagos": "payments", "otro": "other"}
_ICONO = {"verde": "●", "amarillo": "●", "rojo": "●"}


def _ligado(ev: dict, nivel: str, estado: str) -> bool:
    """¿Está ligado a criptografía vieja de esta empresa?"""
    if "cripto_vieja" in ev:
        return bool(ev["cripto_vieja"])
    return estado == "listo" or nivel == "rojo"


def proveedores_de(resultados: list[dict], base: dict | None = None) -> list[dict]:
    """Extrae una ficha por proveedor detectado (sin duplicados), ordenada rojo, amarillo, verde."""
    extra = {p.get("id"): p for p in (base or {}).get("proveedores", [])}
    vistos: dict[str, dict] = {}
    for r in resultados:
        for h in r.get("hallazgos", []):
            if h.get("categoria") != "proveedor":
                continue
            ev = h.get("evidencia") or {}
            pid = ev.get("proveedor_id") or h.get("algoritmo", "")
            b = extra.get(pid, {})
            estado = ev.get("estado_pq") or b.get("estado_pq") or "desconocido"
            if estado not in _ESTADOS:
                estado = "desconocido"
            fuentes = list(ev.get("fuentes") or b.get("fuentes") or [])
            if estado in ("listo", "en_camino") and not fuentes:
                estado = "desconocido"   # sin fuente pública no se afirma nada
            nivel = h.get("nivel") or _ESTADOS[estado][0]
            ligado = _ligado(ev, nivel, estado)
            sem = _ESTADOS[estado][0]
            if sem == "rojo" and not ligado:
                sem = "amarillo"
            vistos[pid] = {
                "id": pid, "nombre": h.get("algoritmo") or b.get("nombre") or pid,
                "tipo": ev.get("tipo") or b.get("tipo") or "otro",
                "estado": estado, "semaforo": sem,
                "etiqueta": _ESTADOS[estado][1], "label": _ESTADOS[estado][2],
                "ligado": ligado,
                "resumen": ev.get("resumen_pq") or b.get("resumen_pq") or "",
                "fuentes": fuentes,
                "contacto": ev.get("contacto_publico") or b.get("contacto_publico") or "",
            }
    orden = {"rojo": 0, "amarillo": 1, "verde": 2}
    return sorted(vistos.values(), key=lambda p: (orden[p["semaforo"]], p["nombre"].lower()))


def por_que_importa(p: dict) -> str:
    if p["estado"] == "listo":
        return "Dice estar listo; vale la pena confirmar que su conexión con usted ya usa el intercambio nuevo."
    if p["ligado"]:
        return ("Su empresa usa criptografía vieja en la conexión con este proveedor; si él no se actualiza, "
                "ese punto seguirá expuesto y usted no lo puede arreglar solo.")
    return ("No vimos criptografía vieja de su lado ligada a él, pero conviene saber su plan "
            "porque usted depende de este servicio.")


def fuente_txt(p: dict) -> str:
    if not p["fuentes"]:
        return "Sin fuente pública"
    f = p["fuentes"][0]
    t = f.get("titulo") or f["url"]
    return f"{t} ({f['url']}" + (f", {f['fecha']}" if f.get("fecha") else "") + ")"


def tabla_markdown(provs: list[dict]) -> str:
    L = ["## Tus proveedores", "",
         "Estado según fuentes públicas. «No sabemos» significa que no encontramos una fuente que lo diga.", "",
         "| Proveedor | Tipo | Semáforo | Por qué importa | Fuente pública |", "|---|---|---|---|---|"]
    for p in provs:
        L.append(f"| {p['nombre']} | {_TIPOS.get(p['tipo'], p['tipo'])} | {p['semaforo'].upper()} — {p['etiqueta']} | "
                 f"{por_que_importa(p)} | {fuente_txt(p)} |")
    return "\n".join(L) + "\n"


def seccion_html(provs: list[dict]) -> str:
    e = lambda t: html.escape(str(t), quote=True)  # noqa: E731
    filas = "".join(
        f"<tr><td>{e(p['nombre'])}</td><td>{e(_TIPOS.get(p['tipo'], p['tipo']))}</td>"
        f"<td class=\"{p['semaforo']}\"><b>{_ICONO[p['semaforo']]} {e(p['etiqueta'])}</b></td>"
        f"<td>{e(por_que_importa(p))}</td><td>{e(fuente_txt(p))}</td></tr>" for p in provs)
    return ("<h2>Tus proveedores</h2><p>Estado según fuentes públicas. «No sabemos» significa que no "
            "encontramos una fuente que lo diga.</p><table><thead><tr><th>Proveedor</th><th>Tipo</th>"
            "<th>Semáforo</th><th>Por qué importa</th><th>Fuente pública</th></tr></thead>"
            f"<tbody>{filas}</tbody></table>")


# ---------------------------------------------------------------- correos

def _correo_es(p: dict) -> tuple[str, str]:
    asunto = f"Consulta sobre su plan de criptografía postcuántica — {p['nombre']}"
    estado = ("Vimos que han comentado públicamente que están trabajando en el tema" if p["estado"] == "en_camino"
              else "No encontramos información pública sobre su plan en este tema")
    cuerpo = f"""Estimado equipo de {p['nombre']}:

Somos clientes de su servicio. Estamos revisando qué tecnología de cifrado usamos con nuestros proveedores, porque en los próximos años se migrará a la criptografía postcuántica estándar de NIST (ML-KEM, ML-DSA). {estado}.

Les agradeceríamos mucho su ayuda con estas preguntas:

1. ¿Tienen un plan para adoptar criptografía postcuántica en el servicio que usamos?
2. ¿Hay una fecha, aunque sea estimada, para cada etapa?
3. ¿Ya ofrecen o planean ofrecer el intercambio híbrido X25519MLKEM768 en sus conexiones TLS?
4. ¿Tendremos que cambiar algo de nuestro lado (configuración, versiones, llaves o integración)?
5. ¿A quién podemos contactar para dar seguimiento a este tema?

Quedamos atentos a su respuesta. Muchas gracias por su tiempo.

Atentamente,
[Nombre y cargo]
[Empresa]
"""
    return asunto, cuerpo


def _correo_en(p: dict) -> tuple[str, str]:
    subject = f"Question about your post-quantum cryptography plan — {p['nombre']}"
    state = ("We saw that you have publicly said you are working on this" if p["estado"] == "en_camino"
             else "We could not find public information about your plans on this topic")
    body = f"""Dear {p['nombre']} team,

We are a customer of your service. We are reviewing which encryption technology we use with our vendors, because in the coming years systems will move to the NIST post-quantum standards (ML-KEM, ML-DSA). {state}.

We would be grateful for your help with these questions:

1. Do you have a plan to adopt post-quantum cryptography in the service we use?
2. Is there a date, even an estimated one, for each stage?
3. Do you already offer, or plan to offer, the hybrid X25519MLKEM768 key exchange on your TLS connections?
4. Will we need to change anything on our side (configuration, versions, keys or integration)?
5. Whom can we contact to follow up on this?

We look forward to your reply. Thank you for your time.

Kind regards,
[Name and title]
[Company]
"""
    return subject, body


def _nota_gobierno(p: dict, en: bool) -> str:
    fuentes = "\n".join(f"- {f.get('titulo') or f['url']}: {f['url']}" for f in p["fuentes"]) or \
        ("- (no public source found yet)" if en else "- (aún sin fuente pública)")
    if en:
        return (f"{ENCABEZADO_EN}\n\nNOTE: Follow-up on official announcements — {p['nombre']}\n\n"
                "This is a government body, so we do not write an email asking for a plan. "
                "We follow its official announcements instead.\n\n"
                f"Current status: {p['label']}.\nWhat to do: check its official site every quarter and note any "
                "announcement about post-quantum cryptography, deadlines or format changes that affect us.\n"
                f"Sources to follow:\n{fuentes}\n")
    return (f"{ENCABEZADO_ES}\n\nNOTA: Seguimiento a anuncios oficiales — {p['nombre']}\n\n"
            "Esta es una dependencia de gobierno, así que no se le escribe un correo pidiendo un plan. "
            "Se da seguimiento a sus anuncios oficiales.\n\n"
            f"Estado actual: {p['etiqueta']}.\nQué hacer: revisar su sitio oficial cada trimestre y anotar "
            "cualquier anuncio sobre criptografía postcuántica, fechas o cambios de formato que nos afecten.\n"
            f"Fuentes a seguir:\n{fuentes}\n")


def correos(provs: list[dict]) -> dict[str, str]:
    """{nombre_de_archivo: texto}. Uno por proveedor e idioma; sin los que ya están listos."""
    salida: dict[str, str] = {}
    for p in provs:
        if p["estado"] == "listo":
            continue
        pid = re.sub(r"[^a-z0-9_-]", "-", p["id"].lower()) or "proveedor"
        contacto = f"Contacto público: {p['contacto']}\n\n" if p["contacto"] else ""
        if p["tipo"] == "gobierno":
            salida[f"{pid}.es.txt"] = _nota_gobierno(p, False)
            salida[f"{pid}.en.txt"] = _nota_gobierno(p, True)
            continue
        a, c = _correo_es(p)
        salida[f"{pid}.es.txt"] = f"{ENCABEZADO_ES}\n\n{contacto}Asunto: {a}\n\n{c}"
        a, c = _correo_en(p)
        contacto_en = f"Public contact: {p['contacto']}\n\n" if p["contacto"] else ""
        salida[f"{pid}.en.txt"] = f"{ENCABEZADO_EN}\n\n{contacto_en}Subject: {a}\n\n{c}"
    return salida


def escribir_correos(provs: list[dict], carpeta: str) -> list[str]:
    os.makedirs(carpeta, exist_ok=True)
    rutas = []
    for nombre, texto in correos(provs).items():
        ruta = os.path.join(carpeta, nombre)
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(texto)
        rutas.append(ruta)
    return rutas
