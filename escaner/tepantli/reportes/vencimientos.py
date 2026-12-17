"""Calendario de certificados y calculadora local de renovaciones (O-057, punto #3).

1. Calendario: agrupa los certificados que el escaneo leyó (`dias_restantes` en la evidencia) en «ya vencidos»,
   «vencen en 30 días», «en 60», «en 90» y «más adelante». Solo cuenta y nombra; nunca muestra llaves.
2. Calculadora: cuántas renovaciones por año implica cada vida máxima de certificado TLS público.

Fuente de las vidas (CA/Browser Forum, ballot SC-081v3, aprobado en abril de 2025). CONFIRMADO el 2026-12-17 en la
fuente primaria: repositorio oficial github.com/cabforum/servercert, docs/BR.md, Baseline Requirements v2.3.2,
§6.3.2 (vida máxima, cuenta la fecha de emisión) y §4.2.1 (reuso de la validación), commit 516bc78. cabforum.org no se
abrió desde la sesión (el detalle de la votación sigue sin leerse; no hace falta para las cifras):
    https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/
    desde 2026-03-15: 200 días · desde 2027-03-15: 100 días · desde 2029-03-15: 47 días (antes de 2026-03-15: 398 días).
Aplica a certificados TLS públicos, no a los privados de la empresa. Todo local, sin red. Solo biblioteca estándar.
"""
from __future__ import annotations

import math

FUENTE = "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/"
FECHA_FUENTE = "2026-12-17"
ETAPAS = ((398, "2026-03-14"), (200, "2026-03-15"), (100, "2027-03-15"), (47, "2029-03-15"))
VIDAS = tuple(v for v, _ in ETAPAS)
GRUPOS = (30, 60, 90)

TEXTOS = {
    "es": {
        "titulo": "Calendario de renovación de los candados digitales de su sitio",
        "vencidos": "{n} ya vencido(s): renuévalos o quítalos hoy.",
        "grupo": "{n} vence(n) en {d} días.",
        "mas": "{n} vence(n) en más de 90 días.",
        "ninguno": "Este escaneo no leyó fechas de vencimiento de candados digitales (para verlas, hay que escanear la dirección de su sitio o servidor).",
        "etapa0": "si duran {v} días (hasta {f}): {r} al año",
        "calc": ("Los candados digitales (en técnico, TLS) son los que hacen que su sitio muestre el candado en el navegador, y vencen. "
                 "Cuántas veces al año habría que renovar {n} candado(s) público(s), según cuánto dure cada uno: {lista}."),
        "etapa": "si duran {v} días (desde {f}): {r} al año",
        "aviso": ("Cada candado dura cada vez menos, así que se renueva más seguido. La cuenta es 365 días entre lo que dura cada uno, "
                  "redondeada hacia arriba; en la práctica se renueva antes de que venza, así que pueden ser más. Aplica a los candados "
                  "públicos de sitios y servicios. Por eso conviene que la renovación sea automática (pida a su equipo técnico "
                  "una herramienta como ACME, que la hace sola); para guiarse, su equipo técnico puede usar «pqc-scan arreglar»."),
        "fuente": "Fuente: CA/Browser Forum (el grupo que fija estas reglas), votación SC-081v3 (cabforum.org, abril de 2025; texto vigente en el repositorio oficial cabforum/servercert, Baseline Requirements v2.3.2 §6.3.2), consultada el {f}.",
    },
    "en": {
        "titulo": "Renewal calendar for your site's digital locks",
        "vencidos": "{n} already expired: renew or remove them today.",
        "grupo": "{n} expire(s) in {d} days.",
        "mas": "{n} expire(s) in more than 90 days.",
        "ninguno": "This scan did not read any expiry dates of digital locks (to see them, scan the address of your site or server).",
        "etapa0": "if they last {v} days (until {f}): {r} a year",
        "calc": ("Digital locks (technically, TLS) are what makes your site show the padlock in the browser, and they expire. "
                 "How many times a year {n} public lock(s) would need renewing, depending on how long each lasts: {lista}."),
        "etapa": "if they last {v} days (from {f}): {r} a year",
        "aviso": ("Each lock lasts less and less, so it is renewed more often. The count is 365 days divided by how long each lasts, "
                  "rounded up; in practice you renew before expiry, so there may be more. It applies to the public locks of "
                  "sites and services. That is why renewal should be automatic (ask your technical team for a tool such as "
                  "ACME, which does it by itself); for guidance, your technical team can use \"pqc-scan arreglar\"."),
        "fuente": "Source: CA/Browser Forum (the group that sets these rules), ballot SC-081v3 (cabforum.org, April 2025; current text in the official cabforum/servercert repository, Baseline Requirements v2.3.2 §6.3.2), accessed {f}.",
    },
}


def renovaciones_por_anio(vida_dias: int, certificados: int = 1) -> int:
    """Renovaciones al año de `certificados` certificados con esa vida máxima (techo de 365 / vida)."""
    if vida_dias <= 0 or certificados < 0:
        raise ValueError("vida y certificados deben ser positivos")
    return certificados * math.ceil(365 / vida_dias)


def calculadora(certificados: int = 1) -> list[dict]:
    return [{"vida_dias": v, "desde": f, "renovaciones_anio": renovaciones_por_anio(v, certificados)} for v, f in ETAPAS]


def calendario(hallazgos: list[dict]) -> dict | None:
    """Cuenta certificados únicos por grupo. None si ningún hallazgo trae `dias_restantes` de un certificado."""
    vistos: dict[tuple, int] = {}
    for h in hallazgos:
        ev = h.get("evidencia") or {}
        d = ev.get("dias_restantes") if isinstance(ev, dict) else None
        if isinstance(d, bool) or not isinstance(d, (int, float)):
            continue
        if h.get("categoria") != "certificado" and not str(h.get("regla", "")).startswith(("PQC-ALM-VENC", "PQC-ALERTA", "PQC-CERT")):
            continue
        vistos[(ev.get("sujeto") or h.get("archivo") or h.get("objetivo"), ev.get("vence"))] = int(d)
    if not vistos:
        return None
    dias = list(vistos.values())
    return {"total": len(dias), "vencidos": sum(1 for d in dias if d < 0),
            "en_30": sum(1 for d in dias if 0 <= d <= 30), "en_60": sum(1 for d in dias if 30 < d <= 60),
            "en_90": sum(1 for d in dias if 60 < d <= 90), "mas": sum(1 for d in dias if d > 90)}


def titulo(idioma: str = "es") -> str:
    return TEXTOS["en" if idioma == "en" else "es"]["titulo"]


def lineas(cal: dict | None, idioma: str = "es") -> list[str]:
    T = TEXTOS["en" if idioma == "en" else "es"]
    out = []
    if not cal:
        out.append(T["ninguno"])
    else:
        if cal["vencidos"]:
            out.append(T["vencidos"].format(n=cal["vencidos"]))
        for rango, k in (("0–30", "en_30"), ("31–60", "en_60"), ("61–90", "en_90")):
            if cal[k]:
                out.append(T["grupo"].format(n=cal[k], d=rango))
        if cal["mas"]:
            out.append(T["mas"].format(n=cal["mas"]))
    n = max(1, cal["total"]) if cal else 1
    lista = "; ".join(T["etapa0" if c["vida_dias"] == VIDAS[0] else "etapa"].format(
        v=c["vida_dias"], f=c["desde"], r=c["renovaciones_anio"]) for c in calculadora(n))
    out.append(T["calc"].format(n=n, lista=lista))
    out.append(T["aviso"])
    out.append(T["fuente"].format(f=FECHA_FUENTE))
    return out
