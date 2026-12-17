"""`pqc-scan resumen-pr`: resumen en Markdown para el PR (`$GITHUB_STEP_SUMMARY`).

Lee el resultado JSON de `pqc-scan codigo` (y, si hay, el de la rama base) y escribe
Markdown con semáforo, conteos, rojos NUEVOS, tabla regla/archivo/línea/arreglo corto,
enlace a la documentación de reglas y el aviso de que no es una certificación.

Nunca incluye texto de código: solo regla, nivel, algoritmo, archivo, línea y el
arreglo corto del catálogo. No usa la red. La comparación es la misma de `reverificar`.
"""
from __future__ import annotations

import argparse
import json
import re

from ..seguro import cargar_json_tope
from ..texto_seguro import md_codigo, md_inline
import sys

from ..comparar import comparar

DOCS_REGLAS = "escaner/README.md#qué-revisa"
MAX_FILAS = 50

T = {
    "es": {
        "titulo": "pqc-scan: criptografía postcuántica",
        "semaforo": "Semáforo", "rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE",
        "exc_t": "Excepciones por vencer o vencidas",
        "conteos": "Rojo {rojo} · Amarillo {amarillo} · Verde {verde} · Total {total}",
        "nuevos_t": "Rojos nuevos en este PR",
        "sin_nuevos": "No entran rojos nuevos respecto a la rama base.",
        "sin_base": "No hubo escaneo de la rama base para comparar; se listan los rojos actuales.",
        "rojos_t": "Rojos actuales",
        "comparacion": "Contra la rama base: {arreglados} arreglados · {cambiaron} cambiaron · {nuevos} nuevos · {siguen} siguen.",
        "cambiaron_t": "Hallazgos que cambiaron de lugar o de algoritmo",
        "cab": ["Regla", "Archivo", "Línea", "Qué hacer"],
        "cab_cambio": ["Regla", "Archivo", "Línea", "Antes", "Ahora", "¿Mejoró?"],
        "si": "sí", "no": "no",
        "mas": "… y {n} más (están en el reporte JSON).",
        "reglas": "Qué significa cada regla",
        "aviso": "Esto es una revisión técnica automática, no una certificación ni una garantía de cumplimiento legal. "
                 "El código no salió de este equipo: aquí solo hay regla, archivo y línea.",
    },
    "en": {
        "titulo": "pqc-scan: post-quantum cryptography",
        "semaforo": "Traffic light", "rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN",
        "exc_t": "Exceptions expiring soon or expired",
        "conteos": "Red {rojo} · Yellow {amarillo} · Green {verde} · Total {total}",
        "nuevos_t": "New red findings in this PR",
        "sin_nuevos": "No new red findings compared with the base branch.",
        "sin_base": "The base branch was not scanned for comparison; current red findings are listed.",
        "rojos_t": "Current red findings",
        "comparacion": "Against the base branch: {arreglados} fixed · {cambiaron} changed · {nuevos} new · {siguen} unchanged.",
        "cambiaron_t": "Findings that moved or changed algorithm",
        "cab": ["Rule", "File", "Line", "What to do"],
        "cab_cambio": ["Rule", "File", "Line", "Before", "Now", "Improved?"],
        "si": "yes", "no": "no",
        "mas": "… and {n} more (see the JSON report).",
        "reglas": "What each rule means",
        "aviso": "This is an automatic technical review, not a certification and not a guarantee of legal compliance. "
                 "Your code did not leave this machine: only rule, file and line appear here.",
    },
}


def _celda(valor, largo: int = 140) -> str:
    """Texto seguro para una celda de tabla: sin saltos, sin tubos ni comillas invertidas."""
    t = re.sub(r"\s+", " ", str(valor if valor is not None else ""))
    t = md_inline(t.replace("|", "/").replace("`", "'"))   # R19.47: sin HTML crudo ni ligas en el comentario del PR
    return t if len(t) <= largo else t[: largo - 1].rstrip() + "…"


def _arreglo_corto(h: dict, idioma: str) -> str:
    texto = h.get(f"arreglo_{idioma}") or h.get("arreglo_es") or ""
    primera = re.split(r"(?<=[.!?])\s", texto.strip(), maxsplit=1)[0]
    return _celda(primera)


def _fila(h: dict, idioma: str) -> str:
    return (f"| {_celda(h.get('regla'))} | `{md_codigo(h.get('archivo') or '-', 140)}` | {h.get('linea') or '-'} "
            f"| {_arreglo_corto(h, idioma)} |")


def _tabla(hallazgos: list[dict], idioma: str, t: dict) -> list[str]:
    out = ["| " + " | ".join(t["cab"]) + " |", "|" + "---|" * len(t["cab"])]
    out += [_fila(h, idioma) for h in hallazgos[:MAX_FILAS]]
    if len(hallazgos) > MAX_FILAS:
        out += ["", t["mas"].format(n=len(hallazgos) - MAX_FILAS)]
    return out


def _clave(h: dict):
    return (h.get("archivo") or "", h.get("linea") or 0)


def rojos_nuevos(comp: dict, completos: list[dict]) -> list[dict]:
    """Rojos que no estaban en la base: nuevos + los que cambiaron y empeoraron a rojo."""
    por_sitio = {(h.get("archivo"), h.get("linea"), h.get("regla")): h for h in completos}
    res = [h for h in comp["nuevos"] if h.get("nivel") == "rojo"]
    for c in comp["cambiaron"]:
        if c["ahora"]["nivel"] == "rojo" and c["antes"]["nivel"] != "rojo":
            clave = (c["archivo"], c["ahora"]["linea"], c["ahora"]["regla"])
            res.append(por_sitio.get(clave) or {**c["ahora"], "archivo": c["archivo"]})
    return sorted(res, key=_clave)


def generar(resultado: dict, base: dict | None = None, idioma: str = "es", docs: str = DOCS_REGLAS) -> str:
    t = T[idioma]
    hallazgos = resultado.get("hallazgos", [])
    r = resultado.get("resumen", {})
    semaforo = r.get("semaforo", "verde")
    L = [f"## {t['titulo']}", "",
         f"**{t['semaforo']}: {t[semaforo]}**  ",
         t["conteos"].format(rojo=r.get("rojo", 0), amarillo=r.get("amarillo", 0),
                             verde=r.get("verde", 0), total=r.get("total", len(hallazgos))), ""]
    exc = [h for h in hallazgos if h.get("regla") in ("PQC-EXC-001", "PQC-EXC-002")]
    if exc:
        L += [f"### {t['exc_t']} ({len(exc)})", ""]
        L += [f"- {_celda(h.get('explicacion_en' if idioma == 'en' else 'explicacion_es') or h.get('objetivo', ''))}" for h in exc[:MAX_FILAS]]
        L.append("")
    if base is not None:
        comp = comparar(base.get("hallazgos", []), hallazgos)
        L += [t["comparacion"].format(**{k: len(v) for k, v in comp.items()}), ""]
        nuevos = rojos_nuevos(comp, hallazgos)
        L += [f"### {t['nuevos_t']} ({len(nuevos)})", ""]
        L += _tabla(nuevos, idioma, t) if nuevos else [t["sin_nuevos"]]
        if comp["cambiaron"]:
            L += ["", f"### {t['cambiaron_t']} ({len(comp['cambiaron'])})", "",
                  "| " + " | ".join(t["cab_cambio"]) + " |", "|" + "---|" * len(t["cab_cambio"])]
            for c in comp["cambiaron"][:MAX_FILAS]:
                L.append(f"| {_celda(c['ahora']['regla'])} | `{md_codigo(c['archivo'], 140)}` | {c['ahora'].get('linea') or '-'} "
                         f"| {_celda(c['antes']['algoritmo'])} ({c['antes']['nivel']}) "
                         f"| {_celda(c['ahora']['algoritmo'])} ({c['ahora']['nivel']}) "
                         f"| {t['si'] if c['mejoro'] else t['no']} |")
    else:
        rojos = sorted((h for h in hallazgos if h.get("nivel") == "rojo"), key=_clave)
        L += [t["sin_base"], "", f"### {t['rojos_t']} ({len(rojos)})", ""]
        L += _tabla(rojos, idioma, t) if rojos else [t["sin_nuevos"]]
    L += ["", f"[{t['reglas']}]({docs})", "", f"> {t['aviso']}", ""]
    return "\n".join(L)


def registrar(sub) -> None:
    p = sub.add_parser("resumen-pr", help="Resumen en Markdown para el PR / $GITHUB_STEP_SUMMARY (sin código)")
    p.add_argument("--resultados", required=True, metavar="RESULTADO.json", help="resultado de `pqc-scan codigo --json`")
    p.add_argument("--base", metavar="BASE.json", help="resultado del escaneo completo de la rama base, para marcar lo nuevo")
    p.add_argument("--idioma", choices=["es", "en"], default="es")
    p.add_argument("--docs-reglas", default=DOCS_REGLAS, help="enlace relativo a la documentación de reglas")
    p.add_argument("--salida", metavar="ARCHIVO.md", help="escribe aquí (por defecto, en pantalla)")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> int:
    resultado = cargar_json_tope(args.resultados)
    base = None
    if args.base:
        base = cargar_json_tope(args.base)
    texto = generar(resultado, base, args.idioma, args.docs_reglas)
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as f:
            f.write(texto)
    else:
        sys.stdout.write(texto)
    return 0  # el resumen nunca hace fallar el job: eso lo decide `pqc-scan codigo`
