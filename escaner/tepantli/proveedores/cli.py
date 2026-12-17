"""Subcomando `pqc-scan proveedores [RUTA] [--resultados a.json ...] [--base B] [--json S]`.

Detecta qué proveedores usa la empresa (SAT/PAC, banco, nube, correo…) y su
postura postcuántica según la base `datos/proveedores-mx.json`. Todo local.
"""
from __future__ import annotations

import json
from ..seguro import cargar_json_tope
import sys

from ..modelo import NIVELES, Resultado
from .base import cargar
from .detector import detectar


def registrar(sub) -> None:
    p = sub.add_parser(
        "proveedores",
        help="Detecta qué proveedores usa la empresa y si tienen plan postcuántico.",
        description="Busca dominios, paquetes y palabras pista de proveedores (SAT, PAC, bancos, nube…) "
                    "en una carpeta y/o en resultados de pqc-scan. No usa internet.",
    )
    p.add_argument("ruta", nargs="?", help="carpeta de código a revisar (opcional si das --resultados)")
    p.add_argument("--resultados", nargs="+", default=[], metavar="JSON",
                   help="uno o más resultados de pqc-scan (codigo, red, manual)")
    p.add_argument("--base", help="base de proveedores (por defecto: datos/proveedores-mx.json)")
    p.add_argument("--json", metavar="SALIDA", help="guarda el resultado en JSON")
    p.add_argument("--excluir", action="append", default=[], metavar="PATRON",
                   help="patrón de rutas a ignorar (se puede repetir)")
    p.add_argument("--falla-en", choices=("rojo", "amarillo", "nunca"), default="nunca",
                   help="nivel desde el que se sale con código 1 (por defecto: nunca)")
    p.set_defaults(ejecutar=ejecutar)


def _imprimir(res: Resultado, avisos: list[str]) -> None:
    for a in avisos:
        print(f"Aviso: {a}", file=sys.stderr)
    r = res.resumen()
    if not res.hallazgos:
        print("No encontré proveedores de la base en lo que revisé.")
        return
    print(f"Proveedores detectados: {r['total']}  (rojo {r['rojo']}, amarillo {r['amarillo']}, verde {r['verde']})")
    for h in res.hallazgos:
        ev = h.evidencia
        liga = " · ligado a criptografía vieja" if ev.get("ligado_a_cripto_vieja") else ""
        print(f"[{h.nivel.upper()}] {h.algoritmo} ({ev['tipo']}, {ev['estado_pq']}){liga}")
        for p in ev["pistas"][:3]:
            donde = p.get("archivo") or p.get("objetivo") or ""
            if p.get("linea"):
                donde += f":{p['linea']}"
            print(f"    pista ({p['por']}): {donde}")
        if ev.get("pistas_total", 0) > 3:
            print(f"    … y {ev['pistas_total'] - 3} pistas más")
        print(f"    Qué hacer: {h.arreglo_es}")


def ejecutar(args) -> int:
    if not args.ruta and not args.resultados:
        raise ValueError("da una carpeta o al menos un --resultados")
    base = cargar(args.base)
    resultados = []
    for ruta in args.resultados:
        resultados.append(cargar_json_tope(ruta))
    res = detectar(base, carpeta=args.ruta, resultados=resultados, excluir=args.excluir)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            f.write(res.a_json())
    _imprimir(res, base.avisos)
    if args.falla_en == "nunca":
        return 0
    peor = NIVELES.index(res.resumen()["semaforo"])
    return 1 if peor >= NIVELES.index(args.falla_en) else 0
