"""Subcomando `pqc-scan mcp [--raiz CARPETA]`: arranca el servidor MCP por stdio.

Lo lanza el cliente MCP (Claude Code, Codex, etc.); no se usa a mano. Habla
JSON-RPC por stdin/stdout y solo trabaja dentro de --raiz. No usa la red.
"""
from __future__ import annotations

import argparse
import sys


def registrar(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "mcp",
        help="Servidor MCP local (stdio) para conectar pqc-scan con la IA del programador.",
        description="Servidor MCP por stdio. Solo trabaja dentro de --raiz; no usa la red; "
                    "por defecto no pasa el texto del código a la IA.",
    )
    p.add_argument("--raiz", default=".", help="única carpeta que se puede revisar (por defecto: la actual)")
    p.add_argument("--instrucciones", action="store_true",
                   help="imprime un bloque de texto para pegar en CLAUDE.md o AGENTS.md y termina (no arranca el servidor)")
    p.add_argument("--idioma", choices=["es", "en"], default="es", help="idioma de --instrucciones (por defecto: es)")
    p.add_argument("--cliente", choices=["claude", "codex", "cursor", "vscode", "gemini", "windsurf", "zed", "jetbrains", "cline"],
                   help="imprime un ejemplo de configuración para ese cliente MCP y termina (con --instrucciones, "
                        "imprime también el bloque de instrucciones)")
    p.add_argument("--solo-lectura", action="store_true", dest="solo_lectura",
                   help="servidor de solo lectura (recomendado para empezar): rechaza cualquier herramienta que escriba "
                        "(arreglar_tls y arreglos_pendientes solo proponen, `aplicar` no existe; arreglos_servicios ya es solo propuesta y sigue disponible)")
    p.add_argument("--probar", action="store_true",
                   help="arranca el servidor como subproceso, hace el saludo MCP (initialize, tools/list, resources/list) "
                        "y dice si está listo para conectar a tu IA; no cambia nada")
    p.set_defaults(ejecutar=ejecutar)


def ejecutar(args: argparse.Namespace) -> int:
    from pathlib import Path

    if args.probar:
        from .probar import probar
        ok, lineas = probar(args.raiz, args.idioma, solo_lectura=args.solo_lectura)
        sys.stdout.write("\n".join(lineas) + "\n")
        return 0 if ok else 1

    if args.cliente or args.instrucciones:
        if args.cliente:
            from .clientes import texto_cliente
            sys.stdout.write(texto_cliente(args.cliente, args.idioma))
        if args.instrucciones:
            from .prompts import bloque_instrucciones
            if args.cliente:
                sys.stdout.write("\n")
            sys.stdout.write(bloque_instrucciones(args.idioma))
        return 0

    from . import crear_servidor
    servidor = crear_servidor(args.raiz, solo_lectura=args.solo_lectura)
    print(f"pqc-scan mcp: listo{' en SOLO LECTURA' if args.solo_lectura else ''} (raíz: {Path(args.raiz).resolve()}). Esperando al cliente por stdio.",
          file=sys.stderr)
    try:
        servidor.correr(sys.stdin.buffer, sys.stdout.buffer)
    except KeyboardInterrupt:
        pass
    return 0
