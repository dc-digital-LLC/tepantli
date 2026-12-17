"""`pqc-scan mcp --probar`: saludo MCP local de prueba para comprobar la instalación (R8.9).

Arranca el servidor MCP como subproceso (por stdio, sin red), hace initialize →
notifications/initialized → tools/list → resources/list y dice si está listo para
conectarlo a tu IA o qué falló. No cambia nada ni escribe archivos.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ESPERADAS = {"escanear", "explicar_hallazgo", "sugerir_cambio", "reverificar", "arreglar_tls", "arreglos_servicios", "doctor", "gancho_probar"}
TEXTOS = {
    "es": {"ok": "Listo para conectar a tu IA.", "mal": "No está listo: {por_que}",
           "paso": "Paso", "cmd": "Siguiente paso: registra `pqc-scan mcp --raiz . --solo-lectura` en tu cliente (pqc-scan mcp --cliente claude|codex|cursor|vscode|gemini|windsurf|zed|jetbrains|cline muestra cómo)."},
    "en": {"ok": "Ready to connect to your AI.", "mal": "Not ready: {por_que}",
           "paso": "Step", "cmd": "Next: register `pqc-scan mcp --raiz . --solo-lectura` in your client (pqc-scan mcp --cliente claude|codex|cursor|vscode|gemini|windsurf|zed|jetbrains|cline shows how)."},
}


def probar(raiz: str = ".", idioma: str = "es", timeout: float = 30.0, solo_lectura: bool = False) -> tuple[bool, list[str]]:
    """Devuelve (ok, líneas de texto)."""
    t = TEXTOS[idioma]
    paquete = Path(__file__).resolve().parents[2]  # carpeta que contiene `tepantli`
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(paquete), env.get("PYTHONPATH", "")]))
    mensajes = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "pqc-scan-probar", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
    ]
    entrada = "".join(json.dumps(m) + "\n" for m in mensajes).encode("utf-8")
    lineas: list[str] = []

    def falla(por_que: str):
        lineas.append(t["mal"].format(por_que=por_que))
        return False, lineas

    try:
        p = subprocess.run([sys.executable, "-m", "tepantli", "mcp", "--raiz", str(raiz), *(["--solo-lectura"] if solo_lectura else [])], input=entrada,
                           capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return falla(f"el servidor no contestó en {int(timeout)} s.")
    except OSError as e:
        return falla(f"no se pudo arrancar el servidor ({e.strerror or e}).")
    respuestas = {}
    for linea in p.stdout.splitlines():
        try:
            m = json.loads(linea)
        except json.JSONDecodeError:
            return falla("el servidor escribió algo que no es JSON en la salida estándar.")
        if isinstance(m, dict) and "id" in m:
            respuestas[m["id"]] = m
    if p.returncode != 0:
        return falla(f"el servidor terminó con código {p.returncode}: {p.stderr.decode('utf-8', 'replace').strip()[-200:]}")
    r1 = respuestas.get(1, {}).get("result")
    if not r1 or "serverInfo" not in r1 or "tools" not in r1.get("capabilities", {}):
        return falla("el saludo (initialize) no trajo serverInfo y capabilities.tools.")
    lineas.append(f"{t['paso']} 1 initialize: ok ({r1['serverInfo']['name']} {r1['serverInfo'].get('version', '')}, protocolo {r1['protocolVersion']})")
    r2 = respuestas.get(2, {}).get("result")
    nombres = {h.get("name") for h in (r2 or {}).get("tools", [])}
    if not ESPERADAS <= nombres:
        return falla(f"tools/list no trajo todas las herramientas (faltan: {', '.join(sorted(ESPERADAS - nombres)) or '?'}).")
    lineas.append(f"{t['paso']} 2 tools/list: ok ({len(nombres)} herramientas)")
    if "resources" in r1.get("capabilities", {}):  # si anuncia recursos, tienen que contestar
        r3 = respuestas.get(3, {}).get("result")
        if not r3 or not r3.get("resources"):
            return falla("resources/list no trajo recursos.")
        lineas.append(f"{t['paso']} 3 resources/list: ok ({len(r3['resources'])} recursos)")
    else:
        lineas.append(f"{t['paso']} 3 resources/list: se omite (esta versión no anuncia recursos)")
    if solo_lectura:
        if not r1["serverInfo"].get("readOnly"):
            return falla("el servidor no anunció el modo solo lectura.")
        lineas.append(f"{t['paso']} 4 solo lectura: ok (anunciado en serverInfo)")
    lineas += [t["ok"], t["cmd"]]
    return True, lineas
