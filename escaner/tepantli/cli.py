"""CLI `pqc-scan`.

Subcomandos:
  pqc-scan codigo RUTA [--diff BASE] [--json SALIDA] [--falla-en rojo|amarillo]
  pqc-scan imagen ARCHIVO.tar [--json SALIDA]   (imagen de contenedor: docker save u OCI, sin Docker ni red)
  pqc-scan red HOST[:PUERTO] ... [--archivo-cert ARCHIVO ...] [--json SALIDA]
  pqc-scan dominio EJEMPLO.COM [--puerto 443] [--json] [--idioma es|en]
  pqc-scan historial guardar RESULTADO.json [--carpeta .pqc/historial]
  pqc-scan panel [--carpeta .pqc/historial] [--salida panel.html]
  pqc-scan app [--resultados A.json ...] [--historial .pqc/historial] [--salida .pqc/app]
  pqc-scan seguimiento listar|pendientes|marcar ID ...   (seguimiento de proveedores, local)
  pqc-scan sbom ARCHIVO [--json] [--idioma es|en]   (SBOM CycloneDX/SPDX con las reglas de dependencias)
  pqc-scan mcp [--raiz CARPETA]   (servidor MCP por stdio para la IA del programador)

Código de salida: 0 si no hay hallazgos al nivel de --falla-en o peor; 1 si sí
(así la GitHub Action / GitLab CI marca el PR en rojo); 2 si hubo error.

Cada módulo registra su subcomando con `registrar(subparsers)` y una función
`ejecutar(args) -> Resultado | int`.
"""
from __future__ import annotations

import argparse
import importlib
import os
import sys

from . import idioma_cli
from .modelo import CODIGO_SALIDA_GRIS, NIVELES, Resultado
from .seguro import JsonDemasiado
from .texto_seguro import salida_segura

MODULOS = ("tepantli.codigo.cli", "tepantli.codigo.imagen_cli", "tepantli.red.cli", "tepantli.red.importar", "tepantli.historial.cli",
           "tepantli.reportes.cli", "tepantli.reportes.calendario", "tepantli.reportes.cbom_unir", "tepantli.reportes.manifiesto", "tepantli.reportes.evidencia", "tepantli.reportes.guia_proveedores", "tepantli.reportes.cuestionario", "tepantli.reportes.entrada", "tepantli.asistente.cli",
           "tepantli.proveedores.cli", "tepantli.migracion.cli",
           "tepantli.reportes.resumen_pr", "tepantli.seguimiento.cli", "tepantli.mcp.cli", "tepantli.red.dominio",
           "tepantli.app.cli", "tepantli.app.junta", "tepantli.app.tareas", "tepantli.gancho", "tepantli.red.captura", "tepantli.red.laboratorio", "tepantli.red.politica", "tepantli.doctor", "tepantli.codigo.sbom", "tepantli.ci", "tepantli.verificar")


_SIN_CRYPTO: list[str] = []      # módulos que no cargaron porque falta `cryptography`

_MSG_SIN_CRYPTO = {
    "es": "falta la librería «cryptography», que probablemente necesita el comando «{cmd}» (lee certificados y llaves; si el nombre está mal, mira `pqc-scan ayuda`). Instálala con: pip install cryptography. Con `python3 pqc-scan.pyz` no viene incluida. Revisa tu equipo con: pqc-scan doctor.",
    "en": "the «cryptography» library is missing; command «{cmd}» probably needs it (it reads certificates and keys; if the name is wrong, see `pqc-scan ayuda`). Install it with: pip install cryptography. It is not bundled in `python3 pqc-scan.pyz`. Check your machine with: pqc-scan doctor.",
}


def _imprimir(res: Resultado, idioma: str = "es") -> None:
    r = res.resumen()
    L = idioma_cli.rotulos(idioma)
    print(f"{L['semaforo']}: {L[r['semaforo']]}  ({L['n_rojo']} {r['rojo']}, {L['n_amarillo']} {r['amarillo']}, {L['n_verde']} {r['verde']})")
    for h in res.hallazgos:
        donde = f"{h.archivo}:{h.linea}" if h.archivo else (h.objetivo or "")
        print(f"[{L[h.nivel].upper() if idioma == 'en' else h.nivel.upper()}] {h.regla} {h.algoritmo} — {donde}")
        if idioma == "en":
            print(f"    {L['que_pasa']}: {h.explicacion_en or h.explicacion_es}")
            print(f"    {L['como']}: {h.arreglo_en or h.arreglo_es}")
        else:
            print(f"    {L['que_pasa']}: {h.explicacion_es}")
            print(f"    {L['como']}: {h.arreglo_es}")


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("tepantli")
    except Exception:  # noqa: BLE001  (sin metadatos, p. ej. .pyz: no se inventa nada)
        return "desconocida / unknown"


def construir_parser(idioma: str = "es") -> argparse.ArgumentParser:
    """Arma el parser completo (lo usa también `pqc-scan ayuda` para generar COMANDOS.md, siempre en español)."""
    idioma_cli.instalar_argparse(idioma)
    p = argparse.ArgumentParser(prog="pqc-scan", description="Encuentra criptografía vieja (no postcuántica).")
    p.add_argument("--version", action="version", version=f"pqc-scan {_version()}",
                   help="Muestra la versión y sale.")
    sub = p.add_subparsers(dest="comando", required=True)
    for nombre in MODULOS:
        try:
            importlib.import_module(nombre).registrar(sub)
        except ModuleNotFoundError as e:
            if (e.name or "").split(".")[0] == "cryptography":
                _SIN_CRYPTO.append(nombre)   # R26.3: falta cryptography; se avisa claro en _main
            # si no, el módulo todavía no está construido
    importlib.import_module("tepantli.ayuda").registrar(sub)
    return idioma_cli.traducir_parser(p, idioma)


def _salida_utf8_en_windows() -> None:
    """R33 (O-039): en Windows, con stdout/stderr redirigidos (pipe, archivo, CI) Python usa la página de códigos
    local (cp1252) y revienta o escribe bytes que no son UTF-8 con los acentos. La consola interactiva ya es Unicode."""
    if sys.platform != "win32":
        return
    for flujo in (sys.stdout, sys.stderr):
        try:
            if not flujo.isatty():
                flujo.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _salida_utf8_en_windows()
    # R19.47: lo que se imprime (nombres de archivo de un repo ajeno, mensajes de error) nunca lleva escapes ANSI ni controles
    try:
        with salida_segura():
            return _main(argv)
    except BrokenPipeError:
        # `pqc-scan codigo . | head`: quien lee cerró la tubería. No es un error: sin traceback (se apaga stdout).
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0


def _main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    idioma = idioma_cli.resolver(argv)
    p = construir_parser(idioma)
    argv = idioma_cli.preparar_argv(p, argv)
    if _SIN_CRYPTO:
        cmd = next((a for a in argv if not a.startswith("-")), "")
        elegidos = {c for a in p._actions if isinstance(a, argparse._SubParsersAction) for c in a.choices}
        if cmd and cmd not in elegidos:
            print(f"{idioma_cli.rotulos(idioma)['error']}: {_MSG_SIN_CRYPTO.get(idioma, _MSG_SIN_CRYPTO['es']).format(cmd=cmd)}", file=sys.stderr)
            return 2
    args = p.parse_args(argv)
    if hasattr(args, "idioma") and not any(a == "--idioma" or a.startswith("--idioma=") for a in argv):
        args.idioma = idioma          # PQC_IDIOMA vale también para los comandos que ya tenían --idioma
    args._idioma = idioma
    try:
        with idioma_cli.salida_en(idioma):
            salida = args.ejecutar(args)
    except Exception as e:  # noqa: BLE001
        if isinstance(e, ModuleNotFoundError) and (e.name or "").split(".")[0] == "cryptography":
            msg = _MSG_SIN_CRYPTO.get(idioma, _MSG_SIN_CRYPTO["es"]).format(cmd=getattr(args, "comando", "?"))
        elif isinstance(e, JsonDemasiado):   # R42 (O-088): archivo JSON enorme o muy anidado
            msg = e.en if idioma == "en" else e.es
        else:
            msg = idioma_cli.traducir_error(str(e), idioma)
        print(f"{idioma_cli.rotulos(idioma)['error']}: {msg}", file=sys.stderr)
        return 2
    if isinstance(salida, int):
        return salida
    res: Resultado = salida
    if getattr(args, "json", None):
        with open(args.json, "w", encoding="utf-8") as f:
            f.write(res.a_json(incluir_fragmento=getattr(args, "incluir_fragmento", False)))
    with idioma_cli.salida_en(idioma):
        _imprimir(res, idioma)
    umbral = getattr(args, "falla_en", "rojo")
    peor = NIVELES.index(res.resumen()["semaforo"])
    if peor >= NIVELES.index(umbral):
        return 1
    if getattr(args, "fallar_con", None):      # R35.6: misma letra A–E del reporte del dueño (sin duplicar la lógica)
        from .reportes.letra import evaluar_fallar_con
        from .reportes.resumen import resumen_dueno
        codigo, aviso = evaluar_fallar_con(resumen_dueno([res.a_dict()]).get("letra"), args.fallar_con, idioma)
        if aviso:
            print(aviso, file=sys.stderr)
        if codigo:
            return codigo
    # R35 #9: «no se pudo confirmar» (gris) en una revisión de red: nunca sale 0 (no se puede decir que quedó bien)
    return CODIGO_SALIDA_GRIS if res.tipo in ("red", "politica") and res.hay_gris() else 0


if __name__ == "__main__":
    sys.exit(main())
