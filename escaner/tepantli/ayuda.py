"""Generador de `escaner/COMANDOS.md` a partir del parser real de argparse.

Recorre todos los comandos y subcomandos (arreglar tls/ssh/pendientes/certificado,
seguimiento listar/pendientes/marcar, historial guardar…) y escribe, en español:
para qué sirve, uso, opciones con su ayuda y un ejemplo corto.

Regenerar:
    cd escaner && PYTHONPATH=. python -m tepantli ayuda --formato md --salida COMANDOS.md

No usa red.
"""
from __future__ import annotations

import argparse
import pathlib
import sys

COMO_REGENERAR = "cd escaner && PYTHONPATH=. python -m tepantli ayuda --formato md --salida COMANDOS.md"

# Un ejemplo corto por comando. Los comandos nuevos sin ejemplo salen con `--help` y la prueba avisa.
EJEMPLOS = {
    "codigo": "pqc-scan codigo . --json pqc.json",
    "laboratorio": "pqc-scan laboratorio",
    "imagen": "docker save mi-app:1.0 -o mi-app.tar && pqc-scan imagen mi-app.tar --json pqc-imagen.json",
    "red": "pqc-scan red servidor.ejemplo.com:443 --versiones",
    "importar": "pqc-scan importar testssl-resultado.json --json pqc-importado.json",
    "historial": "pqc-scan historial guardar pqc.json",
    "historial guardar": "pqc-scan historial guardar pqc.json",
    "panel": "pqc-scan panel --salida panel.html",
    "resumen": "pqc-scan resumen pqc.json --html resumen.html",
    "correos": "pqc-scan correos --carpeta correos proveedores.json",
    "avance": "pqc-scan avance --help",
    "reglas": "pqc-scan reglas",
    "reporte-tecnico": "pqc-scan reporte-tecnico pqc.json --help",
    "reporte-eua": "pqc-scan reporte-eua pqc.json --salida reporte-eua",
    "guia-proveedores": "pqc-scan guia-proveedores --html guia.html",
    "cuestionario": "pqc-scan cuestionario pqc.json --html cuestionario.html",
    "entrada": "pqc-scan entrada --si fiscal,salud=25",
    "pregunta": "pqc-scan pregunta --help",
    "asistente": "pqc-scan asistente --help",
    "proveedores": "pqc-scan proveedores . --json proveedores.json",
    "arreglar": "pqc-scan arreglar tls nginx.conf",
    "arreglar tls": "pqc-scan arreglar tls nginx.conf",
    "arreglar servicios": "pqc-scan arreglar servicios postgresql.conf",
    "arreglar ssh": "pqc-scan arreglar ssh sshd_config",
    "arreglar pendientes": "pqc-scan arreglar pendientes",
    "arreglar vpn": "pqc-scan arreglar vpn swanctl.conf",
    "arreglar malla": "pqc-scan arreglar malla mesh-config.yaml",
    "arreglar dependencias": "pqc-scan arreglar dependencias vcpkg.json",
    "arreglar java": "pqc-scan arreglar java java.security",
    "arreglar iis": "pqc-scan arreglar iis",
    "arreglar plan": "pqc-scan arreglar plan --resultados RES.json --salida PLAN-DE-CAMBIO.md",
    "arreglar simular": "pqc-scan arreglar simular /etc/nginx/sites-enabled/tienda.conf --clientes clientes.csv",
    "arreglar codigo": "pqc-scan arreglar codigo servidor.go:42",
    "arreglar recetas": "pqc-scan arreglar recetas py-hashlib-sha1-md5 app.py --copia prueba",
    "hoja-de-ruta": "pqc-scan hoja-de-ruta --formato ics --salida hoja-de-ruta.ics",
    "verificar-manifiesto": "pqc-scan verificar-manifiesto .pqc/app",
    "verificar": "pqc-scan verificar app.zip",
    "evidencia": "pqc-scan evidencia antes.json --despues despues.json --salida evidencia-auditor",
    "cbom": "pqc-scan cbom --unir codigo.cdx.json red.cdx.json --salida empresa.cdx.json",
    "doctor": "pqc-scan doctor",
    "arreglar certificado": "pqc-scan arreglar certificado",
    "resumen-pr": "pqc-scan resumen-pr --help",
    "seguimiento": "pqc-scan seguimiento listar",
    "seguimiento listar": "pqc-scan seguimiento listar",
    "seguimiento pendientes": "pqc-scan seguimiento pendientes",
    "seguimiento marcar": "pqc-scan seguimiento marcar --help",
    "mcp": "pqc-scan mcp --raiz . --solo-lectura",
    "dominio": "pqc-scan dominio ejemplo.com",
    "ci": "pqc-scan ci --plantilla github",
    "gancho": "pqc-scan gancho instalar",
    "gancho instalar": "pqc-scan gancho instalar",
    "gancho quitar": "pqc-scan gancho quitar",
    "gancho probar": "pqc-scan gancho probar",
    "gancho ejecutar": "pqc-scan gancho ejecutar",
    "sbom": "pqc-scan sbom bom.json",
    "captura": "pqc-scan captura trafico.pcap --json",
    "politica": "pqc-scan politica ejemplo.mx --perfil intermedio",
    "app": "pqc-scan app --salida mi-app",
    "junta": "pqc-scan junta --salida carta-junta.html",
    "tareas": "pqc-scan tareas listar",
    "tareas listar": "pqc-scan tareas listar",
    "tareas cambiar": "pqc-scan tareas cambiar 3 --estado en_curso --responsable Ana --fecha-meta 2027-01-31",
    "tareas csv": "pqc-scan tareas csv --salida tareas.csv",
    "ayuda": "pqc-scan ayuda --formato md --salida COMANDOS.md",
}


def _una_linea(s: str) -> str:
    return " ".join(s.split())


def _hijos(parser: argparse.ArgumentParser):
    """(nombre, ayuda corta, subparser) de cada subcomando directo."""
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            ayudas = {c.dest: c.help or "" for c in a._choices_actions}
            return [(n, ayudas.get(n, ""), sp) for n, sp in a.choices.items()]
    return []


def _opciones(parser: argparse.ArgumentParser):
    filas = []
    for a in parser._actions:
        if isinstance(a, (argparse._HelpAction, argparse._SubParsersAction)):
            continue
        if a.option_strings:
            nombre = ", ".join(a.option_strings)
            if a.metavar or a.nargs != 0:
                m = a.metavar if a.metavar else (a.dest.upper() if a.choices is None else "{" + ",".join(map(str, a.choices)) + "}")
                if a.nargs != 0:
                    nombre += f" {m if isinstance(m, str) else ' '.join(m)}"
        else:
            nombre = a.metavar if isinstance(a.metavar, str) else a.dest
            nombre = f"{nombre} (posicional)"
        filas.append((nombre, _una_linea(a.help or "")))
    return filas


def _seccion(parser, ruta, ayuda_corta, nivel):
    nom = " ".join(ruta)
    out = [f"{'#' * nivel} `pqc-scan {nom}`", ""]
    desc = _una_linea(parser.description or ayuda_corta or "")
    if desc:
        out += [f"**Para qué sirve:** {desc}", ""]
    uso = _una_linea(parser.format_usage()).replace("usage: ", "").replace("uso: ", "")
    out += ["**Uso:**", "", "```", uso, "```", ""]
    ops = _opciones(parser)
    if ops:
        out += ["**Opciones:**", ""]
        for n, h in ops:
            out.append(f"- `{n}`" + (f": {h}" if h else ""))
        out.append("")
    hijos = _hijos(parser)
    if hijos:
        out += ["**Subcomandos:** " + ", ".join(f"`{n}`" for n, _, _ in hijos), ""]
    ej = EJEMPLOS.get(nom, f"pqc-scan {nom} --help")
    out += ["**Ejemplo:**", "", "```bash", ej, "```", ""]
    for n, h, sp in hijos:
        out += _seccion(sp, ruta + [n], h, nivel + 1)
    return out


def generar_md(parser: argparse.ArgumentParser) -> str:
    out = [
        "# Comandos de `pqc-scan`",
        "",
        "Generado de la ayuda real de cada comando. **No lo edites a mano.** Para regenerarlo:",
        "",
        "```bash",
        COMO_REGENERAR,
        "```",
        "",
        "Tu código nunca sale de tu computadora. Los comandos que usan la red (`red`, `dominio`) solo se conectan a lo que tú escribes. "
        "Los reportes son inventario y plan de migración; no son una certificación ni garantía de cumplimiento legal.",
        "",
        "Todos los comandos aceptan `-h` o `--help`.",
        "",
        "## Índice",
        "",
    ]
    hijos = _hijos(parser)
    for n, h, _ in hijos:
        out.append(f"- [`{n}`](#pqc-scan-{n}): {_una_linea(h)}")
    out.append("")
    for n, h, sp in hijos:
        out += _seccion(sp, [n], h, 2)
    return "\n".join(out).rstrip() + "\n"


def comandos_sin_ejemplo(parser) -> list[str]:
    faltan = []

    def rec(p, ruta):
        for n, _, sp in _hijos(p):
            r = ruta + [n]
            if " ".join(r) not in EJEMPLOS:
                faltan.append(" ".join(r))
            rec(sp, r)

    rec(parser, [])
    return faltan


def _ejecutar(args) -> int:
    from tepantli.cli import construir_parser

    texto = generar_md(construir_parser())
    if args.salida:
        pathlib.Path(args.salida).write_text(texto, encoding="utf-8")
        print(f"Escrito {args.salida}")
    else:
        sys.stdout.write(texto)
    return 0


def registrar(sub) -> None:
    g = sub.add_parser("ayuda", help="Genera la lista de comandos con su ayuda (escaner/COMANDOS.md)")
    g.add_argument("--formato", choices=["md"], default="md", help="formato de salida (solo md)")
    g.add_argument("--salida", help="archivo de salida (si no, imprime en pantalla)")
    g.set_defaults(ejecutar=_ejecutar)
