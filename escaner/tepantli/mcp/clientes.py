"""Ejemplos de configuración del servidor `pqc-scan mcp` para cada cliente MCP (R7.7).

Solo texto: no instala nada, no toca la configuración real de nadie y no usa la red.
Cada cliente lleva su archivo, formato, ejemplo, fuente oficial y fecha. Lo que no se
pudo confirmar en la documentación oficial queda marcado "por confirmar".
"""
from __future__ import annotations

FECHA = "2026-12-11"

CLIENTES: dict[str, dict] = {
    "claude": {
        "nombre": "Claude Code",
        "archivo": ".mcp.json (proyecto) o `claude mcp add`",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "mcpServers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n'
                   '      "args": ["mcp", "--raiz", ".", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": "claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz . --solo-lectura",
        "fuente": "code.claude.com/docs/en/mcp; CHANGELOG de anthropics/claude-code 2.1.346 (`.mcp.json` con campo `mcpServers`, `claude mcp add NOMBRE -- COMANDO`)",
        "estado": "confirmado el `.mcp.json` y la forma `-- COMANDO`; la bandera `--transport stdio`: por confirmar (no se pudo releer la página oficial)",
        "nota_es": "Probado con Claude Code 2.1.346 (Connected). En `.mcp.json` Claude Code pide aprobarlo la primera vez.",
        "nota_en": "Tested with Claude Code 2.1.346 (Connected). Claude Code asks you to approve a project `.mcp.json` the first time.",
    },
    "codex": {
        "nombre": "Codex CLI",
        "archivo": "~/.codex/config.toml (global) o .codex/config.toml (proyecto, solo en proyectos de confianza)",
        "formato": "TOML",
        "lenguaje": "toml",
        "ejemplo": '[mcp_servers.pqc-scan]\ncommand = "pqc-scan"\nargs = ["mcp", "--raiz", ".", "--solo-lectura"]\n',
        "comando": "codex mcp add pqc-scan -- pqc-scan mcp --raiz . --solo-lectura",
        "fuente": "developers.openai.com/codex/mcp (redirige a learn.chatgpt.com/docs/extend/mcp); código: openai/codex, commit 002f775, codex-rs/config/src/mcp_types.rs (campos command, args, env, cwd, startup_timeout_sec, enabled)",
        "estado": "confirmado el formato y la carpeta de arranque; sin probar con Codex instalado",
        "nota_es": "Tabla `[mcp_servers.NOMBRE]` con `command`, `args`, y opcionales `env`, `cwd`, `startup_timeout_sec`, `enabled`. "
                   "`cwd` es la carpeta desde la que arranca el servidor (la documentación no da valor por defecto; en el código de Codex, sin `cwd` arranca en la carpeta desde la que corre Codex). Con `--raiz .` en `.codex/config.toml` de un proyecto funciona si abres Codex en ese proyecto; en el `config.toml` global usa una ruta absoluta en `--raiz` o pon `cwd`.",
        "nota_en": "Table `[mcp_servers.NAME]` with `command`, `args`, and optional `env`, `cwd`, `startup_timeout_sec`, `enabled`. "
                   "`cwd` is the folder the server starts from (the docs give no default; in Codex source, without `cwd` it starts in the folder Codex itself runs from). `--raiz .` in a project `.codex/config.toml` works if you open Codex in that project; in the global `config.toml` use an absolute path in `--raiz` or set `cwd`.",
    },
    "cursor": {
        "nombre": "Cursor",
        "archivo": ".cursor/mcp.json (proyecto) o ~/.cursor/mcp.json (global)",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "mcpServers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n'
                   '      "args": ["mcp", "--raiz", ".", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": None,
        "fuente": "cursor.com/docs/mcp (hoy redirige a docs.grok.com/build/agents-window/mcp, que NO es la documentación de Cursor)",
        "estado": "por confirmar",
        "nota_es": "POR CONFIRMAR en la documentación oficial de Cursor: las páginas de cursor.com/docs redirigieron a otro sitio (docs.grok.com) "
                   "y no se pudo leer la de Cursor. La ruta `.cursor/mcp.json` y el campo `mcpServers` coinciden con lo que ese otro sitio "
                   "dice leer por compatibilidad, pero no es fuente oficial de Cursor. Si tu versión pide `\"type\": \"stdio\"`, agrégalo.",
        "nota_en": "TO BE CONFIRMED in Cursor's official documentation: the cursor.com/docs pages redirected to another site (docs.grok.com) "
                   "and Cursor's own page could not be read. The `.cursor/mcp.json` path and the `mcpServers` key match what that other site "
                   "says it reads for compatibility, but it is not an official Cursor source. If your version asks for `\"type\": \"stdio\"`, add it.",
    },
    "vscode": {
        "nombre": "VS Code",
        "archivo": ".vscode/mcp.json (espacio de trabajo) o el `mcp.json` de tu perfil (comando «MCP: Open User Configuration»)",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "servers": {\n    "pqc-scan": {\n      "type": "stdio",\n      "command": "pqc-scan",\n'
                   '      "args": ["mcp", "--raiz", "${workspaceFolder}", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": None,
        "fuente": "code.visualstudio.com/docs/agents/reference/mcp-configuration (repo microsoft/vscode-docs, commit 4a7b499, aprobado 2026-12-09)",
        "estado": "confirmado el formato; sin probar en VS Code",
        "nota_es": "El campo raíz es `servers` (no `mcpServers`); `type` es obligatorio. `${workspaceFolder}` es una variable documentada. "
                   "También: comando «MCP: Add Server» → «Command (stdio)» (code.visualstudio.com/docs/agent-customization/mcp-servers). "
                   "VS Code te pide confiar en el servidor la primera vez."
                   " AVISO: la documentación de VS Code (2026-12-09) dice que para configuraciones NUEVAS de Copilot se usa `.mcp.json` en la raíz del proyecto (con `mcpServers`; requiere activar un ajuste experimental) o `~/.copilot/mcp-config.json`, y que `.vscode/mcp.json` es el formato `servers` administrado por el editor (arriba). Ese cambio de Copilot está por confirmar con una prueba real; el ejemplo de arriba sigue siendo el formato documentado de `.vscode/mcp.json`.",
        "nota_en": "The root key is `servers` (not `mcpServers`); `type` is required. `${workspaceFolder}` is a documented variable. "
                   "Also: the \"MCP: Add Server\" command → \"Command (stdio)\" (code.visualstudio.com/docs/agent-customization/mcp-servers). "
                   "VS Code asks you to trust the server the first time."
                   " NOTE: VS Code's documentation (2026-12-09) says NEW Copilot configurations use `.mcp.json` at the workspace root (with `mcpServers`; needs an experimental setting) or `~/.copilot/mcp-config.json`, and that `.vscode/mcp.json` is the editor-managed `servers` format (above). That Copilot change is still to be confirmed with a real test; the example above remains the documented `.vscode/mcp.json` format.",
    },
    "gemini": {
        "nombre": "Gemini CLI",
        "fecha": "2026-12-13",
        "archivo": ".gemini/settings.json (proyecto) o ~/.gemini/settings.json (usuario)",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "mcpServers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n      "args": ["mcp", "--raiz", ".", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": "gemini mcp add pqc-scan pqc-scan mcp --raiz . --solo-lectura",
        "fuente": "github.com/google-gemini/gemini-cli, docs/tools/mcp-server.md (rama main; `gemini mcp add [opciones] <nombre> <comandoOUrl> [args...]`, `mcpServers` con command, args, cwd, trust)",
        "estado": "confirmado el formato y las dos rutas de `gemini mcp add` (ámbito proyecto por defecto, `-s user` para usuario); sin probar con Gemini CLI instalado; la línea de comandos con argumentos que empiezan con `--`: por confirmar (si falla, usa el JSON)",
        "nota_es": "Campo raíz `mcpServers`. Opcionales documentados: `cwd`, `trust` (por defecto `false`; NO lo pongas en `true`: salta las confirmaciones de herramientas), `env`. "
                   "La documentación no dice desde qué carpeta arranca el servidor: si dudas, pon una ruta absoluta en `--raiz` o usa `cwd`.",
        "nota_en": "Root key `mcpServers`. Documented optional fields: `cwd`, `trust` (default `false`; do NOT set it to `true`: it skips tool confirmations), `env`. "
                   "The documentation does not say which folder the server starts from: if unsure, use an absolute path in `--raiz` or set `cwd`.",
    },
    "windsurf": {
        "nombre": "Windsurf",
        "fecha": "2026-12-13",
        "archivo": "el archivo que abre la acción «Open MCP config file» de Cascade (según la documentación: ~/.config/devin/mcp_config.json en macOS y Linux, %AppData%/devin/mcp_config.json en Windows; el editor también descubre ~/.codeium/windsurf/mcp_config.json)",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "mcpServers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n      "args": ["mcp", "--raiz", ".", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": None,
        "fuente": "docs.windsurf.com/windsurf/cascade/mcp (redirige a docs.devin.ai/windsurf/plugins/cascade/mcp; `mcpServers` con command, args, env)",
        "estado": "formato confirmado; la RUTA exacta por confirmar: la documentación nombra dos archivos distintos (devin y codeium/windsurf) y no habla de configuración por proyecto; sin probar con Windsurf instalado",
        "nota_es": "POR CONFIRMAR la ruta: usa la acción «Open MCP config file» de Cascade para abrir el archivo correcto de tu versión. "
                   "Los servidores stdio no usan OAuth; la documentación admite variables de entorno en command, args y env (sintaxis «env:NOMBRE» entre llaves, con signo de pesos delante). Como no hay configuración por proyecto documentada, pon una ruta absoluta en `--raiz`.",
        "nota_en": "TO BE CONFIRMED path: use Cascade's \"Open MCP config file\" action to open the right file for your version. "
                   "Stdio servers do not use OAuth; the documentation allows environment variables in command, args and env (syntax \"env:NAME\" inside braces, preceded by a dollar sign). No per-project config is documented, so put an absolute path in `--raiz`.",
    },
    "zed": {
        "nombre": "Zed",
        "fecha": "2026-12-13",
        "archivo": "el settings.json de Zed (ábrelo con la acción «zed: open settings file»); la ruta exacta por sistema y la configuración por proyecto: por confirmar",
        "formato": "JSON (llave `context_servers` dentro de settings.json)",
        "lenguaje": "json",
        "ejemplo": '{\n  "context_servers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n      "args": ["mcp", "--raiz", ".", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": None,
        "fuente": "zed.dev/docs/ai/mcp (llave `context_servers`, servidor local con command, args, env)",
        "estado": "formato confirmado; ruta del archivo y configuración por proyecto por confirmar (la página no las da); sin probar con Zed instalado",
        "nota_es": "Agrega la llave `context_servers` a tu settings.json (júntala con lo que ya tengas; no pegues otro `{}` raíz). Servidor local: `command`, `args`, `env`. "
                   "No se confirmó desde qué carpeta arranca: usa una ruta absoluta en `--raiz`.",
        "nota_en": "Add the `context_servers` key to your settings.json (merge it with what you already have; do not paste a second root `{}`). Local server: `command`, `args`, `env`. "
                   "The starting folder was not confirmed: use an absolute path in `--raiz`.",
    },
    "jetbrains": {
        "nombre": "JetBrains (AI Assistant y Junie)",
        "fecha": "2026-12-13",
        "archivo": "AI Assistant: Settings | Tools | AI Assistant | Model Context Protocol (MCP) → Add → STDIO y pegar el JSON (la página no dice dónde lo guarda). Junie: .junie/mcp/mcp.json (proyecto) o ~/.junie/mcp/mcp.json (usuario)",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "mcpServers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n      "args": ["mcp", "--raiz", ".", "--solo-lectura"]\n    }\n  }\n}\n',
        "comando": None,
        "fuente": "jetbrains.com/help/ai-assistant/configure-an-mcp-server.html (AI Assistant 2026.2) y junie.jetbrains.com/docs/junie-cli-mcp-configuration.html (Junie CLI)",
        "estado": "formato y rutas de Junie confirmados; en AI Assistant se pega el JSON en un cuadro (sin archivo documentado); sin probar con un IDE de JetBrains instalado",
        "nota_es": "Mismo JSON `mcpServers` en las dos. En el cuadro de AI Assistant puedes fijar la carpeta de trabajo y elegir nivel global o solo este proyecto; "
                   "esa página no documenta `env`. En Junie los servidores locales usan `command`, `args`, `env`; una ruta relativa se resuelve desde la carpeta de trabajo del servidor, así que ante la duda pon una ruta absoluta en `--raiz`. "
                   "No guardes secretos en el archivo del proyecto si lo subes a git.",
        "nota_en": "Same `mcpServers` JSON in both. In the AI Assistant dialog you can set the working directory and choose global or this-project-only; "
                   "that page does not document `env`. In Junie, local servers use `command`, `args`, `env`; a relative path resolves from the server's working directory, so when in doubt use an absolute path in `--raiz`. "
                   "Do not keep secrets in the project file if you commit it to git.",
    },
    "cline": {
        "nombre": "Cline",
        "fecha": "2026-12-13",
        "archivo": "cline_mcp_settings.json: en las extensiones de IDE, panel de Cline → icono «MCP Servers» → pestaña Configure → «Configure MCP Servers» (la ruta por sistema no está en la página); en Cline CLI: ~/.cline/data/settings/cline_mcp_settings.json (o la variable CLINE_MCP_SETTINGS_PATH)",
        "formato": "JSON",
        "lenguaje": "json",
        "ejemplo": '{\n  "mcpServers": {\n    "pqc-scan": {\n      "command": "pqc-scan",\n      "args": ["mcp", "--raiz", ".", "--solo-lectura"],\n      "disabled": false,\n      "autoApprove": []\n    }\n  }\n}\n',
        "comando": None,
        "fuente": "docs.cline.bot/mcp/adding-and-configuring-servers (`mcpServers` con command, args, env, disabled, autoApprove)",
        "estado": "formato y ruta del CLI confirmados; la ruta de la extensión de IDE: por confirmar (se abre desde el botón); sin probar con Cline instalado",
        "nota_es": "`autoApprove` vacío = Cline te pide aprobar cada herramienta; déjalo así. No hay configuración por proyecto documentada: pon una ruta absoluta en `--raiz`.",
        "nota_en": "Empty `autoApprove` = Cline asks you to approve each tool; leave it that way. No per-project configuration is documented: put an absolute path in `--raiz`.",
    },
}


def texto_cliente(clave: str, idioma: str = "es") -> str:
    c = CLIENTES[clave]
    es = idioma == "es"
    L = [f"# {c['nombre']}",
         f"{'Archivo' if es else 'File'}: {c['archivo']}",
         f"{'Formato' if es else 'Format'}: {c['formato']}",
         "", c["ejemplo"].rstrip("\n")]
    if c["comando"]:
        L += ["", f"{'O por línea de comandos' if es else 'Or from the command line'}: {c['comando']}"]
    L += ["", ("Recomendado para empezar: --solo-lectura (el servidor no escribe nada; solo propone). "
               "Para permitir cambios, quita ese argumento." if es else
               "Recommended to start: --solo-lectura (read-only: the server writes nothing; it only proposes). "
               "To allow changes, remove that argument."), c["nota_es" if es else "nota_en"],
          f"{'Fuente' if es else 'Source'}: {c['fuente']} ({c.get('fecha', FECHA)})",
          f"{'Estado' if es else 'Status'}: {c['estado']}"]
    return "\n".join(L) + "\n"
