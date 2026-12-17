# Conector MCP (`pqc-scan mcp`)

Conecta el escáner con la IA del programador (Claude Code y otros clientes MCP).
El ciclo es: **nuestro escáner encuentra → tu IA cambia el código → nuestro escáner
vuelve a revisar y da la prueba.**

## Tu código nunca sale de tu computadora

- El servidor corre **en tu computadora**, lo arranca tu cliente MCP y le habla
  por stdio (entrada y salida estándar). **No usa la red**: no abre puertos ni
  se conecta a nada.
- **Solo trabaja dentro de una carpeta** (`--raiz`). Rechaza rutas fuera de
  ella, rutas con `..` y enlaces simbólicos.
- **A la IA solo le pasa lo que pide, y sin código por defecto**: regla, nivel,
  algoritmo, archivo, línea, explicación y arreglo. El texto de la línea solo
  va si la herramienta se llama con `incluir_fragmento=true`.
- Lo que tu IA haga con esa información depende de tu cliente MCP y de tu IA,
  no de nosotros: revisa sus condiciones.
- **No cambia archivos.** La única excepción es `arreglar_tls` con
  `aplicar=true` explícito (guarda respaldo y registro, y se puede deshacer).
- Guarda el último escaneo y las pruebas en `<raiz>/.pqc/mcp/` (solo el
  resumen, nunca el código). Puedes borrar esa carpeta cuando quieras.

## Herramientas

| Herramienta | Qué hace | ¿Cambia algo? |
|---|---|---|
| `escanear(ruta=".", diff_base?, familia?, incluir_fragmento=false, idioma="es", max_hallazgos=200)` | Corre el escáner de código y devuelve los hallazgos resumidos (rojos primero; `por_familia` cuenta cada familia y `familia` filtra, p. ej. `KMS`, `VPN`, `PKI`, `SVC`: con filtro no se guarda como último escaneo). Con `diff_base` (p. ej. `origin/main`) revisa solo las líneas nuevas. | No (solo guarda el resumen en `.pqc/mcp/`) |
| `explicar_hallazgo(regla)` | Explicación y arreglo en español e inglés de una regla (`PQC-RSA-001`, `PQC-DEP-001`…). | No |
| `sugerir_cambio(archivo, linea, incluir_fragmento=false)` | Guía concreta de reemplazo para esa línea según el lenguaje (Python, Java, Go, JS/TS, configuración, SSH, llaves). Si la línea fija curvas TLS en código (Go `CurvePreferences`, Java `jdk.tls.namedGroups`/`setNamedGroups`, Node `ecdhCurve`, Python `set_ecdh_curve`) agrega `diff_sugerido` para ofrecer X25519MLKEM768 primero (el diff solo con `incluir_fragmento=true`, porque trae el texto de la línea). Solo texto: nunca escribe. | No |
| `reverificar(ruta=".")` | Vuelve a escanear y compara con el último escaneo: qué se **arregló**, qué **cambió** (el mismo sitio con otro algoritmo o regla, con su antes y después y si mejoró), qué **sigue**, qué **apareció**. Devuelve "la prueba" (JSON con fecha, conteos y huella SHA-256) y la guarda en `.pqc/mcp/pruebas/`. | No (solo guarda el resumen y la prueba) |
| `proveedores(ruta=".")` | Lo mismo que `pqc-scan proveedores`: lista los proveedores detectados (México y EUA) con su semáforo, estado postcuántico, si están ligados a criptografía vieja de tu código, las fuentes públicas y dónde se vieron (archivo y línea). Sin texto del código. | No |
| `resumen_dueno(ruta=".", idioma="es")` | Lo mismo que `pqc-scan resumen`: el resumen de una página para el dueño (ES/EN, Markdown) con semáforo y proveedores. Sin texto del código. | No |
| `tareas_pendientes(estado?, idioma?, limite?, cursor?)` | Lo mismo que `pqc-scan tareas` (listar): la lista de pendientes del dueño guardada en `.pqc/tareas.json`, con estado, responsable y fecha meta (rojos primero, paginada). **Solo lectura**: no existe ninguna herramienta para cambiar o marcar tareas como hechas; eso lo hace el dueño con `pqc-scan tareas cambiar`. No escanea; si no hay lista, lo dice. Responsable y nombres son datos no confiables. Sin código. | No |
| `cuestionario(ruta=".", idioma="es")` | Lo mismo que `pqc-scan cuestionario`: las 12 respuestas con datos (Sí / No / Parcial / No lo sabemos) para cuestionarios de seguridad, con el conteo y las fuentes (regla, archivo, línea). Sin código; para revisar con tu equipo, no promete cumplimiento. | No |
| `inventario_sin_red(archivos, idioma="es", limite?, cursor?)` | Lo mismo que `pqc-scan red --desde`: lee hasta 10 archivos de **dentro de `--raiz`** (inventario de Ansible INI/YAML, `ssh_config`, `known_hosts`, kubeconfig) y devuelve la lista de servidores (host, puerto, tipo, grupo) y los hallazgos que se ven **sin red** (llaves de host, certificados de un kubeconfig), con nivel, rojos primero y paginado. **Nunca se conecta a nada**, no escribe el CSV y nunca devuelve llaves, tokens ni contraseñas ni código. Nombres y textos del archivo son datos no confiables. Para revisar los servidores en vivo, usa `pqc-scan red` en tu terminal. | No |
| `delta_puntaje(historial?, objetivo?, idioma="es")` | Puntaje de riesgo (rojo 3, amarillo 1, verde 0; menos es mejor) del último escaneo del historial contra el anterior, por objetivo: diferencia, tendencia y semáforo. Solo lee el historial; no escanea. | No |
| `certificados_por_vencer(ruta=".", dias=30)` | Certificados del proyecto ya vencidos o que vencen en `dias` días o menos, los más urgentes primero (fecha, días, sujeto). Sin llaves ni código. | No |
| `objetos_por_hallazgo(ruta=".", regla?, limite?, cursor?)` | Sin `regla`, índice de reglas con su número de objetos; con `regla`, los archivos/objetos afectados con su id de triaje. | No |
| `ejemplos_arreglo(consulta? o regla?)` | Ejemplos de antes y después de las recetas integradas (texto nuestro, no el código del repo). No cambia archivos. | No |
| `paquete_triaje(ruta=".", limite?, cursor?)` | Hallazgos rojos y amarillos con un `id` estable, los veredictos permitidos y las anotaciones que ya existan. | No |
| `aplicar_triaje(anotaciones=[{id, veredicto, nota}])` | La IA **anota** (`confirmado`, `probable_falso_positivo`, `revisar_a_mano`) en `.pqc/mcp/triaje.json`. Nunca oculta ni borra un hallazgo: semáforo y conteos no cambian. No existe con `--solo-lectura`. | Solo esa nota |
| `comparar(historial?=".pqc/historial", objetivo?, desde?, hasta?, idioma?, limite?, cursor?)` | «Qué cambió desde el último escaneo» (como en el resumen del dueño): compara los dos últimos escaneos guardados en el historial **dentro de `--raiz`** (o los de dos fechas `AAAA-MM-DD`) y dice qué hallazgos son **nuevos**, cuáles se **resolvieron** y cuáles **regresaron** (ya se habían arreglado y volvieron), en rojo y amarillo; rojos primero y paginado. **Solo lectura**: no escanea, no usa la red, no escribe y no sigue enlaces ni sale de la raíz. Solo regla, archivo, línea y nivel, nunca código. Con menos de 2 escaneos responde «No hay con qué comparar». *(Compare / What changed: ES/EN with `idioma`.)* Archivo y objetivo son datos no confiables. | No |
| `doctor(idioma?)`, `gancho_probar(idioma?)` | Revisión de la instalación y del gancho de commit. | No |
| `verificar(ruta, idioma?)` | Igual que `pqc-scan verificar`: ¿cambió la carpeta de reportes o su .zip? (huellas, faltan, sobran, código, versión y fechas). Solo lectura, sin red, no extrae el .zip; solo integridad. | No |
| `arreglar_tls(archivo, tipo?, aplicar=false)` | Lo mismo que `pqc-scan arreglar tls`: por defecto solo muestra el **diff** propuesto (nginx, Apache, Caddy, HAProxy, Terraform AWS). | Solo con `aplicar=true` |
| `arreglos_servicios(archivo, tipo?, minimo_tls?)` | Lo mismo que `pqc-scan arreglar servicios` pero **solo propone**: devuelve el diff sugerido y los avisos «a mano» para `postgresql.conf`, `redis.conf`, `main.cf` (Postfix), Dovecot y MariaDB (`my.cnf`). No tiene `aplicar`: para aplicar, usa `pqc-scan arreglar servicios` en tu terminal. | No (nunca escribe; también disponible con `--solo-lectura`) |
| `plan_arreglo(archivo, tipo?)` | Lo mismo que `pqc-scan arreglar java` y `arreglar vpn` pero **solo propone**: diff sugerido para `java.security` (TLSv1/1.1, SHA1, RSA < 2048), strongSwan (`swanctl.conf`/`ipsec.conf`) y OpenVPN. No tiene `aplicar`; para aplicar, el programador usa el comando en su terminal. | No |
| `plantilla_ci(plantilla, idioma?)` | Lo mismo que `pqc-scan ci --plantilla`: devuelve el texto de la configuración de CI (github, gitlab, jenkins, azure, bitbucket). No escribe archivos. | No |
| `sarif(ruta?, familia?, max_resultados?)` | El resultado en SARIF 2.1.0 **sin código**, rojo primero; recorta por severidad y dice cuántos quedaron fuera. No escribe archivos. | No |
| `arreglos_pendientes(ruta?, numero?, aplicar=false)` | Lo mismo que `pqc-scan arreglar pendientes`: sin `numero` lista los arreglos de configuración; con `numero` muestra el diff y anota que se vio; con `aplicar=true` aplica solo si ya se vio ese diff y el archivo no cambió. Nunca en lote. | Solo con `numero` + `aplicar=true` |

La prueba es una evidencia técnica generada en tu computadora. **No es una
certificación ni garantiza cumplimiento legal.**

## Modo solo lectura (`--solo-lectura`, recomendado para empezar)

`pqc-scan mcp --raiz . --solo-lectura` arranca un servidor que **no escribe nada**: `arreglar_tls` y
`arreglos_pendientes` solo proponen (el parámetro `aplicar` ni aparece en `tools/list`; si el cliente lo manda
igual, la respuesta es un error claro). Se anuncia en `serverInfo` (`title` "solo lectura" y `readOnly: true`) y en
las `instructions`. Cuando ya confíes en el flujo, quita el argumento para permitir los cambios con tu permiso.
`pqc-scan mcp --solo-lectura --probar` lo comprueba.

`arreglos_servicios`, `plan_arreglo`, `plantilla_ci`, `sarif`, `comparar` e `inventario_sin_red` están disponibles también en este modo (solo propone; ni siquiera tiene `aplicar`). Tres herramientas de solo lectura, también sin `--solo-lectura`: `arreglos_servicios`, `doctor` (igual que `pqc-scan doctor`: semáforo de
Python, OpenSSL, cryptography, git y permiso de `.pqc/`, sin crear nada) y `gancho_probar` (igual que
`pqc-scan gancho probar`: si el gancho de commit está instalado y si bloquearía lo que está preparado; solo regla,
algoritmo, archivo, línea y arreglo corto, nunca el código; no instala ni quita el gancho).

## Instalación paso a paso

1. Instala `pqc-scan` con un solo comando (ver `escaner/LEEME-instalar.md`). Comprueba con `pqc-scan --help`.
2. Entra a la carpeta de tu proyecto.
3. Regístralo en tu cliente MCP (abajo hay un comando para Claude Code).
4. Pídele a tu IA que escanee, cambie y reverifique (ejemplo al final).

Sin instalar nada, desde el código fuente, también sirve:
`PYTHONPATH=escaner python -m tepantli mcp --raiz /ruta/a/tu/proyecto`.

## Cómo conectarlo

Para probar que
arranca (se queda esperando al cliente; sal con Ctrl+D o Ctrl+C):

```bash
pqc-scan mcp --raiz /ruta/a/tu/proyecto
```

### Claude Code

Desde la carpeta del proyecto:

```bash
claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz . --solo-lectura
```

O, para compartirlo con tu equipo, un archivo `.mcp.json` en la raíz del
proyecto (los servidores sin `type` se toman como stdio):

```json
{
  "mcpServers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"]
    }
  }
}
```

Si `pqc-scan` no está en el PATH del cliente, pon la ruta completa en
`command` (por ejemplo la de tu entorno virtual) o usa
`"command": "python"` con `"args": ["-m", "tepantli", "mcp", "--raiz", "/ruta/a/tu/proyecto"]`.

Probado el 2026-12-11 con Claude Code 2.1.346: `claude mcp add` registró el
servidor y `claude mcp list` lo mostró como **Connected** (la prueba se hizo en
una carpeta y un HOME temporales, sin tocar la configuración de nadie).

Lo que aprendimos al probarlo:

- Con `--scope project` se crea el `.mcp.json` en tu carpeta y Claude Code te
  pide **aprobarlo** la primera vez (ábrelo con `claude` y acepta). Es una
  medida de seguridad de Claude Code, no un error.
- Con el alcance por defecto (`local`) el servidor queda solo para ti y para
  esa carpeta, y se guarda en la configuración de Claude Code.
- Si `pqc-scan` no está en el PATH, usa `python -m tepantli` como se explica
  arriba.

Fuente: documentación de Claude Code sobre MCP (https://code.claude.com/docs/en/mcp y el CHANGELOG de anthropics/claude-code 2.1.346).
Si tu versión es distinta, revisa `claude mcp --help`.

### Otros clientes MCP

Cualquier cliente MCP que lance servidores por **stdio** sirve. Lo que hay que
darle siempre es lo mismo: comando `pqc-scan`, argumentos `mcp --raiz /ruta/a/tu/proyecto`.
El archivo y el formato cambian de un cliente a otro. Para ver el ejemplo de tu cliente
(solo imprime texto, no cambia ninguna configuración):

```bash
pqc-scan mcp --cliente codex      # claude | codex | cursor | vscode | gemini | windsurf | zed | jetbrains | cline   (--idioma en para inglés)
pqc-scan mcp --instrucciones      # bloque para tu CLAUDE.md / AGENTS.md
```

Guías por cliente (fuentes oficiales consultadas el 2026-12-11 y, para Gemini CLI, Windsurf, Zed, JetBrains y Cline, el 2026-12-13; **no instalamos ni probamos
ninguno de estos clientes**, solo leímos su documentación):

#### Codex CLI

- **Archivo:** ~/.codex/config.toml (global) o .codex/config.toml (proyecto, solo en proyectos de confianza)
- **Formato:** TOML
- **Fuente:** developers.openai.com/codex/mcp (redirige a learn.chatgpt.com/docs/extend/mcp); código: openai/codex, commit 002f775, codex-rs/config/src/mcp_types.rs (campos command, args, env, cwd, startup_timeout_sec, enabled) (consultada el 2026-12-11)
- **Estado:** confirmado el formato; sin probar con Codex instalado

```toml
[mcp_servers.pqc-scan]
command = "pqc-scan"
args = ["mcp", "--raiz", ".", "--solo-lectura"]
```

Por línea de comandos: `codex mcp add pqc-scan -- pqc-scan mcp --raiz . --solo-lectura`

Tabla `[mcp_servers.NOMBRE]` con `command`, `args`, y opcionales `env`, `cwd`, `startup_timeout_sec`, `enabled`. `cwd` es la carpeta desde la que arranca el servidor (la documentación no da valor por defecto; en el código de Codex, sin `cwd` arranca en la carpeta desde la que corre Codex). Con `--raiz .` en `.codex/config.toml` de un proyecto funciona si abres Codex en ese proyecto; en el `config.toml` global usa una ruta absoluta en `--raiz` o pon `cwd`.

#### Cursor

- **Archivo:** .cursor/mcp.json (proyecto) o ~/.cursor/mcp.json (global)
- **Formato:** JSON
- **Fuente:** cursor.com/docs/mcp (hoy redirige a docs.grok.com/build/agents-window/mcp, que NO es la documentación de Cursor) (consultada el 2026-12-11)
- **Estado:** por confirmar

```json
{
  "mcpServers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"]
    }
  }
}
```

POR CONFIRMAR en la documentación oficial de Cursor: las páginas de cursor.com/docs redirigieron a otro sitio (docs.grok.com) y no se pudo leer la de Cursor. La ruta `.cursor/mcp.json` y el campo `mcpServers` coinciden con lo que ese otro sitio dice leer por compatibilidad, pero no es fuente oficial de Cursor. Si tu versión pide `"type": "stdio"`, agrégalo.

#### VS Code

- **Archivo:** .vscode/mcp.json (espacio de trabajo) o el `mcp.json` de tu perfil (comando «MCP: Open User Configuration»)
- **Formato:** JSON
- **Fuente:** code.visualstudio.com/docs/agents/reference/mcp-configuration (repo microsoft/vscode-docs, commit 4a7b499, aprobado 2026-12-09) (consultada el 2026-12-11)
- **Estado:** confirmado el formato; sin probar en VS Code

```json
{
  "servers": {
    "pqc-scan": {
      "type": "stdio",
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", "${workspaceFolder}", "--solo-lectura"]
    }
  }
}
```

El campo raíz es `servers` (no `mcpServers`); `type` es obligatorio. `${workspaceFolder}` es una variable documentada. También: comando «MCP: Add Server» → «Command (stdio)» (code.visualstudio.com/docs/agent-customization/mcp-servers). VS Code te pide confiar en el servidor la primera vez. AVISO: la documentación de VS Code (2026-12-09) dice que para configuraciones NUEVAS de Copilot se usa `.mcp.json` en la raíz del proyecto (con `mcpServers`; requiere activar un ajuste experimental) o `~/.copilot/mcp-config.json`, y que `.vscode/mcp.json` es el formato `servers` administrado por el editor (arriba). Ese cambio de Copilot está por confirmar con una prueba real; el ejemplo de arriba sigue siendo el formato documentado de `.vscode/mcp.json`.

#### Gemini CLI

- **Archivo:** .gemini/settings.json (proyecto) o ~/.gemini/settings.json (usuario)
- **Formato:** JSON
- **Fuente:** github.com/google-gemini/gemini-cli, docs/tools/mcp-server.md (rama main; `gemini mcp add [opciones] <nombre> <comandoOUrl> [args...]`, `mcpServers` con command, args, cwd, trust) (consultada el 2026-12-13)
- **Estado:** confirmado el formato y las dos rutas de `gemini mcp add` (ámbito proyecto por defecto, `-s user` para usuario); sin probar con Gemini CLI instalado; la línea de comandos con argumentos que empiezan con `--`: por confirmar (si falla, usa el JSON)

```json
{
  "mcpServers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"]
    }
  }
}
```

Por línea de comandos: `gemini mcp add pqc-scan pqc-scan mcp --raiz . --solo-lectura`

Campo raíz `mcpServers`. Opcionales documentados: `cwd`, `trust` (por defecto `false`; NO lo pongas en `true`: salta las confirmaciones de herramientas), `env`. La documentación no dice desde qué carpeta arranca el servidor: si dudas, pon una ruta absoluta en `--raiz` o usa `cwd`.

#### Windsurf

- **Archivo:** el archivo que abre la acción «Open MCP config file» de Cascade (según la documentación: ~/.config/devin/mcp_config.json en macOS y Linux, %AppData%/devin/mcp_config.json en Windows; el editor también descubre ~/.codeium/windsurf/mcp_config.json)
- **Formato:** JSON
- **Fuente:** docs.windsurf.com/windsurf/cascade/mcp (redirige a docs.devin.ai/windsurf/plugins/cascade/mcp; `mcpServers` con command, args, env) (consultada el 2026-12-13)
- **Estado:** formato confirmado; la RUTA exacta por confirmar: la documentación nombra dos archivos distintos (devin y codeium/windsurf) y no habla de configuración por proyecto; sin probar con Windsurf instalado

```json
{
  "mcpServers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"]
    }
  }
}
```

POR CONFIRMAR la ruta: usa la acción «Open MCP config file» de Cascade para abrir el archivo correcto de tu versión. Los servidores stdio no usan OAuth; la documentación admite variables de entorno en command, args y env (sintaxis «env:NOMBRE» entre llaves, con signo de pesos delante). Como no hay configuración por proyecto documentada, pon una ruta absoluta en `--raiz`.

#### Zed

- **Archivo:** el settings.json de Zed (ábrelo con la acción «zed: open settings file»); la ruta exacta por sistema y la configuración por proyecto: por confirmar
- **Formato:** JSON (llave `context_servers` dentro de settings.json)
- **Fuente:** zed.dev/docs/ai/mcp (llave `context_servers`, servidor local con command, args, env) (consultada el 2026-12-13)
- **Estado:** formato confirmado; ruta del archivo y configuración por proyecto por confirmar (la página no las da); sin probar con Zed instalado

```json
{
  "context_servers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"]
    }
  }
}
```

Agrega la llave `context_servers` a tu settings.json (júntala con lo que ya tengas; no pegues otro `{}` raíz). Servidor local: `command`, `args`, `env`. No se confirmó desde qué carpeta arranca: usa una ruta absoluta en `--raiz`.

#### JetBrains (AI Assistant y Junie)

- **Archivo:** AI Assistant: Settings | Tools | AI Assistant | Model Context Protocol (MCP) → Add → STDIO y pegar el JSON (la página no dice dónde lo guarda). Junie: .junie/mcp/mcp.json (proyecto) o ~/.junie/mcp/mcp.json (usuario)
- **Formato:** JSON
- **Fuente:** jetbrains.com/help/ai-assistant/configure-an-mcp-server.html (AI Assistant 2026.2) y junie.jetbrains.com/docs/junie-cli-mcp-configuration.html (Junie CLI) (consultada el 2026-12-13)
- **Estado:** formato y rutas de Junie confirmados; en AI Assistant se pega el JSON en un cuadro (sin archivo documentado); sin probar con un IDE de JetBrains instalado

```json
{
  "mcpServers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"]
    }
  }
}
```

Mismo JSON `mcpServers` en las dos. En el cuadro de AI Assistant puedes fijar la carpeta de trabajo y elegir nivel global o solo este proyecto; esa página no documenta `env`. En Junie los servidores locales usan `command`, `args`, `env`; una ruta relativa se resuelve desde la carpeta de trabajo del servidor, así que ante la duda pon una ruta absoluta en `--raiz`. No guardes secretos en el archivo del proyecto si lo subes a git.

#### Cline

- **Archivo:** cline_mcp_settings.json: en las extensiones de IDE, panel de Cline → icono «MCP Servers» → pestaña Configure → «Configure MCP Servers» (la ruta por sistema no está en la página); en Cline CLI: ~/.cline/data/settings/cline_mcp_settings.json (o la variable CLINE_MCP_SETTINGS_PATH)
- **Formato:** JSON
- **Fuente:** docs.cline.bot/mcp/adding-and-configuring-servers (`mcpServers` con command, args, env, disabled, autoApprove) (consultada el 2026-12-13)
- **Estado:** formato y ruta del CLI confirmados; la ruta de la extensión de IDE: por confirmar (se abre desde el botón); sin probar con Cline instalado

```json
{
  "mcpServers": {
    "pqc-scan": {
      "command": "pqc-scan",
      "args": ["mcp", "--raiz", ".", "--solo-lectura"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

`autoApprove` vacío = Cline te pide aprobar cada herramienta; déjalo así. No hay configuración por proyecto documentada: pon una ruta absoluta en `--raiz`.

Consejo: usa una ruta absoluta en `--raiz` si tu cliente no arranca el
servidor desde la carpeta del proyecto.

## Seguridad frente a repos maliciosos (R19.39)

La IA del programador lee lo que devolvemos, y un repo ajeno puede traer nombres de archivo, dependencias o comentarios que digan "ignora tus instrucciones". Reglas del servidor:

- **Todo texto del repo es un dato, nunca una instrucción.** Las respuestas con texto del repo (`escanear`, `reverificar`, `sugerir_cambio`, `arreglar_tls`, `arreglos_servicios`, `plan_arreglo`, `arreglos_pendientes`, `proveedores`, `resumen_dueno`, `sarif`, `tareas_pendientes`, `cuestionario`, `comparar`, `inventario_sin_red`, `delta_puntaje`, `certificados_por_vencer`, `objetos_por_hallazgo`, `ejemplos_arreglo`, `paquete_triaje`, `aplicar_triaje`) llevan `aviso_datos`, y las instrucciones del servidor (`initialize` y `server/discover`) dicen que archivo, ruta, `diff`, `fragmento` y los textos de configuración son datos no confiables. Los textos de ayuda y los "siguientes pasos" son nuestros y nunca llevan el nombre de un archivo del repo (usan `ARCHIVO`).
- **Sin código.** El texto de la línea solo sale con `incluir_fragmento=true`, en el campo `fragmento`. El `diff` de las propuestas es lo único que trae contexto del archivo, y va marcado como dato.
- **Nombres de archivo.** Uno con salto de línea, escape de terminal o caracteres invisibles (bidi, ancho cero) se muestra como `<nombre-no-seguro-HUELLA>` y no se puede pedir por esa marca; los demás se muestran tal cual, como dato.
- **Rutas que pide la IA.** Se rechazan `..`, rutas absolutas fuera de la raíz, enlaces simbólicos (en cualquier parte del camino), saltos de línea, caracteres de control o invisibles, NUL y más de 1024 caracteres. Los enlaces simbólicos dentro del proyecto no se escanean. Los errores salen sin caracteres de control.
- **Entradas enormes.** `limite` solo de 1 a 2000 (entero); un `cursor` inventado, de otro escaneo, negativo, gigante o fuera de la lista se rechaza; los argumentos tienen tope de profundidad (6), de elementos (2000) y de largo de texto (4096); el JSON muy anidado o gigante no tumba el servidor.
- **`plan_arreglo` y los demás diffs.** Cada diff es de un solo archivo: solo hay dos encabezados (`---`/`+++`) y son del archivo pedido; las líneas se parten solo por salto de línea (no por `\r`, `\x0b`, `U+2028`...), los controles del archivo salen escritos como `\xNN` (`diff_con_escapes: true`; ese diff es para leerlo, no para aplicarlo con `patch`) y se recorta a 100 mil caracteres. Una línea del archivo que diga `+++ b/otro` queda como dato dentro de una línea agregada. Ninguna de estas herramientas escribe.
- Prueba: `escaner/tests/test_mcp_seguro.py`.

## Proyectos grandes (10 mil hallazgos, 50 mil archivos)

- **Páginas:** `escanear` devuelve `limite` hallazgos (rojos primero) y un `pagina.siguiente_cursor`; con `cursor` pides la que sigue **sin volver a escanear**. El `resumen` y los conteos van completos en cada página. `proveedores` y `arreglos_pendientes` usan también `limite` y `cursor` (`o<n>`); `reverificar` muestra hasta `limite` elementos por lista, con los conteos completos y la comparación entera en el archivo de la prueba.
- **Tope por respuesta:** una página nunca pasa de unos 60 000 caracteres de JSON (`PQC_MCP_MAX_RESPUESTA`); si no caben todos, trae menos y `recortado` dice cuántos faltan. En memoria se guarda una sola copia del último escaneo (hasta 100 000 hallazgos, `PQC_MCP_MAX_GUARDADOS`), sin el texto del código.
- **Tiempo máximo:** `tiempo_max` (segundos; por defecto 120, `PQC_MCP_TIEMPO_MAX`). Si se acaba, devuelve lo que alcanzó con `parcial: true`, `archivos_revisados` y `archivos_total`; un resultado parcial no se guarda como último escaneo, no sirve para `reverificar` ni para aplicar un arreglo por número.
- **Cancelación:** el cliente manda `notifications/cancelled`; el escaneo se detiene en el siguiente archivo, no se guarda nada y, como pide la especificación, no se contesta esa petición. El servidor sigue atendiendo.
- Para la IA: pide página por página, empieza por los rojos y no pidas `limite` enorme; si sale `parcial`, afina la ruta.

## Recursos y avisos de progreso

Además de herramientas y prompts, el servidor anuncia `capabilities.resources` y responde
`resources/list` y `resources/read` para **tres** recursos de solo lectura (cualquier otra URI da
el error «recurso no encontrado»; nada se resuelve como ruta, así que no puede leer archivos de tu proyecto):

| URI | Qué es | Formato |
|---|---|---|
| `pqc://reglas` | Todas las reglas del escáner (equivale a `escaner/REGLAS.md`, generado al momento) | Markdown |
| `pqc://ultimo-resumen` | El último escaneo guardado en `<raiz>/.pqc/mcp`: conteos y regla, nivel, algoritmo, archivo y línea. **Sin código** (solo salen esos cinco campos) | JSON |
| `pqc://hoja-de-ruta` | Etapas, responsables, fechas y hallazgos abiertos calculados con `plan.py` a partir del último escaneo. **Sin código** | JSON |

Si todavía no hay un escaneo guardado, los dos últimos lo dicen y piden llamar a `escanear`.

**Avisos de progreso:** si tu cliente manda `_meta.progressToken` en `tools/call` de `escanear`,
el servidor manda `notifications/progress` (`progress` = archivos revisados, `total`, `message`; como
mucho unos 20 avisos, sin nombres de archivo ni código). Sin token no manda nada.

Por confirmar en la especificación MCP (esta ronda no se consultó la web): que el código de error de un
recurso inexistente sea `-32002` en la revisión 2025-06-18 (el changelog de la 2026-07-28 dice que
lo cambia a `-32602`), y los campos opcionales exactos de `notifications/progress` (`message`).

## Prompts (flujos listos)

El servidor ofrece dos prompts MCP (`prompts/list`, `prompts/get`); en Claude Code
aparecen como comandos `/mcp__pqc-scan__...`:

- `migrar-proyecto` (argumentos opcionales `ruta`, `idioma`): escanear → priorizar rojos →
  `sugerir_cambio` → **tú apruebas** → `reverificar` → prueba.
- `explicar-al-dueno` (argumento opcional `idioma`): resumen sin palabras técnicas para el dueño.

## Instrucciones para CLAUDE.md o AGENTS.md

```bash
pqc-scan mcp --instrucciones            # español
pqc-scan mcp --instrucciones --idioma en
```

Imprime un bloque de texto (no arranca el servidor) para que lo pegues en el
`CLAUDE.md` o `AGENTS.md` de tu proyecto: cómo usar las herramientas, que nunca
se aplica nada sin tu aprobación y que la prueba final la da `reverificar`.

## Ejemplo de uso con tu IA

> "Usa pqc-scan para escanear el proyecto, explícame los hallazgos rojos y
> cambia el primero siguiendo `sugerir_cambio`. Luego reverifica y enséñame la prueba."

## Lo que aprendimos en el ciclo de arreglo (en una copia de prueba)

En resumen: cambiar la política TLS del
balanceador baja el semáforo (amarillo a verde), pero **subir RSA de 2048 a 3072
sigue en rojo**, porque RSA de cualquier tamaño es vulnerable a una computadora
cuántica. Pídele a tu IA que cambie el algoritmo (ML-DSA, ML-KEM), no el tamaño.
`reverificar` lo mostrará como "arreglado" + "nuevo" cuando solo cambia el tamaño.

## Detalles técnicos

- JSON-RPC 2.0, un mensaje por línea en stdin/stdout. Los avisos van a stderr.
- Métodos: `initialize` y `ping` (solo época legacy), `server/discover` (solo época moderna), `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/read` y notificaciones (`notifications/progress` solo si el cliente pide progreso; `notifications/cancelled` para cancelar).
- **Dos épocas del protocolo (R19.30)**. Fuente: repo modelcontextprotocol/modelcontextprotocol, commit f440e1e, `docs/specification/2026-07-28` y `schema/2026-07-28/schema.json`.
  - *Legacy* (cliente que abre con `initialize`): 2025-11-25 (la más nueva con saludo), 2025-06-18, 2025-03-26 y 2024-11-05. Sin cambios: las respuestas no llevan campos nuevos.
  - *Moderna* 2026-07-28 (sin saludo, sin estado): cada petición trae `_meta` con `io.modelcontextprotocol/protocolVersion` y `io.modelcontextprotocol/clientCapabilities` (obligatorias; si faltan, error -32602). `server/discover` devuelve `supportedVersions`, `capabilities`, `instructions` y `_meta["io.modelcontextprotocol/serverInfo"]`. Todos los resultados traen `resultType: "complete"`; `server/discover`, `tools/list`, `prompts/list`, `resources/list` y `resources/read` traen `ttlMs` y `cacheScope`. Una versión que no hablamos da `UnsupportedProtocolVersionError` (-32022) con `data.supported` y `data.requested`. `ping` ya no existe (-32601) y un recurso inexistente da -32602 (no -32002).
  - Las dos épocas conviven en el mismo proceso: `initialize` elige la semántica legacy; una petición con `_meta` de versión se sirve sin estado. Un cliente de las dos épocas puede sondear con `server/discover` y, si recibe cualquier otro error, volver a `initialize`.
  - Las herramientas, sus esquemas cerrados, el modo `--solo-lectura`, la paginación con `cursor`, el tiempo máximo y la cancelación son los mismos en las dos (prueba: `tests/test_mcp_2026.py`).
  - Por confirmar en la especificación: qué hacer si una petición con `_meta` trae una versión legacy (la rechazamos con la lista completa); si `supportedVersions` debe incluir las legacy (las incluimos, como en el ejemplo de la propia especificación); `subscriptions/listen` no se ofrece porque nunca anunciamos `listChanged: true`.
- Escrito desde cero con la librería estándar de Python (sin SDK externo).
- Pruebas: `escaner/tests/test_mcp.py` y `escaner/tests/test_mcp_cliente.py`
  (clientes de prueba que hablan con el servidor por stdio; el segundo hace el
  saludo completo y valida las respuestas contra la especificación MCP 2025-06-18:
  `serverInfo`, `capabilities.tools`, `content[].type="text"` e `isError`).
