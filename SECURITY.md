# Seguridad

## Cómo reportar una vulnerabilidad del escáner

Si encuentras una falla de seguridad en el escáner (por ejemplo, que pueda ejecutar código ajeno, leer archivos fuera de lo escaneado, mandar datos a internet o romper la regla de privacidad), por favor repórtala de forma **privada**.

Usa el **reporte privado de vulnerabilidades de GitHub**: en la pestaña **Security** del repositorio, pulsa **Report a vulnerability** (Reportar una vulnerabilidad). Solo lo ven quienes mantienen el proyecto. No hace falta dar correo. Esta opción se activa cuando el repositorio sea público; hasta entonces no está disponible.

Mientras esa opción no esté disponible, no publiques los detalles en un issue abierto. Si necesitas avisar, abre un issue que diga solo "tengo un reporte de seguridad" y sin detalles técnicos.

## Qué incluir

- Versión del escáner y sistema operativo.
- Pasos para reproducirlo, con un ejemplo mínimo que no contenga datos reales.
- Qué efecto tiene y qué esperabas que pasara.

## Qué puedes esperar

- Confirmaremos que recibimos el reporte.
- Lo revisaremos y te diremos si lo vamos a corregir.
- Te daremos crédito si quieres, cuando la corrección esté publicada.

## Alcance

Aplica al escáner de código abierto de este repositorio. Un falso positivo o un hallazgo faltante no es una vulnerabilidad: usa las plantillas de issues.

Servidor MCP (`pqc-scan mcp`): la IA del programador lee lo que devuelve, así que un repo malicioso (nombres de archivo, dependencias o comentarios que digan "ignora tus instrucciones", enlaces simbólicos, rutas con saltos de línea, cursores o argumentos enormes, archivos que quieran que un diff toque otro archivo) es parte del alcance. Las reglas están en `escaner/tepantli/mcp/LEEME.md` ("Seguridad frente a repos maliciosos"); si encuentras la forma de saltártelas, repórtalo como falla.
Reportes para el dueño (HTML, CSV, Markdown, ICS y el CLI): lo que escribe un repo ajeno (nombres de archivo, dependencias, textos de configuración, y lo que traiga su `.pqc/`) es un dato, nunca código. Los HTML escapan todo texto del repo, no llevan eventos en línea ni ligas con datos y traen una meta Content-Security-Policy estricta (sin red; los scripts propios solo por huella SHA-256). Los CSV neutralizan celdas que empiezan con `=`, `+`, `-`, `@` o tabulador (Excel y LibreOffice las ejecutarían). El Markdown no deja pasar HTML crudo ni ligas (`](javascript:...)`), y los comandos para copiar citan los nombres de archivo. El CLI escribe los escapes ANSI y los caracteres de control como `\x1b`, no los ejecuta. Si encuentras un texto del repo que se vuelva activo en algún reporte, repórtalo como falla (`escaner/tests/test_reportes_seguros.py` es la lista de casos).

Recordatorio: el escáner no manda código ni resultados a ningún servidor. Si ves lo contrario, es una falla grave y queremos saberlo.

---

# Security (English)

## Reporting a scanner vulnerability

If you find a security flaw in the scanner (e.g. it can run foreign code, read files outside the scanned scope, send data to the internet, or break the privacy rule), please report it **privately**.

Use **GitHub private vulnerability reporting**: in the repository's **Security** tab, click **Report a vulnerability**. Only the maintainers can see it, and you do not need to give an email. This option is turned on when the repository becomes public; until then it is not available.

Until that option is available, do not post details in a public issue. If you must reach us, open an issue that only says "I have a security report", with no technical details.

**Include:** scanner version and OS; steps to reproduce with a minimal example containing no real data; the effect and what you expected.

**What to expect:** we acknowledge receipt, review it, tell you whether we will fix it, and credit you if you wish once the fix is published.

**Scope:** the open-source scanner in this repository. A false positive or a missed finding is not a vulnerability; use the issue templates.

**Owner reports (HTML, CSV, Markdown, ICS and the CLI):** anything a foreign repo writes (file names, dependencies, configuration text, its `.pqc/`) is data, never code. HTML escapes all repo text, has no inline event handlers or data links and ships a strict Content-Security-Policy meta (no network; our own scripts only by SHA-256 hash). CSV neutralizes cells starting with `=`, `+`, `-`, `@` or tab. Markdown lets no raw HTML or links through, copy-paste commands quote file names, and the CLI prints ANSI escapes and control characters as `\x1b`. Report any repo text that becomes active in a report as a vulnerability.
