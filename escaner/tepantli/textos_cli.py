"""Textos en inglés del CLI (ayuda, errores, mensajes). El español es el original; aquí va la traducción.

Clave = texto en español tal como lo escribe el parser; valor = texto en inglés. No cambia ids, banderas ni JSON.
Si cambias un texto en español sin traducirlo aquí, `tests/test_cli_idiomas.py` falla.
"""
from __future__ import annotations

AYUDA_EN: dict[str, str] = {
    "Muestra la versión y sale.": "Shows the version and exits.",
    "política editable (tepantli-politica.yml); si no la das, se usa la de la raíz de RUTA cuando existe":
        "editable policy (tepantli-politica.yml); if you do not give one, the one at the root of RUTA is used when it exists",
    "plantilla de la política como GUÍA de calendario (no dice que cumples): nist-ir-8547, cnsa-2.0 o pci-dss-12.3.3":
        "policy template as a timeline GUIDE (it does not say you comply): nist-ir-8547, cnsa-2.0 or pci-dss-12.3.3",
    "con una política o --norma: aviso amarillo si falta N meses o menos para el plazo de una familia clásica (por defecto 12)":
        "with a policy or --norma: yellow warning if N months or fewer remain until the deadline of a classical family (default 12)",
    "para CI: sale con código 1 si la letra A–E del reporte del dueño es esta o peor (p. ej. D); sin letra (sin evidencia) no falla pero lo avisa":
        "for CI: exit with code 1 if the owner-report A–E grade is this one or worse (e.g. D); with no grade (no evidence) it does not fail but says so",
    "con una política o --norma: un plazo vencido o un mínimo de la política sin cumplir cuenta como rojo y hace fallar":
        "with a policy or --norma: an expired deadline or an unmet policy minimum counts as red and fails the run",
    "etiqueta del escaneo, p. ej. env=produccion u owner=finanzas (se puede repetir; usa roles o áreas, nunca nombres de personas)":
        "scan label, e.g. env=produccion or owner=finanzas (can be repeated; use roles or areas, never people's names)",
    "tepantli-sistemas.yml: criticidad 1-5, exposición, rol y área por ruta; si no lo das, se usa el de la raíz de RUTA cuando existe":
        "tepantli-sistemas.yml: criticality 1-5, exposure, role and area per path; if you do not give one, the one at the root of RUTA is used when it exists",
    "guarda una insignia SVG local (p. ej. «Tepantli: B · 0 rojos») para tu README; sin servicio externo":
        "saves a local SVG badge (e.g. 'Tepantli: B · 0 red') for your README; no external service",
    "restaura el último respaldo (byte a byte)": "restores the latest backup (byte for byte)",
    "Recetas de arreglo en TOML (buscar/reemplazar con regex o notas guiadas): listar, ver, copia, aplicar y deshacer":
        "Fix recipes in TOML (regex search/replace or guided notes): list, show, copy, apply and undo",
    "Sin RECETA lista las recetas (integradas y .pqc/recetas/ de la raíz); con RECETA la muestra; con RECETA y ARCHIVO muestra el diff. Sin --aplicar no cambia nada. Una receta no ejecuta código y se prueba a sí misma con sus ejemplos. Se aplica por el mismo flujo que los demás arreglos: --copia, --aplicar (con respaldo) y --deshacer.":
        "Without RECIPE it lists the recipes (built in and .pqc/recetas/ under the root); with RECIPE it shows it; with RECIPE and FILE it shows the diff. Without --aplicar it changes nothing. A recipe runs no code and tests itself with its examples. It is applied through the same flow as the other fixes: --copia, --aplicar (with a backup) and --deshacer.",
    "id de la receta (sin él, lista todas)": "recipe id (without it, lists all)",
    "archivo del repo al que se aplica (dentro de la raíz, sin enlaces simbólicos)": "repo file to apply it to (inside the root, no symbolic links)",
    "raíz del repo: de ahí salen .pqc/recetas/ y los archivos (por defecto, la carpeta actual)": "repo root: .pqc/recetas/ and the files come from there (default: the current folder)",
    "con --deshacer: restaura aunque el archivo haya cambiado": "with --deshacer: restores even if the file has changed",
    "escribe el cambio en una copia dentro de CARPETA; no toca el original": "writes the change to a copy inside FOLDER; does not touch the original",
    "registro local de arreglos": "local log of fixes",
    "escribe el cambio (guarda respaldo y registro)": "writes the change (saves a backup and log)",
    "Revisa una imagen de contenedor guardada en tar (docker save u OCI), sin Docker ni red.":
        "Checks a container image saved as a tar (docker save or OCI), without Docker or network.",
    "Lee las capas de la imagen en orden (respeta los archivos borrados con .wh.) y revisa sus configuraciones, llaves y dependencias con las mismas reglas de `codigo`. No ejecuta nada, no se conecta a nada y no sigue enlaces.":
        "Reads the image layers in order (honoring files deleted with .wh.) and checks its configuration, keys and dependencies with the same rules as `codigo`. It runs nothing, connects to nothing and does not follow links.",
    "imagen en tar: salida de `docker save` o diseño OCI (index.json y blobs/)":
        "image as a tar: output of `docker save` or OCI layout (index.json and blobs/)",
    "tope de MB que se leen de la imagen en total; lo que pase del tope sale como aviso PQC-INFO-IMAGEN (por defecto 512)":
        "limit of MB read from the image in total; whatever goes past it shows up as a PQC-INFO-IMAGEN notice (default 512)",
    "tope de entradas de todas las capas juntas; al llegar se para y sale un aviso PQC-INFO-IMAGEN (por defecto 200000)":
        "limit of entries across all layers together; when it is reached the scan stops with a PQC-INFO-IMAGEN notice (default 200000)",
    "tope de MB que una capa puede inflarse al descomprimirse (protege de bombas de descompresión); al pasarlo se deja de leer esa capa y sale un aviso PQC-INFO-IMAGEN (por defecto 1024)":
        "limit of MB a layer may inflate to when decompressed (protects against decompression bombs); when it is passed that layer stops being read and a PQC-INFO-IMAGEN notice appears (default 1024)",
    "tope de MB descomprimidos de todas las capas juntas; al pasarlo se para y sale un aviso PQC-INFO-IMAGEN (por defecto 4096)":
        "limit of MB decompressed across all layers together; when it is passed the scan stops with a PQC-INFO-IMAGEN notice (default 4096)",
    "tope de tiempo del escaneo de la imagen en segundos; al pasarlo se para y sale un aviso PQC-INFO-IMAGEN (por defecto 600)":
        "time limit of the image scan in seconds; when it is passed the scan stops with a PQC-INFO-IMAGEN notice (default 600)",
    "rutas dentro de la imagen a ignorar, sin / inicial (se puede repetir; p. ej. usr/share/doc)":
        "paths inside the image to ignore, without a leading / (can be repeated; e.g. usr/share/doc)",
    "usa N procesos para revisar más rápido (el resultado es el mismo y en el mismo orden); por defecto se elige según los núcleos (máximo 8) y solo si hay muchos archivos":
        "uses N processes to scan faster (the result is the same and in the same order); by default it is chosen from the cores (at most 8) and only if there are many files",
    'guarda un CBOM CycloneDX (1.7 por defecto) de los servidores vistos':
        'saves a CycloneDX CBOM (1.7 by default) of the servers seen',
    'guarda un CBOM de red en CycloneDX (1.7 por defecto; servicios, protocolos, grupos, llaves)':
        'saves a network CBOM in CycloneDX (1.7 by default; services, protocols, groups, keys)',
    'guarda un CBOM en formato CycloneDX (JSON; 1.7 por defecto, ver --version-cbom)':
        'saves a CBOM in CycloneDX format (JSON; 1.7 by default, see --version-cbom)',
    'versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)':
        'CycloneDX version of the CBOM: 1.6, 1.7 (default 1.7)',
    "Encuentra criptografía vieja (no postcuántica).":
        "Finds old (non post-quantum) cryptography.",
    "Busca criptografía vieja en código, configuraciones y dependencias.":
        "Finds old cryptography in code, configuration and dependencies.",
    "Revisa TLS, certificados y SSH de servidores (pasivo, solo los que tú escribes).":
        "Checks TLS, certificates and SSH of servers (passive, only the ones you type).",
    "Guarda un resultado en el historial local":
        "Saves a result in the local history",
    "Genera el panel HTML con semáforo e historial":
        "Builds the HTML dashboard with traffic light and history",
    "Resumen de una página para el dueño (sin tecnicismos)":
        "One-page summary for the owner (no jargon)",
    "Borradores de correo ES/EN por proveedor (nunca se envían)":
        "ES/EN email drafts per provider (never sent)",
    "Una página para el dueño: qué mejoró desde la última vez (nunca se manda sola)":
        "A page for the owner: what improved since last time (never sent on its own)",
    "Lista todas las reglas del escáner (genera escaner/REGLAS.md)":
        "Lists every scanner rule (builds escaner/REGLAS.md)",
    "Reporte técnico en español: matriz de riesgo (Mosca) y hoja de ruta":
        "Technical report in Spanish: risk matrix (Mosca) and roadmap",
    "Reporte en inglés: inventario criptográfico y plan de migración postcuántica (HTML imprimible, JSON de auditoría y CBOM)":
        "Report in English: cryptographic inventory and post-quantum migration plan (printable HTML, audit JSON and CBOM)",
    "Respuestas con datos para el cuestionario de seguridad de un cliente, aseguradora o auditor":
        "Data-backed answers for the security questionnaire of a customer, insurer or auditor",
    "Preguntas de entrada de 5 minutos: qué datos guardas y cuántos años deben seguir protegidos (local, sin red)":
        "5-minute starting questions: what data you keep and how many years it must stay protected (local, no network)",
    "clases con respuesta «sí», separadas por coma; opcional «clase=años» (por ejemplo salud=25). Sin esto se pregunta una por una":
        "classes answered \"yes\", comma-separated; optional \"class=years\" (for example salud=25). Without it, questions are asked one by one",
    "solo muestra las preguntas y los nombres de clase": "only shows the questions and class names",
    "idioma de las respuestas (es o en)": "language of the answers (es or en)",
    "Exporta la hoja de ruta (etapas S0 a S4) como CSV o calendario .ics; solo escribe un archivo":
        "Exports the roadmap (stages S0 to S4) as CSV or .ics calendar; it only writes one file",
    "Junta varios CBOM/SBOM CycloneDX en un solo inventario de la empresa (sin duplicados)":
        "Merges several CycloneDX CBOM/SBOM files into one company inventory (no duplicates)",
    "Comprueba que una carpeta de reportes no cambió (MANIFIESTO.sha256; sin cambios, cambiados, faltan, sobran)":
        "Checks that a reports folder has not changed (MANIFIESTO.sha256; unchanged, changed, missing, extra)",
    "Comprueba sin red que una carpeta de reportes o su .zip no cambió (coincide con el manifiesto, este archivo cambió, falta este archivo); solo mira":
        "Checks, offline, that a reports folder or its .zip has not changed (it matches the manifest, this file changed, this file is missing); it only looks",
    "resultado en JSON": "result as JSON",
    "Paquete «Evidencia para su auditor»: hallazgos relacionados con PCI DSS 12.3.3, ISO 27001 A.8.24, NIST IR 8547 y CNSA 2.0 (CSV, JSON y resumen ES/EN), con manifiesto firmado en tu computadora; es evidencia, no un certificado":
        "«Evidence for your auditor» package: findings related to PCI DSS 12.3.3, ISO 27001 A.8.24, NIST IR 8547 and CNSA 2.0 (CSV, JSON and ES/EN summary), with a manifest signed on your computer; it is evidence, not a certificate",
    "carpeta nueva o vacía para el paquete": "new or empty folder for the package",
    "JSON de un escaneo posterior al arreglo (para el antes y después)": "JSON of a scan made after the fix (for the before and after)",
    "auto: ML-DSA o SLH-DSA si liboqs está instalado, si no Ed25519; pq: exige liboqs; ed25519: siempre Ed25519":
        "auto: ML-DSA or SLH-DSA if liboqs is installed, otherwise Ed25519; pq: requires liboqs; ed25519: always Ed25519",
    "archivo de llave privada para firmar (si no existe, se crea con permisos 0600); sin él se usa una llave de un solo uso":
        "private key file to sign with (if it does not exist, it is created with 0600 permissions); without it a one-time key is used",
    "idioma de los mensajes (es|en)": "language of the messages (es|en)",
    "apagado por defecto: sale con código distinto de 0 si el paquete no trae firma, si es inválida o si no se pudo revisar":
        "off by default: exits non-zero if the package has no signature, it is invalid or could not be checked",
    "carpeta generada por `pqc-scan app` o el .zip de `pqc-scan app --zip`":
        "folder made by `pqc-scan app` or the .zip from `pqc-scan app --zip`",
    "Guía imprimible: qué preguntarle a cada tipo de proveedor de México":
        "Printable guide: what to ask each type of Mexican provider",
    "Hazle una pregunta al asistente sobre tu escaneo":
        "Ask the assistant a question about your scan",
    "Conversación con el asistente (lee preguntas de la entrada)":
        "Conversation with the assistant (reads questions from the input)",
    "Detecta qué proveedores usa la empresa y si tienen plan postcuántico.":
        "Detects which providers the company uses and whether they have a post-quantum plan.",
    "Propone (y si lo pides, aplica) arreglos postcuánticos":
        "Proposes (and, if you ask, applies) post-quantum fixes",
    "Resumen en Markdown para el PR / $GITHUB_STEP_SUMMARY (sin código)":
        "Markdown summary for the PR / $GITHUB_STEP_SUMMARY (no code)",
    "Anota quién contestó y quién no entre tus proveedores (todo local)":
        "Notes who answered and who did not among your providers (all local)",
    "Servidor MCP local (stdio) para conectar pqc-scan con la IA del programador.":
        "Local MCP server (stdio) to connect pqc-scan with the developer's AI.",
    "Revisión rápida desde afuera de un dominio (solo propios o con permiso).":
        "Quick outside check of a domain (only your own or with permission).",
    "Carpeta local con el panel, los reportes y el asistente (sin internet)":
        "Local folder with the dashboard, the reports and the assistant (no internet)",
    "abre una pantalla solo en tu propia computadora (dirección local 127.x.x.x al azar, puerto al azar) para aprobar o rechazar los arreglos pendientes uno por uno; aprobar es lo mismo que `arreglar pendientes --aplicar N` y rechazar solo lo anota en --arreglos. Imprime en la terminal una dirección que sirve una sola vez; no abre el navegador":
        "opens a screen only on your own computer (random local address 127.x.x.x, random port) to approve or reject the pending fixes one by one; approving is the same as `arreglar pendientes --aplicar N` and rejecting only notes it in --arreglos. It prints in the terminal an address that works only once; it does not open the browser",
    "con --aprobar: carpeta del proyecto; solo se tocan archivos dentro de ella, sin enlaces simbólicos":
        "with --aprobar: project folder; only files inside it are touched, with no symbolic links",
    "marca el panel con un aviso: el historial ya estaba en la carpeta y no lo generó esta computadora (lo pone la app de escritorio)":
        "marks the panel with a notice: the history was already in the folder and this computer did not generate it (set by the desktop app)",
    "con --aprobar: se cierra sola tras estos minutos sin uso (1 a 60; por defecto 10)":
        "with --aprobar: it closes by itself after these minutes without use (1 to 60; default 10)",
    "Carta para la junta: una hoja tamaño carta para imprimir (sin internet)":
        "Letter for the board: a one-page letter-size sheet to print (no internet)",
    "Revisa antes de cada commit (git pre-commit): bloquea rojos nuevos; sin red":
        "Checks before each commit (git pre-commit): blocks new reds; no network",
    "Inventario de TLS/SSH leyendo un archivo pcap/pcapng propio (sin red).":
        "TLS/SSH inventory from your own pcap/pcapng file (no network).",
    "Revisa que tu computadora esté lista (Python, OpenSSL, cryptography, git, .pqc/); sin red":
        "Checks that your computer is ready (Python, OpenSSL, cryptography, git, .pqc/); no network",
    "Revisa un SBOM (CycloneDX o SPDX) con las reglas de dependencias.":
        "Checks an SBOM (CycloneDX or SPDX) with the dependency rules.",
    "Imprime la configuración de CI lista para copiar (GitHub, GitLab, Jenkins, Azure, Bitbucket); no escribe nada":
        "Prints the CI configuration ready to copy (GitHub, GitLab, Jenkins, Azure, Bitbucket); writes nothing",
    "Genera la lista de comandos con su ayuda (escaner/COMANDOS.md)":
        "Builds the list of commands with their help (escaner/COMANDOS.md)",
    "Busca RSA, curvas elípticas, DH, DSA, SHA-1, MD5 y TLS viejo; marca en verde lo postcuántico.":
        "Finds RSA, elliptic curves, DH, DSA, SHA-1, MD5 and old TLS; marks post-quantum in green.",
    "carpeta o archivo a revisar (por defecto: .)":
        "folder or file to check (default: .)",
    "revisa solo las líneas agregadas contra esta referencia git (p. ej. origin/main)":
        "checks only the lines added against this git reference (e.g. origin/main)",
    "guarda el resultado en JSON (sin el texto de tu código, salvo --incluir-fragmento)":
        "saves the result as JSON (without the text of your code, unless --incluir-fragmento)",
    "incluye en el JSON el texto de la línea con el hallazgo (hasta 200 caracteres). Por defecto NO: ahí puede haber secretos. Nunca se manda a ningún lado":
        "includes in the JSON the text of the line with the finding (up to 200 characters). Off by default: it may hold secrets. It is never sent anywhere",
    "nivel desde el que se sale con código 1 (por defecto: rojo)":
        "level from which it exits with code 1 (default: `rojo`)",
    "cuenta lo de pruebas y ejemplos igual que lo de producción en el semáforo (por defecto cuenta como máximo amarillo)":
        "counts tests and examples like production code in the traffic light (by default they count as yellow at most)",
    "guarda solo el resumen (regla, nivel, algoritmo, archivo, línea, categoría), sin fragmentos ni texto del código, para la app de paga":
        "saves only the summary (rule, level, algorithm, file, line, category), with no fragments or code text, for the paid app",
    "guarda además el resultado en este formato en --salida: sarif = SARIF 2.1.0 para GitHub Code Scanning (solo regla, archivo, línea, nivel, mensaje y ayuda; sin el texto de tu código)":
        "also saves the result in this format in --salida: sarif = SARIF 2.1.0 for GitHub Code Scanning (only rule, file, line, level, message and help; without the text of your code)",
    "archivo para --formato (p. ej. pqc.sarif)":
        "file for --formato (e.g. pqc.sarif)",
    "tamaño máximo por archivo en KB; los más grandes se saltan sin leerse y salen como aviso PQC-INFO-TAMANO (por defecto 2048)":
        "maximum size per file in KB; larger ones are skipped without being read and show up as a PQC-INFO-TAMANO notice (default 2048)",
    "rutas a ignorar (se puede repetir); también se lee el archivo .pqcignore":
        "paths to ignore (can be repeated); the .pqcignore file is also read",
    "guarda un resumen en Markdown (para el PR)":
        "saves a Markdown summary (for the PR)",
    "guarda un reporte Code Quality de GitLab":
        "saves a GitLab Code Quality report",
    "imprime anotaciones ::error/::warning para GitHub Actions":
        "prints ::error/::warning annotations for GitHub Actions",
    "prefijo para las rutas en anotaciones/Markdown/Code Quality (si RUTA no es la raíz del repo)":
        "prefix for the paths in annotations/Markdown/Code Quality (if PATH is not the repo root)",
    "nombre de una variable de entorno con la contraseña de los .p12/.pfx a revisar (nunca se pasa por argumento ni se guarda); sin ella, los protegidos salen en amarillo":
        "name of an environment variable with the password of the .p12/.pfx files to check (never passed as an argument or saved); without it, protected ones show up as yellow",
    "excepciones.json: avisa en amarillo si una excepción vence en 30 días o ya venció":
        "excepciones.json: warns in yellow if an exception expires within 30 days or already expired",
    "Revisa TLS, certificados y SSH de servidores, de forma pasiva.\n\nPRIVACIDAD: SOLO se conecta a los servidores que tú escribes aquí. Hace una\nrevisión pasiva por objetivo (una conexión normal y, si es TLS 1.3, una segunda\ncorta para la sonda ML-KEM híbrido) y nada más: sin terceros, sin estadísticas de uso ni rastreo,\nsin barrido de puertos, sin autenticación ni envío de datos. Los resultados\nse quedan en tu computadora. Con STARTTLS solo se manda EHLO/CAPABILITY y\nSTARTTLS (STLS en POP3), nunca contraseñas ni correo. En FTP solo `AUTH TLS` y\nen RDP solo la petición de conexión X.224 que pide TLS: nunca usuario ni contraseña.":
        "Checks TLS, certificates and SSH of servers, passively.\n\nPRIVACY: it ONLY connects to the servers you type here. It does one passive\ncheck per target (a normal connection and, if it is TLS 1.3, a second short one\nfor the hybrid ML-KEM probe) and nothing else: no third parties, no usage statistics or tracking,\nno port sweep, no authentication and no data sent. Results\nstay on your computer. With STARTTLS only EHLO/CAPABILITY and\nSTARTTLS (STLS in POP3) are sent, never passwords or mail. In FTP only `AUTH TLS` and\nin RDP only the X.224 connection request that asks for TLS: never a user or a password.",
    "servidores TLS (puerto 443 por defecto)":
        "TLS servers (port 443 by default)",
    "servidor SSH (puerto 22)":
        "SSH server (port 22)",
    "TLS tras un arranque propio: PROTOCOLO es smtp (25), imap (143), pop3 (110), postgres (5432), mysql (3306), ldap (389, StartTLS), ftp (21, AUTH TLS) o rdp (3389, escritorio remoto); LDAPS (636) y FTPS implícito (990) van como HOST normal; ej. --starttls smtp mail.ejemplo.mx:587. Un HOST con puerto 21 o 3389 se revisa solo como ftp o rdp":
        "TLS after its own start-up: PROTOCOL is smtp (25), imap (143), pop3 (110), postgres (5432), mysql (3306), ldap (389, StartTLS), ftp (21, AUTH TLS) or rdp (3389, remote desktop); LDAPS (636) and implicit FTPS (990) go as a normal HOST; e.g. --starttls smtp mail.example.mx:587. A HOST with port 21 or 3389 is checked only as ftp or rdp",
    "TLS directo de un servicio: TIPO es mqtts (8883), amqps (5671), kafka (9093) o grpc (443, ofrece ALPN h2); ej. --servicio mqtts broker.ejemplo.mx. Solo el saludo TLS: sin login ni mensajes del protocolo. Los puertos 8883, 5671 y 9093 se revisan solos como mqtts, amqps y kafka":
        "direct TLS of a service: TYPE is mqtts (8883), amqps (5671), kafka (9093) or grpc (443, offers ALPN h2); e.g. --servicio mqtts broker.example.mx. Only the TLS handshake: no login and no protocol messages. Ports 8883, 5671 and 9093 are checked on their own as mqtts, amqps and kafka",
    "certificado PEM/DER":
        "PEM/DER certificate",
    "resultado previo para detectar algoritmos nuevos":
        "previous result, to detect new algorithms",
    "guarda el resultado en JSON":
        "saves the result as JSON",
    "el código de salida solo mira las alertas rojas (útil en revisión diaria)":
        "the exit code only looks at red alerts (useful for a daily check)",
    "máximo de servidores por corrida (por defecto 50); súbelo solo si de verdad escribiste más":
        "maximum servers per run (default 50); raise it only if you really typed more",
    "necesario si escribes más de 20 servidores (evita escanear de más)":
        "needed if you type more than 20 servers (avoids scanning too much)",
    "enumera qué versiones TLS (1.0, 1.1, 1.2, 1.3) acepta cada servidor TLS/STARTTLS: 4 conexiones cortas más por objetivo (una por versión), solo a los que escribes. Si acepta 1.0 o 1.1 sale rojo aunque tu cliente negocie 1.3. Si tu OpenSSL no puede probar una versión dice 'no se pudo comprobar'":
        "lists which TLS versions (1.0, 1.1, 1.2, 1.3) each TLS/STARTTLS server accepts: 4 more short connections per target (one per version), only to the ones you type. If it accepts 1.0 or 1.1 it shows red even if your client negotiates 1.3. If your OpenSSL cannot test a version it says 'could not be checked'",
    'lista de TUS servidores, un host por línea (web.ejemplo.com, *.ejemplo.com para subdominios, una IP o una red CIDR; # comentarios). Si la das, reemplaza a --confirmar-objetivos y RECHAZA, antes de conectar, todo objetivo que no esté en la lista (se compara con el nombre tal como lo escribiste, sin resolver DNS); siguen el máximo (--max-objetivos), la pausa y el tiempo de espera. Archivo ausente, ilegible o vacío: error y no se escanea nada. Con --desde no aplica (no se conecta a nadie): avisa y solo marca en pantalla los servidores del inventario que no están en la lista':
        'list of YOUR servers, one host per line (web.example.com, *.example.com for subdomains, an IP or a CIDR network; # comments). If you give it, it replaces --confirmar-objetivos and REJECTS, before connecting, every target that is not in the list (it is compared with the name exactly as you typed it, without resolving DNS); the maximum (--max-objetivos), the pause and the timeout still apply. Missing, unreadable or empty file: error and nothing is scanned. With --desde it does not apply (it connects to nothing): it warns and only flags on screen the inventory servers that are not in the list',
    'lista de TUS dominios y servidores, un host por línea (ejemplo.com, *.ejemplo.com para subdominios, una IP o una red CIDR; # comentarios). Si la das, reemplaza a --confirmar-objetivos y RECHAZA, antes de conectar, todo dominio que no esté en la lista; con --correo, un MX que no esté en la lista no se revisa. Se compara con el nombre tal como lo escribiste, sin resolver DNS. Archivo ausente, ilegible o vacío: error y no se escanea nada':
        'list of YOUR domains and servers, one host per line (example.com, *.example.com for subdomains, an IP or a CIDR network; # comments). If you give it, it replaces --confirmar-objetivos and REJECTS, before connecting, every domain that is not in the list; with --correo, an MX that is not in the list is not checked. It is compared with the name exactly as you typed it, without resolving DNS. Missing, unreadable or empty file: error and nothing is scanned',
    "inventario de TU empresa: archivo con una línea por objetivo, 'host[:puerto] [tls|ssh|smtp|imap|pop3|postgres|mysql|ldap|ldaps|ftp|ftps|rdp|mqtts|amqps|kafka|grpc|dominio]' (# comentarios). Si hay más de 1 exige --confirmar-objetivos; va uno por uno con pausa (--pausa) y timeout de 3 s. También acepta un CSV con columnas host, puerto, tipo y grupo (opcionales las tres últimas); al final resume por grupo":
        "inventory of YOUR company: a file with one line per target, 'host[:port] [tls|ssh|smtp|imap|pop3|postgres|mysql|ldap|ldaps|ftp|ftps|rdp|mqtts|amqps|kafka|grpc|dominio]' (# comments). With more than 1 it requires --confirmar-objetivos; it goes one by one with a pause (--pausa) and a 3 s timeout. It also accepts a CSV with columns host, port, type and group (the last three optional); at the end it summarizes by group",
    "arma la lista de servidores SIN escribirla a mano y SIN conectarse a nada: lee un inventario de Ansible (INI o YAML), tu ~/.ssh/config (Host/HostName/Port; sin comodines) o tu known_hosts (los nombres hasheados |1| se cuentan pero no se pueden nombrar) o un kubeconfig (~/.kube/config: servidores de clusters[].cluster.server y, sin red, los certificados de certificate-authority y client-certificate (con -data o con ruta; la ruta solo si queda dentro de --raiz) y avisa de insecure-skip-tls-verify: true; NUNCA lee ni muestra client-key, client-key-data, tokens ni contraseñas) y escribe un CSV con el formato de --lista (ver --salida-lista) para que lo revises. También da hallazgos sin red: tipos de llave de host de known_hosts y HostKeyAlgorithms/KexAlgorithms de ssh_config. Se puede repetir; no se junta con otros objetivos: después corre `red --lista lista-red.csv --confirmar-objetivos`":
        "builds the server list WITHOUT typing it by hand and WITHOUT connecting to anything: reads an Ansible inventory (INI or YAML), your ~/.ssh/config (Host/HostName/Port; no wildcards) or your known_hosts (hashed |1| names are counted but cannot be named) or a kubeconfig (~/.kube/config: servers from clusters[].cluster.server and, with no network, the certificates in certificate-authority and client-certificate (as -data or as a path; a path only if it is inside --raiz) and warns about insecure-skip-tls-verify: true; it NEVER reads or shows client-key, client-key-data, tokens or passwords) and writes a CSV with the --lista format (see --salida-lista) for you to review. It also gives findings with no network: host key types from known_hosts and HostKeyAlgorithms/KexAlgorithms from ssh_config. It can be repeated; it does not mix with other targets: afterwards run `red --lista lista-red.csv --confirmar-objetivos`",
    'con --desde sobre un kubeconfig: única carpeta de la que se leen certificados por ruta (certificate-authority, client-certificate). Por defecto, la carpeta del kubeconfig; úsala si tu CA está en otra (p. ej. --raiz ~ para ~/.minikube). Nada fuera de esa carpeta se lee (tampoco por enlaces simbólicos) y nunca se leen las llaves privadas':
        "with --desde on a kubeconfig: the only folder certificates are read from by path (certificate-authority, client-certificate). Defaults to the kubeconfig's folder; use it if your CA lives elsewhere (e.g. --raiz ~ for ~/.minikube). Nothing outside that folder is read (not even through symlinks) and private keys are never read",
    "con --desde: dónde escribir el CSV (por defecto lista-red.csv; no sobrescribe un archivo que ya exista salvo con --sobrescribir)":
        "with --desde: where to write the CSV (lista-red.csv by default; it does not overwrite an existing file unless you use --sobrescribir)",
    "con --desde: permite reemplazar el CSV de --salida-lista":
        "with --desde: allows replacing the CSV from --salida-lista",
    "objetivos a partir de un escaneo nmap (`nmap -oX`) que TÚ ya hiciste de tu red: toma los puertos abiertos con servicio TLS, SSH, correo, base de datos, LDAP, FTP, RDP o mensajería reconocible. NUNCA corre nmap ni se conecta para armar la lista. Va como --lista: pausa, timeout de 3 s, --confirmar-objetivos y --max-objetivos; se puede juntar con --lista":
        "targets from an nmap scan (`nmap -oX`) that YOU already ran on your network: it takes the open ports with a recognizable TLS, SSH, mail, database, LDAP, FTP, RDP or messaging service. It NEVER runs nmap or connects to build the list. It works like --lista: pause, 3 s timeout, --confirmar-objetivos and --max-objetivos; it can be combined with --lista",
    "con --lista: guarda el avance en tu computadora (por defecto .pqc/red-lista/, solo servidores, niveles y hallazgos resumidos) y, si la corrida se cortó, sigue donde se quedó sin repetir los ya revisados. Al terminar borra el avance. Úsalo desde la primera corrida":
        "with --lista: saves progress on your computer (by default .pqc/red-lista/, only servers, levels and summarized findings) and, if the run was cut, continues where it stopped without repeating the ones already checked. It deletes the progress when done. Use it from the first run",
    "segundos de pausa entre objetivos (1.0 con --lista; 0 sin ella)":
        "seconds of pause between targets (1.0 with --lista; 0 without it)",
    "guarda cada objetivo en tu computadora y lo compara con su revisión anterior (por defecto .pqc/dominios/)":
        "saves each target on your computer and compares it with its previous check (by default .pqc/dominios/)",
    "segundos por conexión (5; con --lista 3)":
        "seconds per connection (5; with --lista 3)",
    "Guarda un resultado JSON de pqc-scan":
        "Saves a pqc-scan JSON result",
    "guarda también el texto de la línea de código (por defecto NO se guarda: puede haber secretos)":
        "also saves the text of the code line (NOT saved by default: it may hold secrets)",
    "JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor":
        "JSON {rule_or_file: reason} of topics that depend on a provider",
    "seguimiento de proveedores que anotó el dueño (si existe)":
        "provider tracking the owner noted (if it exists)",
    "plan editable: fechas de las etapas y valores de la calculadora (si existe)":
        "editable plan: stage dates and calculator values (if it exists)",
    "registro de arreglos aplicados (si existe)":
        "log of applied fixes (if it exists)",
    "idioma del panel":
        "dashboard language",
    "uno o más JSON de pqc-scan":
        "one or more pqc-scan JSON files",
    "archivo HTML de salida":
        "output HTML file",
    "archivo Markdown de salida":
        "output Markdown file",
    "archivo PDF de salida (carta; se arma en tu computadora, sin navegador)":
        "output PDF file (Letter; built on your computer, no browser)",
    "también escribe report.pdf en la carpeta de salida (carta; sin navegador)":
        "also writes report.pdf in the output folder (Letter; no browser)",
    "JSON de `pqc-scan proveedores`: agrega la sección «Tus proveedores»":
        "JSON from `pqc-scan proveedores`: adds the «Your providers» section",
    "plan.json con fechas objetivo (para la línea «Cuándo» de cada problema)":
        "plan.json with target dates (for the «When» line of each problem)",
    "idioma del resumen (es o en)":
        "summary language (es or en)",
    "carpeta del historial; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»":
        "history folder; with 2 or more scans of the same target it adds «What changed since the last scan»",
    "archivo de `pqc-scan tareas`; si existe, agrega «Avance de tus pendientes» (si no existe, no pasa nada)":
        "file from `pqc-scan tareas`; if it exists, adds «Progress on your to-dos» (if it does not, nothing happens)",
    "título (por defecto, según el idioma)":
        "title (by default, depending on the language)",
    "JSON de `pqc-scan proveedores`":
        "JSON from `pqc-scan proveedores`",
    "carpeta de salida (un .txt por proveedor e idioma)":
        "output folder (one .txt per provider and language)",
    "datos/proveedores-mx.json, para completar fuentes y contactos públicos":
        "datos/proveedores-mx.json, to complete public sources and contacts",
    "carpeta del historial de escaneos":
        "scan history folder",
    "fecha AAAA-MM-DD: compara contra el último escaneo hecho hasta ese día":
        "date YYYY-MM-DD: compares against the last scan made up to that day",
    "seguimiento de proveedores (si existe)":
        "provider tracking (if it exists)",
    "plan.json con fechas objetivo":
        "plan.json with target dates",
    "archivo .md o .html (si no, se imprime en Markdown)":
        ".md or .html file (otherwise it prints Markdown)",
    "archivo de salida (si no, se imprime)":
        "output file (otherwise it prints)",
    "plan.json con fechas, roles y valores de riesgo editables":
        "plan.json with editable dates, roles and risk values",
    "carpeta del historial; si existe, el avance se mide contra el primer escaneo; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»":
        "history folder; if it exists, progress is measured against the first scan; with 2 or more scans of the same target it adds «What changed since the last scan»",
    "idioma del reporte (es o en); mismos números":
        "report language (es or en); same numbers",
    "archivo Markdown de salida (si no, se imprime)":
        "output Markdown file (otherwise it prints)",
    "escribe solo «Matriz de riesgo», «Hoja de ruta» y «Avance»":
        "writes only «Risk matrix», «Roadmap» and «Progress»",
    "JSON de normas (por defecto datos/normas-eua.json si existe)":
        "standards JSON (by default datos/normas-eua.json if it exists)",
    "carpeta de salida":
        "output folder",
    "cuántos problemas principales con su «cuándo» (0 a 5; por defecto 3)":
        "how many main problems with their «when» (0 to 5; default 3)",
    "CBOM de código, red, captura, reporte-eua o SBOM":
        "CBOM from code, network, capture, reporte-eua or SBOM",
    "archivo de salida (por defecto empresa.cdx.json)":
        "output file (default empresa.cdx.json)",
    "nombre del inventario en la metadata (sin datos personales)":
        "name of the inventory in the metadata (no personal data)",
    "no validar contra el esquema oficial":
        "do not validate against the official schema",
    "carpeta generada por `pqc-scan app` o `reporte-eua`, o el .zip de `pqc-scan app --zip`":
        "folder generated by `pqc-scan app` or `reporte-eua`, or the .zip from `pqc-scan app --zip`",
    "JSON de `pqc-scan proveedores`: muestra primero los proveedores detectados de su empresa":
        "JSON from `pqc-scan proveedores`: shows first the providers detected for your company",
    "datos/proveedores-mx.json (por defecto, el del repositorio)":
        "datos/proveedores-mx.json (default: the one in the repository)",
    "archivo Markdown de salida (si no hay --md ni --html, se imprime)":
        "output Markdown file (if there is no --md or --html, it prints)",
    "cómo agrupar las preguntas: por tipo de proveedor (por defecto) o por fase LATICE (ES/EN, sin red)":
        "how to group the questions: by vendor type (default) or by LATICE phase (ES/EN, no network)",
    "archivo HTML imprimible de salida":
        "printable output HTML file",
    "la pregunta, en español":
        "the question, in English or Spanish",
    "JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor (el mismo que usa `pqc-scan resumen`)":
        "JSON {rule_or_file: reason} of topics that depend on a provider (the same one `pqc-scan resumen` uses)",
    "contesta en JSON":
        "answers as JSON",
    "Busca dominios, paquetes y palabras pista de proveedores (SAT, PAC, bancos, nube…) en una carpeta y/o en resultados de pqc-scan. No usa internet.":
        "Looks for domains, packages and hint words of providers (SAT, PAC, banks, cloud...) in a folder and/or in pqc-scan results. Uses no internet.",
    "carpeta de código a revisar (opcional si das --resultados)":
        "code folder to check (optional if you give --resultados)",
    "uno o más resultados de pqc-scan (codigo, red, manual)":
        "one or more pqc-scan results (codigo, red, manual)",
    "base de proveedores (por defecto: datos/proveedores-mx.json)":
        "provider base (default: datos/proveedores-mx.json)",
    "patrón de rutas a ignorar (se puede repetir)":
        "path pattern to ignore (can be repeated)",
    "nivel desde el que se sale con código 1 (por defecto: nunca)":
        "level from which it exits with code 1 (default: never)",
    "Configuración TLS: nginx, Apache, Caddy, HAProxy, Terraform AWS":
        "TLS configuration: nginx, Apache, Caddy, HAProxy, Terraform AWS",
    "Servicios: PostgreSQL, Redis, Postfix (main.cf), Dovecot y MariaDB: versión mínima de TLS":
        "Services: PostgreSQL, Redis, Postfix (main.cf), Dovecot and MariaDB: minimum TLS version",
    "Dependencias de C/C++, Python, Node, Java, NuGet y Cargo: sube OpenSSL a 3.5 (C/C++), BouncyCastle a 1.79 (Java), BouncyCastle.Cryptography a 2.5.0 (NuGet) y rustls a 0.23.22 (Cargo); lo demás es guía":
        "C/C++, Python, Node, Java, NuGet and Cargo dependencies: raises OpenSSL to 3.5 (C/C++), BouncyCastle to 1.79 (Java), BouncyCastle.Cryptography to 2.5.0 (NuGet) and rustls to 0.23.22 (Cargo); the rest is guidance",
    "java.security: jdk.tls.disabledAlgorithms (TLSv1, TLSv1.1) y jdk.certpath.disabledAlgorithms (SHA1, RSA keySize < 2048)":
        "java.security: jdk.tls.disabledAlgorithms (TLSv1, TLSv1.1) and jdk.certpath.disabledAlgorithms (SHA1, RSA keySize < 2048)",
    "VPN: strongSwan (swanctl.conf: agrega ML-KEM a proposals) y OpenVPN (tls-version-min, tls-groups, cifrados débiles)":
        "VPN: strongSwan (swanctl.conf: adds ML-KEM to proposals) and OpenVPN (tls-version-min, tls-groups, weak ciphers)",
    "sshd_config: intercambio de llaves postcuántico (requiere OpenSSH 9.9 o más nuevo)":
        "sshd_config: post-quantum key exchange (requires OpenSSH 9.9 or newer)",
    "Lista los arreglos de configuración pendientes y los aplica uno por uno":
        "Lists the pending configuration fixes and applies them one by one",
    "Guía (solo texto) para IIS/Windows: protocolos TLS y postcuántico":
        "Guide (text only) for IIS/Windows: TLS and post-quantum protocols",
    "Diff SUGERIDO para TLS en código (Go, Java, Node, Python, .NET); nunca escribe el original":
        "SUGGESTED diff for TLS in code (Go, Java, Node, Python, .NET); it never writes the original",
    "Plan de cambio escrito (ES/EN) para todos los pendientes; no aplica nada":
        "Written change plan (ES/EN) for all pending items; it applies nothing",
    "Guía para renovar un certificado (no genera ni toca llaves)":
        "Guide to renew a certificate (it neither creates nor touches keys)",
    "Sin --aplicar solo muestra la propuesta como diff; no cambia nada.":
        "Without --aplicar it only shows the proposal as a diff; it changes nothing.",
    "si no se indica, se adivina por el nombre y el contenido":
        "if not given, it is guessed from the name and the content",
    "escribe el cambio (guarda respaldo y registro)":
        "writes the change (keeps a backup and a log)",
    "restaura el último respaldo":
        "restores the last backup",
    "con --deshacer: restaura aunque el archivo haya cambiado":
        "with --deshacer: restores even if the file has changed",
    "escribe el cambio en una copia dentro de CARPETA (para probar en un servidor de pruebas); no toca el original":
        "writes the change to a copy inside FOLDER (to try on a test server); it does not touch the original",
    "tras --aplicar/--copia, comprueba por red (solo hacia ese objetivo) que se negocia X25519MLKEM768":
        "after --aplicar/--copia, checks over the network (only toward that target) that X25519MLKEM768 is negotiated",
    "registro local de arreglos":
        "local log of fixes",
    "solo PostgreSQL: versión mínima de TLS que se escribe en ssl_min_protocol_version (por defecto 1.2)":
        "PostgreSQL only: minimum TLS version written to ssl_min_protocol_version (default 1.2)",
    "Igual que `arreglar tls --tipo postgresql|redis|postfix|dovecot|mariadb`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada.":
        "Same as `arreglar tls --tipo postgresql|redis|postfix|dovecot|mariadb`. Without --aplicar it only shows the proposal as a diff; it changes nothing.",
    "si no se indica, se adivina por el nombre del archivo":
        "if not given, it is guessed from the file name",
    "escribe el cambio en una copia dentro de CARPETA; no toca el original":
        "writes the change to a copy inside FOLDER; it does not touch the original",
    "Igual que `arreglar tls --tipo cpp|deps-python|deps-node|deps-java|deps-nuget|deps-cargo`; el tipo se adivina por el nombre del archivo (vcpkg.json, conanfile.txt/py, CMakeLists.txt, meson.build, requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle, *.csproj, packages.config, Cargo.toml). Sin --aplicar solo muestra la propuesta como diff; no cambia nada. Versiones exactas, FetchContent, SHA y toda librería sin versión mínima con fuente quedan como guía. No ejecuta pip, npm, mvn ni gradle.":
        "Same as `arreglar tls --tipo cpp|deps-python|deps-node|deps-java|deps-nuget|deps-cargo`; the type is guessed from the file name (vcpkg.json, conanfile.txt/py, CMakeLists.txt, meson.build, requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle, *.csproj, packages.config, Cargo.toml). Without --aplicar it only shows the proposal as a diff; it changes nothing. Exact versions, FetchContent, SHAs and any library without a sourced minimum version stay as guidance. It does not run pip, npm, mvn or gradle.",
    "Igual que `arreglar tls --tipo java`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. Puede romper conexiones con sistemas viejos: pruébalo primero con --copia.":
        "Same as `arreglar tls --tipo java`. Without --aplicar it only shows the proposal as a diff; it changes nothing. It may break connections with old systems: try it first with --copia.",
    "Igual que `arreglar tls --tipo strongswan|openvpn`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. ipsec.conf queda como guía. Requiere strongSwan 6.0+ / OpenSSL 3.5+ en ambos extremos.":
        "Same as `arreglar tls --tipo strongswan|openvpn`. Without --aplicar it only shows the proposal as a diff; it changes nothing. ipsec.conf stays as guidance. Requires strongSwan 6.0+ / OpenSSL 3.5+ on both ends.",
    "Igual que `arreglar tls --tipo malla`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. Solo toca listas `ecdhCurves`/`ecdh_curves` de una línea o en bloque YAML; lo demás queda como guía. La malla la aplicas tú.":
        "Same as `arreglar tls --tipo malla`. Without --aplicar it only shows the proposal as a diff; it changes nothing. It only touches one-line or YAML-block `ecdhCurves`/`ecdh_curves` lists; the rest stays as guidance. You apply to the mesh yourself.",
    "Malla de servicios: agrega X25519MLKEM768 a `ecdhCurves` de Istio (meshConfig, Gateway) y de Consul (config entry mesh); Linkerd: solo guía":
        "Service mesh: adds X25519MLKEM768 to `ecdhCurves` of Istio (meshConfig, Gateway) and Consul (mesh config entry); Linkerd: guidance only",
    "Sin --aplicar solo muestra la propuesta como diff; no cambia nada. No cierres tu sesión SSH actual hasta probar otra.":
        "Without --aplicar it only shows the proposal as a diff; it changes nothing. Do not close your current SSH session until you have tested another one.",
    "escribe el cambio en una copia; no toca el original":
        "writes the change to a copy; it does not touch the original",
    "tras --aplicar/--copia, lee el saludo SSH de ese servidor (sin autenticarse) y mira si ofrece mlkem768x25519 o sntrup761x25519":
        "after --aplicar/--copia, reads the SSH greeting of that server (without authenticating) and checks whether it offers mlkem768x25519 or sntrup761x25519",
    "el archivo es un ssh_config de CLIENTE: KexAlgorithms con mlkem768x25519-sha256 primero y sin ssh-rsa/ssh-dss":
        "the file is a CLIENT ssh_config: KexAlgorithms with mlkem768x25519-sha256 first and without ssh-rsa/ssh-dss",
    "solo muestra la guía para rotar las llaves de host del servidor (ssh-keygen -t ed25519); no cambia nada":
        "only shows the guide to rotate the server's host keys (ssh-keygen -t ed25519); it changes nothing",
    "Sin opciones solo lista. Nunca aplica en lote ni sin número: --uno N muestra el diff, --aplicar N lo aplica (solo si viste ese diff), --deshacer N lo revierte.":
        "With no options it only lists. It never applies in bulk or without a number: --uno N shows the diff, --aplicar N applies it (only if you saw that diff), --deshacer N reverts it.",
    "resultado de pqc-scan (JSON)":
        "pqc-scan result (JSON)",
    "carpeta del historial local (usa el último escaneo)":
        "local history folder (uses the last scan)",
    "lista los arreglos (por defecto)":
        "lists the fixes (default)",
    "muestra el diff del arreglo N (no cambia nada)":
        "shows the diff of fix N (changes nothing)",
    "con --uno: escribe además una copia con el cambio":
        "with --uno: also writes a copy with the change",
    "aplica el arreglo N (exige haber visto su diff)":
        "applies fix N (requires having seen its diff)",
    "restaura el respaldo del arreglo N":
        "restores the backup of fix N",
    "Solo imprime una guía; no hay archivo que editar y no cambia nada.":
        "It only prints a guide; there is no file to edit and it changes nothing.",
    "Muestra un diff sugerido para ofrecer X25519MLKEM768 primero. Nunca modifica el archivo: solo imprime, o con --copia escribe una copia.":
        "Shows a suggested diff to offer X25519MLKEM768 first. It never modifies the file: it only prints, or with --copia writes a copy.",
    "escribe una copia con el cambio dentro de CARPETA; no toca el original":
        "writes a copy with the change inside FOLDER; it does not touch the original",
    "Orden sugerido, comando para ver cada diff, qué probar antes y después, cómo deshacer, quién lo hace y en qué etapa cae. Solo escribe el plan.":
        "Suggested order, command to see each diff, what to test before and after, how to undo, who does it and in which stage it falls. It only writes the plan.",
    "archivo Markdown; sin esto se imprime":
        "Markdown file; without it, it prints",
    "Solo lee el certificado y explica qué hacer. No usa red ni toca llaves.":
        "It only reads the certificate and explains what to do. It uses no network and touches no keys.",
    "resultado de `pqc-scan codigo --json`":
        "result of `pqc-scan codigo --json`",
    "resultado del escaneo completo de la rama base, para marcar lo nuevo":
        "result of the full scan of the base branch, to mark what is new",
    "enlace relativo a la documentación de reglas":
        "relative link to the rules documentation",
    "escribe aquí (por defecto, en pantalla)":
        "writes here (by default, on screen)",
    "Todos los proveedores con su estado":
        "All providers with their status",
    "Los que faltan por contestar":
        "The ones still waiting for an answer",
    "Anota que mandaste el correo o que el proveedor contestó":
        "Notes that you sent the email or that the provider answered",
    "resultado de `pqc-scan proveedores` (si no, se lee .pqc/historial)":
        "result of `pqc-scan proveedores` (otherwise .pqc/historial is read)",
    "dónde se guarda el seguimiento":
        "where the tracking is saved",
    "id del proveedor (míralo con `seguimiento listar`)":
        "provider id (see it with `seguimiento listar`)",
    "ya mandé el correo (yo, desde mi correo)":
        "I already sent the email (me, from my own email)",
    "día en que lo mandé, AAAA-MM-DD (por defecto, hoy)":
        "day I sent it, YYYY-MM-DD (default, today)",
    "resumen de lo que contestó, pegado a mano":
        "summary of what they answered, pasted by hand",
    "listo | en_camino | sin_plan (con --respuesta)":
        "`listo` | `en_camino` | `sin_plan` (with --respuesta)",
    "no han contestado":
        "have not answered",
    "días para el próximo recordatorio (sugerido: 15)":
        "days until the next reminder (suggested: 15)",
    "Servidor MCP por stdio. Solo trabaja dentro de --raiz; no usa la red; por defecto no pasa el texto del código a la IA.":
        "MCP server over stdio. It only works inside --raiz; it uses no network; by default it does not pass the code text to the AI.",
    "única carpeta que se puede revisar (por defecto: la actual)":
        "the only folder that can be checked (default: the current one)",
    "imprime un bloque de texto para pegar en CLAUDE.md o AGENTS.md y termina (no arranca el servidor)":
        "prints a block of text to paste into CLAUDE.md or AGENTS.md and exits (it does not start the server)",
    "idioma de --instrucciones (por defecto: es)":
        "language of --instrucciones (default: es)",
    "imprime un ejemplo de configuración para ese cliente MCP y termina (con --instrucciones, imprime también el bloque de instrucciones)":
        "prints an example configuration for that MCP client and exits (with --instrucciones, it also prints the instructions block)",
    "servidor de solo lectura (recomendado para empezar): rechaza cualquier herramienta que escriba (arreglar_tls y arreglos_pendientes solo proponen, `aplicar` no existe; arreglos_servicios ya es solo propuesta y sigue disponible)":
        "read-only server (recommended to start): rejects any tool that writes (arreglar_tls and arreglos_pendientes only propose, `aplicar` does not exist; arreglos_servicios is already propose-only and stays available)",
    "arranca el servidor como subproceso, hace el saludo MCP (initialize, tools/list, resources/list) y dice si está listo para conectar a tu IA; no cambia nada":
        "starts the server as a subprocess, does the MCP handshake (initialize, tools/list, resources/list) and says whether it is ready to connect to your AI; it changes nothing",
    "Revisión rápida de un dominio, en segundos: ¿ofrece ML-KEM híbrido?,\nversión de TLS, llave y firma del certificado y días para vencer.\n\nAVISO: revisa solo dominios tuyos o con permiso de su dueño.\nPRIVACIDAD: solo se conecta al dominio que escribes (2 conexiones en total:\nuna normal y una sonda corta). Sin rastreo, sin otros puertos, sin enviar\nresultados a ningún lado.":
        "Quick check of a domain, in seconds: does it offer hybrid ML-KEM?,\nTLS version, key and signature of the certificate and days until it expires.\n\nNOTICE: check only your own domains or ones you have permission for.\nPRIVACY: it only connects to the domain you type (2 connections in total:\none normal and one short probe). No tracking, no other ports, no sending\nresults anywhere.",
    "dominio a revisar (uno por llamada)":
        "domain to check (one per call)",
    "imprime el resultado en JSON (mismo formato que `red`)":
        "prints the result as JSON (same format as `red`)",
    "revisa también los algoritmos DNSSEC (2 consultas DNS: DNSKEY y DS) al resolvedor del sistema":
        "also checks the DNSSEC algorithms (2 DNS queries: DNSKEY and DS) to the system resolver",
    "resolvedor DNS a usar con --dns (por defecto /etc/resolv.conf)":
        "DNS resolver to use with --dns (default /etc/resolv.conf)",
    "revisa también el correo del dominio: MX, STARTTLS de cada MX (máx. 3, puerto 25), MTA-STS y TLS-RPT":
        "also checks the domain's email: MX, STARTTLS of each MX (max. 3, port 25), MTA-STS and TLS-RPT",
    "una petición HEAD / por HTTPS: ¿manda HSTS?, ¿anuncia HTTP/3 (Alt-Svc)? Solo cabeceras, sin cuerpo ni cookies":
        "a single HEAD / request over HTTPS: does it send HSTS?, does it announce HTTP/3 (Alt-Svc)? Only headers, no body or cookies",
    "guarda el resultado en tu computadora y lo compara con el anterior (por defecto .pqc/dominios/)":
        "saves the result on your computer and compares it with the previous one (by default .pqc/dominios/)",
    "necesario si escribes más de un dominio (confirmas que son tuyos o tienes permiso)":
        "needed if you type more than one domain (you confirm they are yours or you have permission)",
    "JSON de pqc-scan (si no, se usa el historial)":
        "pqc-scan JSON (otherwise the history is used)",
    "varios proyectos (NOMBRE=CARPETA ... o un proyectos.json): portada de la empresa y un panel por proyecto":
        "several projects (NAME=FOLDER ... or a proyectos.json): company cover page and one dashboard per project",
    "idioma del panel y las páginas":
        "language of the dashboard and the pages",
    'versiones de OpenSSL, OpenSSH y Java que usas, para la tarjeta «listo para cambiar» (por ejemplo {"openssl": "3.5", "openssh": "9.9", "java": "n/a"}); sin el archivo sale «no se sabe»':
        'OpenSSL, OpenSSH and Java versions you use, for the "ready to switch" card (for example {"openssl": "3.5", "openssh": "9.9", "java": "n/a"}); without the file it shows "unknown"',
    "modo despacho de TI: con --proyectos, un espacio aparte por cliente (sin mezclar sus datos) y el nombre del despacho en la portada y en cada panel":
        "IT firm mode: with --proyectos, a separate space per client (their data is never mixed) and the firm name on the cover page and on every dashboard",
    "con --despacho: logo del despacho (PNG, JPEG, GIF o WebP de hasta 256 KB); queda dentro de las páginas, no se sube a ningún lado":
        "with --despacho: the firm's logo (PNG, JPEG, GIF or WebP up to 256 KB); it stays inside the pages and is not uploaded anywhere",
    "además de la carpeta, escribe un .zip reproducible con su MANIFIESTO.sha256 (por defecto SALIDA.zip); queda en tu computadora y no se manda solo":
        "besides the folder, writes a reproducible .zip with its MANIFIESTO.sha256 (default OUTPUT.zip); it stays on your computer and is not sent on its own",
    "varios proyectos (NOMBRE=CARPETA ... o un proyectos.json): una sola carta de la empresa":
        "several projects (NAME=FOLDER ... or a proyectos.json): a single company letter",
    "excepciones.json (para avisar de las que están por vencer)":
        "excepciones.json (to warn about the ones about to expire)",
    "Mi lista de pendientes: tus hallazgos como tareas con responsable y fecha (todo local)":
        "My to-do list: your findings as tasks with an owner and a date (all local)",
    "dónde se guarda la lista de pendientes":
        "where the to-do list is saved",
    "excepciones.json (lo aprobado no genera tareas)":
        "excepciones.json (what is approved does not create tasks)",
    "idioma de la lista":
        "language of the list",
    "Todas las tareas con su estado":
        "All the tasks with their status",
    "solo las de este estado":
        "only the ones with this status",
    "Cambia el estado, el responsable o la fecha meta de una tarea":
        "Changes the status, the owner or the target date of a task",
    "número de la tarea (míralo con `tareas listar`), por ejemplo 3 o T3":
        "task number (see it with `tareas listar`), for example 3 or T3",
    "pendiente | en_curso | hecho":
        "pendiente | en_curso | hecho (to do | in progress | done)",
    "quién la lleva (texto libre)":
        "who owns it (free text)",
    "para cuándo, AAAA-MM-DD (vacío para quitarla)":
        "by when, YYYY-MM-DD (empty to remove it)",
    "Escribe la lista en un CSV (sin código) para abrir en Excel":
        "Writes the list to a CSV (no code) to open in Excel",
    "archivo CSV (por defecto tareas.csv, o tasks.csv con --idioma en)":
        "CSV file (default tareas.csv, or tasks.csv with --idioma en)",
    "lista de pendientes (`pqc-scan tareas`)":
        "to-do list (`pqc-scan tareas`)",
    "archivo HTML (por defecto .pqc/carta-junta.html)":
        "HTML file (default .pqc/carta-junta.html)",
    "idioma de la carta":
        "language of the letter",
    "escribe .git/hooks/pre-commit (solo cuando tú lo corres; no pisa uno existente)":
        "writes .git/hooks/pre-commit (only when you run it; it does not overwrite an existing one)",
    "quita el gancho si lo puso pqc-scan":
        "removes the hook if pqc-scan installed it",
    "dice si el gancho está instalado y qué haría con lo que tienes preparado (git add)":
        "says whether the hook is installed and what it would do with what you have staged (git add)",
    "la revisión que corre el gancho (también la usa el framework pre-commit)":
        "the check the hook runs (also used by the pre-commit framework)",
    "carpeta dentro del repositorio (por defecto: la actual)":
        "folder inside the repository (default: the current one)",
    "excepciones.json (por defecto: excepciones.json o .pqc/excepciones.json en la raíz del repo, si existe)":
        "excepciones.json (default: excepciones.json or .pqc/excepciones.json at the repo root, if it exists)",
    "patrón a ignorar (se repite)":
        "pattern to ignore (repeatable)",
    "Inventario de TLS y SSH a partir de una captura de red PROPIA (pcap o pcapng).\n\nPRIVACIDAD: solo lee el archivo; no se conecta a nada y no manda nada a ningún lado. Solo guarda metadatos del\nsaludo (versión, grupos, SNI, algoritmos); el contenido de las conexiones se descarta. Captura solo tráfico tuyo\no con permiso.":
        "TLS and SSH inventory from YOUR OWN network capture (pcap or pcapng).\n\nPRIVACY: it only reads the file; it connects to nothing and sends nothing anywhere. It only saves handshake\nmetadata (version, groups, SNI, algorithms); the content of the connections is discarded. Capture only your own\ntraffic or traffic you have permission for.",
    "imprime el resultado en JSON":
        "prints the result as JSON",
    "carpeta donde se prueba la escritura de .pqc/ (por defecto: la actual)":
        "folder where writing to .pqc/ is tested (default: the current one)",
    "Lee un SBOM de tu empresa o de un proveedor (CycloneDX JSON/XML, SPDX JSON/tag-value) y marca librerías de criptografía clásica (amarillo), Kyber de borrador (amarillo), OpenSSL anterior a 3.5 (amarillo, por confirmar) y postcuánticas (verde). Sin red.":
        "Reads an SBOM from your company or a provider (CycloneDX JSON/XML, SPDX JSON/tag-value) and marks classical cryptography libraries (yellow), draft Kyber (yellow), OpenSSL older than 3.5 (yellow, to be confirmed) and post-quantum ones (green). No network.",
    "SBOM a revisar":
        "SBOM to check",
    "imprime el resultado en JSON (mismo formato que `codigo`)":
        "prints the result as JSON (same format as `codigo`)",
    "Imprime una plantilla de CI que instala pqc-scan desde el repositorio, revisa solo las líneas nuevas contra la rama base, publica el resumen sin código y falla con rojos nuevos. Sin red extra y sin tokens.":
        "Prints a CI template that installs pqc-scan from the repository, checks only the new lines against the base branch, publishes the summary without code and fails on new reds. No extra network and no tokens.",
    "sistema de CI":
        "CI system",
    "idioma de los comentarios (por defecto: es)":
        "language of the comments (default: es)",
    "escribe la plantilla aquí en vez de imprimirla":
        "writes the template here instead of printing it",
    "formato de salida (solo md)":
        "output format (md only)",
    "archivo de salida (si no, imprime en pantalla)":
        "output file (otherwise it prints to the screen)",
    # R35 (O-062): `arreglar simular` y `laboratorio`
    'Arma en TU compu un laboratorio postcuántico y lo revisa con el escáner: una CA de prueba ML-DSA-65, un\ncertificado para localhost y un servidor TLS 1.3 con X25519MLKEM768 que escucha SOLO en 127.0.0.1. Debe salir en verde.\n\nUsa el `openssl` que ya tengas: OpenSSL 3.5 o más nuevo, u OpenSSL 3.x con oqs-provider. No instala nada. Si falta,\nte dice qué falta y sale sin error. Todo va en una carpeta temporal que se borra al terminar (llaves incluidas).\nNada sale de tu computadora.\n\nAviso: el servidor del laboratorio usa `-www`, que contesta una página de estado; mientras corre, cualquier usuario local\nde esta máquina puede verla (solo escucha en 127.0.0.1, pero no pide usuario ni contraseña).\nSi una corrida anterior murió a la fuerza (SIGKILL), al arrancar se borran sus carpetas temporales viejas propias.':
        'Sets up a post-quantum lab on YOUR computer and checks it with the scanner: a test ML-DSA-65 CA, a\ncertificate for localhost and a TLS 1.3 server with X25519MLKEM768 that listens ONLY on 127.0.0.1. It must come out green.\n\nIt uses the `openssl` you already have: OpenSSL 3.5 or newer, or OpenSSL 3.x with oqs-provider. It installs nothing. If something\nis missing, it tells you what and exits without error. Everything goes in a temporary folder that is deleted at the end (keys included).\nNothing leaves your computer.\n\nNotice: the lab server uses `-www`, which answers a status page; while it runs, any local user on this machine\ncan see it (it listens only on 127.0.0.1 and asks for no login).\nIf an earlier run was force-killed (SIGKILL), its own old temporary folders are deleted at start.',
    'Laboratorio postcuántico local: CA ML-DSA de prueba + servidor X25519MLKEM768 en 127.0.0.1, revisado por el escáner':
        'Local post-quantum lab: test ML-DSA CA + X25519MLKEM768 server on 127.0.0.1, checked by the scanner',
    "Simula, ANTES de aprobar un arreglo TLS, quién de tus clientes pasa y quién falla. Todo local: solo lee los dos\narchivos que le das; no usa la red. Es una estimación: lo dudoso se dice como dudoso.\n\nLista de clientes (--clientes), uno de dos formatos:\n  1) CSV escrito por ti, con encabezado:  nombre,ip,sni,versiones,grupos,firmas\n     terminal-caja,10.0.0.5,pagos.ejemplo.mx,TLSv1.2,x25519:prime256v1,\n  2) Registro de nginx con pares campo=valor, por ejemplo con:\n     log_format tepantli 'ip=$remote_addr sni=$ssl_server_name proto=$ssl_protocol curves=$ssl_curves sigalgs=$ssl_sigalgs';\n     ($ssl_sigalgs solo existe en nginx recientes; si no lo tienes, quítalo.)\n\nCódigo de salida: 1 si algún cliente que hoy pasa fallaría con el cambio (con --perfil sin --actual: si alguno falla); 0 si no.":
        "Simulates, BEFORE you approve a TLS fix, which of your clients pass and which fail. All local: it only reads the two\nfiles you give it; it does not use the network. It is an estimate: what is unsure is reported as unsure.\n\nClient list (--clientes), one of two formats:\n  1) CSV written by you, with a header:  nombre,ip,sni,versiones,grupos,firmas\n     terminal-caja,10.0.0.5,pagos.ejemplo.mx,TLSv1.2,x25519:prime256v1,\n  2) nginx log with key=value pairs, for example with:\n     log_format tepantli 'ip=$remote_addr sni=$ssl_server_name proto=$ssl_protocol curves=$ssl_curves sigalgs=$ssl_sigalgs';\n     ($ssl_sigalgs only exists in recent nginx; if you do not have it, remove it.)\n\nExit code: 1 if a client that passes today would fail with the change (with --perfil without --actual: if any fails); 0 otherwise.",
    'Simulador de impacto: con tu lista de clientes (registro o CSV), quién pasa y quién falla con el arreglo TLS (local, sin red)':
        'Impact simulator: with your client list (log or CSV), who passes and who fails with the TLS fix (local, no network)',
    'antes de aprobar: simula con tu lista de clientes (registro de nginx o CSV) quién pasa y quién falla con la propuesta; solo nginx y Apache, local':
        'before approving: simulates with your client list (nginx log or CSV) who passes and who fails with the proposal; nginx and Apache only, local',
    'con --perfil: el perfil de hoy, para ver quién se rompe':
        "with --perfil: today's profile, to see who breaks",
    'configuración nginx o Apache; se compara hoy contra la propuesta de `arreglar tls`':
        'nginx or Apache configuration; today is compared against the proposal of `arreglar tls`',
    'deja el servidor prendido estos segundos para que lo pruebes tú (máximo 600)':
        'keeps the server running for these seconds so you can try it yourself (maximum 600)',
    'perfil propuesto escrito a mano: "versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65"':
        'proposed profile written by hand: "versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65"',
    'programa openssl que se usa (por defecto, el del PATH)':
        'openssl program to use (default: the one in PATH)',
    'puerto en 127.0.0.1 (por defecto, uno libre)':
        'port on 127.0.0.1 (default: a free one)',
    'registro de nginx (campo=valor) o CSV con nombre,ip,sni,versiones,grupos,firmas':
        'nginx log (key=value) or CSV with nombre,ip,sni,versiones,grupos,firmas',
    'si no se indica, se adivina':
        'if not given, it is guessed',
    'si también cambias el certificado: algoritmo de su llave (p. ej. ML-DSA-65)':
        'if you also change the certificate: the algorithm of its key (e.g. ML-DSA-65)',
}

# ---------------------------------------------------------------------------------------------------------------
# Lo que argparse escribe por su cuenta (en inglés) y que en español se traduce.
ARGPARSE_ES: dict[str, str] = {
    "usage: ": "uso: ",
    "positional arguments": "argumentos",
    "options": "opciones",
    "optional arguments": "opciones",
    "show this help message and exit": "muestra esta ayuda y sale",
    "the following arguments are required: %s": "faltan argumentos obligatorios: %s",
    "unrecognized arguments: %s": "argumentos no reconocidos: %s",
    "%(prog)s: error: %(message)s\n": "%(prog)s: error: %(message)s\n",
    "argument %(argument_name)s: %(message)s": "argumento %(argument_name)s: %(message)s",
    "invalid choice: %(value)r (choose from %(choices)s)": "opción no válida: %(value)r (elige una de: %(choices)s)",
    "invalid choice: %(value)r (choose from %(choices)s)": "opción no válida: %(value)r (elige una de: %(choices)s)",
    "invalid %(type)s value: %(value)r": "valor %(type)s no válido: %(value)r",
    "expected one argument": "se esperaba un valor",
    "expected at least one argument": "se esperaba al menos un valor",
    "ambiguous option: %(option)s could match %(matches)s": "opción ambigua: %(option)s puede ser %(matches)s",
    "not allowed with argument %s": "no se puede usar junto con %s",
    "one of the arguments %s is required": "hace falta uno de estos argumentos: %s",
    "unrecognized arguments: %s": "argumentos no reconocidos: %s",
    "ignored explicit argument %r": "se ignoró el valor explícito %r",
    "can't open '%(filename)s': %(error)s": "no se pudo abrir '%(filename)s': %(error)s",
}
ARGPARSE_ES_PLURAL: dict[tuple[str, str], tuple[str, str]] = {
    ("expected %s argument", "expected %s arguments"): ("se esperaba %s valor", "se esperaban %s valores"),
}

# Nombres de los valores en la línea «usage» (metavar). Solo se traduce lo que ve la persona; las banderas no cambian.
METAVARS_EN: dict[str, str] = {
    "ARCHIVO": "FILE", "ALGORITMO": "ALGORITHM", "LISTA": "LIST", "RUTA": "PATH", "TEXTO": "TEXT", "ARCHIVO.cdx.json": "FILE.cdx.json", "ARCHIVO.md": "FILE.md", "ARCHIVO.pcap|pcapng": "FILE.pcap|pcapng",
    "ARCHIVO.pem": "FILE.pem", "ARCHIVO.zip": "FILE.zip", "ARCHIVO:LINEA": "FILE:LINE", "ARREGLOS": "FIXES", "RECETA": "RECIPE",
    "BASE.json": "BASE.json", "CARPETA": "FOLDER", "DESDE": "SINCE", "DIAS": "DAYS", "DOCS_REGLAS": "RULES_DOCS",
    "DOMINIO[:PUERTO]": "DOMAIN[:PORT]", "EJEMPLO.COM": "EXAMPLE.COM", "ESTADO": "STATUS", "EXCEPCIONES": "EXCEPTIONS",
    "FECHA": "DATE", "HISTORIAL": "HISTORY", "MINUTOS": "MINUTES", "HOST[:PUERTO]": "HOST[:PORT]", "HOY": "TODAY", "NOMBRE": "NAME",
    "NOMBRE=CARPETA": "NAME=FOLDER", "NOMBRE_VARIABLE": "VARIABLE_NAME", "NORMAS": "STANDARDS", "PATRON": "PATTERN",
    "PLAN-DE-CAMBIO.md": "CHANGE-PLAN.md", "PREFIJO": "PREFIX", "PROBLEMAS": "ISSUES", "PROTOCOLO": "PROTOCOL",
    "PROVEEDORES": "PROVIDERS", "PROVEEDORES.json": "PROVIDERS.json", "PUERTO": "PORT", "PUERTO_SMTP": "SMTP_PORT",
    "RAIZ": "ROOT", "REGISTRO": "LOG", "RESPUESTA": "ANSWER", "RESULTADO.json": "RESULT.json", "RESULTADOS": "RESULTS",
    "SALIDA": "OUTPUT", "SALIDA.csv": "OUTPUT.csv", "SALIDA.cdx.json": "OUTPUT.cdx.json", "SALIDA.xml": "OUTPUT.xml", "SEG": "SEC",
    "SEGUIMIENTO": "TRACKING", "TIPO": "TYPE", "TITULO": "TITLE", "carpeta": "folder", "detectados": "detected",
    "resultado": "result", "resultados": "results", "ruta": "path", "texto": "text", "accion": "action", "que": "what",
    "plantilla": "template",
}

# Rótulos de lo que se imprime en pantalla para la persona.
ROTULOS = {
    "es": {"semaforo": "Semáforo", "rojo": "ROJO", "amarillo": "AMARILLO", "verde": "VERDE",
           "n_rojo": "rojo", "n_amarillo": "amarillo", "n_verde": "verde", "que_pasa": "Qué pasa", "como": "Cómo arreglarlo",
           "error": "Error", "panel_listo": "Panel listo: {ruta} (ábrelo en tu navegador)",
           "resumen_listo": "Resumen listo (nivel {nivel}).", "escribi": "Escribí {ruta}"},
    "en": {"semaforo": "Traffic light", "rojo": "RED", "amarillo": "YELLOW", "verde": "GREEN",
           "n_rojo": "red", "n_amarillo": "yellow", "n_verde": "green", "que_pasa": "What is wrong", "como": "How to fix it",
           "error": "Error", "panel_listo": "Dashboard ready: {ruta} (open it in your browser)",
           "resumen_listo": "Summary ready (level {nivel}).", "escribi": "Wrote {ruta}"},
}

# Errores frecuentes: (expresión en español, texto en inglés con \1, \2… de los grupos). Lo que no coincide queda tal cual.
ERRORES_EN: list[tuple[str, str]] = [
    (r"no es una imagen de contenedor: falta manifest\.json \(docker save\) o index\.json \(OCI\)",
     r"not a container image: manifest.json (docker save) or index.json (OCI) is missing"),
    (r"no es un archivo tar: (.+)", r"not a tar file: \1"),
    (r"la imagen no trae capas que leer", r"the image has no layers to read"),
    (r"el tar de la imagen tiene demasiadas entradas", r"the image tar has too many entries"),
    (r"(.+) es demasiado grande", r"\1 is too large"),
    (r"(.+) no es JSON válido", r"\1 is not valid JSON"),
    (r"manifest\.json no tiene el formato de docker save", r"manifest.json does not have the docker save format"),
    (r"(--[\w-]+) debe ser mayor que cero", r"\1 must be greater than zero"),
    (r"--desde solo arma la lista y no se conecta: no se junta con otros objetivos ni con --lista\. Revisa el CSV y después corre `pqc-scan red --lista lista-red\.csv --confirmar-objetivos`\.",
     r"--desde only builds the list and does not connect: it does not mix with other targets or with --lista. Review the CSV and then run `pqc-scan red --lista lista-red.csv --confirmar-objetivos`."),
    (r"(.+) ya existe; usa otro nombre con --salida-lista o --sobrescribir para reemplazarlo\.",
     r"\1 already exists; use another name with --salida-lista or --sobrescribir to replace it."),
    (r"no se pudo leer la lista de permitidos (.+): (.+)\. No se escaneó nada\.",
     r"could not read the allow list \1: \2. Nothing was scanned."),
    (r"la lista de permitidos (.+) es demasiado grande \(máximo (\d+) bytes\)\. No se escaneó nada\.",
     r"the allow list \1 is too large (maximum \2 bytes). Nothing was scanned."),
    (r"la lista de permitidos (.+) no es texto UTF-8\. No se escaneó nada\.",
     r"the allow list \1 is not UTF-8 text. Nothing was scanned."),
    (r"la lista de permitidos (.+) está vacía \(sin hosts, solo comentarios o líneas en blanco\)\. No se escaneó nada\.",
     r"the allow list \1 is empty (no hosts, only comments or blank lines). Nothing was scanned."),
    (r"(.+), línea (\d+): un solo host por línea \(se encontró «(.+)»\)\. No se escaneó nada\.",
     r"\1, line \2: one host per line (found «\3»). Nothing was scanned."),
    (r"(.+), línea (\d+): entrada no válida «(.+)»\. Usa un host \(web\.ejemplo\.com\), un comodín "
     r"\(\*\.ejemplo\.com\), una IP o una red CIDR \(10\.0\.0\.0/24\), sin puerto\. No se escaneó nada\.",
     r"\1, line \2: invalid entry «\3». Use a host (web.example.com), a wildcard (*.example.com), an IP or a CIDR "
     r"network (10.0.0.0/24), without a port. Nothing was scanned."),
    (r"(\d+) objetivo\(s\) fuera de la lista de permitidos \((.+?)\), no se escaneó nada: (.+?)\. Motivo: no coinciden con ninguna "
     r"entrada de la lista \(nombre exacto, \*\.dominio, IP o red CIDR\); el nombre se compara tal como lo escribiste, sin resolver DNS\.",
     r"\1 target(s) outside the allow list (\2), nothing was scanned: \3. Reason: they match no entry in the list (exact name, "
     r"*.domain, IP or CIDR network); the name is compared exactly as you typed it, without resolving DNS."),
    (r"no existe la ruta: (.+)", r"the path does not exist: \1"),
    (r"no existe el archivo: (.+)", r"the file does not exist: \1"),
    (r"no existe la base de proveedores: (.+)", r"the provider base does not exist: \1"),
    (r"indica al menos un HOST, --ssh, --starttls, --servicio, --lista, --desde-nmap o --archivo-cert",
     r"give at least one HOST, --ssh, --starttls, --servicio, --lista, --desde-nmap or --archivo-cert"),
    (r"No hay MANIFIESTO\.sha256 en (.+?)\. Se crea al generar la carpeta con `pqc-scan app` o `reporte-eua`\.",
     r"There is no MANIFIESTO.sha256 in \1. It is created when you generate the folder with `pqc-scan app` or `reporte-eua`."),
    (r"Esta carpeta no está dentro de un repositorio git\.", r"This folder is not inside a git repository."),
    (r"la raíz no es una carpeta: (.+)", r"the root is not a folder: \1"),
    (r"--minutos va de 1 a (\d+)", r"--minutos goes from 1 to \1"),
    (r"--aprobar no va con --proyectos ni con --zip", r"--aprobar does not go with --proyectos or --zip"),
    (r"--resultados no trae un resultado de pqc-scan", r"--resultados does not contain a pqc-scan result"),
    # R35 (O-062): `arreglar simular` y `laboratorio`
    (r"el simulador lee nginx y Apache; para (.+) escribe el perfil con --perfil \(p\. ej\. (.+)\)",
     r"the simulator reads nginx and Apache; for \1 write the profile with --perfil (e.g. \2)"),
    (r"el simulador lee nginx y Apache \(esto parece (.+)\); usa --perfil para escribir el perfil a mano",
     r"the simulator reads nginx and Apache (this looks like \1); use --perfil to write the profile by hand"),
    (r"indica el archivo de configuración \(nginx/Apache\) o --perfil, uno de los dos",
     r"give the configuration file (nginx/Apache) or --perfil, one of the two"),
    (r"no encontré clientes en (.+); mira el formato en `pqc-scan arreglar simular --help`",
     r"I found no clients in \1; see the format in `pqc-scan arreglar simular --help`"),
    (r"versión de TLS desconocida en --perfil: (.+) \(usa 1\.2, 1\.3, TLSv1\.2\.\.\.\)",
     r"unknown TLS version in --perfil: \1 (use 1.2, 1.3, TLSv1.2...)"),
    (r"no conozco «(.+)» en --perfil; usa versiones=, grupos= y firma=",
     r"I do not know «\1» in --perfil; use versiones=, grupos= and firma="),
    (r"--puerto va de 1 a 65535", r"--puerto goes from 1 to 65535"),
    (r"--mantener va de 0 a 600 segundos", r"--mantener goes from 0 to 600 seconds"),
    (r"no se pudo armar el laboratorio: (.+)", r"the lab could not be set up: \1"),
]
# Mensajes de Python (siempre en inglés) que en español se traducen.
ERRORES_ES_SISTEMA: list[tuple[str, str]] = [
    (r"\[Errno 2\] No such file or directory: (.+)", r"no existe el archivo o la carpeta: \1"),
    (r"\[Errno 13\] Permission denied: (.+)", r"sin permiso para acceder a: \1"),
    (r"\[Errno 21\] Is a directory: (.+)", r"es una carpeta, no un archivo: \1"),
    (r"\[Errno 20\] Not a directory: (.+)", r"no es una carpeta: \1"),
    (r"Expecting value: line (\d+) column (\d+) \(char (\d+)\)", r"JSON no válido: línea \1, columna \2"),
]
ERRORES_EN_SISTEMA: list[tuple[str, str]] = [
    (r"\[Errno 2\] No such file or directory: (.+)", r"no such file or directory: \1"),
]

# Líneas que el CLI imprime para la persona (no son contenido de tus archivos). En inglés se traducen línea por línea.
SALIDA_EN: list[tuple[str, str]] = [
    (r"(.+): leído como (.+): (\d+) servidores(.*)\.", r"\1: read as \2: \3 servers\4."),
    (r"Lista de (\d+) servidores \(tipo ssh\) escrita en (.+)\. Revísala y quita lo que no sea tuyo; no se conectó a nadie\. Para revisarlos: (.+)",
     r"List of \1 servers (type ssh) written to \2. Review it and remove anything that is not yours; nothing was connected to. To scan them: \3"),
    (r"Aviso: --permitidos no aplica con --desde: no se conecta a ningún servidor\.",
     r"Notice: --permitidos does not apply with --desde: it does not connect to any server."),
    (r"Aviso: (\d+) servidor\(es\) del inventario no están en la lista de permitidos: (.+)\.",
     r"Notice: \1 inventory server(s) are not in the allow list: \2."),
    (r"Aviso: el MX (.+) no está en tu lista de permitidos y no se revisó \(agrégalo al archivo de --permitidos si es tuyo\)\.",
     r"Notice: the MX \1 is not in your allow list and was not checked (add it to the --permitidos file if it is yours)."),
    (r"No se escribió ninguna lista: los archivos no traen servidores con nombre\.", r"No list was written: the files hold no named servers."),
    # arreglar (tls, ssh, servicios...)
    (r"Listo: (.+) volvió a como estaba \(respaldo (.+)\)\.", r"Done: \1 is back to how it was (backup \2)."),
    (r"Recuerda recargar el servidor o correr `terraform plan` otra vez\.", r"Remember to reload the server or run `terraform plan` again."),
    (r"Guía para rotar las llaves de host \(no se ejecuta nada ni se cambia el archivo\):",
     r"Guide to rotate the host keys (nothing is run and the file is not changed):"),
    (r"Tipo: (.+)", r"Type: \1"),
    (r"Nada que cambiar: ya está al día \(o no hay nada que pueda arreglar solo\)\.",
     r"Nothing to change: it is already up to date (or there is nothing I can fix on my own)."),
    (r"Cambios propuestos:", r"Proposed changes:"),
    (r"Aviso: (.*)", r"Notice: \1"),
    (r"No cambié nada\. Para aplicar: agrega --aplicar \(se guarda un respaldo y puedes usar --deshacer\)\.",
     r"I changed nothing. To apply: add --aplicar (a backup is kept and you can use --deshacer)."),
    (r"Aplicado\. Respaldo: (.+)\. Registro: (.+)", r"Applied. Backup: \1. Log: \2"),
    (r"Para volver atrás: (.+)", r"To go back: \1"),
    (r"Prueba con `ssh -G HOST` y entrando a tus servidores desde otra terminal; si alguno viejo falla, `--deshacer`\.",
     r"Test with `ssh -G HOST` and by logging in to your servers from another terminal; if an old one fails, use `--deshacer`."),
    (r"Recarga tú sshd \(no lo recargo yo\): `systemctl reload sshd`\. NO cierres esta sesión SSH hasta entrar con otra nueva; si falla, `--deshacer` desde esta\.",
     r"Reload sshd yourself (I do not): `systemctl reload sshd`. Do NOT close this SSH session until you can log in with a new one; if it fails, use `--deshacer` from this one."),
    (r"Reinicia o recarga tú el servicio \(no lo hago yo\)\. Para comprobar, vuelve a escanear: `pqc-scan codigo CARPETA`\.",
     r"Restart or reload the service yourself (I do not). To check, scan again: `pqc-scan codigo FOLDER`."),
    (r"Recarga tú el servidor \(no lo recargo yo\), p\. ej\. `nginx -s reload` o `systemctl reload \.\.\.`\.",
     r"Reload the server yourself (I do not), e.g. `nginx -s reload` or `systemctl reload ...`."),
    (r"Resultado anotado en (.+)", r"Result noted in \1"),
    (r"Después comprueba desde otra sesión: (.*)", r"Then check from another session: \1"),
    (r"Después comprueba que de verdad se negocia X25519MLKEM768: (.*)", r"Then check that X25519MLKEM768 is really negotiated: \1"),
    (r"Copia con el cambio: (.+?)  \(el original no se tocó\)", r"Copy with the change: \1  (the original was not touched)"),
    (r"Prueba de la copia: (.*)", r"Test of the copy: \1"),
    (r"Siguiente: súbela a tu servidor de pruebas, recarga ahí y revisa\. Flujo completo:",
     r"Next: upload it to your test server, reload there and check. Full flow:"),
    (r"  probar en copia -> diff -> aprobar -> aplicar -> verificar \(ver (.+)\)", r"  try on a copy -> diff -> approve -> apply -> verify (see \1)"),
    # otros comandos
    (r"Panel listo: (.+) \(ábrelo en tu navegador\)", r"Dashboard ready: \1 (open it in your browser)"),
    (r"Escribí (.+)", r"Wrote \1"),
    (r"Guardado en (.+)", r"Saved to \1"),
    (r"(\d+) reglas escritas en (.+)\.", r"\1 rules written to \2."),
    (r"Resumen listo \(estado (.+)\)\.", r"Summary ready (status \1)."),
    (r"Reporte listo \(inventario y plan de migración, en inglés\):", r"Report ready (inventory and migration plan, in English):"),
    (r"Para PDF: agrega --pdf \(escribe report\.pdf en la misma carpeta, sin navegador\)\.",
     r"For a PDF: add --pdf (writes report.pdf in the same folder, no browser)."),
    (r"Recuerda: revisa solo dominios tuyos o con permiso de su dueño\.", r"Reminder: only check domains you own or have permission to test."),
]

# Cabeceras de diff y descripciones de cambios (líneas «  - …» y «Aviso: …»): se traducen las frases fijas.
DIFF_EN: list[tuple[str, str]] = [
    (r"^(--- .+) \(actual\)$", r"\1 (current)"),
    (r"^(\+\+\+ .+) \(propuesta\)$", r"\1 (proposed)"),
]
FRASES_EN: list[tuple[str, str]] = [
    ("(se quitan SSL/TLS 1.0/1.1)", "(SSL/TLS 1.0/1.1 are removed)"),
    ("se agrega ", "adds "),
    ("se quita ", "removes "),
    ("(bloqueaba X25519MLKEM768)", "(it blocked X25519MLKEM768)"),
    ("lugar(es)", "place(s)"),
    ("(nuevo)", "(new)"),
    ("línea ", "line "),
    (" en `global`", " in `global`"),
    ("revísalo a mano", "check it by hand"),
    ("no lo toqué", "I did not touch it"),
    ("no lo toco", "I do not touch it"),
    ("no se escribe solo, a mano", "it is not written automatically, do it by hand"),
    ("por confirmar", "to be confirmed"),
    ("Requiere ", "Requires "),
    (" o más nuevo", " or newer"),
    ("reinicia tú el servicio", "restart the service yourself"),
    ("SEGURIDAD: NO cierres la sesión SSH actual hasta probar que puedes entrar con otra", "SAFETY: do NOT close the current SSH session until you have tested that you can log in with another one"),
]
SALIDA_EN += [
    (r"Summary ready \(status rojo\)\.", r"Summary ready (status red)."),
    (r"Summary ready \(status amarillo\)\.", r"Summary ready (status yellow)."),
    (r"Summary ready \(status verde\)\.", r"Summary ready (status green)."),
]


# R35 (O-060 #8): ayuda de `pqc-scan politica`; módulo propio para no chocar con las demás rondas
from .textos_politica import AYUDA_EN as _AYUDA_POLITICA  # noqa: E402

AYUDA_EN.update(_AYUDA_POLITICA)

AYUDA_EN.update({   # R36 (O-065 #14): pqc-scan importar
    "Convierte un CBOM o el JSON de testssl.sh, ssh-audit o sslyze en hallazgos (solo lee el archivo).":
        "Turns a CBOM or the testssl.sh, ssh-audit or sslyze JSON into findings (it only reads the file).",
    "Lee el resultado que OTRA herramienta ya produjo y lo convierte en hallazgos de Tepantli, con su regla y nivel: CBOM de CycloneDX 1.6/1.7, JSON de testssl.sh, ssh-audit o sslyze. No corre esas herramientas ni se conecta a nada; solo lee el archivo. Cada hallazgo lleva su origen (la herramienta y el archivo). Lo que no reconoce queda como «desconocido» (nunca verde).":
        "Reads the result that ANOTHER tool already produced and turns it into Tepantli findings, with their rule and level: CycloneDX 1.6/1.7 CBOM, or testssl.sh, ssh-audit or sslyze JSON. It does not run those tools or connect to anything; it only reads the file. Every finding carries its origin (the tool and the file). Anything it does not recognise stays as \"unknown\" (never green).",
    "CBOM CycloneDX 1.6/1.7, o JSON de testssl.sh, ssh-audit o sslyze":
        "CycloneDX 1.6/1.7 CBOM, or testssl.sh, ssh-audit or sslyze JSON",
    "formato del archivo (por defecto se detecta solo)": "file format (detected automatically by default)",
})
