# Comandos de `pqc-scan`

Generado de la ayuda real de cada comando. **No lo edites a mano.** Para regenerarlo:

```bash
cd escaner && PYTHONPATH=. python -m tepantli ayuda --formato md --salida COMANDOS.md
```

Tu código nunca sale de tu computadora. Los comandos que usan la red (`red`, `dominio`) solo se conectan a lo que tú escribes. Los reportes son inventario y plan de migración; no son una certificación ni garantía de cumplimiento legal.

Todos los comandos aceptan `-h` o `--help`.

## Índice

- [`codigo`](#pqc-scan-codigo): Busca criptografía vieja en código, configuraciones y dependencias.
- [`imagen`](#pqc-scan-imagen): Revisa una imagen de contenedor guardada en tar (docker save u OCI), sin Docker ni red.
- [`red`](#pqc-scan-red): Revisa TLS, certificados y SSH de servidores (pasivo, solo los que tú escribes).
- [`importar`](#pqc-scan-importar): Convierte un CBOM o el JSON de testssl.sh, ssh-audit o sslyze en hallazgos (solo lee el archivo).
- [`historial`](#pqc-scan-historial): Guarda un resultado en el historial local
- [`panel`](#pqc-scan-panel): Genera el panel HTML con semáforo e historial
- [`resumen`](#pqc-scan-resumen): Resumen de una página para el dueño (sin tecnicismos)
- [`correos`](#pqc-scan-correos): Borradores de correo ES/EN por proveedor (nunca se envían)
- [`avance`](#pqc-scan-avance): Una página para el dueño: qué mejoró desde la última vez (nunca se manda sola)
- [`reglas`](#pqc-scan-reglas): Lista todas las reglas del escáner (genera escaner/REGLAS.md)
- [`reporte-tecnico`](#pqc-scan-reporte-tecnico): Reporte técnico en español: matriz de riesgo (Mosca) y hoja de ruta
- [`reporte-eua`](#pqc-scan-reporte-eua): Reporte en inglés: inventario criptográfico y plan de migración postcuántica (HTML imprimible, JSON de auditoría y CBOM)
- [`hoja-de-ruta`](#pqc-scan-hoja-de-ruta): Exporta la hoja de ruta (etapas S0 a S4) como CSV o calendario .ics; solo escribe un archivo
- [`cbom`](#pqc-scan-cbom): Junta varios CBOM/SBOM CycloneDX en un solo inventario de la empresa (sin duplicados)
- [`verificar-manifiesto`](#pqc-scan-verificar-manifiesto): Comprueba que una carpeta de reportes no cambió (MANIFIESTO.sha256; sin cambios, cambiados, faltan, sobran)
- [`evidencia`](#pqc-scan-evidencia): Paquete «Evidencia para su auditor»: hallazgos relacionados con PCI DSS 12.3.3, ISO 27001 A.8.24, NIST IR 8547 y CNSA 2.0 (CSV, JSON y resumen ES/EN), con manifiesto firmado en tu computadora; es evidencia, no un certificado
- [`guia-proveedores`](#pqc-scan-guia-proveedores): Guía imprimible: qué preguntarle a cada tipo de proveedor de México
- [`cuestionario`](#pqc-scan-cuestionario): Respuestas con datos para el cuestionario de seguridad de un cliente, aseguradora o auditor
- [`entrada`](#pqc-scan-entrada): Preguntas de entrada de 5 minutos: qué datos guardas y cuántos años deben seguir protegidos (local, sin red)
- [`pregunta`](#pqc-scan-pregunta): Hazle una pregunta al asistente sobre tu escaneo
- [`asistente`](#pqc-scan-asistente): Conversación con el asistente (lee preguntas de la entrada)
- [`proveedores`](#pqc-scan-proveedores): Detecta qué proveedores usa la empresa y si tienen plan postcuántico.
- [`arreglar`](#pqc-scan-arreglar): Propone (y si lo pides, aplica) arreglos postcuánticos
- [`resumen-pr`](#pqc-scan-resumen-pr): Resumen en Markdown para el PR / $GITHUB_STEP_SUMMARY (sin código)
- [`seguimiento`](#pqc-scan-seguimiento): Anota quién contestó y quién no entre tus proveedores (todo local)
- [`mcp`](#pqc-scan-mcp): Servidor MCP local (stdio) para conectar pqc-scan con la IA del programador.
- [`dominio`](#pqc-scan-dominio): Revisión rápida desde afuera de un dominio (solo propios o con permiso).
- [`app`](#pqc-scan-app): Carpeta local con el panel, los reportes y el asistente (sin internet)
- [`junta`](#pqc-scan-junta): Carta para la junta: una hoja tamaño carta para imprimir (sin internet)
- [`tareas`](#pqc-scan-tareas): Mi lista de pendientes: tus hallazgos como tareas con responsable y fecha (todo local)
- [`gancho`](#pqc-scan-gancho): Revisa antes de cada commit (git pre-commit): bloquea rojos nuevos; sin red
- [`captura`](#pqc-scan-captura): Inventario de TLS/SSH leyendo un archivo pcap/pcapng propio (sin red).
- [`laboratorio`](#pqc-scan-laboratorio): Laboratorio postcuántico local: CA ML-DSA de prueba + servidor X25519MLKEM768 en 127.0.0.1, revisado por el escáner
- [`politica`](#pqc-scan-politica): Compara un servidor TLS contra el perfil moderno o intermedio (pasa o no pasa, por campo).
- [`doctor`](#pqc-scan-doctor): Revisa que tu computadora esté lista (Python, OpenSSL, cryptography, git, .pqc/); sin red
- [`sbom`](#pqc-scan-sbom): Revisa un SBOM (CycloneDX o SPDX) con las reglas de dependencias.
- [`ci`](#pqc-scan-ci): Imprime la configuración de CI lista para copiar (GitHub, GitLab, Jenkins, Azure, Bitbucket); no escribe nada
- [`verificar`](#pqc-scan-verificar): Comprueba sin red que una carpeta de reportes o su .zip no cambió (coincide con el manifiesto, este archivo cambió, falta este archivo); solo mira
- [`ayuda`](#pqc-scan-ayuda): Genera la lista de comandos con su ayuda (escaner/COMANDOS.md)

## `pqc-scan codigo`

**Para qué sirve:** Busca RSA, curvas elípticas, DH, DSA, SHA-1, MD5 y TLS viejo; marca en verde lo postcuántico.

**Uso:**

```
pqc-scan codigo [-h] [--diff BASE] [--json SALIDA] [--incluir-fragmento] [--falla-en {rojo,amarillo}] [--incluir-pruebas-en-semaforo] [--salida-nube SALIDA] [--cbom SALIDA] [--version-cbom VERSION] [--formato {sarif}] [--salida ARCHIVO] [--trabajos N] [--max-kb KB] [--excluir GLOB] [--markdown SALIDA] [--codequality SALIDA] [--anotaciones-github] [--prefijo PREFIJO] [--contrasena-p12-env NOMBRE_VARIABLE] [--excepciones ARCHIVO] [--politica ARCHIVO] [--norma {nist-ir-8547,cnsa-2.0,pci-dss-12.3.3}] [--avisar-meses N] [--fallar-ya] [--fallar-con LETRA] [--etiqueta LLAVE=VALOR] [--sistemas ARCHIVO] [--insignia SALIDA.svg] [ruta]
```

**Opciones:**

- `ruta (posicional)`: carpeta o archivo a revisar (por defecto: .)
- `--diff BASE`: revisa solo las líneas agregadas contra esta referencia git (p. ej. origin/main)
- `--json SALIDA`: guarda el resultado en JSON (sin el texto de tu código, salvo --incluir-fragmento)
- `--incluir-fragmento`: incluye en el JSON el texto de la línea con el hallazgo (hasta 200 caracteres). Por defecto NO: ahí puede haber secretos. Nunca se manda a ningún lado
- `--falla-en {rojo,amarillo}`: nivel desde el que se sale con código 1 (por defecto: rojo)
- `--incluir-pruebas-en-semaforo`: cuenta lo de pruebas y ejemplos igual que lo de producción en el semáforo (por defecto cuenta como máximo amarillo)
- `--salida-nube SALIDA`: guarda solo el resumen (regla, nivel, algoritmo, archivo, línea, categoría), sin fragmentos ni texto del código, para la app de paga
- `--cbom SALIDA`: guarda un CBOM en formato CycloneDX (JSON; 1.7 por defecto, ver --version-cbom)
- `--version-cbom VERSION`: versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)
- `--formato {sarif}`: guarda además el resultado en este formato en --salida: sarif = SARIF 2.1.0 para GitHub Code Scanning (solo regla, archivo, línea, nivel, mensaje y ayuda; sin el texto de tu código)
- `--salida ARCHIVO`: archivo para --formato (p. ej. pqc.sarif)
- `--trabajos, --procesos N`: usa N procesos para revisar más rápido (el resultado es el mismo y en el mismo orden); por defecto se elige según los núcleos (máximo 8) y solo si hay muchos archivos
- `--max-kb KB`: tamaño máximo por archivo en KB; los más grandes se saltan sin leerse y salen como aviso PQC-INFO-TAMANO (por defecto 2048)
- `--excluir GLOB`: rutas a ignorar (se puede repetir); también se lee el archivo .pqcignore
- `--markdown SALIDA`: guarda un resumen en Markdown (para el PR)
- `--codequality SALIDA`: guarda un reporte Code Quality de GitLab
- `--anotaciones-github`: imprime anotaciones ::error/::warning para GitHub Actions
- `--prefijo PREFIJO`: prefijo para las rutas en anotaciones/Markdown/Code Quality (si RUTA no es la raíz del repo)
- `--contrasena-p12-env NOMBRE_VARIABLE`: nombre de una variable de entorno con la contraseña de los .p12/.pfx a revisar (nunca se pasa por argumento ni se guarda); sin ella, los protegidos salen en amarillo
- `--excepciones ARCHIVO`: excepciones.json: avisa en amarillo si una excepción vence en 30 días o ya venció
- `--politica ARCHIVO`: política editable (tepantli-politica.yml); si no la das, se usa la de la raíz de RUTA cuando existe
- `--norma {nist-ir-8547,cnsa-2.0,pci-dss-12.3.3}`: plantilla de la política como GUÍA de calendario (no dice que cumples): nist-ir-8547, cnsa-2.0 o pci-dss-12.3.3
- `--avisar-meses N`: con una política o --norma: aviso amarillo si falta N meses o menos para el plazo de una familia clásica (por defecto 12)
- `--fallar-ya`: con una política o --norma: un plazo vencido o un mínimo de la política sin cumplir cuenta como rojo y hace fallar
- `--fallar-con LETRA`: para CI: sale con código 1 si la letra A–E del reporte del dueño es esta o peor (p. ej. D); sin letra (sin evidencia) no falla pero lo avisa
- `--etiqueta LLAVE=VALOR`: etiqueta del escaneo, p. ej. env=produccion u owner=finanzas (se puede repetir; usa roles o áreas, nunca nombres de personas)
- `--sistemas ARCHIVO`: tepantli-sistemas.yml: criticidad 1-5, exposición, rol y área por ruta; si no lo das, se usa el de la raíz de RUTA cuando existe
- `--insignia SALIDA.svg`: guarda una insignia SVG local (p. ej. «Tepantli: B · 0 rojos») para tu README; sin servicio externo

**Ejemplo:**

```bash
pqc-scan codigo . --json pqc.json
```

## `pqc-scan imagen`

**Para qué sirve:** Lee las capas de la imagen en orden (respeta los archivos borrados con .wh.) y revisa sus configuraciones, llaves y dependencias con las mismas reglas de `codigo`. No ejecuta nada, no se conecta a nada y no sigue enlaces.

**Uso:**

```
pqc-scan imagen [-h] [--json SALIDA] [--incluir-fragmento] [--falla-en {rojo,amarillo}] [--salida-nube SALIDA] [--cbom SALIDA] [--version-cbom VERSION] [--formato {sarif}] [--salida ARCHIVO] [--max-kb KB] [--max-mb-total MB] [--max-archivos N] [--max-mb-capa MB] [--max-mb-descomprimido MB] [--max-segundos S] [--excluir GLOB] [--markdown SALIDA] [--codequality SALIDA] [--anotaciones-github] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`: imagen en tar: salida de `docker save` o diseño OCI (index.json y blobs/)
- `--json SALIDA`: guarda el resultado en JSON (sin el texto de tu código, salvo --incluir-fragmento)
- `--incluir-fragmento`: incluye en el JSON el texto de la línea con el hallazgo (hasta 200 caracteres). Por defecto NO: ahí puede haber secretos. Nunca se manda a ningún lado
- `--falla-en {rojo,amarillo}`: nivel desde el que se sale con código 1 (por defecto: rojo)
- `--salida-nube SALIDA`: guarda solo el resumen (regla, nivel, algoritmo, archivo, línea, categoría), sin fragmentos ni texto del código, para la app de paga
- `--cbom SALIDA`: guarda un CBOM en formato CycloneDX (JSON; 1.7 por defecto, ver --version-cbom)
- `--version-cbom VERSION`: versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)
- `--formato {sarif}`: guarda además el resultado en este formato en --salida: sarif = SARIF 2.1.0 para GitHub Code Scanning (solo regla, archivo, línea, nivel, mensaje y ayuda; sin el texto de tu código)
- `--salida ARCHIVO`: archivo para --formato (p. ej. pqc.sarif)
- `--max-kb KB`: tamaño máximo por archivo en KB; los más grandes se saltan sin leerse y salen como aviso PQC-INFO-TAMANO (por defecto 2048)
- `--max-mb-total MB`: tope de MB que se leen de la imagen en total; lo que pase del tope sale como aviso PQC-INFO-IMAGEN (por defecto 512)
- `--max-archivos N`: tope de entradas de todas las capas juntas; al llegar se para y sale un aviso PQC-INFO-IMAGEN (por defecto 200000)
- `--max-mb-capa MB`: tope de MB que una capa puede inflarse al descomprimirse (protege de bombas de descompresión); al pasarlo se deja de leer esa capa y sale un aviso PQC-INFO-IMAGEN (por defecto 1024)
- `--max-mb-descomprimido MB`: tope de MB descomprimidos de todas las capas juntas; al pasarlo se para y sale un aviso PQC-INFO-IMAGEN (por defecto 4096)
- `--max-segundos S`: tope de tiempo del escaneo de la imagen en segundos; al pasarlo se para y sale un aviso PQC-INFO-IMAGEN (por defecto 600)
- `--excluir GLOB`: rutas dentro de la imagen a ignorar, sin / inicial (se puede repetir; p. ej. usr/share/doc)
- `--markdown SALIDA`: guarda un resumen en Markdown (para el PR)
- `--codequality SALIDA`: guarda un reporte Code Quality de GitLab
- `--anotaciones-github`: imprime anotaciones ::error/::warning para GitHub Actions

**Ejemplo:**

```bash
docker save mi-app:1.0 -o mi-app.tar && pqc-scan imagen mi-app.tar --json pqc-imagen.json
```

## `pqc-scan red`

**Para qué sirve:** Revisa TLS, certificados y SSH de servidores, de forma pasiva. PRIVACIDAD: SOLO se conecta a los servidores que tú escribes aquí. Hace una revisión pasiva por objetivo (una conexión normal y, si es TLS 1.3, una segunda corta para la sonda ML-KEM híbrido) y nada más: sin terceros, sin estadísticas de uso ni rastreo, sin barrido de puertos, sin autenticación ni envío de datos. Los resultados se quedan en tu computadora. Con STARTTLS solo se manda EHLO/CAPABILITY y STARTTLS (STLS en POP3), nunca contraseñas ni correo. En FTP solo `AUTH TLS` y en RDP solo la petición de conexión X.224 que pide TLS: nunca usuario ni contraseña.

**Uso:**

```
pqc-scan red [-h] [--ssh HOST[:PUERTO]] [--starttls PROTOCOLO HOST[:PUERTO]] [--servicio TIPO HOST[:PUERTO]] [--archivo-cert ARCHIVO] [--anterior RESULTADO.json] [--json SALIDA] [--falla-en {rojo,amarillo}] [--falla-solo-alertas] [--max-objetivos N] [--confirmar-objetivos] [--permitidos ARCHIVO] [--versiones] [--lista ARCHIVO] [--desde-nmap SALIDA.xml] [--desde ARCHIVO] [--salida-lista SALIDA.csv] [--sobrescribir] [--raiz CARPETA] [--reanudar [CARPETA]] [--pausa SEG] [--historial [CARPETA]] [--cbom SALIDA.cdx.json] [--version-cbom VERSION] [--timeout TIMEOUT] [HOST[:PUERTO] ...]
```

**Opciones:**

- `HOST[:PUERTO] (posicional)`: servidores TLS (puerto 443 por defecto)
- `--ssh HOST[:PUERTO]`: servidor SSH (puerto 22)
- `--starttls PROTOCOLO HOST[:PUERTO]`: TLS tras un arranque propio: PROTOCOLO es smtp (25), imap (143), pop3 (110), postgres (5432), mysql (3306), ldap (389, StartTLS), ftp (21, AUTH TLS) o rdp (3389, escritorio remoto); LDAPS (636) y FTPS implícito (990) van como HOST normal; ej. --starttls smtp mail.ejemplo.mx:587. Un HOST con puerto 21 o 3389 se revisa solo como ftp o rdp
- `--servicio TIPO HOST[:PUERTO]`: TLS directo de un servicio: TIPO es mqtts (8883), amqps (5671), kafka (9093) o grpc (443, ofrece ALPN h2); ej. --servicio mqtts broker.ejemplo.mx. Solo el saludo TLS: sin login ni mensajes del protocolo. Los puertos 8883, 5671 y 9093 se revisan solos como mqtts, amqps y kafka
- `--archivo-cert ARCHIVO`: certificado PEM/DER
- `--anterior RESULTADO.json`: resultado previo para detectar algoritmos nuevos
- `--json SALIDA`: guarda el resultado en JSON
- `--falla-en {rojo,amarillo}`
- `--falla-solo-alertas`: el código de salida solo mira las alertas rojas (útil en revisión diaria)
- `--max-objetivos N`: máximo de servidores por corrida (por defecto 50); súbelo solo si de verdad escribiste más
- `--confirmar-objetivos`: necesario si escribes más de 20 servidores (evita escanear de más)
- `--permitidos ARCHIVO`: lista de TUS servidores, un host por línea (web.ejemplo.com, *.ejemplo.com para subdominios, una IP o una red CIDR; # comentarios). Si la das, reemplaza a --confirmar-objetivos y RECHAZA, antes de conectar, todo objetivo que no esté en la lista (se compara con el nombre tal como lo escribiste, sin resolver DNS); siguen el máximo (--max-objetivos), la pausa y el tiempo de espera. Archivo ausente, ilegible o vacío: error y no se escanea nada. Con --desde no aplica (no se conecta a nadie): avisa y solo marca en pantalla los servidores del inventario que no están en la lista
- `--versiones`: enumera qué versiones TLS (1.0, 1.1, 1.2, 1.3) acepta cada servidor TLS/STARTTLS: 4 conexiones cortas más por objetivo (una por versión), solo a los que escribes. Si acepta 1.0 o 1.1 sale rojo aunque tu cliente negocie 1.3. Si tu OpenSSL no puede probar una versión dice 'no se pudo comprobar'
- `--lista ARCHIVO`: inventario de TU empresa: archivo con una línea por objetivo, 'host[:puerto] [tls|ssh|smtp|imap|pop3|postgres|mysql|ldap|ldaps|ftp|ftps|rdp|mqtts|amqps|kafka|grpc|dominio]' (# comentarios). Si hay más de 1 exige --confirmar-objetivos; va uno por uno con pausa (--pausa) y timeout de 3 s. También acepta un CSV con columnas host, puerto, tipo y grupo (opcionales las tres últimas); al final resume por grupo
- `--desde-nmap SALIDA.xml`: objetivos a partir de un escaneo nmap (`nmap -oX`) que TÚ ya hiciste de tu red: toma los puertos abiertos con servicio TLS, SSH, correo, base de datos, LDAP, FTP, RDP o mensajería reconocible. NUNCA corre nmap ni se conecta para armar la lista. Va como --lista: pausa, timeout de 3 s, --confirmar-objetivos y --max-objetivos; se puede juntar con --lista
- `--desde ARCHIVO`: arma la lista de servidores SIN escribirla a mano y SIN conectarse a nada: lee un inventario de Ansible (INI o YAML), tu ~/.ssh/config (Host/HostName/Port; sin comodines) o tu known_hosts (los nombres hasheados |1| se cuentan pero no se pueden nombrar) o un kubeconfig (~/.kube/config: servidores de clusters[].cluster.server y, sin red, los certificados de certificate-authority y client-certificate (con -data o con ruta; la ruta solo si queda dentro de --raiz) y avisa de insecure-skip-tls-verify: true; NUNCA lee ni muestra client-key, client-key-data, tokens ni contraseñas) y escribe un CSV con el formato de --lista (ver --salida-lista) para que lo revises. También da hallazgos sin red: tipos de llave de host de known_hosts y HostKeyAlgorithms/KexAlgorithms de ssh_config. Se puede repetir; no se junta con otros objetivos: después corre `red --lista lista-red.csv --confirmar-objetivos`
- `--salida-lista SALIDA.csv`: con --desde: dónde escribir el CSV (por defecto lista-red.csv; no sobrescribe un archivo que ya exista salvo con --sobrescribir)
- `--sobrescribir`: con --desde: permite reemplazar el CSV de --salida-lista
- `--raiz CARPETA`: con --desde sobre un kubeconfig: única carpeta de la que se leen certificados por ruta (certificate-authority, client-certificate). Por defecto, la carpeta del kubeconfig; úsala si tu CA está en otra (p. ej. --raiz ~ para ~/.minikube). Nada fuera de esa carpeta se lee (tampoco por enlaces simbólicos) y nunca se leen las llaves privadas
- `--reanudar CARPETA`: con --lista: guarda el avance en tu computadora (por defecto .pqc/red-lista/, solo servidores, niveles y hallazgos resumidos) y, si la corrida se cortó, sigue donde se quedó sin repetir los ya revisados. Al terminar borra el avance. Úsalo desde la primera corrida
- `--pausa SEG`: segundos de pausa entre objetivos (1.0 con --lista; 0 sin ella)
- `--historial CARPETA`: guarda cada objetivo en tu computadora y lo compara con su revisión anterior (por defecto .pqc/dominios/)
- `--cbom SALIDA.cdx.json`: guarda un CBOM de red en CycloneDX (1.7 por defecto; servicios, protocolos, grupos, llaves)
- `--version-cbom VERSION`: versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)
- `--timeout TIMEOUT`: segundos por conexión (5; con --lista 3)

**Ejemplo:**

```bash
pqc-scan red servidor.ejemplo.com:443 --versiones
```

## `pqc-scan importar`

**Para qué sirve:** Lee el resultado que OTRA herramienta ya produjo y lo convierte en hallazgos de Tepantli, con su regla y nivel: CBOM de CycloneDX 1.6/1.7, JSON de testssl.sh, ssh-audit o sslyze. No corre esas herramientas ni se conecta a nada; solo lee el archivo. Cada hallazgo lleva su origen (la herramienta y el archivo). Lo que no reconoce queda como «desconocido» (nunca verde).

**Uso:**

```
pqc-scan importar [-h] [--formato {auto,cbom,testssl,ssh-audit,sslyze}] [--json SALIDA] [--falla-en {rojo,amarillo}] ARCHIVO.json
```

**Opciones:**

- `ARCHIVO.json (posicional)`: CBOM CycloneDX 1.6/1.7, o JSON de testssl.sh, ssh-audit o sslyze
- `--formato {auto,cbom,testssl,ssh-audit,sslyze}`: formato del archivo (por defecto se detecta solo)
- `--json SALIDA`: guarda el resultado en JSON
- `--falla-en {rojo,amarillo}`

**Ejemplo:**

```bash
pqc-scan importar testssl-resultado.json --json pqc-importado.json
```

## `pqc-scan historial`

**Para qué sirve:** Guarda un resultado en el historial local

**Uso:**

```
pqc-scan historial [-h] {guardar} ...
```

**Subcomandos:** `guardar`

**Ejemplo:**

```bash
pqc-scan historial guardar pqc.json
```

### `pqc-scan historial guardar`

**Para qué sirve:** Guarda un resultado JSON de pqc-scan

**Uso:**

```
pqc-scan historial guardar [-h] [--carpeta CARPETA] [--incluir-fragmento] resultado
```

**Opciones:**

- `resultado (posicional)`
- `--carpeta CARPETA`
- `--incluir-fragmento`: guarda también el texto de la línea de código (por defecto NO se guarda: puede haber secretos)

**Ejemplo:**

```bash
pqc-scan historial guardar pqc.json
```

## `pqc-scan panel`

**Para qué sirve:** Genera el panel HTML con semáforo e historial

**Uso:**

```
pqc-scan panel [-h] [--carpeta CARPETA] [--salida SALIDA] [--excepciones EXCEPCIONES] [--seguimiento SEGUIMIENTO] [--plan PLAN] [--arreglos ARREGLOS] [--idioma {es,en}]
```

**Opciones:**

- `--carpeta CARPETA`
- `--salida SALIDA`
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--seguimiento SEGUIMIENTO`: seguimiento de proveedores que anotó el dueño (si existe)
- `--plan PLAN`: plan editable: fechas de las etapas y valores de la calculadora (si existe)
- `--arreglos ARREGLOS`: registro de arreglos aplicados (si existe)
- `--idioma {es,en}`: idioma del panel

**Ejemplo:**

```bash
pqc-scan panel --salida panel.html
```

## `pqc-scan resumen`

**Para qué sirve:** Resumen de una página para el dueño (sin tecnicismos)

**Uso:**

```
pqc-scan resumen [-h] [--excepciones EXCEPCIONES] [--html HTML] [--md MD] [--pdf PDF] [--proveedores PROVEEDORES] [--plan PLAN] [--idioma {es,en}] [--historial HISTORIAL] [--tareas TAREAS] [--titulo TITULO] [--fallar-con LETRA] resultados [resultados ...]
```

**Opciones:**

- `resultados (posicional)`: uno o más JSON de pqc-scan
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--html HTML`: archivo HTML de salida
- `--md MD`: archivo Markdown de salida
- `--pdf PDF`: archivo PDF de salida (carta; se arma en tu computadora, sin navegador)
- `--proveedores PROVEEDORES`: JSON de `pqc-scan proveedores`: agrega la sección «Tus proveedores»
- `--plan PLAN`: plan.json con fechas objetivo (para la línea «Cuándo» de cada problema)
- `--idioma {es,en}`: idioma del resumen (es o en)
- `--historial HISTORIAL`: carpeta del historial; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»
- `--tareas TAREAS`: archivo de `pqc-scan tareas`; si existe, agrega «Avance de tus pendientes» (si no existe, no pasa nada)
- `--titulo TITULO`: título (por defecto, según el idioma)
- `--fallar-con LETRA`: para CI: sale con código 1 si la letra A–E del reporte del dueño es esta o peor (p. ej. D); sin letra (sin evidencia) no falla pero lo avisa

**Ejemplo:**

```bash
pqc-scan resumen pqc.json --html resumen.html
```

## `pqc-scan correos`

**Para qué sirve:** Borradores de correo ES/EN por proveedor (nunca se envían)

**Uso:**

```
pqc-scan correos [-h] --carpeta CARPETA [--base BASE] detectados
```

**Opciones:**

- `detectados (posicional)`: JSON de `pqc-scan proveedores`
- `--carpeta CARPETA`: carpeta de salida (un .txt por proveedor e idioma)
- `--base BASE`: datos/proveedores-mx.json, para completar fuentes y contactos públicos

**Ejemplo:**

```bash
pqc-scan correos --carpeta correos proveedores.json
```

## `pqc-scan avance`

**Para qué sirve:** Una página para el dueño: qué mejoró desde la última vez (nunca se manda sola)

**Uso:**

```
pqc-scan avance [-h] [--historial HISTORIAL] [--desde DESDE] [--seguimiento SEGUIMIENTO] [--plan PLAN] [--excepciones EXCEPCIONES] [--idioma {es,en}] [--salida SALIDA]
```

**Opciones:**

- `--historial HISTORIAL`: carpeta del historial de escaneos
- `--desde DESDE`: fecha AAAA-MM-DD: compara contra el último escaneo hecho hasta ese día
- `--seguimiento SEGUIMIENTO`: seguimiento de proveedores (si existe)
- `--plan PLAN`: plan.json con fechas objetivo
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--idioma {es,en}`
- `--salida SALIDA`: archivo .md o .html (si no, se imprime en Markdown)

**Ejemplo:**

```bash
pqc-scan avance --help
```

## `pqc-scan reglas`

**Para qué sirve:** Lista todas las reglas del escáner (genera escaner/REGLAS.md)

**Uso:**

```
pqc-scan reglas [-h] [--formato {md,json}] [--salida SALIDA]
```

**Opciones:**

- `--formato {md,json}`
- `--salida SALIDA`: archivo de salida (si no, se imprime)

**Ejemplo:**

```bash
pqc-scan reglas
```

## `pqc-scan reporte-tecnico`

**Para qué sirve:** Reporte técnico en español: matriz de riesgo (Mosca) y hoja de ruta

**Uso:**

```
pqc-scan reporte-tecnico [-h] [--excepciones EXCEPCIONES] [--proveedores PROVEEDORES] [--plan PLAN] [--historial HISTORIAL] [--idioma {es,en}] [--md MD] [--solo-secciones] resultados [resultados ...]
```

**Opciones:**

- `resultados (posicional)`: uno o más JSON de pqc-scan
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--proveedores PROVEEDORES`: JSON de `pqc-scan proveedores`
- `--plan PLAN`: plan.json con fechas, roles y valores de riesgo editables
- `--historial HISTORIAL`: carpeta del historial; si existe, el avance se mide contra el primer escaneo; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»
- `--idioma {es,en}`: idioma del reporte (es o en); mismos números
- `--md MD`: archivo Markdown de salida (si no, se imprime)
- `--solo-secciones`: escribe solo «Matriz de riesgo», «Hoja de ruta» y «Avance»

**Ejemplo:**

```bash
pqc-scan reporte-tecnico pqc.json --help
```

## `pqc-scan reporte-eua`

**Para qué sirve:** Reporte en inglés: inventario criptográfico y plan de migración postcuántica (HTML imprimible, JSON de auditoría y CBOM)

**Uso:**

```
pqc-scan reporte-eua [-h] [--excepciones EXCEPCIONES] [--proveedores PROVEEDORES] [--plan PLAN] [--historial HISTORIAL] [--normas NORMAS] --salida SALIDA [--pdf] [--version-cbom VERSION] resultados [resultados ...]
```

**Opciones:**

- `resultados (posicional)`: uno o más JSON de pqc-scan
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--proveedores PROVEEDORES`: JSON de `pqc-scan proveedores`
- `--plan PLAN`: plan.json con fechas, roles y valores de riesgo editables
- `--historial HISTORIAL`: carpeta del historial; si existe, el avance se mide contra el primer escaneo; con 2 o más escaneos del mismo objetivo agrega «Qué cambió desde el último escaneo»
- `--normas NORMAS`: JSON de normas (por defecto datos/normas-eua.json si existe)
- `--salida SALIDA`: carpeta de salida
- `--pdf`: también escribe report.pdf en la carpeta de salida (carta; sin navegador)
- `--version-cbom VERSION`: versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)

**Ejemplo:**

```bash
pqc-scan reporte-eua pqc.json --salida reporte-eua
```

## `pqc-scan hoja-de-ruta`

**Para qué sirve:** Exporta la hoja de ruta (etapas S0 a S4) como CSV o calendario .ics; solo escribe un archivo

**Uso:**

```
pqc-scan hoja-de-ruta [-h] --formato {csv,ics} [--idioma {es,en}] [--excepciones EXCEPCIONES] [--plan PLAN] [--problemas PROBLEMAS] [--salida SALIDA] resultados [resultados ...]
```

**Opciones:**

- `resultados (posicional)`: uno o más JSON de pqc-scan
- `--formato {csv,ics}`
- `--idioma {es,en}`
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--plan PLAN`: plan.json con fechas, roles y valores de riesgo editables
- `--problemas PROBLEMAS`: cuántos problemas principales con su «cuándo» (0 a 5; por defecto 3)
- `--salida SALIDA`: archivo de salida (si no, se imprime)

**Ejemplo:**

```bash
pqc-scan hoja-de-ruta --formato ics --salida hoja-de-ruta.ics
```

## `pqc-scan cbom`

**Para qué sirve:** Junta varios CBOM/SBOM CycloneDX en un solo inventario de la empresa (sin duplicados)

**Uso:**

```
pqc-scan cbom [-h] [--unir ARCHIVO.cdx.json [ARCHIVO.cdx.json ...]] [--salida SALIDA] [--nombre NOMBRE] [--sin-validar] [--version-cbom VERSION]
```

**Opciones:**

- `--unir ARCHIVO.cdx.json`: CBOM de código, red, captura, reporte-eua o SBOM
- `--salida SALIDA`: archivo de salida (por defecto empresa.cdx.json)
- `--nombre NOMBRE`: nombre del inventario en la metadata (sin datos personales)
- `--sin-validar`: no validar contra el esquema oficial
- `--version-cbom VERSION`: versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)

**Ejemplo:**

```bash
pqc-scan cbom --unir codigo.cdx.json red.cdx.json --salida empresa.cdx.json
```

## `pqc-scan verificar-manifiesto`

**Para qué sirve:** Comprueba que una carpeta de reportes no cambió (MANIFIESTO.sha256; sin cambios, cambiados, faltan, sobran)

**Uso:**

```
pqc-scan verificar-manifiesto [-h] carpeta
```

**Opciones:**

- `carpeta (posicional)`: carpeta generada por `pqc-scan app` o `reporte-eua`, o el .zip de `pqc-scan app --zip`

**Ejemplo:**

```bash
pqc-scan verificar-manifiesto .pqc/app
```

## `pqc-scan evidencia`

**Para qué sirve:** Paquete «Evidencia para su auditor»: hallazgos relacionados con PCI DSS 12.3.3, ISO 27001 A.8.24, NIST IR 8547 y CNSA 2.0 (CSV, JSON y resumen ES/EN), con manifiesto firmado en tu computadora; es evidencia, no un certificado

**Uso:**

```
pqc-scan evidencia [-h] --salida SALIDA [--despues DESPUES [DESPUES ...]] [--firma {auto,ed25519,pq}] [--llave LLAVE] [--idioma {es,en}] resultados [resultados ...]
```

**Opciones:**

- `resultados (posicional)`: uno o más JSON de pqc-scan
- `--salida SALIDA`: carpeta nueva o vacía para el paquete
- `--despues DESPUES`: JSON de un escaneo posterior al arreglo (para el antes y después)
- `--firma {auto,ed25519,pq}`: auto: ML-DSA o SLH-DSA si liboqs está instalado, si no Ed25519; pq: exige liboqs; ed25519: siempre Ed25519
- `--llave LLAVE`: archivo de llave privada para firmar (si no existe, se crea con permisos 0600); sin él se usa una llave de un solo uso
- `--idioma {es,en}`: idioma de los mensajes (es|en)

**Ejemplo:**

```bash
pqc-scan evidencia antes.json --despues despues.json --salida evidencia-auditor
```

## `pqc-scan guia-proveedores`

**Para qué sirve:** Guía imprimible: qué preguntarle a cada tipo de proveedor de México

**Uso:**

```
pqc-scan guia-proveedores [-h] [--resultados [JSON ...]] [--base BASE] [--idioma {es,en}] [--por {tipo,fase}] [--md MD] [--html HTML]
```

**Opciones:**

- `--resultados JSON`: JSON de `pqc-scan proveedores`: muestra primero los proveedores detectados de su empresa
- `--base BASE`: datos/proveedores-mx.json (por defecto, el del repositorio)
- `--idioma {es,en}`
- `--por {tipo,fase}`: cómo agrupar las preguntas: por tipo de proveedor (por defecto) o por fase LATICE (ES/EN, sin red)
- `--md MD`: archivo Markdown de salida (si no hay --md ni --html, se imprime)
- `--html HTML`: archivo HTML imprimible de salida

**Ejemplo:**

```bash
pqc-scan guia-proveedores --html guia.html
```

## `pqc-scan cuestionario`

**Para qué sirve:** Respuestas con datos para el cuestionario de seguridad de un cliente, aseguradora o auditor

**Uso:**

```
pqc-scan cuestionario [-h] [--plan PLAN] [--proveedores PROVEEDORES] [--historial HISTORIAL] [--idioma {es,en}] [--md MD] [--html HTML] [resultados ...]
```

**Opciones:**

- `resultados (posicional)`: uno o más JSON de pqc-scan
- `--plan PLAN`: plan.json con fechas, roles y valores de riesgo editables
- `--proveedores PROVEEDORES`: JSON de `pqc-scan proveedores`
- `--historial HISTORIAL`: carpeta del historial de escaneos
- `--idioma {es,en}`: idioma de las respuestas (es o en)
- `--md MD`: archivo Markdown de salida (si no hay --md ni --html, se imprime)
- `--html HTML`: archivo HTML imprimible de salida

**Ejemplo:**

```bash
pqc-scan cuestionario pqc.json --html cuestionario.html
```

## `pqc-scan entrada`

**Para qué sirve:** Preguntas de entrada de 5 minutos: qué datos guardas y cuántos años deben seguir protegidos (local, sin red)

**Uso:**

```
pqc-scan entrada [-h] [--si SI] [--listar] [--idioma {es,en}] [--md MD]
```

**Opciones:**

- `--si SI`: clases con respuesta «sí», separadas por coma; opcional «clase=años» (por ejemplo salud=25). Sin esto se pregunta una por una
- `--listar`: solo muestra las preguntas y los nombres de clase
- `--idioma {es,en}`: idioma de las respuestas (es o en)
- `--md MD`: archivo Markdown de salida (si no, se imprime)

**Ejemplo:**

```bash
pqc-scan entrada --si fiscal,salud=25
```

## `pqc-scan pregunta`

**Para qué sirve:** Hazle una pregunta al asistente sobre tu escaneo

**Uso:**

```
pqc-scan pregunta [-h] --resultados RESULTADO.json [RESULTADO.json ...] [--excepciones EXCEPCIONES] [--seguimiento SEGUIMIENTO] [--json] texto [texto ...]
```

**Opciones:**

- `texto (posicional)`: la pregunta, en español
- `--resultados RESULTADO.json`
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor (el mismo que usa `pqc-scan resumen`)
- `--seguimiento SEGUIMIENTO`: seguimiento de proveedores que anotó el dueño (si existe)
- `--json`: contesta en JSON

**Ejemplo:**

```bash
pqc-scan pregunta --help
```

## `pqc-scan asistente`

**Para qué sirve:** Conversación con el asistente (lee preguntas de la entrada)

**Uso:**

```
pqc-scan asistente [-h] --resultados RESULTADO.json [RESULTADO.json ...] [--excepciones EXCEPCIONES] [--seguimiento SEGUIMIENTO] [--json]
```

**Opciones:**

- `--resultados RESULTADO.json`
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor (el mismo que usa `pqc-scan resumen`)
- `--seguimiento SEGUIMIENTO`: seguimiento de proveedores que anotó el dueño (si existe)
- `--json`: contesta en JSON

**Ejemplo:**

```bash
pqc-scan asistente --help
```

## `pqc-scan proveedores`

**Para qué sirve:** Busca dominios, paquetes y palabras pista de proveedores (SAT, PAC, bancos, nube…) en una carpeta y/o en resultados de pqc-scan. No usa internet.

**Uso:**

```
pqc-scan proveedores [-h] [--resultados JSON [JSON ...]] [--base BASE] [--json SALIDA] [--excluir PATRON] [--falla-en {rojo,amarillo,nunca}] [ruta]
```

**Opciones:**

- `ruta (posicional)`: carpeta de código a revisar (opcional si das --resultados)
- `--resultados JSON`: uno o más resultados de pqc-scan (codigo, red, manual)
- `--base BASE`: base de proveedores (por defecto: datos/proveedores-mx.json)
- `--json SALIDA`: guarda el resultado en JSON
- `--excluir PATRON`: patrón de rutas a ignorar (se puede repetir)
- `--falla-en {rojo,amarillo,nunca}`: nivel desde el que se sale con código 1 (por defecto: nunca)

**Ejemplo:**

```bash
pqc-scan proveedores . --json proveedores.json
```

## `pqc-scan arreglar`

**Para qué sirve:** Propone (y si lo pides, aplica) arreglos postcuánticos

**Uso:**

```
pqc-scan arreglar [-h] {tls,servicios,dependencias,java,vpn,malla,ssh,pendientes,iis,codigo,recetas,plan,simular,certificado} ...
```

**Subcomandos:** `tls`, `servicios`, `dependencias`, `java`, `vpn`, `malla`, `ssh`, `pendientes`, `iis`, `codigo`, `recetas`, `plan`, `simular`, `certificado`

**Ejemplo:**

```bash
pqc-scan arreglar tls nginx.conf
```

### `pqc-scan arreglar tls`

**Para qué sirve:** Sin --aplicar solo muestra la propuesta como diff; no cambia nada.

**Uso:**

```
pqc-scan arreglar tls [-h] [--tipo {nginx,apache,caddy,haproxy,terraform-aws,kubernetes,tomcat,postgresql,redis,postfix,dovecot,mariadb,java,strongswan,openvpn,cpp,envoy,traefik,malla,deps-python,deps-node,deps-java,deps-nuget,deps-cargo}] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--verificar DOMINIO[:PUERTO]] [--registro REGISTRO] [--clientes LISTA] [--min-tls {1.2,1.3}] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`
- `--tipo {nginx,apache,caddy,haproxy,terraform-aws,kubernetes,tomcat,postgresql,redis,postfix,dovecot,mariadb,java,strongswan,openvpn,cpp,envoy,traefik,malla,deps-python,deps-node,deps-java,deps-nuget,deps-cargo}`: si no se indica, se adivina por el nombre y el contenido
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA (para probar en un servidor de pruebas); no toca el original
- `--verificar DOMINIO[:PUERTO]`: tras --aplicar/--copia, comprueba por red (solo hacia ese objetivo) que se negocia X25519MLKEM768
- `--registro REGISTRO`: registro local de arreglos
- `--clientes LISTA`: antes de aprobar: simula con tu lista de clientes (registro de nginx o CSV) quién pasa y quién falla con la propuesta; solo nginx y Apache, local
- `--min-tls {1.2,1.3}`: solo PostgreSQL: versión mínima de TLS que se escribe en ssl_min_protocol_version (por defecto 1.2)

**Ejemplo:**

```bash
pqc-scan arreglar tls nginx.conf
```

### `pqc-scan arreglar servicios`

**Para qué sirve:** Igual que `arreglar tls --tipo postgresql|redis|postfix|dovecot|mariadb`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada.

**Uso:**

```
pqc-scan arreglar servicios [-h] [--tipo {postgresql,redis,postfix,dovecot,mariadb,java}] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--registro REGISTRO] [--min-tls {1.2,1.3}] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`
- `--tipo {postgresql,redis,postfix,dovecot,mariadb,java}`: si no se indica, se adivina por el nombre del archivo
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA; no toca el original
- `--registro REGISTRO`: registro local de arreglos
- `--min-tls {1.2,1.3}`: solo PostgreSQL: versión mínima de TLS que se escribe en ssl_min_protocol_version (por defecto 1.2)

**Ejemplo:**

```bash
pqc-scan arreglar servicios postgresql.conf
```

### `pqc-scan arreglar dependencias`

**Para qué sirve:** Igual que `arreglar tls --tipo cpp|deps-python|deps-node|deps-java|deps-nuget|deps-cargo`; el tipo se adivina por el nombre del archivo (vcpkg.json, conanfile.txt/py, CMakeLists.txt, meson.build, requirements.txt, pyproject.toml, package.json, pom.xml, build.gradle, *.csproj, packages.config, Cargo.toml). Sin --aplicar solo muestra la propuesta como diff; no cambia nada. Versiones exactas, FetchContent, SHA y toda librería sin versión mínima con fuente quedan como guía. No ejecuta pip, npm, mvn ni gradle.

**Uso:**

```
pqc-scan arreglar dependencias [-h] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--registro REGISTRO] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA; no toca el original
- `--registro REGISTRO`: registro local de arreglos

**Ejemplo:**

```bash
pqc-scan arreglar dependencias vcpkg.json
```

### `pqc-scan arreglar java`

**Para qué sirve:** Igual que `arreglar tls --tipo java`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. Puede romper conexiones con sistemas viejos: pruébalo primero con --copia.

**Uso:**

```
pqc-scan arreglar java [-h] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--registro REGISTRO] java.security
```

**Opciones:**

- `java.security (posicional)`
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA; no toca el original
- `--registro REGISTRO`: registro local de arreglos

**Ejemplo:**

```bash
pqc-scan arreglar java java.security
```

### `pqc-scan arreglar vpn`

**Para qué sirve:** Igual que `arreglar tls --tipo strongswan|openvpn`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. ipsec.conf queda como guía. Requiere strongSwan 6.0+ / OpenSSL 3.5+ en ambos extremos.

**Uso:**

```
pqc-scan arreglar vpn [-h] [--tipo {strongswan,openvpn}] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--registro REGISTRO] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`
- `--tipo {strongswan,openvpn}`: si no se indica, se adivina por el nombre y el contenido
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA; no toca el original
- `--registro REGISTRO`: registro local de arreglos

**Ejemplo:**

```bash
pqc-scan arreglar vpn swanctl.conf
```

### `pqc-scan arreglar malla`

**Para qué sirve:** Igual que `arreglar tls --tipo malla`. Sin --aplicar solo muestra la propuesta como diff; no cambia nada. Solo toca listas `ecdhCurves`/`ecdh_curves` de una línea o en bloque YAML; lo demás queda como guía. La malla la aplicas tú.

**Uso:**

```
pqc-scan arreglar malla [-h] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--registro REGISTRO] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA; no toca el original
- `--registro REGISTRO`: registro local de arreglos

**Ejemplo:**

```bash
pqc-scan arreglar malla mesh-config.yaml
```

### `pqc-scan arreglar ssh`

**Para qué sirve:** Sin --aplicar solo muestra la propuesta como diff; no cambia nada. No cierres tu sesión SSH actual hasta probar otra.

**Uso:**

```
pqc-scan arreglar ssh [-h] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--verificar HOST[:PUERTO]] [--registro REGISTRO] [--cliente] [--llaves-host] sshd_config
```

**Opciones:**

- `sshd_config (posicional)`
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia; no toca el original
- `--verificar HOST[:PUERTO]`: tras --aplicar/--copia, lee el saludo SSH de ese servidor (sin autenticarse) y mira si ofrece mlkem768x25519 o sntrup761x25519
- `--registro REGISTRO`: registro local de arreglos
- `--cliente`: el archivo es un ssh_config de CLIENTE: KexAlgorithms con mlkem768x25519-sha256 primero y sin ssh-rsa/ssh-dss
- `--llaves-host`: solo muestra la guía para rotar las llaves de host del servidor (ssh-keygen -t ed25519); no cambia nada

**Ejemplo:**

```bash
pqc-scan arreglar ssh sshd_config
```

### `pqc-scan arreglar pendientes`

**Para qué sirve:** Sin opciones solo lista. Nunca aplica en lote ni sin número: --uno N muestra el diff, --aplicar N lo aplica (solo si viste ese diff), --deshacer N lo revierte.

**Uso:**

```
pqc-scan arreglar pendientes [-h] [--resultados RES.json] [--historial HISTORIAL] [--listar] [--uno N] [--copia CARPETA] [--aplicar N] [--deshacer N] [--forzar] [--registro REGISTRO]
```

**Opciones:**

- `--resultados RES.json`: resultado de pqc-scan (JSON)
- `--historial HISTORIAL`: carpeta del historial local (usa el último escaneo)
- `--listar`: lista los arreglos (por defecto)
- `--uno N`: muestra el diff del arreglo N (no cambia nada)
- `--copia CARPETA`: con --uno: escribe además una copia con el cambio
- `--aplicar N`: aplica el arreglo N (exige haber visto su diff)
- `--deshacer N`: restaura el respaldo del arreglo N
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--registro REGISTRO`: registro local de arreglos

**Ejemplo:**

```bash
pqc-scan arreglar pendientes
```

### `pqc-scan arreglar iis`

**Para qué sirve:** Solo imprime una guía; no hay archivo que editar y no cambia nada.

**Uso:**

```
pqc-scan arreglar iis [-h]
```

**Ejemplo:**

```bash
pqc-scan arreglar iis
```

### `pqc-scan arreglar codigo`

**Para qué sirve:** Muestra un diff sugerido para ofrecer X25519MLKEM768 primero. Nunca modifica el archivo: solo imprime, o con --copia escribe una copia.

**Uso:**

```
pqc-scan arreglar codigo [-h] [--copia CARPETA] ARCHIVO:LINEA
```

**Opciones:**

- `ARCHIVO:LINEA (posicional)`
- `--copia CARPETA`: escribe una copia con el cambio dentro de CARPETA; no toca el original

**Ejemplo:**

```bash
pqc-scan arreglar codigo servidor.go:42
```

### `pqc-scan arreglar recetas`

**Para qué sirve:** Sin RECETA lista las recetas (integradas y .pqc/recetas/ de la raíz); con RECETA la muestra; con RECETA y ARCHIVO muestra el diff. Sin --aplicar no cambia nada. Una receta no ejecuta código y se prueba a sí misma con sus ejemplos. Se aplica por el mismo flujo que los demás arreglos: --copia, --aplicar (con respaldo) y --deshacer.

**Uso:**

```
pqc-scan arreglar recetas [-h] [--aplicar | --deshacer] [--forzar] [--copia CARPETA] [--raiz CARPETA] [--registro REGISTRO] [RECETA] [ARCHIVO]
```

**Opciones:**

- `RECETA (posicional)`: id de la receta (sin él, lista todas)
- `ARCHIVO (posicional)`: archivo del repo al que se aplica (dentro de la raíz, sin enlaces simbólicos)
- `--aplicar`: escribe el cambio (guarda respaldo y registro)
- `--deshacer`: restaura el último respaldo (byte a byte)
- `--forzar`: con --deshacer: restaura aunque el archivo haya cambiado
- `--copia CARPETA`: escribe el cambio en una copia dentro de CARPETA; no toca el original
- `--raiz CARPETA`: raíz del repo: de ahí salen .pqc/recetas/ y los archivos (por defecto, la carpeta actual)
- `--registro REGISTRO`: registro local de arreglos

**Ejemplo:**

```bash
pqc-scan arreglar recetas py-hashlib-sha1-md5 app.py --copia prueba
```

### `pqc-scan arreglar plan`

**Para qué sirve:** Orden sugerido, comando para ver cada diff, qué probar antes y después, cómo deshacer, quién lo hace y en qué etapa cae. Solo escribe el plan.

**Uso:**

```
pqc-scan arreglar plan [-h] [--resultados RES.json] [--historial HISTORIAL] [--idioma {es,en}] [--salida PLAN-DE-CAMBIO.md]
```

**Opciones:**

- `--resultados RES.json`: resultado de pqc-scan (JSON)
- `--historial HISTORIAL`: carpeta del historial local (usa el último escaneo)
- `--idioma {es,en}`
- `--salida PLAN-DE-CAMBIO.md`: archivo Markdown; sin esto se imprime

**Ejemplo:**

```bash
pqc-scan arreglar plan --resultados RES.json --salida PLAN-DE-CAMBIO.md
```

### `pqc-scan arreglar simular`

**Para qué sirve:** Simula, ANTES de aprobar un arreglo TLS, quién de tus clientes pasa y quién falla. Todo local: solo lee los dos archivos que le das; no usa la red. Es una estimación: lo dudoso se dice como dudoso. Lista de clientes (--clientes), uno de dos formatos: 1) CSV escrito por ti, con encabezado: nombre,ip,sni,versiones,grupos,firmas terminal-caja,10.0.0.5,pagos.ejemplo.mx,TLSv1.2,x25519:prime256v1, 2) Registro de nginx con pares campo=valor, por ejemplo con: log_format tepantli 'ip=$remote_addr sni=$ssl_server_name proto=$ssl_protocol curves=$ssl_curves sigalgs=$ssl_sigalgs'; ($ssl_sigalgs solo existe en nginx recientes; si no lo tienes, quítalo.) Código de salida: 1 si algún cliente que hoy pasa fallaría con el cambio (con --perfil sin --actual: si alguno falla); 0 si no.

**Uso:**

```
pqc-scan arreglar simular [-h] --clientes LISTA [--tipo {nginx,apache}] [--perfil TEXTO] [--actual TEXTO] [--firma ALGORITMO] [--json] [ARCHIVO]
```

**Opciones:**

- `ARCHIVO (posicional)`: configuración nginx o Apache; se compara hoy contra la propuesta de `arreglar tls`
- `--clientes LISTA`: registro de nginx (campo=valor) o CSV con nombre,ip,sni,versiones,grupos,firmas
- `--tipo {nginx,apache}`: si no se indica, se adivina
- `--perfil TEXTO`: perfil propuesto escrito a mano: "versiones=1.2,1.3 grupos=X25519MLKEM768:X25519 firma=ML-DSA-65"
- `--actual TEXTO`: con --perfil: el perfil de hoy, para ver quién se rompe
- `--firma ALGORITMO`: si también cambias el certificado: algoritmo de su llave (p. ej. ML-DSA-65)
- `--json`: imprime el resultado en JSON

**Ejemplo:**

```bash
pqc-scan arreglar simular /etc/nginx/sites-enabled/tienda.conf --clientes clientes.csv
```

### `pqc-scan arreglar certificado`

**Para qué sirve:** Solo lee el certificado y explica qué hacer. No usa red ni toca llaves.

**Uso:**

```
pqc-scan arreglar certificado [-h] ARCHIVO.pem
```

**Opciones:**

- `ARCHIVO.pem (posicional)`

**Ejemplo:**

```bash
pqc-scan arreglar certificado
```

## `pqc-scan resumen-pr`

**Para qué sirve:** Resumen en Markdown para el PR / $GITHUB_STEP_SUMMARY (sin código)

**Uso:**

```
pqc-scan resumen-pr [-h] --resultados RESULTADO.json [--base BASE.json] [--idioma {es,en}] [--docs-reglas DOCS_REGLAS] [--salida ARCHIVO.md]
```

**Opciones:**

- `--resultados RESULTADO.json`: resultado de `pqc-scan codigo --json`
- `--base BASE.json`: resultado del escaneo completo de la rama base, para marcar lo nuevo
- `--idioma {es,en}`
- `--docs-reglas DOCS_REGLAS`: enlace relativo a la documentación de reglas
- `--salida ARCHIVO.md`: escribe aquí (por defecto, en pantalla)

**Ejemplo:**

```bash
pqc-scan resumen-pr --help
```

## `pqc-scan seguimiento`

**Para qué sirve:** Anota quién contestó y quién no entre tus proveedores (todo local)

**Uso:**

```
pqc-scan seguimiento [-h] {listar,pendientes,marcar} ...
```

**Subcomandos:** `listar`, `pendientes`, `marcar`

**Ejemplo:**

```bash
pqc-scan seguimiento listar
```

### `pqc-scan seguimiento listar`

**Para qué sirve:** Todos los proveedores con su estado

**Uso:**

```
pqc-scan seguimiento listar [-h] [--resultados PROVEEDORES.json [PROVEEDORES.json ...]] [--historial HISTORIAL] [--archivo ARCHIVO]
```

**Opciones:**

- `--resultados PROVEEDORES.json`: resultado de `pqc-scan proveedores` (si no, se lee .pqc/historial)
- `--historial HISTORIAL`
- `--archivo ARCHIVO`: dónde se guarda el seguimiento
- `--hoy HOY`: ==SUPPRESS==

**Ejemplo:**

```bash
pqc-scan seguimiento listar
```

### `pqc-scan seguimiento pendientes`

**Para qué sirve:** Los que faltan por contestar

**Uso:**

```
pqc-scan seguimiento pendientes [-h] [--resultados PROVEEDORES.json [PROVEEDORES.json ...]] [--historial HISTORIAL] [--archivo ARCHIVO]
```

**Opciones:**

- `--resultados PROVEEDORES.json`: resultado de `pqc-scan proveedores` (si no, se lee .pqc/historial)
- `--historial HISTORIAL`
- `--archivo ARCHIVO`: dónde se guarda el seguimiento
- `--hoy HOY`: ==SUPPRESS==

**Ejemplo:**

```bash
pqc-scan seguimiento pendientes
```

### `pqc-scan seguimiento marcar`

**Para qué sirve:** Anota que mandaste el correo o que el proveedor contestó

**Uso:**

```
pqc-scan seguimiento marcar [-h] [--enviado] [--fecha FECHA] [--respuesta RESPUESTA] [--estado ESTADO] [--sin-respuesta] [--dias DIAS] [--resultados PROVEEDORES.json [PROVEEDORES.json ...]] [--historial HISTORIAL] [--archivo ARCHIVO] id
```

**Opciones:**

- `id (posicional)`: id del proveedor (míralo con `seguimiento listar`)
- `--enviado`: ya mandé el correo (yo, desde mi correo)
- `--fecha FECHA`: día en que lo mandé, AAAA-MM-DD (por defecto, hoy)
- `--respuesta RESPUESTA`: resumen de lo que contestó, pegado a mano
- `--estado ESTADO`: listo | en_camino | sin_plan (con --respuesta)
- `--sin-respuesta`: no han contestado
- `--dias DIAS`: días para el próximo recordatorio (sugerido: 15)
- `--resultados PROVEEDORES.json`: resultado de `pqc-scan proveedores` (si no, se lee .pqc/historial)
- `--historial HISTORIAL`
- `--archivo ARCHIVO`: dónde se guarda el seguimiento
- `--hoy HOY`: ==SUPPRESS==

**Ejemplo:**

```bash
pqc-scan seguimiento marcar --help
```

## `pqc-scan mcp`

**Para qué sirve:** Servidor MCP por stdio. Solo trabaja dentro de --raiz; no usa la red; por defecto no pasa el texto del código a la IA.

**Uso:**

```
pqc-scan mcp [-h] [--raiz RAIZ] [--instrucciones] [--idioma {es,en}] [--cliente {claude,codex,cursor,vscode,gemini,windsurf,zed,jetbrains,cline}] [--solo-lectura] [--probar]
```

**Opciones:**

- `--raiz RAIZ`: única carpeta que se puede revisar (por defecto: la actual)
- `--instrucciones`: imprime un bloque de texto para pegar en CLAUDE.md o AGENTS.md y termina (no arranca el servidor)
- `--idioma {es,en}`: idioma de --instrucciones (por defecto: es)
- `--cliente {claude,codex,cursor,vscode,gemini,windsurf,zed,jetbrains,cline}`: imprime un ejemplo de configuración para ese cliente MCP y termina (con --instrucciones, imprime también el bloque de instrucciones)
- `--solo-lectura`: servidor de solo lectura (recomendado para empezar): rechaza cualquier herramienta que escriba (arreglar_tls y arreglos_pendientes solo proponen, `aplicar` no existe; arreglos_servicios ya es solo propuesta y sigue disponible)
- `--probar`: arranca el servidor como subproceso, hace el saludo MCP (initialize, tools/list, resources/list) y dice si está listo para conectar a tu IA; no cambia nada

**Ejemplo:**

```bash
pqc-scan mcp --raiz . --solo-lectura
```

## `pqc-scan dominio`

**Para qué sirve:** Revisión rápida de un dominio, en segundos: ¿ofrece ML-KEM híbrido?, versión de TLS, llave y firma del certificado y días para vencer. AVISO: revisa solo dominios tuyos o con permiso de su dueño. PRIVACIDAD: solo se conecta al dominio que escribes (2 conexiones en total: una normal y una sonda corta). Sin rastreo, sin otros puertos, sin enviar resultados a ningún lado.

**Uso:**

```
pqc-scan dominio [-h] [--puerto PUERTO] [--json] [--dns] [--resolvedor IP] [--correo] [--web] [--historial [CARPETA]] [--idioma {es,en}] [--confirmar-objetivos] [--permitidos ARCHIVO] [--timeout TIMEOUT] EJEMPLO.COM [EJEMPLO.COM ...]
```

**Opciones:**

- `EJEMPLO.COM (posicional)`: dominio a revisar (uno por llamada)
- `--puerto PUERTO`
- `--json`: imprime el resultado en JSON (mismo formato que `red`)
- `--dns`: revisa también los algoritmos DNSSEC (2 consultas DNS: DNSKEY y DS) al resolvedor del sistema
- `--resolvedor IP`: resolvedor DNS a usar con --dns (por defecto /etc/resolv.conf)
- `--correo`: revisa también el correo del dominio: MX, STARTTLS de cada MX (máx. 3, puerto 25), MTA-STS y TLS-RPT
- `--web`: una petición HEAD / por HTTPS: ¿manda HSTS?, ¿anuncia HTTP/3 (Alt-Svc)? Solo cabeceras, sin cuerpo ni cookies
- `--puerto-smtp PUERTO_SMTP`: ==SUPPRESS==
- `--historial CARPETA`: guarda el resultado en tu computadora y lo compara con el anterior (por defecto .pqc/dominios/)
- `--idioma {es,en}`
- `--confirmar-objetivos`: necesario si escribes más de un dominio (confirmas que son tuyos o tienes permiso)
- `--permitidos ARCHIVO`: lista de TUS dominios y servidores, un host por línea (ejemplo.com, *.ejemplo.com para subdominios, una IP o una red CIDR; # comentarios). Si la das, reemplaza a --confirmar-objetivos y RECHAZA, antes de conectar, todo dominio que no esté en la lista; con --correo, un MX que no esté en la lista no se revisa. Se compara con el nombre tal como lo escribiste, sin resolver DNS. Archivo ausente, ilegible o vacío: error y no se escanea nada
- `--timeout TIMEOUT`

**Ejemplo:**

```bash
pqc-scan dominio ejemplo.com
```

## `pqc-scan app`

**Para qué sirve:** Carpeta local con el panel, los reportes y el asistente (sin internet)

**Uso:**

```
pqc-scan app [-h] [--resultados [RESULTADOS ...]] [--historial HISTORIAL] [--salida SALIDA] [--excepciones EXCEPCIONES] [--seguimiento SEGUIMIENTO] [--plan PLAN] [--arreglos ARREGLOS] [--tareas TAREAS] [--historial-ajeno] [--proyectos NOMBRE=CARPETA [NOMBRE=CARPETA ...]] [--idioma {es,en}] [--versiones VERSIONES] [--despacho NOMBRE] [--logo ARCHIVO] [--zip [ARCHIVO.zip]] [--aprobar] [--raiz RAIZ] [--minutos MINUTOS]
```

**Opciones:**

- `--resultados RESULTADOS`: JSON de pqc-scan (si no, se usa el historial)
- `--historial HISTORIAL`
- `--salida SALIDA`
- `--excepciones EXCEPCIONES`: JSON {regla_o_archivo: motivo} de temas que dependen de un proveedor
- `--seguimiento SEGUIMIENTO`
- `--plan PLAN`
- `--arreglos ARREGLOS`
- `--tareas TAREAS`: lista de pendientes (`pqc-scan tareas`)
- `--historial-ajeno`: marca el panel con un aviso: el historial ya estaba en la carpeta y no lo generó esta computadora (lo pone la app de escritorio)
- `--proyectos NOMBRE=CARPETA`: varios proyectos (NOMBRE=CARPETA ... o un proyectos.json): portada de la empresa y un panel por proyecto
- `--idioma {es,en}`: idioma del panel y las páginas
- `--versiones VERSIONES`: versiones de OpenSSL, OpenSSH y Java que usas, para la tarjeta «listo para cambiar» (por ejemplo {"openssl": "3.5", "openssh": "9.9", "java": "n/a"}); sin el archivo sale «no se sabe»
- `--despacho NOMBRE`: modo despacho de TI: con --proyectos, un espacio aparte por cliente (sin mezclar sus datos) y el nombre del despacho en la portada y en cada panel
- `--logo ARCHIVO`: con --despacho: logo del despacho (PNG, JPEG, GIF o WebP de hasta 256 KB); queda dentro de las páginas, no se sube a ningún lado
- `--zip ARCHIVO.zip`: además de la carpeta, escribe un .zip reproducible con su MANIFIESTO.sha256 (por defecto SALIDA.zip); queda en tu computadora y no se manda solo
- `--aprobar`: abre una pantalla solo en tu propia computadora (dirección local 127.x.x.x al azar, puerto al azar) para aprobar o rechazar los arreglos pendientes uno por uno; aprobar es lo mismo que `arreglar pendientes --aplicar N` y rechazar solo lo anota en --arreglos. Imprime en la terminal una dirección que sirve una sola vez; no abre el navegador
- `--raiz RAIZ`: con --aprobar: carpeta del proyecto; solo se tocan archivos dentro de ella, sin enlaces simbólicos
- `--minutos MINUTOS`: con --aprobar: se cierra sola tras estos minutos sin uso (1 a 60; por defecto 10)

**Ejemplo:**

```bash
pqc-scan app --salida mi-app
```

## `pqc-scan junta`

**Para qué sirve:** Carta para la junta: una hoja tamaño carta para imprimir (sin internet)

**Uso:**

```
pqc-scan junta [-h] [--resultados [RESULTADOS ...]] [--historial HISTORIAL] [--proyectos NOMBRE=CARPETA [NOMBRE=CARPETA ...]] [--excepciones EXCEPCIONES] [--seguimiento SEGUIMIENTO] [--plan PLAN] [--salida SALIDA] [--idioma {es,en}]
```

**Opciones:**

- `--resultados RESULTADOS`: JSON de pqc-scan (si no, se usa el historial)
- `--historial HISTORIAL`
- `--proyectos NOMBRE=CARPETA`: varios proyectos (NOMBRE=CARPETA ... o un proyectos.json): una sola carta de la empresa
- `--excepciones EXCEPCIONES`: excepciones.json (para avisar de las que están por vencer)
- `--seguimiento SEGUIMIENTO`
- `--plan PLAN`
- `--salida SALIDA`: archivo HTML (por defecto .pqc/carta-junta.html)
- `--idioma {es,en}`: idioma de la carta

**Ejemplo:**

```bash
pqc-scan junta --salida carta-junta.html
```

## `pqc-scan tareas`

**Para qué sirve:** Mi lista de pendientes: tus hallazgos como tareas con responsable y fecha (todo local)

**Uso:**

```
pqc-scan tareas [-h] {listar,cambiar,csv} ...
```

**Subcomandos:** `listar`, `cambiar`, `csv`

**Ejemplo:**

```bash
pqc-scan tareas listar
```

### `pqc-scan tareas listar`

**Para qué sirve:** Todas las tareas con su estado

**Uso:**

```
pqc-scan tareas listar [-h] [--estado {pendiente,en_curso,hecho,ya_no_aparece}] [--historial HISTORIAL] [--archivo ARCHIVO] [--excepciones EXCEPCIONES] [--idioma {es,en}]
```

**Opciones:**

- `--estado {pendiente,en_curso,hecho,ya_no_aparece}`: solo las de este estado
- `--historial HISTORIAL`
- `--archivo ARCHIVO`: dónde se guarda la lista de pendientes
- `--excepciones EXCEPCIONES`: excepciones.json (lo aprobado no genera tareas)
- `--idioma {es,en}`: idioma de la lista
- `--hoy HOY`: ==SUPPRESS==

**Ejemplo:**

```bash
pqc-scan tareas listar
```

### `pqc-scan tareas cambiar`

**Para qué sirve:** Cambia el estado, el responsable o la fecha meta de una tarea

**Uso:**

```
pqc-scan tareas cambiar [-h] [--estado ESTADO] [--responsable RESPONSABLE] [--fecha-meta FECHA_META] [--historial HISTORIAL] [--archivo ARCHIVO] [--excepciones EXCEPCIONES] [--idioma {es,en}] id
```

**Opciones:**

- `id (posicional)`: número de la tarea (míralo con `tareas listar`), por ejemplo 3 o T3
- `--estado ESTADO`: pendiente | en_curso | hecho
- `--responsable RESPONSABLE`: quién la lleva (texto libre)
- `--fecha-meta FECHA_META`: para cuándo, AAAA-MM-DD (vacío para quitarla)
- `--historial HISTORIAL`
- `--archivo ARCHIVO`: dónde se guarda la lista de pendientes
- `--excepciones EXCEPCIONES`: excepciones.json (lo aprobado no genera tareas)
- `--idioma {es,en}`: idioma de la lista
- `--hoy HOY`: ==SUPPRESS==

**Ejemplo:**

```bash
pqc-scan tareas cambiar 3 --estado en_curso --responsable Ana --fecha-meta 2027-01-31
```

### `pqc-scan tareas csv`

**Para qué sirve:** Escribe la lista en un CSV (sin código) para abrir en Excel

**Uso:**

```
pqc-scan tareas csv [-h] [--salida SALIDA] [--historial HISTORIAL] [--archivo ARCHIVO] [--excepciones EXCEPCIONES] [--idioma {es,en}]
```

**Opciones:**

- `--salida SALIDA`: archivo CSV (por defecto tareas.csv, o tasks.csv con --idioma en)
- `--historial HISTORIAL`
- `--archivo ARCHIVO`: dónde se guarda la lista de pendientes
- `--excepciones EXCEPCIONES`: excepciones.json (lo aprobado no genera tareas)
- `--idioma {es,en}`: idioma de la lista
- `--hoy HOY`: ==SUPPRESS==

**Ejemplo:**

```bash
pqc-scan tareas csv --salida tareas.csv
```

## `pqc-scan gancho`

**Para qué sirve:** Revisa antes de cada commit (git pre-commit): bloquea rojos nuevos; sin red

**Uso:**

```
pqc-scan gancho [-h] {instalar,quitar,probar,ejecutar} ...
```

**Subcomandos:** `instalar`, `quitar`, `probar`, `ejecutar`

**Ejemplo:**

```bash
pqc-scan gancho instalar
```

### `pqc-scan gancho instalar`

**Para qué sirve:** escribe .git/hooks/pre-commit (solo cuando tú lo corres; no pisa uno existente)

**Uso:**

```
pqc-scan gancho instalar [-h] [--carpeta CARPETA]
```

**Opciones:**

- `--carpeta CARPETA`: carpeta dentro del repositorio (por defecto: la actual)

**Ejemplo:**

```bash
pqc-scan gancho instalar
```

### `pqc-scan gancho quitar`

**Para qué sirve:** quita el gancho si lo puso pqc-scan

**Uso:**

```
pqc-scan gancho quitar [-h] [--carpeta CARPETA]
```

**Opciones:**

- `--carpeta CARPETA`: carpeta dentro del repositorio (por defecto: la actual)

**Ejemplo:**

```bash
pqc-scan gancho quitar
```

### `pqc-scan gancho probar`

**Para qué sirve:** dice si el gancho está instalado y qué haría con lo que tienes preparado (git add)

**Uso:**

```
pqc-scan gancho probar [-h] [--carpeta CARPETA] [--excepciones ARCHIVO] [--excluir GLOB]
```

**Opciones:**

- `--carpeta CARPETA`: carpeta dentro del repositorio (por defecto: la actual)
- `--excepciones ARCHIVO`: excepciones.json (por defecto: excepciones.json o .pqc/excepciones.json en la raíz del repo, si existe)
- `--excluir GLOB`: patrón a ignorar (se repite)

**Ejemplo:**

```bash
pqc-scan gancho probar
```

### `pqc-scan gancho ejecutar`

**Para qué sirve:** la revisión que corre el gancho (también la usa el framework pre-commit)

**Uso:**

```
pqc-scan gancho ejecutar [-h] [--carpeta CARPETA] [--excepciones ARCHIVO] [--excluir GLOB]
```

**Opciones:**

- `--carpeta CARPETA`: carpeta dentro del repositorio (por defecto: la actual)
- `--excepciones ARCHIVO`: excepciones.json (por defecto: excepciones.json o .pqc/excepciones.json en la raíz del repo, si existe)
- `--excluir GLOB`: patrón a ignorar (se repite)

**Ejemplo:**

```bash
pqc-scan gancho ejecutar
```

## `pqc-scan captura`

**Para qué sirve:** Inventario de TLS y SSH a partir de una captura de red PROPIA (pcap o pcapng). PRIVACIDAD: solo lee el archivo; no se conecta a nada y no manda nada a ningún lado. Solo guarda metadatos del saludo (versión, grupos, SNI, algoritmos); el contenido de las conexiones se descarta. Captura solo tráfico tuyo o con permiso.

**Uso:**

```
pqc-scan captura [-h] [--json] [--cbom SALIDA.cdx.json] [--version-cbom VERSION] [--idioma {es,en}] ARCHIVO.pcap|pcapng
```

**Opciones:**

- `ARCHIVO.pcap|pcapng (posicional)`
- `--json`: imprime el resultado en JSON (mismo formato que `red`)
- `--cbom SALIDA.cdx.json`: guarda un CBOM CycloneDX (1.7 por defecto) de los servidores vistos
- `--version-cbom VERSION`: versión de CycloneDX del CBOM: 1.6, 1.7 (por defecto 1.7)
- `--idioma {es,en}`

**Ejemplo:**

```bash
pqc-scan captura trafico.pcap --json
```

## `pqc-scan laboratorio`

**Para qué sirve:** Arma en TU compu un laboratorio postcuántico y lo revisa con el escáner: una CA de prueba ML-DSA-65, un certificado para localhost y un servidor TLS 1.3 con X25519MLKEM768 que escucha SOLO en 127.0.0.1. Debe salir en verde. Usa el `openssl` que ya tengas: OpenSSL 3.5 o más nuevo, u OpenSSL 3.x con oqs-provider. No instala nada. Si falta, te dice qué falta y sale sin error. Todo va en una carpeta temporal que se borra al terminar (llaves incluidas). Nada sale de tu computadora. Aviso: el servidor del laboratorio usa `-www`, que contesta una página de estado; mientras corre, cualquier usuario local de esta máquina puede verla (solo escucha en 127.0.0.1, pero no pide usuario ni contraseña). Si una corrida anterior murió a la fuerza (SIGKILL), al arrancar se borran sus carpetas temporales viejas propias.

**Uso:**

```
pqc-scan laboratorio [-h] [--openssl RUTA] [--puerto PUERTO] [--mantener SEG] [--json]
```

**Opciones:**

- `--openssl RUTA`: programa openssl que se usa (por defecto, el del PATH)
- `--puerto PUERTO`: puerto en 127.0.0.1 (por defecto, uno libre)
- `--mantener SEG`: deja el servidor prendido estos segundos para que lo pruebes tú (máximo 600)
- `--json`: imprime el resultado en JSON

**Ejemplo:**

```bash
pqc-scan laboratorio
```

## `pqc-scan politica`

**Para qué sirve:** Compara un servidor TLS contra un perfil (moderno o intermedio) y dice pasa o no pasa, con el motivo de cada campo. Perfiles tecleados por Tepantli citando TLSRef 6.0 (sin copiar archivos). Es una vara de medir, no una certificación. Un campo que no se pudo confirmar sale en gris y el código de salida es 3: nunca cuenta como pasado. PRIVACIDAD: solo se conecta al servidor que tú escribes (una conexión normal, 4 cortas para las versiones y un saludo corto del intercambio de llaves); nada se manda a terceros. Con --propuesta-ssh no se conecta a nadie: lee tu /etc/os-release (o el archivo que indiques) y escribe en una COPIA el archivo de endurecimiento de SSH de tu distro.

**Uso:**

```
pqc-scan politica [-h] [--perfil {moderno,intermedio}] [--propuesta-ssh CARPETA] [--os-release ARCHIVO] [--json SALIDA] [--timeout TIMEOUT] [--pausa SEG] [HOST[:PUERTO] ...]
```

**Opciones:**

- `HOST[:PUERTO] (posicional)`: servidores TLS a comparar (puerto 443 por defecto)
- `--perfil {moderno,intermedio}`: perfil contra el que se compara (por defecto intermedio)
- `--propuesta-ssh CARPETA`: no se conecta a nadie: escribe en CARPETA (una copia, nunca en /etc) el archivo propuesto de endurecimiento de SSH de tu distro (guías de ssh-audit, MIT) y lista los pasos a mano; nada se aplica
- `--os-release ARCHIVO`: con --propuesta-ssh: archivo os-release de la distro del servidor (por defecto /etc/os-release)
- `--json SALIDA`: guarda el resultado en JSON
- `--timeout TIMEOUT`: segundos por conexión (5)
- `--pausa SEG`: segundos de pausa entre conexiones (0)

**Ejemplo:**

```bash
pqc-scan politica ejemplo.mx --perfil intermedio
```

## `pqc-scan doctor`

**Para qué sirve:** Revisa que tu computadora esté lista (Python, OpenSSL, cryptography, git, .pqc/); sin red

**Uso:**

```
pqc-scan doctor [-h] [--idioma {es,en}] [--json] [--carpeta CARPETA]
```

**Opciones:**

- `--idioma {es,en}`
- `--json`: imprime el resultado en JSON
- `--carpeta CARPETA`: carpeta donde se prueba la escritura de .pqc/ (por defecto: la actual)

**Ejemplo:**

```bash
pqc-scan doctor
```

## `pqc-scan sbom`

**Para qué sirve:** Lee un SBOM de tu empresa o de un proveedor (CycloneDX JSON/XML, SPDX JSON/tag-value) y marca librerías de criptografía clásica (amarillo), Kyber de borrador (amarillo), OpenSSL anterior a 3.5 (amarillo, por confirmar) y postcuánticas (verde). Sin red.

**Uso:**

```
pqc-scan sbom [-h] [--json] [--idioma {es,en}] ARCHIVO
```

**Opciones:**

- `ARCHIVO (posicional)`: SBOM a revisar
- `--json`: imprime el resultado en JSON (mismo formato que `codigo`)
- `--idioma {es,en}`

**Ejemplo:**

```bash
pqc-scan sbom bom.json
```

## `pqc-scan ci`

**Para qué sirve:** Imprime una plantilla de CI que instala pqc-scan desde el repositorio, revisa solo las líneas nuevas contra la rama base, publica el resumen sin código y falla con rojos nuevos. Sin red extra y sin tokens.

**Uso:**

```
pqc-scan ci [-h] --plantilla {github,gitlab,jenkins,azure,bitbucket} [--idioma {es,en}] [--salida ARCHIVO]
```

**Opciones:**

- `--plantilla {github,gitlab,jenkins,azure,bitbucket}`: sistema de CI
- `--idioma {es,en}`: idioma de los comentarios (por defecto: es)
- `--salida ARCHIVO`: escribe la plantilla aquí en vez de imprimirla

**Ejemplo:**

```bash
pqc-scan ci --plantilla github
```

## `pqc-scan verificar`

**Para qué sirve:** Comprueba sin red que una carpeta de reportes o su .zip no cambió (coincide con el manifiesto, este archivo cambió, falta este archivo); solo mira

**Uso:**

```
pqc-scan verificar [-h] [--json] [--idioma {es,en}] [--exigir-firma] ruta
```

**Opciones:**

- `ruta (posicional)`: carpeta generada por `pqc-scan app` o el .zip de `pqc-scan app --zip`
- `--json`: resultado en JSON
- `--idioma {es,en}`: idioma de los mensajes (es|en)
- `--exigir-firma`: apagado por defecto: sale con código distinto de 0 si el paquete no trae firma, si es inválida o si no se pudo revisar

**Ejemplo:**

```bash
pqc-scan verificar app.zip
```

## `pqc-scan ayuda`

**Para qué sirve:** Genera la lista de comandos con su ayuda (escaner/COMANDOS.md)

**Uso:**

```
pqc-scan ayuda [-h] [--formato {md}] [--salida SALIDA]
```

**Opciones:**

- `--formato {md}`: formato de salida (solo md)
- `--salida SALIDA`: archivo de salida (si no, imprime en pantalla)

**Ejemplo:**

```bash
pqc-scan ayuda --formato md --salida COMANDOS.md
```
