# Tepantli

Tepantli (náhuatl: muro, pared). El comando que corres sigue siendo `pqc-scan`; también existe `tepantli`.

**Español** | [English](#english)

Escáner gratis y de código abierto que encuentra criptografía vieja (RSA, curvas elípticas) en tu código, dependencias, certificados, TLS y SSH, y te ayuda a planear el paso a la criptografía postcuántica de NIST (ML-KEM, ML-DSA, SLH-DSA). Es un inventario y un plan de migración; no es una certificación ni garantía de cumplimiento legal.

Lo que hacemos por tu empresa: español sencillo para el dueño (resumen de una página, también en inglés); proveedores de México (e.firma, PAC, banco y correo) con qué pedirle a cada uno; el ciclo completo (escanear, arreglo guiado con la IA de tu programador, aprobar, volver a revisar y recibir la prueba); y un semáforo con texto para empresas chicas y medianas.

> Estado: borrador. El repositorio es privado y nada está publicado todavía.

## En 1 minuto

- **Qué es:** un escáner gratis y de código abierto que encuentra criptografía vieja (RSA, curvas elípticas) en tu código, dependencias, certificados, TLS y SSH, para planear el paso a la criptografía postcuántica de NIST.
- **Un comando:** `bash instalar.sh pruebas/demo/tienda` (Python 3.10 o más nuevo). Instalar y ver un resultado real toma menos de 5 minutos.
- **Qué vas a ver:** una lista de hallazgos con archivo, línea y semáforo (rojo, amarillo, verde), y un resumen de una página para el dueño. Solo mira; no cambia nada.
- **Privacidad:** tu código nunca sale de tu computadora. Por defecto no manda nada a internet.
- **Instalación publicada:** `pip install tepantli` o `pipx install tepantli` (cuando se publique; todavía NO está activo). El comando que corres es `pqc-scan`; `tepantli` es el mismo comando.

El detalle completo está abajo.

## Tu código nunca sale de tu computadora

1. El escáner corre en tu computadora o en tu propio servidor/CI. Tu código no se sube a nuestros servidores ni se manda a ninguna IA de afuera, salvo que tú lo actives.
2. Por defecto no manda nada a internet. Si algún día hay estadísticas de uso, vendrán apagadas, serán anónimas y solo tú las prendes.
3. A la app de paga solo puede salir el resumen (qué algoritmo, archivo, línea y nivel de riesgo), nunca el código, y solo si tu empresa conecta su cuenta.
4. Puedes comprobarlo: el código es abierto y la prueba `escaner/tests/test_privacidad.py` falla si alguien mete una conexión a internet donde no debe.
5. Instalar y ver un resultado real toma menos de 5 minutos con un solo comando.

Más detalle, con la prueba que vigila cada promesa: [PRIVACIDAD.md](PRIVACIDAD.md).

## Instalar (un comando)

Hoy, desde una copia de este repositorio (necesita Python 3.10 o más nuevo):

```bash
bash instalar.sh
```

Para ver un resultado real con la demo incluida (menos de 5 minutos, un solo comando):

```bash
bash instalar.sh pruebas/demo/tienda
```

Instala `pqc-scan` (con pipx si lo tienes; si no, en un entorno local `~/.pqc-scan/venv`), corre `pqc-scan doctor` (revisa que todo esté listo, sin internet) y escanea la carpeta actual. Lo único que usa internet es `pip`, una vez, para bajar la librería `cryptography`. No pide permisos de administrador.

| Sistema | Comando (desde una copia de este repositorio) | Dónde instala |
|---|---|---|
| Linux y macOS | `bash instalar.sh` | pipx, o `~/.pqc-scan/venv` |
| Windows (PowerShell 5 o 7) | `powershell -ExecutionPolicy Bypass -File .\instalar.ps1` (demo: agrega `-Ruta pruebas\demo\tienda`) | pipx, o `%LOCALAPPDATA%\pqc-scan` |

Necesitas Python 3.10 o más nuevo. Para ver qué haría sin instalar nada en Windows: `.\instalar.ps1 -Probar`. Si algo falla, corre `pqc-scan doctor` y `pqc-scan mcp --probar`. En Debian/Ubuntu, si dice que no puede crear el entorno: `sudo apt install python3-venv`. Para los mensajes del instalador en inglés: `PQC_IDIOMA=en bash instalar.sh pruebas/demo/tienda`. Para ver la versión: `pqc-scan --version`. Medido en Linux (Python 3.10 y 3.13, con internet): unos 5 a 7 segundos en total.

Comando definitivo («cuando se publique»; todavía NO está activo):

```bash
pip install tepantli
pipx install tepantli
```

El paquete se llama `tepantli`; el comando que corres sigue siendo `pqc-scan`. Ojo: en PyPI hay otro proyecto llamado `pqc-scan` que **no es este**; el nuestro se instala como `tepantli`.

## Primer escaneo

Todos los mensajes salen en español; para verlos en inglés agrega `--idioma en` a cualquier comando o define `PQC_IDIOMA=en`.

```bash
pqc-scan codigo .                      # solo mira, no cambia nada
pqc-scan codigo . --diff origin/main   # solo las líneas nuevas (para PRs)
pqc-scan codigo . --json pqc.json      # resultado en JSON
pqc-scan codigo . --formato sarif --salida pqc.sarif   # SARIF 2.1.0, sin código (opcional)
```

Lee Python, JavaScript/TypeScript, Go, Java, Rust, C#, PHP, Ruby, Kotlin, Scala, Groovy (y Jenkinsfile), Clojure, Swift, C/C++ y también VB.NET, VB6, Delphi, Perl y Lua, además de configuración y servicios. La lista exacta, generada del código: `pagina/que-revisa.html`.

Para el dueño: `pqc-scan resumen RESULTADO.json` (una página, también en inglés con `--idioma en`) y `pqc-scan app` (una carpeta local con panel, asistente y reportes). Reglas: `pqc-scan reglas` (lista en `escaner/REGLAS.md`). Inventario único de la empresa: `pqc-scan cbom --unir A.cdx.json B.cdx.json`. Carta de una hoja para la junta: `pqc-scan junta`. Comprobar que una carpeta de reportes no cambió: `pqc-scan verificar-manifiesto CARPETA`. Aviso antes de cada commit: `pqc-scan gancho instalar` (opcional; `git commit --no-verify` lo salta). Plantilla de CI lista para pegar: `pqc-scan ci --plantilla github` (también gitlab, jenkins, azure y bitbucket). Arreglos de Java y de VPN: `pqc-scan arreglar java` y `pqc-scan arreglar vpn` (diff primero). Para mandar la carpeta a mano: `pqc-scan app --zip`. Revisa también llaves en KMS, VPN, PKI de la empresa y el TLS directo de MQTT, AMQP, Kafka y gRPC. Hoja de ruta: `pqc-scan hoja-de-ruta --formato ics`. Plan de cambio: `pqc-scan arreglar plan` (y `pqc-scan arreglar codigo ARCHIVO:LINEA` para el diff en tu código). Inventario desde una captura de red propia: `pqc-scan captura`. SBOM de un proveedor: `pqc-scan sbom`. Imagen de contenedor ya construida (`docker save` u OCI en tar, sin Docker ni red): `pqc-scan imagen ARCHIVO.tar`. Qué pedirle a tu programador: `pagina/que-pedirle-al-programador.html`. Proveedores: `pqc-scan guia-proveedores` (qué pedirle a cada uno). Primeros pasos por tipo de persona: `pagina/primeros-pasos.html`. Arreglos guiados, siempre con diff primero: `pqc-scan arreglar tls`, `arreglar ssh` y `arreglar pendientes`.

Todos los comandos y sus opciones: [escaner/COMANDOS.md](escaner/COMANDOS.md) (generado con `pqc-scan ayuda`). Más opciones en `escaner/README.md`. Ejemplo de salida: un semáforo (rojo, amarillo, verde) y, por cada hallazgo, qué pasa y cómo arreglarlo.

## GitHub Action

Ejemplos de flujos de CI (GitHub Actions y GitLab) en `ci/`. Corren el escáner en tu propio CI y pueden marcar las líneas nuevas del PR con `--anotaciones-github`. La Action (`.github/actions/pqc-scan`) escribe un resumen sin código en el resumen del job (`pqc-scan resumen-pr`, `idioma: es|en`; con `excepciones: excepciones.json` el resumen avisa de las excepciones que vencen o ya vencieron; en GitLab, `PQC_EXCEPCIONES`). El input `sarif: "true"` (apagado por defecto) solo escribe `pqc.sarif` en el runner, sin fragmentos de código; subirlo a Code scanning lo decides tú (ver `escaner/README.md`, "SARIF"). Entradas opcionales: `fallar-con: D` (letra A–E; el job falla si la letra es esa o peor; vacía = sin cambio) e `insignia: pqc-insignia.svg` (escribe la insignia SVG en el runner).

## Con tu IA (conector MCP)

El servidor MCP local une el escáner con tu IA (Claude Code y otras): el escáner encuentra, tu IA cambia el código, el escáner reverifica y da la prueba. Corre en tu computadora por stdio, sin red. En Claude Code:

```bash
claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz .
```

La herramienta `comparar` (solo lectura) le dice a tu IA qué hallazgos son nuevos, resueltos o regresaron entre los dos últimos escaneos del historial (`.pqc/historial`); no escanea y nunca devuelve código.

Detalle en `escaner/tepantli/mcp/LEEME.md`. Guía: `pagina/con-tu-ia.html`.

## Revisar un dominio

Servidores que tú escribes: `pqc-scan red --starttls rdp HOST` (puerto 3389: solo la petición de conexión X.224 que pide TLS) y `pqc-scan red --starttls ftp HOST` (puerto 21: solo `AUTH TLS`); FTPS implícito va como `HOST:990`. Nunca manda usuario ni contraseña.

Arreglos de configuración de servicios (PostgreSQL, Redis, Postfix, Dovecot y MariaDB): `pqc-scan arreglar servicios ARCHIVO` muestra el cambio como diff y no toca nada; con `--copia`, `--aplicar` y `--deshacer` lo pruebas, lo aplicas y lo revierte. Tu IA puede pedir el mismo diff por MCP con `arreglos_servicios` (solo propone). Cifrado simétrico débil (DES, 3DES, RC4, RC2, Blowfish, modo ECB): familia `PQC-SIM-*`. Resultado en SARIF: `pqc-scan codigo . --formato sarif --salida pqc.sarif` (sin código). El resumen del dueño y `pqc-scan avance` traen «Qué cambió desde el último escaneo».

`pqc-scan dominio ejemplo.com` (con `--web` una petición HEAD por HTTPS; con `--correo` los servidores de correo, solo EHLO y STARTTLS): revisión rápida, en segundos, desde afuera: ¿ofrece ML-KEM híbrido?, versión de TLS, llave y firma del servidor y días para que venza su llave. Solo para dominios tuyos o con permiso de su dueño. Con `--dns` revisa además los algoritmos DNSSEC (solo si lo pides). Para revisar más a fondo los servidores que tú escribes: `pqc-scan red HOST:PUERTO`.

## Detalle técnico (borrador, no publicado)

Qué trae, por tema. El historial completo está en [CHANGELOG.md](CHANGELOG.md).

### Lenguajes, red, CBOM y MCP

- **C/C++:** `pqc-scan codigo` lee CMake, Conan, vcpkg y Meson; `pqc-scan arreglar dependencias ARCHIVO` propone subir OpenSSL a 3.5 como diff (con `--copia`, `--aplicar` y `--deshacer`).
- **Móvil, Rust y .NET:** reglas de Android, HPKE de Swift, Dart/Flutter, rustls y BouncyCastle de C#.
- **Grupos TLS y versiones de lenguaje:** las reglas `PQC-TLS-GRP-*` avisan de listas explícitas de grupos sin ML-KEM híbrido; las reglas `PQC-DEP-030` a `035` avisan cuando la versión de Go, Node, Python o Java que declara el proyecto no trae TLS híbrido (con el mensaje «sube el lenguaje»); `pqc-scan arreglar codigo ARCHIVO:LINEA` muestra el diff sugerido con la versión mínima confirmada.
- **SSH, certificados y red:** `pqc-scan red` reconoce la llave de host híbrida `mldsa44-ed25519` y las llaves de los certificados ML-DSA, SLH-DSA y ML-KEM por su OID (y avisa de una cadena mezclada, hoja postcuántica con raíz clásica o al revés); `pqc-scan red --desde-nmap salida.xml` toma los objetivos de un XML de nmap que ya tienes y nunca corre nmap; `pqc-scan arreglar ssh ARCHIVO --llaves-host` solo da la guía.
- **CBOM 1.7:** `--cbom` escribe CycloneDX 1.7 por defecto; `--version-cbom 1.6` escribe la anterior. Solo ubicaciones (archivo y línea), nunca código.
- **MCP:** herramientas de solo lectura nuevas (`plan_arreglo`, `plantilla_ci`, `sarif`), `escanear` por familia y por páginas para repositorios grandes, el protocolo en sus dos épocas (el `initialize` de siempre y la revisión 2026-07-28) y `pqc-scan mcp --cliente claude|codex|cursor|vscode|gemini|windsurf|zed|jetbrains|cline` para la configuración de cada cliente.
- **Impresión y accesibilidad:** los reportes del dueño se imprimen en carta y A4; las páginas pasan una auditoría de accesibilidad (`escaner/tests/test_accesibilidad.py`).
- **DNSSEC en archivos:** `pqc-scan codigo` lee zonas, llaves de `dnssec-keygen` y `named.conf` de BIND (`PQC-DNSSEC-*`); no guarda el material de la llave. `pqc-scan dominio --dns` sigue revisando el dominio desde afuera.
- **Rapidez:** en monorepos grandes `pqc-scan codigo` usa varios procesos (`--trabajos N`) con el mismo resultado y en el mismo orden.
- **Inglés en todo el CLI:** `--idioma en` (o `PQC_IDIOMA=en`) en cualquier comando; los avisos de `arreglar` salen en inglés desde la fuente, sin cambiar el JSON.
- **Instalar en 5 minutos:** una prueba sin red vigila el comando de la demo.
- **PHP, Ruby y Erlang/Elixir; Windows; OpenPGP:** reglas para `openssl_sign`/`openssl_seal` y phpseclib, `groups=` de Ruby, `crypto`/`public_key` de Erlang; Schannel e IIS (`PQC-SCH-*`: `.reg`, PowerShell y `applicationHost.config`) y llaves públicas OpenPGP (`PQC-PGP-*`, nunca guarda material de llave).
- **Caddy, Envoy y Traefik:** curvas TLS con versiones de sus repositorios oficiales (Caddy en Caddyfile y JSON, Envoy `ecdh_curves`, Traefik en YAML, TOML, CRD y etiquetas); `pqc-scan arreglar tls` propone el cambio para Envoy y Traefik.
- **El detalle está en [CHANGELOG.md](CHANGELOG.md).**

### Imágenes, lista de permitidos y PDF

- **`pqc-scan imagen ARCHIVO.tar`:** revisa una imagen de contenedor ya construida (salida de `docker save` o diseño OCI en tar) con las mismas reglas y salidas de `codigo`. No usa Docker, no se conecta a nada y no ejecuta nada. Aplica las capas en orden y respeta los archivos borrados entre capas (`.wh.`); no sigue enlaces; lo que no revisa (rutas con `..`, capas zstd, topes de tamaño) sale como aviso verde `PQC-INFO-IMAGEN`, solo con nombres, nunca contenido. Los hallazgos llevan la ruta dentro de la imagen.
- **`--permitidos ARCHIVO` en `red` y `dominio`:** tu lista de servidores propios (hosts, `*.ejemplo.com`, IP o red CIDR). Reemplaza a `--confirmar-objetivos` y, antes de conectar, rechaza todo objetivo que no esté en la lista. Decide con el texto que escribiste: nunca resuelve nombres para dejar pasar a un servidor. Con `dominio --correo`, un servidor MX fuera de la lista no se revisa.
- **`pqc-scan.pyz` sin instalar:** `python3 escaner/hacer_pyz.py -o pqc-scan.pyz` arma un solo archivo con la biblioteca estándar y `python3 pqc-scan.pyz codigo .` funciona sin instalar (el conector MCP también). Es para armarlo tú; no se publica ni hay dirección de descarga. Si falta `cryptography`, el mensaje lo dice con claridad.
- **Plan de arreglos en inglés:** `pqc-scan arreglar plan --idioma en` ya no deja avisos en español.
- **PDF de los reportes, sin navegador:** `pqc-scan resumen RESULTADO.json --pdf resumen.pdf` (dueño) y `pqc-scan reporte-eua RESULTADO.json --salida eua/ --pdf` (EUA, escribe `report.pdf`). Carta, con el aviso «inventario y plan de migración» y espacio de firma en blanco; nunca lleva código.
- **OpenPGP postcuántico:** los números de algoritmo 30 a 36 están confirmados con el RFC 9980 y el registro de IANA, y una llave pública OpenPGP con esos números sale en verde (antes quedaban por contrastar).
- **Pantalla para aprobar arreglos (solo diseño):** documentación del proyecto (project docs) describe una pantalla local para aprobar o rechazar arreglos. Es un documento: todavía no existe en el código y no abre ningún puerto.
- **Reglas:** el catálogo tiene 388 reglas (`PQC-INFO-IMAGEN` es la más reciente).

### Kubernetes, Gradle y normas

- **`PQC-K8S-001`:** un kubeconfig con `insecure-skip-tls-verify: true` sale en amarillo solo si el `server` es `https` con host loopback literal (`127.0.0.0/8`, `::1` o exactamente `localhost`) y sin `proxy-url`; en todo lo demás, rojo. Nunca resuelve nombres. También lee `tls-server-name`.
- **Gradle:** si `settings.gradle` cambia el `projectDir` de un subproyecto con un texto literal, las variables `ext` se buscan por la cadena de proyectos y no por las carpetas de arriba. No ejecuta Gradle; rutas que salen de la carpeta escaneada no se leen.
- **«Qué cambió desde el último escaneo»:** ahora también está en el panel y, con `--historial`, en el reporte técnico y en el de EUA (este solo con conteos). Mismos números que el resumen y el MCP `comparar`.
- **Pendientes y plan:** `arreglar pendientes` y `arreglar plan` traen la guía de `PQC-K8S-001`; solo guía, no tocan el kubeconfig.
- **Normas:** OpenPGP PQC es el RFC 9980 (https://www.rfc-editor.org/rfc/rfc9980): los números 30 a 36 están confirmados con IANA y el escáner los reconoce como postcuánticos y los compuestos de LAMPS siguen sin RFC.
- **Reglas:** eran 359 antes de `PQC-INFO-IMAGEN` (ahora son 360).

### Comparar, kubeconfig y BouncyCastle

- **MCP `comparar`:** la IA puede preguntar qué hallazgos son nuevos, resueltos o regresaron entre los dos últimos escaneos del historial (o entre dos fechas). Solo lectura: lee `.pqc/historial` dentro de `--raiz`, no escanea, no usa la red y no devuelve código.
- **kubeconfig:** también se lee `client-certificate` con ruta (solo la parte pública y solo dentro de la carpeta permitida; nunca `client-key`). La regla nueva `PQC-K8S-001` avisa de `insecure-skip-tls-verify: true` y da el arreglo. `pqc-scan red --desde ARCHIVO --raiz CARPETA` cambia esa carpeta permitida.
- **`arreglar` de BouncyCastle en Gradle:** cambia la versión donde está escrita (`gradle/libs.versions.toml`, `gradle.properties`, `ext`/`val`), siempre con diff y copia; si la variable la usa otra librería o hay duda, queda como guía. No ejecuta gradle.
- **Gradle:** las variables `ext` se buscan en los proyectos ancestros hasta la raíz del build; `gradle.properties` solo en la carpeta propia y en la raíz; `buildSrc` solo sus clases.
- **«Mis pendientes»:** si hay más de 25, el panel dice «Se muestran 25 de N» (en inglés «Showing 25 of N») y enlaza a la lista completa (`tareas.html`); los conteos se hacen sobre todas.
- **Reporte de EUA:** con resultados de `red --desde`, suma la sección «Servers and keys seen without connecting» (solo cuentas; sin llaves ni código).
- **Reglas:** el catálogo tiene 388 reglas.

### Filtros de pendientes, NuGet y Cargo

- **MCP `inventario_sin_red`:** la IA puede pedir el inventario que sale de Ansible, `~/.ssh/config`, `known_hosts` o un kubeconfig (los mismos de `red --desde`) sin que nada se conecte. Solo lectura, solo archivos dentro de la carpeta `--raiz`; no devuelve llaves, tokens ni el texto de las líneas.
- **`arreglar` para NuGet (.NET) y Cargo (Rust):** `arreglar dependencias`, `arreglar pendientes` y `arreglar plan` leen `*.csproj`, `Directory.Packages.props`, `packages.config`, `Cargo.toml` y `Cargo.lock`. Solo BouncyCastle de C# (a 2.5.0) y rustls (a 0.23.22) con versión simple se proponen para aplicar, siempre con diff y copia; lo demás es guía. No ejecuta dotnet, nuget ni cargo.
- **«Mis pendientes» con filtros:** en `tareas.html` y en el panel puedes elegir un responsable y marcar «Solo vencidos». El CSV siempre trae todas las filas y es a prueba de fórmulas.
- **Resumen del dueño:** `pqc-scan resumen` suma «Servidores y llaves vistos sin conectarse» cuando vienen de `red --desde` (solo cuentas, nunca llaves).
- **kubeconfig:** `certificate-authority` con ruta se lee solo si el archivo queda dentro de la carpeta del kubeconfig; si no, avisa y no lo lee.
- **Gradle:** las variables también se buscan en el build raíz y en `buildSrc`.
- **DNSSEC:** `PQC-DNSSEC-001` ya cita su fuente (RFC 8624, reemplazado por RFC 9904) y no dice «por confirmar».
- **Privacidad:** una prueba más del guardián (`test_privacidad.py`) vigila que ningún comando de red (curl, wget, nc, ssh, etc.) se lance desde fuera de la carpeta de red.

### Pendientes, kubeconfig y Gradle

- **«Mis pendientes» en el panel:** `pqc-scan app` muestra tus pendientes dentro de `index.html` (las primeras 25 filas, con enlace a la lista completa en `tareas.html` y al CSV). Sin código: solo el resumen del hallazgo.
- **`cuestionario.html` en `pqc-scan app`:** la carpeta de la app trae también las 12 respuestas del cuestionario de seguridad, con un aviso: antes de mandarlo a un cliente, aseguradora o auditor, que lo revise un experto en seguridad. Es un borrador, no una promesa.
- **`pqc-scan red --desde` lee un kubeconfig:** saca los servidores (`https`) y los certificados que trae el archivo, sin conectarse a nada. Nunca lee llaves privadas, tokens ni contraseñas.
- **Gradle:** `gradle/libs.versions.toml` (catálogo de versiones) y las variables de `build.gradle` (`ext`, `gradle.properties`) se resuelven para revisar BouncyCastle; una variable sin resolver no se inventa.
- **MCP:** el conector suma `tareas_pendientes` (lo guardado en `.pqc/tareas.json`) y `cuestionario`, ambas de solo lectura. La IA no puede marcar nada como hecho; eso lo haces tú con `pqc-scan tareas cambiar`.
- **Resumen del dueño:** `pqc-scan resumen` agrega «Avance de tus pendientes» (vencidos y quién lleva cuántos; «marcada hecha, pero el escaneo aún la ve») cuando hay lista de pendientes.
- **`arreglar pendientes` y `arreglar plan`:** ahora incluyen los manifiestos de Python, Node y Java; solo BouncyCastle `jdk18on` con fuente se propone para aplicar, lo demás queda como guía.

### Más lenguajes, inventario y pendientes

- **Más lenguajes:** `pqc-scan codigo` lee también Scala, Groovy (y `Jenkinsfile`) y Clojure, con las reglas JCA/BouncyCastle de Java y `PQC-JVM-001`; y los manifiestos `build.sbt`, `project.clj`, `deps.edn` y `build.gradle`.
- **`pqc-scan arreglar dependencias ARCHIVO`:** además de C/C++, ahora Python (`requirements.txt`, `pyproject.toml`), Node (`package.json`) y Java (`pom.xml`, `build.gradle`): propone el cambio como diff y solo cambia lo que tiene fuente (por ejemplo BouncyCastle `jdk18on` a 1.79); el resto queda como guía. No ejecuta pip, npm, mvn ni gradle.
- **`pqc-scan red --desde ARCHIVO`:** arma la lista de servidores desde tu inventario de Ansible, tu `~/.ssh/config` o tu `known_hosts`, sin escribirla a mano y sin conectarse a nada; escribe un CSV para que lo revises y luego corres `pqc-scan red --lista lista-red.csv --confirmar-objetivos`. Suma las reglas `PQC-SSH-HOSTKEY-004` a `006`.
- **`pqc-scan tareas listar|cambiar|csv`:** «Mi lista de pendientes»: los rojos y amarillos de producción como tareas con estado, responsable y fecha meta, guardadas en `.pqc/tareas.json`. Si un hallazgo ya no aparece, la tarea queda «ya no aparece (verifica)», nunca «hecho» sola.
- **`pqc-scan cuestionario`:** respuestas con datos para el cuestionario de seguridad de un cliente, aseguradora o auditor (Markdown y HTML imprimible, ES/EN). Es inventario y plan, no una promesa de cumplimiento.
- **MCP:** `pqc-scan mcp --cliente` ahora también imprime la configuración de Gemini CLI, Windsurf, Zed, JetBrains y Cline (`gemini|windsurf|zed|jetbrains|cline`, además de los que ya había).
- El número de reglas del catálogo se cuenta del código (`pqc-scan reglas`); una prueba compara los números escritos en los documentos con ese conteo.

### Verificar, malla de servicios, nube y guías

- **`pqc-scan verificar CARPETA|ZIP`:** cualquier tercero (contador, cliente, auditor) comprueba, sin nosotros y sin internet, que los archivos de una carpeta de reportes o de su .zip coinciden con su manifiesto, y con qué versión de las reglas se revisó. No prueba quién lo hizo (quien tenga la carpeta puede cambiar archivos y manifiesto; para probar origen hace falta una firma) ni es una certificación (también por MCP, herramienta `verificar`).
- **Versión del catálogo de reglas:** una huella sha256 del catálogo más la versión del escáner queda en `report-data.json`, en el CBOM y en la prueba de `reverificar`; `verificar` la compara.
- **`pqc-scan red` prueba por grupo:** guarda los grupos postcuánticos que el servidor acepta, rechaza o no se sabe, el preferido y si hubo HelloRetryRequest (un saludo por grupo, sin completar el handshake ni mandar datos; respeta la pausa).
- **Malla de servicios:** Istio, Consul Connect y Linkerd con fuente de sus repositorios, y `pqc-scan arreglar malla ARCHIVO` (diff, `--copia`, `--aplicar`, `--deshacer`).
- **Nube:** CA y certificados administrados en AWS, Google y Azure (`PQC-CAC-*`) y Azure en Bicep y plantillas ARM (`PQC-AZ-*`).
- **Para el dueño:** seis guías cortas (Windows, Google Workspace, Microsoft 365, celulares, banco, e.firma y facturación) y una columna «En palabras sencillas» en cada una de las 388 fichas de `escaner/REGLAS.md`; el panel y la app muestran ese texto y quién lo arregla.
- **Rapidez:** los manifiestos grandes se leen con un índice de comillas (mismas líneas, mucho más rápido).
- **Todavía falta:** lo que sigue por confirmar está en la lista de pendientes por confirmar (pending-items list).

## Excepciones aprobadas (`excepciones.json`)

Para temas que dependen de un proveedor puedes aprobar una excepción: no cuenta en el semáforo, pero se le da seguimiento. Cada una puede ser solo el motivo (formato anterior, sigue funcionando) o una ficha:

```json
{
  "csd.ts": "Depende del SAT",
  "PQC-RSA-001": {"motivo": "Depende del proveedor de facturación", "fecha": "2026-12-01",
                  "aprobo_rol": "Dirección de TI", "vence": "2027-06-30"}
}
```

`aprobo_rol` es un rol, nunca el nombre de una persona; `fecha` y `vence` (opcional) van como AAAA-MM-DD. Una excepción **vencida deja de ocultar el hallazgo** y vuelve a contar; 30 días antes de vencer sale un aviso amarillo (reglas `PQC-EXC-001` y `PQC-EXC-002`) en `pqc-scan codigo --excepciones`, el panel, `avance`, el resumen del PR y la página «Decisiones y excepciones» de `pqc-scan app`.

## Comunidad y licencia

- [CONTRIBUTING.md](CONTRIBUTING.md) para contribuir.
- [SECURITY.md](SECURITY.md) para reportar un problema de seguridad.
- [CODIGO_DE_CONDUCTA.md](CODIGO_DE_CONDUCTA.md).
- Licencia del proyecto: Apache 2.0 (ver `LICENSE` y `NOTICE`). Licencias de terceros en `THIRD_PARTY_NOTICES.md`.

---

<a id="english"></a>

# Tepantli (English)

[Español](#tepantli) | **English**

Tepantli (Nahuatl: wall). The command you run is still `pqc-scan`; `tepantli` also works.

A free, open-source scanner that finds old cryptography (RSA, elliptic curves) in your code, dependencies, certificates, TLS and SSH, and helps you plan the move to NIST post-quantum cryptography (ML-KEM, ML-DSA, SLH-DSA). It is an inventory and a migration plan; it is not a certification or a guarantee of legal compliance.

What we do for your company: plain-language reports for the owner (a one-page summary, also in Spanish); Mexican providers (e.firma, PAC, bank and email) with what to ask each one; the full cycle (scan, guided fix with your developer's AI, approve, re-check and get the proof); and a traffic light with text for small and mid-sized companies.

> Status: draft. The repository is private and nothing is published yet.

## In 1 minute

- **What it is:** a free, open-source scanner that finds old cryptography (RSA, elliptic curves) in your code, dependencies, certificates, TLS and SSH, to plan the move to NIST post-quantum cryptography.
- **One command:** `bash instalar.sh pruebas/demo/tienda` (Python 3.10 or newer). Installing and seeing a real result takes under 5 minutes.
- **What you will see:** a list of findings with file, line and a traffic light (red, yellow, green), and a one-page summary for the owner. It only looks; it changes nothing.
- **Privacy:** your code never leaves your computer. By default it sends nothing to the internet.
- **Published install:** `pip install tepantli` or `pipx install tepantli` (when published; NOT active yet). The command you run is `pqc-scan`; `tepantli` is the same command.

Full detail below.

## Your code never leaves your computer

1. The scanner runs on your computer or your own server/CI. Your code is not uploaded to our servers or sent to any outside AI unless you turn that on.
2. By default it sends nothing to the internet. If usage statistics ever exist, they will be off by default, anonymous, and only you can turn them on.
3. Only the summary (which algorithm, file, line and risk level) can go to the paid app, never the code, and only if your company connects its account.
4. You can verify it: the code is open and the test `escaner/tests/test_privacidad.py` fails if anyone adds an internet connection where it does not belong.
5. Installing and seeing a real result takes under 5 minutes with a single command.

More detail, with the test that guards each promise: [PRIVACIDAD.md](PRIVACIDAD.md) (in Spanish).

## Install (one command)

Today, from a copy of this repository (needs Python 3.10 or newer):

```bash
bash instalar.sh
```

To see a real result with the included demo (under 5 minutes, a single command):

```bash
bash instalar.sh pruebas/demo/tienda
```

It installs `pqc-scan` (with pipx if you have it; otherwise into a local environment `~/.pqc-scan/venv`), runs `pqc-scan doctor` (checks that everything is ready, no internet) and scans the current folder. The only thing that uses the internet is `pip`, once, to download the `cryptography` library. It does not ask for administrator rights.

| System | Command (from a copy of this repository) | Where it installs |
|---|---|---|
| Linux and macOS | `bash instalar.sh` | pipx, or `~/.pqc-scan/venv` |
| Windows (PowerShell 5 or 7) | `powershell -ExecutionPolicy Bypass -File .\instalar.ps1` (demo: add `-Ruta pruebas\demo\tienda`) | pipx, or `%LOCALAPPDATA%\pqc-scan` |

You need Python 3.10 or newer. To see what it would do without installing anything on Windows: `.\instalar.ps1 -Probar`. If something fails, run `pqc-scan doctor` and `pqc-scan mcp --probar`. On Debian/Ubuntu, if it says it cannot create the environment: `sudo apt install python3-venv`. For the installer messages in English: `PQC_IDIOMA=en bash instalar.sh pruebas/demo/tienda`. To see the version: `pqc-scan --version`. Measured on Linux (Python 3.10 and 3.13, with internet): about 5 to 7 seconds in total.

Final command («when published»; NOT active yet):

```bash
pip install tepantli
pipx install tepantli
```

The package is named `tepantli`; the command you run is still `pqc-scan`. Note: there is another project called `pqc-scan` on PyPI that is **not this one**; ours installs as `tepantli`.

## First scan

All messages come out in English when you add `--idioma en` to any command or set `PQC_IDIOMA=en`; Spanish is the default.

```bash
pqc-scan codigo .                      # read-only, changes nothing
pqc-scan codigo . --diff origin/main   # only new lines (for PRs)
pqc-scan codigo . --json pqc.json      # JSON result
pqc-scan codigo . --formato sarif --salida pqc.sarif   # SARIF 2.1.0, no code (optional)
```

It reads Python, JavaScript/TypeScript, Go, Java, Rust, C#, PHP, Ruby, Kotlin, Scala, Groovy (and Jenkinsfile), Clojure, Swift, C/C++ and also VB.NET, VB6, Delphi, Perl and Lua, plus configuration and services. The exact list, generated from the code: `pagina/en/what-we-scan.html`.

For the owner: `pqc-scan resumen RESULT.json` (one page, also in English with `--idioma en`) and `pqc-scan app` (a local folder with dashboard, assistant and reports). Rules: `pqc-scan reglas` (list in `escaner/REGLAS.md`). One inventory for the whole company: `pqc-scan cbom --unir A.cdx.json B.cdx.json`. One-page letter for the board: `pqc-scan junta`. Check that a report folder did not change: `pqc-scan verificar-manifiesto FOLDER`. Check before each commit: `pqc-scan gancho instalar` (optional; `git commit --no-verify` skips it). Ready-to-paste CI template: `pqc-scan ci --plantilla github` (also gitlab, jenkins, azure and bitbucket). Java and VPN fixes: `pqc-scan arreglar java` and `pqc-scan arreglar vpn` (diff first). To send the folder by hand: `pqc-scan app --zip`. It also checks keys in KMS, VPN, the company PKI and direct TLS for MQTT, AMQP, Kafka and gRPC. Roadmap: `pqc-scan hoja-de-ruta --formato ics`. Change plan: `pqc-scan arreglar plan` (and `pqc-scan arreglar codigo FILE:LINE` for the diff in your code). Inventory from your own network capture: `pqc-scan captura`. A provider's SBOM: `pqc-scan sbom`. A container image already built (`docker save` or OCI as a tar, without Docker or network): `pqc-scan imagen FILE.tar`. What to ask your developer: `pagina/en/what-to-ask-your-developer.html`. Providers: `pqc-scan guia-proveedores` (what to ask each one). Getting started by role: `pagina/en/getting-started.html`. Guided fixes, always diff first: `pqc-scan arreglar tls`, `arreglar ssh` and `arreglar pendientes`.

All commands and their options: [escaner/COMANDOS.md](escaner/COMANDOS.md) (in Spanish, generated with `pqc-scan ayuda`). More options in `escaner/README.md`. Output is a traffic light (red, yellow, green) and, for each finding, what is wrong and how to fix it.

## GitHub Action

CI examples (GitHub Actions and GitLab) are in `ci/`. They run the scanner in your own CI and can annotate new PR lines with `--anotaciones-github`. With the Action input `excepciones: excepciones.json` (GitLab: `PQC_EXCEPCIONES`) the job summary warns about exceptions that are expiring or expired. The `sarif: "true"` input (off by default) only writes `pqc.sarif` on the runner, with no code snippets; uploading it to Code scanning is your decision (see `escaner/README.md`, "SARIF"). Optional inputs: `fallar-con: D` (letter A–E; the job fails if the letter is that or worse; empty = unchanged) and `insignia: pqc-badge.svg` (writes the SVG badge on the runner).

## With your AI (MCP connector)

The local MCP server links the scanner with your AI (Claude Code and others): the scanner finds, your AI changes the code, the scanner re-verifies and gives the proof. It runs on your computer over stdio, with no network. In Claude Code:

```bash
claude mcp add --transport stdio pqc-scan -- pqc-scan mcp --raiz .
```

The `comparar` function (read access only) tells your AI which findings are new, resolved or came back between the last two scans in the history (`.pqc/historial`); it does not scan and never returns code.

Details in `escaner/tepantli/mcp/LEEME.md`. Guide: `pagina/en/with-your-ai.html`.

## Check a domain

Servers you type yourself: `pqc-scan red --starttls rdp HOST` (port 3389: only the X.224 connection request that asks for TLS) and `pqc-scan red --starttls ftp HOST` (port 21: only `AUTH TLS`); implicit FTPS goes as `HOST:990`. It never sends a username or password.

Service configuration fixes (PostgreSQL, Redis, Postfix, Dovecot and MariaDB): `pqc-scan arreglar servicios FILE` shows the change as a diff and touches nothing; `--copia`, `--aplicar` and `--deshacer` let you try it on a copy, apply it and undo it. Your AI can ask for the same diff over MCP with `arreglos_servicios` (propose-only). Weak symmetric cryptography (DES, 3DES, RC4, RC2, Blowfish, ECB mode): family `PQC-SIM-*`. SARIF output: `pqc-scan codigo . --formato sarif --salida pqc.sarif` (no code). The owner summary and `pqc-scan avance` include "What changed since the last scan".

`pqc-scan dominio example.com` (with `--web` a single HEAD request over HTTPS; with `--correo` the mail servers, only EHLO and STARTTLS): a quick outside check, in seconds: does it offer hybrid ML-KEM, TLS version, certificate key and signature, and days to expiry. Only for your own domains or with the owner's permission. With `--dns` it also checks DNSSEC algorithms (only if you ask). For a deeper check of servers you type in: `pqc-scan red HOST:PORT`.

## Technical detail (draft, not published)

What it includes, by topic. The full history is in [CHANGELOG.md](CHANGELOG.md).

### Languages, network, CBOM and MCP

- **C/C++:** `pqc-scan codigo` reads CMake, Conan, vcpkg and Meson; `pqc-scan arreglar dependencias FILE` proposes raising OpenSSL to 3.5 as a diff (with `--copia`, `--aplicar` and `--deshacer`).
- **Mobile, Rust and .NET:** rules for Android, Swift HPKE, Dart/Flutter, rustls and C# BouncyCastle.
- **TLS groups and language versions:** the `PQC-TLS-GRP-*` rules warn about explicit group lists without hybrid ML-KEM; the `PQC-DEP-030` to `035` rules warn when the Go, Node, Python or Java version the project declares has no hybrid TLS (with a «raise the language» message); `pqc-scan arreglar codigo FILE:LINE` shows the suggested diff with the confirmed minimum version.
- **SSH, certificates and network:** `pqc-scan red` recognizes the hybrid host key `mldsa44-ed25519` and the ML-DSA, SLH-DSA and ML-KEM certificate keys by OID (and warns about a mixed chain, a post-quantum leaf with a classical root or the other way round); `pqc-scan red --desde-nmap output.xml` takes its targets from an nmap XML you already have and never runs nmap; `pqc-scan arreglar ssh FILE --llaves-host` only gives the guide.
- **CBOM 1.7:** `--cbom` writes CycloneDX 1.7 by default; `--version-cbom 1.6` writes the previous one. Only locations (file and line), never code.
- **MCP:** new tools, all read-only (`plan_arreglo`, `plantilla_ci`, `sarif`), `escanear` by family and in pages for large repositories, the protocol in both of its eras (the usual `initialize` and the 2026-07-28 revision), and `pqc-scan mcp --cliente claude|codex|cursor|vscode|gemini|windsurf|zed|jetbrains|cline` for each client's configuration.
- **Printing and accessibility:** the owner reports print on Letter and A4; the pages pass an accessibility audit (`escaner/tests/test_accesibilidad.py`).
- **DNSSEC in files:** `pqc-scan codigo` reads zones, `dnssec-keygen` keys and BIND `named.conf` (`PQC-DNSSEC-*`); it does not store key material. `pqc-scan dominio --dns` still checks the domain from the outside.
- **Speed:** on large monorepos `pqc-scan codigo` uses several processes (`--trabajos N`) with the same result in the same order.
- **English across the CLI:** `--idioma en` (or `PQC_IDIOMA=en`) on any command; the `arreglar` messages come out in English from the source, with the JSON unchanged.
- **Install in 5 minutes:** a test with no network guards the demo command.
- **PHP, Ruby and Erlang/Elixir; Windows; OpenPGP:** rules for `openssl_sign`/`openssl_seal` and phpseclib, Ruby `groups=`, Erlang `crypto`/`public_key`; Schannel and IIS (`PQC-SCH-*`: `.reg`, PowerShell and `applicationHost.config`) and OpenPGP public keys (`PQC-PGP-*`, never stores key material).
- **Caddy, Envoy and Traefik:** TLS curves with versions from their official repositories (Caddy in Caddyfile and JSON, Envoy `ecdh_curves`, Traefik in YAML, TOML, CRD and labels); `pqc-scan arreglar tls` proposes the change for Envoy and Traefik.
- **Details are in [CHANGELOG.md](CHANGELOG.md) (in Spanish).**

### Images, allow-list and PDF

- **`pqc-scan imagen FILE.tar`:** checks a container image already built (`docker save` output or an OCI layout as a tar) with the same rules and outputs as `codigo`. It does not use Docker, does not connect to anything and does not run anything. It applies the layers in order and honors files deleted between layers (`.wh.`); it does not follow links; what it does not check (paths with `..`, zstd layers, size limits) comes out as a green `PQC-INFO-IMAGEN` notice, with names only, never contents. Findings carry the path inside the image.
- **`--permitidos FILE` on `red` and `dominio`:** your list of own servers (hosts, `*.ejemplo.com`, IP or CIDR network). It replaces `--confirmar-objetivos` and, before connecting, rejects every target that is not in the list. It decides with the text you wrote: it never resolves names to let a server through. With `dominio --correo`, an MX server outside the list is not checked.
- **`pqc-scan.pyz` without installing:** `python3 escaner/hacer_pyz.py -o pqc-scan.pyz` builds a single file with the standard library and `python3 pqc-scan.pyz codigo .` works without installing (the MCP connector too). It is for you to build; it is not published and there is no download address. If `cryptography` is missing, the message says so clearly.
- **Fix plan in English:** `pqc-scan arreglar plan --idioma en` no longer leaves notices in Spanish.
- **PDF of the reports, no browser:** `pqc-scan resumen RESULT.json --pdf resumen.pdf` (owner) and `pqc-scan reporte-eua RESULT.json --salida eua/ --pdf` (US, writes `report.pdf`). Letter size, with the "inventory and migration plan" notice and a blank signature line; it never carries code.
- **Post-quantum OpenPGP:** algorithm numbers 30 to 36 are confirmed with RFC 9980 and the IANA registry, and an OpenPGP public key with those numbers comes out green (before they were still to be cross-checked).
- **Screen to approve fixes (design only):** documentación del proyecto (project docs) describes a local screen to approve or reject fixes. It is a document: it does not exist in the code yet and opens no port.
- **Rules:** the catalog has 388 rules (`PQC-INFO-IMAGEN` is the newest).

### Kubernetes, Gradle and standards

- **`PQC-K8S-001`:** a kubeconfig with `insecure-skip-tls-verify: true` is yellow only if the `server` is `https` with a literal loopback host (`127.0.0.0/8`, `::1` or exactly `localhost`) and no `proxy-url`; red for everything else. It never resolves names. It also reads `tls-server-name`.
- **Gradle:** if `settings.gradle` changes a subproject's `projectDir` with a literal string, `ext` variables are looked up along the project chain instead of the folders above. It does not run Gradle; paths leaving the scanned folder are not read.
- **"What changed since the last scan":** now also in the dashboard and, with `--historial`, in the technical report and the US report (the latter with counts only). Same numbers as the summary and the MCP `comparar`.
- **To-dos and plan:** `arreglar pendientes` and `arreglar plan` include the guide for `PQC-K8S-001`; guide only, they do not touch the kubeconfig.
- **Standards:** OpenPGP PQC is RFC 9980 (https://www.rfc-editor.org/rfc/rfc9980): numbers 30 to 36 are confirmed against IANA and the scanner recognizes them as post-quantum and the LAMPS composites still have no RFC.
- **Rules:** were 359 before `PQC-INFO-IMAGEN` (now 360).

### Compare, kubeconfig and BouncyCastle

- **MCP `comparar`:** the AI can ask which findings are new, resolved or came back between the last two scans in the history (or between two dates). Read-only: it reads `.pqc/historial` inside `--raiz`, does not scan, uses no network and returns no code.
- **kubeconfig:** a `client-certificate` path is also read (only the public certificate and only inside the allowed folder; never `client-key`). The new rule `PQC-K8S-001` warns about `insecure-skip-tls-verify: true` and gives the fix. `pqc-scan red --desde FILE --raiz FOLDER` changes that allowed folder.
- **`arreglar` for BouncyCastle in Gradle:** it changes the version where it is written (`gradle/libs.versions.toml`, `gradle.properties`, `ext`/`val`), always with a diff and a copy; if the variable is used by another library or there is doubt, it stays as guidance. It does not run gradle.
- **Gradle:** `ext` variables are looked up in the ancestor projects up to the build root; `gradle.properties` only in the own folder and the root; `buildSrc` only its classes.
- **«My to-do list»:** with more than 25, the dashboard says «Showing 25 of N» and links to the full list (`tareas.html`); the counts are over all of them.
- **US report:** with `red --desde` results, it adds the section «Servers and keys seen without connecting» (counts only; no keys or code).
- **Rules:** the catalog has 388 rules.

### To-do filters, NuGet and Cargo

- **MCP `inventario_sin_red`:** the AI can ask for the inventory that comes from Ansible, `~/.ssh/config`, `known_hosts` or a kubeconfig (the same ones as `red --desde`) with nothing connecting. Read-only, only files inside the `--raiz` folder; it returns no keys, tokens or line text.
- **`arreglar` for NuGet (.NET) and Cargo (Rust):** `arreglar dependencias`, `arreglar pendientes` and `arreglar plan` read `*.csproj`, `Directory.Packages.props`, `packages.config`, `Cargo.toml` and `Cargo.lock`. Only C# BouncyCastle (to 2.5.0) and rustls (to 0.23.22) with a plain version are proposed for applying, always with a diff and a copy; the rest is guidance. It does not run dotnet, nuget or cargo.
- **«My to-do list» with filters:** in `tareas.html` and in the dashboard you can pick an owner and tick «Only overdue». The CSV always has every row and is formula-safe.
- **Owner summary:** `pqc-scan resumen` adds «Servers and keys seen without connecting» when they come from `red --desde` (counts only, never keys).
- **kubeconfig:** a `certificate-authority` path is read only if the file is inside the kubeconfig's folder; otherwise it warns and does not read it.
- **Gradle:** variables are also looked up in the root build and in `buildSrc`.
- **DNSSEC:** `PQC-DNSSEC-001` now cites its source (RFC 8624, replaced by RFC 9904) and no longer says «to be confirmed».
- **Privacy:** one more guard test (`test_privacidad.py`) checks that no network command (curl, wget, nc, ssh, etc.) is launched from outside the network folder.

### To-dos, kubeconfig and Gradle

- **«My to-do list» in the dashboard:** `pqc-scan app` shows your to-dos inside `index.html` (the first 25 rows, with a link to the full list in `tareas.html` and to the CSV). No code: only the summary of the finding.
- **`cuestionario.html` in `pqc-scan app`:** the app folder also has the 12 security-questionnaire answers, with a notice: before sending it to a customer, insurer or auditor, have a security expert review it. It is a draft, not a promise.
- **`pqc-scan red --desde` reads a kubeconfig:** it takes the servers (`https`) and the certificates in the file, without connecting to anything. It never reads private keys, tokens or passwords.
- **Gradle:** `gradle/libs.versions.toml` (version catalog) and the variables in `build.gradle` (`ext`, `gradle.properties`) are resolved to check BouncyCastle; a variable that cannot be resolved is not guessed.
- **MCP:** the connector adds `tareas_pendientes` (what is stored in `.pqc/tareas.json`) and `cuestionario`, both read-only. The AI cannot mark anything as done; you do that with `pqc-scan tareas cambiar`.
- **Owner summary:** `pqc-scan resumen` adds «Progress on your to-dos» (overdue items and who carries how many; «marked done, but the scan still sees it») when there is a to-do list.
- **`arreglar pendientes` and `arreglar plan`:** now include the Python, Node and Java manifests; only BouncyCastle `jdk18on` with a source is proposed for applying, the rest stays as guidance.

### More languages, inventory and to-dos

- **More languages:** `pqc-scan codigo` also reads Scala, Groovy (and `Jenkinsfile`) and Clojure, with the Java JCA/BouncyCastle rules and `PQC-JVM-001`; and the `build.sbt`, `project.clj`, `deps.edn` and `build.gradle` manifests.
- **`pqc-scan arreglar dependencias FILE`:** besides C/C++, now Python (`requirements.txt`, `pyproject.toml`), Node (`package.json`) and Java (`pom.xml`, `build.gradle`): it proposes the change as a diff and only changes what has a source (for example BouncyCastle `jdk18on` to 1.79); the rest stays as guidance. It does not run pip, npm, mvn or gradle.
- **`pqc-scan red --desde FILE`:** builds the server list from your Ansible inventory, your `~/.ssh/config` or your `known_hosts`, without typing it by hand and without connecting to anything; it writes a CSV for you to review and then you run `pqc-scan red --lista lista-red.csv --confirmar-objetivos`. Adds rules `PQC-SSH-HOSTKEY-004` to `006`.
- **`pqc-scan tareas listar|cambiar|csv`:** «My to-do list»: production reds and yellows as tasks with a status, an owner and a target date, stored in `.pqc/tareas.json`. If a finding no longer appears, the task becomes «no longer appears (verify)», never «done» on its own.
- **`pqc-scan cuestionario`:** data-backed answers for a customer's, insurer's or auditor's security questionnaire (Markdown and printable HTML, ES/EN). It is an inventory and a plan, not a promise of compliance.
- **MCP:** `pqc-scan mcp --cliente` now also prints the configuration for Gemini CLI, Windsurf, Zed, JetBrains and Cline (`gemini|windsurf|zed|jetbrains|cline`, besides the ones already there).
- The number of rules in the catalog is counted from the code (`pqc-scan reglas`); a test compares the numbers written in the documents with that count.

### Verify, service mesh, cloud and guides

- **`pqc-scan verificar FOLDER|ZIP`:** any third party (accountant, customer, auditor) can check, without us and without internet, that the files of a reports folder or its .zip match their manifest, and which rule version it was scanned with. It does not prove who made them (anyone who holds the folder can change both files and manifest; proving origin takes a signature) and it is not a certification (also over MCP, the `verificar` tool).
- **Rule catalog version:** a sha256 fingerprint of the catalog plus the scanner version is stored in `report-data.json`, in the CBOM and in the `reverificar` proof; `verificar` compares it.
- **`pqc-scan red` probes group by group:** it records the post-quantum groups the server accepts, rejects or is unsure about, the preferred one and whether there was a HelloRetryRequest (one hello per group, no handshake completed, no data sent; it respects the pause).
- **Service mesh:** Istio, Consul Connect and Linkerd with sources from their repositories, and `pqc-scan arreglar malla FILE` (diff, `--copia`, `--aplicar`, `--deshacer`).
- **Cloud:** managed CAs and certificates on AWS, Google and Azure (`PQC-CAC-*`) and Azure in Bicep and ARM templates (`PQC-AZ-*`).
- **For owners:** six short guides (Windows, Google Workspace, Microsoft 365, phones, bank, e.firma and invoicing) and a «plain words» column on each of the 388 cards in `escaner/REGLAS.md`; the dashboard and the app show that text and who fixes it.
- **Speed:** large manifests are read with a quote index (same lines, much faster).
- **Still missing:** what is still to be confirmed is in la lista de pendientes por confirmar (pending-items list).

## Approved exceptions (`excepciones.json`)

For items that depend on a vendor you can approve an exception: it does not count toward the traffic light, but it is followed up. Each one can be just the reason (previous format, still works) or a record:

```json
{
  "csd.ts": "Depends on the tax authority",
  "PQC-RSA-001": {"motivo": "Depends on the billing vendor", "fecha": "2026-12-01",
                  "aprobo_rol": "IT Director", "vence": "2027-06-30"}
}
```

`aprobo_rol` is a role, never a person's name; `fecha` and `vence` (optional) are written as YYYY-MM-DD. An **expired exception stops hiding the finding** and counts again; 30 days before it expires a yellow warning appears (rules `PQC-EXC-001` and `PQC-EXC-002`) in `pqc-scan codigo --excepciones`, the dashboard, `avance`, the PR summary and the “Decisions and exceptions” page of `pqc-scan app`.

## Community and license

- [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.
- [SECURITY.md](SECURITY.md) to report a security issue.
- [CODIGO_DE_CONDUCTA.md](CODIGO_DE_CONDUCTA.md) (code of conduct).
- Project license: Apache 2.0 (see `LICENSE` and `NOTICE`). Third-party licenses are in `THIRD_PARTY_NOTICES.md`.
