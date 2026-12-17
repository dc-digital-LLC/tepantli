# Flujo seguro de arreglos TLS

1. **Probar en copia**: `pqc-scan arreglar tls nginx.conf --copia ./prueba`
   Escribe `./prueba/nginx.conf` con el cambio; el original no se toca. Se anota en `.pqc/arreglos.json` (modo "copia").
2. **Diff**: el mismo comando muestra la diferencia. Súbela a tu servidor de pruebas, recarga ahí y,
   si quieres, `--verificar prueba.ejemplo.com` comprueba que negocia X25519MLKEM768.
3. **Aprobar**: tú (o tu equipo) revisan el diff y la prueba.
4. **Aplicar**: `pqc-scan arreglar tls nginx.conf --aplicar` (guarda respaldo; `--deshacer` lo revierte).
5. **Recargar**: lo haces tú (`nginx -s reload`, etc.); el escáner no recarga nada.
6. **Verificar**: `pqc-scan arreglar tls nginx.conf --aplicar --verificar ejemplo.com:443` o `pqc-scan red ejemplo.com`.
   Solo `--verificar` usa red, y únicamente hacia ese dominio. El resultado queda en `.pqc/arreglos.json`.

Certificados: `pqc-scan arreglar certificado cert.pem` solo da guía y el comando `openssl` en texto; no toca llaves.

## SSH, Apache y HAProxy (R4.4)

Mismo flujo para `pqc-scan arreglar ssh sshd_config` y `pqc-scan arreglar tls ARCHIVO --tipo apache|haproxy`:
diff por defecto -> `--copia CARPETA` -> `--aplicar` (respaldo + `.pqc/arreglos.json`) -> `--deshacer` -> recargas tú -> `--verificar`.

- **SSH**: pone `mlkem768x25519-sha256` y `sntrup761x25519-sha512@openssh.com` primero en `KexAlgorithms`, conserva curve25519 de respaldo y quita group1/group14-sha1, ssh-rsa y ssh-dss de `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms`. Requiere OpenSSH 9.9 o más nuevo (confirmado con openssh.org; predeterminado desde 10.0). No toca bloques `Match` (avisa) ni sigue `Include`.
  **No cierres tu sesión SSH actual hasta entrar con otra nueva.** `--verificar HOST[:22]` solo lee el saludo SSH (sin autenticarse).
- **Apache**: `SSLProtocol -all +TLSv1.2 +TLSv1.3` y `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1`. Requiere Apache httpd 2.4.8+ (`SSLOpenSSLConfCmd`) con mod_ssl sobre OpenSSL 3.5+ (de ahí sale X25519MLKEM768; `+TLSv1.3` pide OpenSSL 1.1.1+). `Groups` y `Curves` son comandos SSL_CONF válidos y `Groups` reemplaza la lista por defecto. Confirmado con la documentación oficial (ver documentación del proyecto (project docs)).
- **HAProxy**: `ssl-min-ver TLSv1.2` y curvas `X25519MLKEM768:X25519:P-256` (`prime256v1`). Requiere OpenSSL 3.5+. `curves` en `bind` desde HAProxy 1.8, `ssl-default-bind-curves` desde 2.2 y `ssl-min-ver` desde 1.8 (por defecto TLSv1.2 en 2.8 y 3.x). Confirmado con doc/configuration.txt del repo oficial.
- Con `--copia`, si existen `sshd -t`, `apachectl -t` o `haproxy -c` se prueba la copia (si no están, se omite).


## Arreglos pendientes, uno por uno (R4.17)

`pqc-scan arreglar pendientes [--resultados RES.json | --historial .pqc/historial]` lista (numerados) los hallazgos de
configuración (PQC-IAC-*, TLS, SSH y PQC-CLOUD-* en Terraform) con el arreglo que ya existe (`arreglar tls` / `arreglar ssh`;
en Terraform, el cambio de `ssl_policy` a la política `-PQ-` respaldada en documentación del proyecto (project docs)).

- `--listar` (defecto): solo lista. Si no hay nada, dice "No hay arreglos pendientes".
- `--uno N [--copia CARPETA]`: muestra el diff del N (y, si quieres, escribe la copia y la prueba con sshd -t / apachectl -t / haproxy -c). Anota en `.pqc/arreglos.json` un "propuesto" con la huella del archivo.
- `--aplicar N`: solo si antes viste el diff de ese mismo N y el archivo no cambió desde entonces; si no, falla y pide ver el diff otra vez. Respaldo y registro como siempre.
- `--deshacer N`: restaura el respaldo, byte a byte.
- Nunca se aplica en lote ni sin N. La numeración es estable (por nombre de archivo) mientras sea el mismo resultado.

### Desde la IA y desde el panel (R4.26)

- **MCP**: `arreglos_pendientes(ruta?, numero?, aplicar=false)`. Sin número lista; con número muestra el diff y anota el "propuesto" en `<raiz>/.pqc/arreglos.json`; con `aplicar=true` (booleano real) aplica solo si ya hubo diff de ese número y la huella del archivo no cambió. Mismas protecciones de rutas que el resto del conector (dentro de `--raiz`, sin `..` ni enlaces).
- **Panel, etapa "Pruebas"**: tabla de arreglos pendientes con los comandos exactos para copiar (`--uno N`, luego `--aplicar N`) y el estado del registro (propuesto, aplicado, deshecho, verificado). El panel no ejecuta nada.

## Pantalla local para aprobar (R27.4)

`pqc-scan app --aprobar [--resultados RES.json] [--raiz .] [--minutos 10]` muestra los mismos arreglos pendientes en una
pantalla que solo abre en tu computadora (127.0.0.1). Mostrar el diff ahí cuenta como `--uno N`; **Aprobar** llama a
`pendientes.aplicar_aprobado`, la misma función que `--aplicar N` (respaldo, registro, se niega si el archivo cambió o si
lo probado en copia es otra propuesta); **Rechazar** solo anota `modo: "rechazado"` en `.pqc/arreglos.json` (se revierte
borrando la entrada); **Deshacer** usa `aplicar.deshacer` sin `--forzar`. Nunca recarga servicios ni corre `--verificar`.

## TLS en el código: diff sugerido, nunca aplicado (R8.4)

R19.16 (umbrales con fuente en documentación del proyecto (project docs)): **Go** `tls.X25519MLKEM768` existe desde Go 1.24 y ya es el valor por defecto con `CurvePreferences` vacío (el orden de la lista se ignora; con `go 1.23` en el go.mod el valor por defecto es `tlsmlkem=0`); **Node** con OpenSSL 3.5 desde 22.20.0, 24.5.0 y 25.0.0 (la línea 20 no); **Python** `set_groups` desde 3.15 (antes solo `set_ecdh_curve`, una sola curva): el diff sugerido es un `if hasattr(ctx, "set_groups")` con la llamada vieja como `else`, o guía si la llamada ocupa varias líneas; **Java** JEP 527 desde JDK 27 (el híbrido ya va primero por defecto; un JDK anterior ignora el nombre desconocido).

`pqc-scan arreglar codigo ARCHIVO:LINEA [--copia CARPETA]` solo SUGIERE. No hay `--aplicar`: imprime el diff, o con `--copia` escribe una copia; el original no se toca. El programador (o su IA) hace el cambio y luego vuelve a escanear.

R19.22: las listas explícitas de grupos TLS en el código (Go `CurvePreferences`, Node `ecdhCurve`, Python `set_ecdh_curve`/`set_groups`, Java `jdk.tls.namedGroups`/`setNamedGroups`) salen con `PQC-TLS-GRP-001` (amarillo) o, si ya traen el híbrido, `002`/`003` (verde); el mensaje apunta a este comando. Si la línea ya era PQC-ECC-001/002, la regla nueva solo agrega contexto al hallazgo existente.

- **Go**: `CurvePreferences: []tls.CurveID{...}` con `tls.X25519MLKEM768` primero y las clásicas de respaldo (la versión de Go que trae esa constante: por confirmar).
- **Java**: `jdk.tls.namedGroups` / `setNamedGroups(...)` con `X25519MLKEM768` primero (versión de JDK que lo reconoce en TLS: por confirmar).
- **Node**: `ecdhCurve: 'X25519MLKEM768:X25519:prime256v1'` (depende de OpenSSL 3.5+ en Node; versión de Node: por confirmar).
- **Python**: `set_ecdh_curve(...)` se comenta para que mande la lista por defecto de OpenSSL (con OpenSSL 3.5+ trae X25519MLKEM768 primero; fuente en documentación del proyecto (project docs)).
- **.NET**: solo guía (no hay cambio de código sugerido; por confirmar si hay una API de grupos).
- **Llaves RSA/ECDSA en código**: guía con las versiones que ya tienen fuente (Go 1.24 `crypto/mlkem`, JDK 24 JEP 496, .NET 10 `MLKem`/`MLDsa`, `cryptography` 47/48, OpenSSL 3.5). Lo demás dice "por confirmar".
- La herramienta MCP `sugerir_cambio` incluye `diff_sugerido` en esas líneas (el diff solo con `incluir_fragmento=true`).

### Políticas ALB/NLB viejas (R8.12)

Si `ssl_policy` no tiene equivalente `-PQ-` directo (p. ej. `ELBSecurityPolicy-2016-08`, `ELBSecurityPolicy-FS-1-2-2019-08`, `ELBSecurityPolicy-TLS-1-2-2017-01`), `arreglar tls`/`arreglar pendientes` propone la política PQ recomendada con fuente (listener HTTPS = ALB: `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09`; listener TLS = NLB: `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`) con aviso de que cambia la versión mínima de TLS y los cifrados, y de que hay que probar los clientes viejos. Si no se sabe si es ALB o NLB (o no hay `ssl_policy`), el estado es "requiere elegir política a mano": nunca "ya está al día".

## Dependencias de C/C++ (R19.13)

`pqc-scan arreglar dependencias ARCHIVO` (o `arreglar tls --tipo cpp`; también `arreglar pendientes` y `arreglar plan`, regla PQC-DEP-003 solo en manifiestos de C/C++) sube OpenSSL a 3.5, la primera serie con ML-KEM, ML-DSA y SLH-DSA: en `vcpkg.json` el `"version>=": "3.5.0"` de `openssl`; en `conanfile.txt` ([requires]) y `conanfile.py` `openssl/3.5.0` (de un rango solo cambia la cota inferior a 3.5); en CMake `find_package(OpenSSL 3.5)` y `pkg_check_modules(... openssl>=3.5)`; en Meson `version: '>=3.5'`. Edición mínima: solo cambia el número (comentarios, comillas, orden y LF/CRLF quedan igual) y se conservan los `tool_requires`. **Solo guía, nunca se escribe:** versiones EXACTAS fijadas (`overrides` de vcpkg, `==` en Meson, pkg-config con `=`), `FetchContent_Declare` / `ExternalProject_Add` (URL, GIT_TAG o SHA) y el `builtin-baseline` de vcpkg. Mismo flujo: diff, `--copia`, `--aplicar` (la aprobación es ese paso explícito; el panel no ejecuta nada) y `--deshacer` byte a byte. Aviso: subir OpenSSL puede romper la compilación; pruébalo con tu CI. Qué `3.5.x` publica tu Conan Center: por confirmar.

**Python, Node y Java (R21.4).** `pqc-scan arreglar dependencias ARCHIVO` también lee `requirements*.txt` y `pyproject.toml` (Python), `package.json` (Node), `pom.xml` y `build.gradle(.kts)` (Java); el tipo sale del nombre del archivo (o `arreglar tls --tipo deps-python|deps-node|deps-java`). Usa el mismo lector que el escáner, así que solo trata lo que el escáner ya marca. **Se edita** únicamente BouncyCastle `*-jdk18on` con una versión simple anterior a 1.79 (PQC-DEP-002; fuente `bcgit/bc-java` r1rv79, ver documentación del proyecto (project docs)): en `pom.xml` el `<version>` y en Gradle el tercer campo de `'grupo:artefacto:version'` pasan a `1.79`; comentarios, orden, comillas y LF/CRLF quedan igual. **Solo guía, nunca se escribe:** todas las librerías clásicas de PyPI y npm (`pycryptodome`, `rsa`, `node-rsa`, `elliptic`...), las librerías Kyber, BouncyCastle `jdk15on` (cambia el nombre del artefacto) y versiones que no son un número simple (rango, propiedad, `+`): no hay una versión mínima postcuántica con fuente, así que el aviso dice «por confirmar» (la lista de pendientes por confirmar (pending-items list) §42). Mismo flujo: diff, `--copia`, `--aplicar` y `--deshacer`. pqc-scan nunca ejecuta pip, npm, mvn ni gradle; reinstalar y probar es tuyo (CI). `arreglar pendientes`/`plan` ya las incluyen (R22.1; NuGet y Cargo en R23.4, `deps-nuget`/`deps-cargo`); `sugerir_cambio` (MCP, solo guía de texto) sigue sin tratarlas; la herramienta MCP `arreglar_tls` sí acepta los tipos nuevos.
## Rotación guiada de llaves, CA, almacenes y certificados (R19.4)

`pqc-scan arreglar plan` (y la sección «Plan de cambio» de `pqc-scan app`) agrega la fase 6 para los hallazgos de KMS (PQC-KMS-*), PKI (PQC-PKI-*), almacenes (PQC-ALM-*) y certificados (PQC-CERT-*): un paso por archivo con los mismos cuatro pasos y en este orden: 1) crear la llave o CA nueva, 2) convivir (alias, cadena doble), 3) cambiar el uso en aplicaciones y servicios, 4) retirar la vieja tras un periodo. Lleva rol responsable y etapa S0 a S4 (llave expuesta en el repositorio o certificado vencido: S0; lo demás: S2). **Nunca automático:** no hay `--aplicar`, el plan solo es texto y pqc-scan no crea, mueve ni borra llaves, alias, CA ni certificados. Algoritmo: ML-DSA solo donde una fuente de documentación del proyecto (project docs) lo dice (AWS KMS `ML_DSA_*`, Google `PQ_SIGN_ML_DSA_*`, Vault `ml-dsa`, cert-manager `MLDSA`); en Azure Key Vault, step-ca, certificados y almacenes se propone un puente clásico (RSA 3072 o EC P-256/P-384). Hay ejemplo de comando solo donde hay fuente (Terraform de AWS, Google y Azure, Vault, cert-manager); lo demás va sin comando y lo no confirmado dice «por confirmar».

## VPN: strongSwan y OpenVPN (R18.3)

`pqc-scan arreglar vpn ARCHIVO` (o `arreglar tls --tipo strongswan|openvpn`; también `arreglar pendientes` y `arreglar plan`, reglas PQC-VPN-001/002/003/010/012/014) usa la sintaxis confirmada en R17.4 (documentación del proyecto (project docs)). **strongSwan `swanctl.conf`:** a cada propuesta de `proposals` (IKE) con grupo clásico y sin ML-KEM se le agrega `-ke1_mlkem768` al final (el primer `keN_` libre), sin quitar lo clásico; `esp_proposals` y `default` no se tocan. Requiere strongSwan 6.0+ en AMBOS extremos. **`ipsec.conf`:** solo guía (que acepte `keX_` está por confirmar, §28 V1). **OpenVPN:** `tls-version-min` 1.0/1.1 pasa a 1.2; a un `tls-groups` sin ML-KEM se le antepone `X25519MLKEM768` (OpenSSL 3.5+; si la línea no existe no se agrega: V4/V5 por confirmar); BF-CBC y DES-* salen de `data-ciphers`/`ncp-ciphers` y se cambian en `cipher`/`data-ciphers-fallback`. Los bloques `<ca>...</ca>` no se tocan. Mismo flujo diff, `--copia`, `--aplicar N`, `--deshacer` byte a byte; reinicias tú el servicio.

## Java `java.security` (R17.6)

`pqc-scan arreglar java java.security` (también `arreglar pendientes` y `arreglar plan`, reglas PQC-SVC-050/051/052) completa dos listas que YA existen en el archivo: a `jdk.tls.disabledAlgorithms` le agrega `TLSv1` y `TLSv1.1`, y a `jdk.certpath.disabledAlgorithms` le agrega `SHA1` y `RSA keySize < 2048` (si ya hay un `RSA keySize < 1024`, sube el número en su sitio). Respeta las continuaciones con `\`, los comentarios (`#`, `!`), el orden y LF/CRLF; si la lista tiene varias líneas, las entradas nuevas van en una línea nueva con la misma sangría. Si la propiedad no está en el archivo no se agrega (un valor nuevo reemplaza la lista completa del JDK): queda a mano. Mismo flujo diff → `--copia` → `--aplicar` → `--deshacer` byte a byte. Aviso: puede romper conexiones con sistemas viejos (TLS 1.0/1.1, SHA-1, RSA corto); reinicia tú las aplicaciones Java.

## Tomcat e IIS (R11.3)

`pqc-scan arreglar tls server.xml --tipo tomcat` (también por `arreglar pendientes` y `arreglar plan`) cambia en cada `<SSLHostConfig>` solo el valor de `protocols` (versiones viejas o `all` → `TLSv1.2+TLSv1.3`), con edición mínima del texto: comentarios XML, orden, atributos, comillas y LF/CRLF quedan igual; los `<SSLHostConfig>` comentados no se tocan. Mismo flujo: diff → `--copia` (se comprueba que el XML siga bien formado) → `--aplicar N` → `--deshacer`.
Los **grupos** (R14.3, confirmado): se agrega `groups="X25519MLKEM768,x25519,secp256r1"` (o se antepone `X25519MLKEM768` a la lista que ya haya) en cada `<SSLHostConfig>`; el atributo existe desde Tomcat 9.0.110, 10.1.47 y 11.0.12, JSSE negocia el híbrido desde JDK 27 y el conector OpenSSL necesita OpenSSL 3.5+. Un `<SSLHostConfig>` sin `protocols` se deja a mano (sin él Tomcat usa `all`). La regla de detección son `PQC-IAC-001` y `PQC-IAC-003`.
`pqc-scan arreglar iis` imprime una guía de texto para IIS/Windows (Schannel por registro); no hay archivo que editar y no cambia nada.

## Kubernetes (R9.4, corregido en R14.3)

`pqc-scan arreglar tls ARCHIVO.yaml --tipo kubernetes` y `arreglar pendientes` / `arreglar plan` cubren archivos YAML de Kubernetes con el mismo flujo (diff → `--copia` → `--aplicar N` uno por uno → `--deshacer`, byte a byte; no se pierden comentarios ni orden: se edita el texto línea por línea).
- **ingress-nginx**: `ssl-protocols` con versiones viejas pasa a `TLSv1.2 TLSv1.3` y `ssl-ecdh-curve` sin híbrido a `X25519MLKEM768:X25519:prime256v1` (con o sin el prefijo `nginx.ingress.kubernetes.io/`). Requiere una imagen del controlador con OpenSSL 3.5+. Los nombres exactos de las anotaciones y si tu versión las acepta por Ingress o solo en el ConfigMap del controlador: **por confirmar** (sin fuente en documentación del proyecto (project docs)).
- **cert-manager `Certificate`** (`privateKey.algorithm` / `size`): solo guía, nunca se aplica (cambiar la llave reemite el certificado); en `pendientes` aparece como "requiere decidir a mano".

## SSH del cliente y llaves de host (R10.4)

- `pqc-scan arreglar ssh ssh_config --cliente`: en el `ssh_config` del CLIENTE pone `mlkem768x25519-sha256` primero en `KexAlgorithms` (con `sntrup761x25519-sha512@openssh.com` y curve25519 de respaldo) y quita `ssh-rsa`/`ssh-dss` de `HostKeyAlgorithms`/`PubkeyAcceptedAlgorithms`. Solo toca la parte global y los bloques `Host *`; los `Host` específicos y los `Match` se respetan (se avisa) y los `Include` no se siguen. Si falta `KexAlgorithms`, lo agrega al final de `Host *` (ssh usa el primer valor que encuentra, así que no pisa lo que fijan los `Host` anteriores). Mismo flujo: diff → `--copia` (se valida con `ssh -G`, que no abre conexiones) → `--aplicar` → `--deshacer`; también dentro de `arreglar pendientes` y `arreglar plan`. `--verificar` no aplica al cliente.
- **Aviso**: servidores viejos pueden dejar de conectar (solo diffie-hellman-group1/group14-sha1, solo llaves ssh-rsa/ssh-dss, o tu llave RSA con SHA-1). Requiere el cliente OpenSSH 9.9+.
- `pqc-scan arreglar ssh sshd_config --llaves-host`: solo imprime la guía para rotar las llaves de host del servidor (`ssh-keygen -t ed25519 -f ...`, quitar los `HostKey` RSA/DSA, avisar a los clientes del cambio de huella). No ejecuta nada ni toca el archivo; el plan la enlaza desde el paso de `sshd_config`.

R14.3: `ssl-protocols` y `ssl-ecdh-curve` son claves del ConfigMap de ingress-nginx, no anotaciones de Ingress; solo se editan como claves del ConfigMap. Con el prefijo `nginx.ingress.kubernetes.io/` se avisa y queda a mano.

## Servicios: PostgreSQL, Redis, Postfix y Dovecot (R15.4)

`pqc-scan arreglar servicios ARCHIVO` (o `arreglar tls ARCHIVO --tipo postgresql|redis|postfix|dovecot`; también por `arreglar pendientes` y `arreglar plan`) usa el mismo flujo: diff (no cambia nada) → `--copia CARPETA` → `--aplicar` (respaldo + `.pqc/arreglos.json`) → `--deshacer` → reinicias o recargas tú → vuelves a escanear con `pqc-scan codigo`. Aquí `--verificar` no aplica (es una comprobación de red de X25519MLKEM768). Solo se escriben opciones confirmadas en documentación del proyecto (project docs) (R14.3):
- **PostgreSQL** `postgresql.conf`: `ssl_min_protocol_version = 'TLSv1.2'` cuando es menor o cuando falta y `ssl = on` (con `--min-tls 1.3` escribe TLSv1.3). Si `ssl` está apagado solo avisa.
- **Redis** `redis.conf`: `tls-protocols "TLSv1.2 TLSv1.3"` solo cuando la lista incluye TLSv1 o TLSv1.1 (si falta, el valor por defecto ya es ese).
- **Postfix** `main.cf`: `smtpd_tls_protocols` y `smtpd_tls_mandatory_protocols`. Sintaxis `>=TLSv1.2` solo desde Postfix 3.6; antes, `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1`. Si no se sabe la versión se usa la forma que el archivo ya use; sin pista, la forma con `!` (vale en todas las versiones) y el aviso explica las dos. `-o ...` de `master.cf` no se toca (avisa).
- **Dovecot**: `ssl_min_protocol = TLSv1.2` (cuando es menor, o falta y `ssl = yes|required`).
- **A mano / por confirmar (no se escriben solos)**: `ssl_groups` de PostgreSQL (versión por confirmar), `tls-groups` de Redis (versión por confirmar), el ajuste de curvas/grupos de Dovecot, y las curvas de Postfix (`tls_eecdh_auto_curves`). MySQL/MariaDB y `java.security` siguen siendo solo hallazgo.
- Reglas que alimentan `arreglar pendientes`: `PQC-SVC-003`, `PQC-SVC-004` (Postfix), `PQC-SVC-011` (Dovecot), `PQC-SVC-021` (PostgreSQL) y `PQC-SVC-041` (Redis). Subir la versión mínima deja fuera a clientes viejos: prueba antes.

R19.26: `PQC-DEP-030` a `034` (versión del lenguaje sin TLS híbrido: Go, Node, Python, Java) son solo guía: `arreglar` no cambia la versión de tu lenguaje. El mensaje es "sube el lenguaje" (Go 1.24, Node 22.20.0/24.5.0/25.0.0, Python 3.15, JDK 27), no un error de tu código.
R19.38: `arreglar iis` sigue siendo solo guía de texto (no toca el registro ni ejecuta cmdlets). Ahora cita el cmdlet confirmado `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0` y deja como POR CONFIRMAR la build exacta, `Disable-TlsEccCurve` y `Enable-TlsCipherSuite`. El escáner marca con `PQC-SCH-*` los `.reg`, el PowerShell y `applicationHost.config`.

R20.3: `pqc-scan arreglar malla ARCHIVO` (o `arreglar tls --tipo malla`) sigue el flujo normal (diff, `--copia`, `--aplicar`, `--deshacer`; también en `arreglar pendientes` y `arreglar plan`). Solo antepone `X25519MLKEM768` a una lista `ecdhCurves`/`ecdh_curves` de Istio o Consul (una línea o bloque YAML) y deja las curvas clásicas; no toca `meshMTLS`, `maxProtocolVersion`, cifrados ni `COMPLIANCE_POLICY` (guía). Linkerd no tiene opciones de TLS. Tú aplicas el cambio a la malla.

## Recetas de arreglo en TOML (R27.3 / O-050)

`pqc-scan arreglar recetas` carga recetas `.toml` y las aplica **solo por el flujo de siempre**: diff -> `--copia CARPETA` -> aprobar -> `--aplicar` (respaldo + `.pqc/arreglos.json`, tipo `receta:ID`) -> `--deshacer` (byte a byte). Nada escribe directo y el registro no guarda código.

- `pqc-scan arreglar recetas` lista; `... ID` muestra la receta; `... ID ARCHIVO` muestra el diff; `... ID ARCHIVO --copia prueba`, `--aplicar`, `--deshacer`. `--raiz CARPETA` (por defecto la actual): de ahí salen `.pqc/recetas/` y los archivos (nada fuera de la raíz, sin enlaces simbólicos).
- **Lector TOML propio (`toml_min.py`), no `tomllib`:** el producto declara Python >=3.10 y `tomllib` es de 3.11+; así las recetas funcionan igual en toda versión y sin dependencias. Solo lee el subconjunto necesario (textos entre comillas, listas de textos, `[[ejemplo]]`, comentarios); todo lo demás se rechaza con error ES/EN y número de línea. Es de una sola pasada, con topes (64 KB, líneas de 8000, 200 claves, 200 elementos) y sin regex sobre el texto del usuario. Sus pruebas lo comparan con `tomllib` donde existe y le tiran entradas hostiles.
- **Dos formas de receta:** *sustitución* (`buscar`/`reemplazar`, regex línea por línea) y *nota guiada* (`buscar` + `nota_es`/`nota_en` + `comentario` `#` o `//`): NO cambia código, solo antepone una línea `TEPANTLI-NOTA ID: ...` con el mismo sangrado; es idempotente. Se usa cuando no hay un reemplazo PQC estándar y con fuente en esa librería (nunca se inventa uno) y nunca genera ni rota llaves.
- **Campos:** `id`, `titulo_es/en`, `descripcion_es/en`, `licencia` (solo MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause o CC0-1.0), `extensiones`, `buscar`, y `reemplazar` o `nota_es/nota_en/comentario`, y al menos un `[[ejemplo]]`. Opcionales: `excepto_si` (si el archivo coincide queda como guía y no cambia nada) y `aviso_es/en`. La carga **prueba cada ejemplo** (y que la nota sea idempotente): si falla, la receta se rechaza con el motivo.
- **No ejecuta nada:** sin `eval`, plantillas ni comandos; `reemplazar` solo admite texto, `\1`, `\g<1>` y `\\`. Campos desconocidos se rechazan.
- **Límites contra regex catastróficas:** patrón de hasta 300 caracteres; sin referencias hacia atrás; se rechaza un grupo con repetición/alternancia que se repite sin tope y más de 4 repeticiones sin tope; línea por línea, saltando líneas de más de 4000 caracteres; archivos de hasta 512 KB; reloj de 5 s entre líneas; receta de hasta 64 KB. Límite honesto: Python no interrumpe una coincidencia ya empezada, y la revisión del patrón es una regla simple, no una prueba formal.
- **Integradas (6):** `py-hashlib-sha1-md5` y `go-crypto-md5-sha256` (sustitución; la de Go queda como guía si no compila con seguridad), y notas guiadas `py-cryptography-rsa-ec-nota` (`rsa/ec.generate_private_key(`), `py-cryptography-pkcs1v15-nota` (`padding.PKCS1v15(`), `java-keypairgenerator-rsa-ec-nota` (`KeyPairGenerator.getInstance("RSA"/"EC")`) y `node-crypto-generatekeypair-nota` (`generateKeyPair[Sync]('rsa'|'rsa-pss'|'ec')`). Las notas citan solo lo confirmado (Node: tipos `ml-dsa-65`/`ml-kem-768` en su documentación); lo demás va como por confirmar.
- **Con `--copia`** en `.py` se comprueba la sintaxis con `ast.parse` (no ejecuta); en otros lenguajes dice que lo compiles tú.
