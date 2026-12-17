# Escáner de red (`pqc-scan red`)

Revisa, de forma pasiva y ligera, qué criptografía usan tus servidores.

## Qué hace y qué NO hace (privacidad)

- **Solo se conecta a los servidores que tú escribes** en el comando. No
  busca otros, no barre puertos, no consulta a terceros (ni listas, ni CT logs,
  ni APIs) y no tiene telemetría: no manda nada a nadie.
- Una revisión pasiva por objetivo: una conexión normal y, si el servidor
  habla TLS 1.3, una segunda conexión corta para la sonda ML-KEM híbrido.
  Nada más. No envía contraseñas, correo ni datos.
- Los resultados se quedan en tu computadora (el JSON lo guardas tú).
- Contra escaneos de más: arriba de 20 servidores pide `--confirmar-objetivos`,
  y el tope por defecto es 50 (se sube con `--max-objetivos N`). Los archivos
  de certificado no cuentan porque no usan la red.
- Solo escanea servidores tuyos o con permiso de su dueño.

## Uso

```
pqc-scan red ejemplo.com tienda.ejemplo.com:8443
pqc-scan red --ssh servidor.ejemplo.com:22
pqc-scan red --starttls smtp mail.ejemplo.mx:587
pqc-scan red --archivo-cert cert.pem
pqc-scan red ejemplo.com --anterior ayer.json --json hoy.json --falla-en amarillo
```

- `HOST[:PUERTO]` (varios): conexión TLS normal (443 por defecto).
- `--ssh HOST[:PUERTO]` (varios): lee solo el banner y el KEXINIT.
- `--starttls PROTOCOLO HOST[:PUERTO]` (varios): correo con STARTTLS. Protocolos:
  `smtp` (25 por defecto; 587 también), `imap` (143), `pop3` (110, usa STLS).
  Solo manda EHLO/CAPABILITY/CAPA y STARTTLS; la sonda X25519MLKEM768 manda su
  saludo después del STARTTLS. Nada de autenticación ni envío de correo. Si el
  servidor no ofrece STARTTLS, sale amarillo "no se pudo conectar".
- `--versiones`: además de la revisión normal, intenta cada versión TLS (1.0, 1.1,
  1.2, 1.3) por separado: 4 conexiones cortas extra por objetivo TLS/STARTTLS (no
  aplica a `--ssh`), solo a los servidores que escribiste y dentro de los mismos
  límites. Si acepta 1.0 o 1.1 sale **rojo** aunque tu cliente negocie 1.3. Usa el
  `ssl` de Python con SECLEVEL=0; si tu OpenSSL no puede ofrecer una versión, sale
  amarillo "no se pudo comprobar" (nunca se inventa un resultado).
- `--max-objetivos N` (50) y `--confirmar-objetivos` (ver arriba).
- `--archivo-cert` (varios): certificado PEM o DER (o cadena PEM).
- `--anterior RESULTADO.json`: avisa de algoritmos vulnerables nuevos.
- `--falla-en {rojo,amarillo}`, `--falla-solo-alertas`, `--timeout` (5 s).

Alertas: certificado que vence en menos de 30 días (rojo) o 60 (amarillo),
ya vencido (rojo), y algoritmo rojo que ayer no estaba. Revisión diaria de
ejemplo en `ci/revision-diaria.yml`.

## `pqc-scan dominio` (revisión rápida desde afuera)

`pqc-scan dominio EJEMPLO.COM [--puerto 443] [--json] [--idioma es|en]`
Semáforo y 3-5 líneas para el dueño: ¿ML-KEM híbrido?, versión de TLS, llave y
firma del certificado, días para vencer, y "qué hacer". Usa 2 conexiones como
máximo (una normal y la sonda híbrida), timeout de 4 s, sin otros puertos ni
rastreo; no manda nada a ningún lado. Avisa que solo se revisen dominios
propios o con permiso. Un dominio por llamada; si escribes varios (máx. 10)
exige `--confirmar-objetivos`. Con `--json` imprime el mismo formato de `red`.
Salida: 0 verde/amarillo, 1 rojo, 2 error (p. ej. no se pudo conectar).
Código en `dominio.py`; pruebas en `tests/test_dominio.py`.

### Bases de datos y directorios: PostgreSQL, MySQL/MariaDB, LDAP, LDAPS

Solo servidores propios, con las mismas protecciones (`--confirmar-objetivos`, timeout, pausa en `--lista`).
Tras un arranque mínimo propio de cada protocolo se reutiliza la revisión TLS de siempre (versión,
certificado, sonda ML-KEM con todos los grupos, `--versiones`):

| Tipo (`--starttls` / lista) | Puerto | Arranque (sin autenticarse ni mandar datos) |
|---|---|---|
| `postgres` | 5432 | SSLRequest de 8 bytes (longitud 8 + código 80877103); responde `S` o `N` |
| `mysql` | 3306 | lee el saludo inicial (protocolo 10), mira la bandera `CLIENT_SSL` (0x0800) y manda un SSLRequest de 32 bytes |
| `ldap` | 389 | ExtendedRequest StartTLS, OID 1.3.6.1.4.1.1466.20037; espera resultCode 0 |
| `ldaps` | 636 | TLS directo (sin arranque); en la CLI es un HOST normal `host:636` |

Ejemplos: `pqc-scan red --starttls postgres bd.ejemplo.mx` o, en la lista, `bd.ejemplo.mx postgres`.
Si el servidor dice claramente que NO acepta TLS (PostgreSQL `N`, MySQL sin `CLIENT_SSL`, LDAP que rechaza
StartTLS) sale **rojo `PQC-TLS-PLANO-001` "texto plano"**. Una respuesta rara o un corte de conexión sigue siendo
amarillo "no se pudo conectar", sin afirmar que sea texto plano. Probado con servidores falsos en 127.0.0.1
(`tests/test_red_bd.py`). Límite: no se prueban contraseñas ni se hace login; MySQL/MariaDB solo versión de protocolo 10.
### Escritorio remoto y archivos: RDP, FTP (AUTH TLS) y FTPS implícito (R15.2)

Solo servidores propios, con las mismas protecciones que el resto de `red`. Tras el arranque mínimo se reusa la
revisión TLS de siempre (versión, certificado, sonda ML-KEM con todos los grupos, `--versiones`):

| Tipo (`--starttls` / lista) | Puerto | Arranque (sin usuario, contraseña ni datos) |
|---|---|---|
| `rdp` | 3389 | TPKT + X.224 Connection Request con RDP_NEG_REQ pidiendo PROTOCOL_SSL y PROTOCOL_HYBRID (CredSSP), 19 bytes, sin cookie (MS-RDPBCGR 2.2.1.1). Lee RDP_NEG_RSP o RDP_NEG_FAILURE (2.2.1.2) y, si eligió TLS o CredSSP, hace el saludo TLS |
| `ftp` | 21 | lee el saludo 220 (también multilínea) y manda solo `AUTH TLS`; espera 234 (RFC 4217) |
| `ftps` | 990 | FTPS implícito: TLS directo (sin arranque); en la CLI es un HOST normal `host:990` |

Ejemplos: `pqc-scan red --starttls rdp escritorio.ejemplo.mx`, `pqc-scan red --starttls ftp archivos.ejemplo.mx`
o, en la lista, `escritorio.ejemplo.mx rdp`. **Detección por puerto:** un HOST escrito con puerto 21, 990 o 3389
(en la CLI o en la lista/CSV sin tipo) se revisa como `ftp`, `ftps` o `rdp`; la CLI lo avisa en stderr. Si escribes
el tipo en la lista (por ejemplo `host:3389 tls`) manda el tipo.

- RDP que solo acepta "Standard RDP Security" (RDP_NEG_FAILURE `SSL_NOT_ALLOWED_BY_SERVER` o `SSL_CERT_NOT_ON_SERVER`,
  RDP_NEG_RSP con PROTOCOL_RDP, o una confirmación X.224 sin negociación de un servidor viejo) = **rojo
  `PQC-TLS-RDP-001`**: esa seguridad vieja usa RC4 y RSA y no comprueba bien al servidor. Arreglo: exigir TLS y NLA.
- FTP que contesta 500, 502, 504 o 534 a `AUTH TLS` = **rojo `PQC-TLS-FTP-001`** (usuario, contraseña y archivos en
  texto plano). Otra respuesta (por ejemplo 421) o algo que no es RDP/FTP = amarillo `PQC-RED-CONN-001`, sin afirmar
  que sea texto plano.
- Etiquetas: `rdp://host:3389`, `ftp+authtls://host:21`, `ftps://host:990` (también en el CBOM de red).
- Límite: no se prueba NLA/CredSSP ni se hace login; solo se mira el TLS que ofrece el servidor. Los valores de
  MS-RDPBCGR están escritos de documentación pública pero sin abrir la página oficial en esta ronda: ver
  la lista de pendientes por confirmar (pending-items list) §24. Pruebas: `tests/test_red_rdp_ftps.py` (servidores falsos en 127.0.0.1).

### Captura de red: `pqc-scan captura ARCHIVO.pcap|pcapng`

Inventario de TLS y SSH leyendo una captura de red PROPIA, **sin conectarse a nada** (el módulo `captura.py` ni
siquiera importa `socket`) y sin mandar nada a ningún lado. `pqc-scan captura ARCHIVO [--json] [--cbom SALIDA.cdx.json] [--idioma es|en]`.

- Formatos: pcap (little/big endian, micro y nanosegundos) y pcapng (SHB, IDB, EPB, SPB). Capas: Ethernet (con VLAN), Linux cooked (SLL, SLL2), IP crudo y loopback BSD; IPv4 e IPv6; TCP con reensamble simple por flujo (segmentos fuera de orden o repetidos) hasta armar el saludo. Sin fragmentos IP ni QUIC/UDP.
- TLS, por servidor: versión, grupos ofrecidos por el cliente (`supported_groups`) y grupo elegido por el servidor (`key_share` del ServerHello, con HelloRetryRequest), SNI, algoritmos de firma ofrecidos y, en TLS 1.2 o menor, el certificado (en claro). Mismas reglas y nombres de grupo que `red`: `PQC-TLS-KEX-001` verde si el servidor eligió un grupo ML-KEM; `-002` rojo si el cliente ofrecía ML-KEM y el servidor eligió otro (intercambio clásico, criterio único O-074); `-003` amarillo si el cliente de la captura no ofrecía ML-KEM (no se puede saber); `PQC-TLS-VER-001/002` por versión. Los hallazgos traen `sni`, `grupos_ofrecidos`, `grupo_elegido` y `firmas_ofrecidas` en la evidencia.
- SSH, por servidor: banner y KEXINIT (kex y llaves de host ofrecidas), con las reglas `PQC-SSH-*` de `red`. El servidor es quien contesta el SYN; si la captura empieza a mitad, el del puerto más bajo.
- `PQC-CAP-001` amarillo: captura cortada o dañada (se revisa lo que se pudo leer). `PQC-CAP-002` amarillo: no hay saludo TLS ni SSH completo. Un archivo que no es pcap/pcapng sale con error (código 2).
- Privacidad: solo se guardan metadatos del saludo. Un flujo que no empieza como TLS ni SSH se descarta al instante (nunca se guarda contenido de aplicación) y de los que sí se guardan hay tope de 64 KB por sentido. En TLS 1.3 el certificado va cifrado, así que no se ve.
- Salida: semáforo por servidor; con `--json` el mismo `Resultado` que `red` (tipo `red`, objetivo `captura:ARCHIVO`) más la lista `servidores` con su semáforo; con `--cbom` el CBOM de red CycloneDX 1.6 de los servidores vistos. Código de salida: 1 si hay rojo, 0 si no, 2 si el archivo no sirve.
- Pruebas: `tests/test_captura.py` arma las capturas en bytes dentro de la prueba (TLS 1.3 con X25519MLKEM768 y otros grupos, TLS 1.2 clásico con certificado, SSH con ML-KEM y clásico, formatos, IPv6/VLAN, segmentos desordenados, archivo corrupto o cortado).

#### QUIC y HTTP/3 en `captura`
- Lee UDP (IPv4 e IPv6) y reensambla fragmentos IPv4 simples (con tope; los fragmentos IPv6 se saltan). Reconoce paquetes QUIC v1 y v2 (RFC 9000/9001/9369) de cabecera larga tipo Initial, deriva las llaves Initial del Destination Connection ID (HKDF-SHA256, que son públicas por diseño), quita la protección de cabecera (AES-ECB), descifra (AES-GCM) con `cryptography`, junta los frames CRYPTO (aunque el ClientHello venga en varios Initial, desordenados o pegados en un datagrama) y pasa el ClientHello y el ServerHello al mismo análisis de TLS. La extensión `quic_transport_parameters` se ignora.
- Así se sabe si HTTP/3 usa ML-KEM: mismas reglas `PQC-TLS-KEX-*`, con `transporte: quic`, `quic_version` y `alpn` (por ejemplo `h3`) en la evidencia. El objetivo sale como `quic://IP:puerto`.
- Límites: solo se descifra el Initial; los paquetes Handshake y 1-RTT llevan llaves que no se pueden derivar de la captura, así que certificado y tráfico quedan ilegibles (es lo esperado). Sin conectarse a nada; los datagramas que no son Initial QUIC se tiran sin guardar nada; solo se conservan metadatos del saludo. `quic.py` no importa `socket`.
- Pruebas: `tests/test_captura_quic.py` (llaves del apéndice A.1 de RFC 9001, ClientHello del A.2, paquetes Initial armados con funciones propias, v2, juntos, fragmentos, IPv6, basura).

### Inventario de red: `red --lista`

`pqc-scan red --lista hosts.txt [--confirmar-objetivos] [--pausa 1.0] [--max-objetivos 50] [--historial [CARPETA]] [--cbom salida.cdx.json]`

AVISO: solo para servidores PROPIOS (o con permiso escrito). Solo se conecta a
los de tu lista, uno por uno, con pausa (1 s por defecto) y timeout de 3 s; sin
rastreo ni puertos extra, y nada sale de tu computadora.

- Lista: una línea por objetivo, `host[:puerto] [tls|ssh|smtp|imap|pop3|postgres|mysql|ldap|ldaps|ftp|ftps|rdp|dominio]`
  (tls por defecto; `#` comenta). `dominio` = TLS + DNSSEC (`dns.py`); `smtp`,
  `imap`, `pop3` usan STARTTLS. Una línea con error cancela todo y se listan
  todos los errores. Con más de 1 objetivo exige `--confirmar-objetivos`.
- Sale un solo `Resultado` (tipo `red`) con todos los hallazgos. Reusa `tls`, `ssh`,
  `starttls` y `dns`; el código nuevo está en `inventario.py` y `cbom_red.py`.
- `--historial`: cada objetivo se guarda y se compara con su revisión anterior
  (`hist_dominio.py`, ver abajo).
- `--cbom`: CBOM CycloneDX (1.7 por defecto; `--version-cbom 1.6` para la anterior) de red: `services` (un servicio por objetivo con su
  endpoint y semáforo), protocolos (TLS/SSH), grupo X25519MLKEM768 cuando se
  detecta, algoritmos de intercambio y de llave de host SSH, y por certificado:
  el certificado, su llave pública (algoritmo y tamaño) y su firma. Solo datos
  públicos: nunca llaves privadas.
- Límite: el grupo TLS solo se anota cuando la sonda confirma X25519MLKEM768
  (Python no dice qué grupo se negoció); no se listan suites de cifrado.

### `dominio --correo`

- `pqc-scan dominio EJEMPLO.COM --correo`: además de la web, revisa el correo del dominio. Con la consulta DNS hecha a mano (`dns.py`) pide el MX y los TXT de `_mta-sts.DOMINIO` y `_smtp._tls.DOMINIO` (3 consultas UDP al resolvedor del sistema o a `--resolvedor IP`). Después abre el puerto 25 de cada MX (máximo 3, por preferencia; si hay más, el resumen lo dice), reusa `starttls smtp` (solo EHLO y STARTTLS: nunca MAIL, RCPT ni AUTH) y la sonda de `tls.py` (versión y ML-KEM híbrido). Archivo: `correo.py`. Solo dominios propios o con permiso; no manda correo.
- Niveles: MX sin STARTTLS = rojo (`PQC-CORREO-002`); MX que no conecta = amarillo (`-003`, muchas redes bloquean el puerto 25 de salida); TLS 1.0/1.1, TLS 1.2 o sin ML-KEM = rojo (`PQC-TLS-*`, mismas reglas y niveles que `red`; intercambio clásico, criterio único O-074); sin MTA-STS (`-004`) o sin TLS-RPT (`-005`) = amarillo informativo; sin MX o MX nulo (`-001`) y DNS caído (`-006`) = amarillo; MTA-STS y TLS-RPT presentes = verde (`-007`).
- Límite: solo se mira que exista el registro TXT (`v=STSv1` y `v=TLSRPTv1`). No se descarga la política `https://mta-sts.DOMINIO/.well-known/mta-sts.txt`, ni se revisa su modo (`enforce`/`testing`) ni que los MX coincidan con ella. Los nombres de esos registros están escritos de memoria (RFC 8461 y 8460): ver la lista de pendientes por confirmar (pending-items list) §20. Si el dominio no tiene web, `--correo` avisa y sigue con el correo.
- `--puerto-smtp` (oculto) solo sirve para las pruebas con un SMTP falso.
- Pruebas: `tests/test_dominio_correo.py` (DNS UDP y SMTP falsos en 127.0.0.1).

### `dominio --web`

- `pqc-scan dominio EJEMPLO.COM --web`: UNA petición `HEAD /` por HTTPS (`web.py`, `socket` + `ssl` de la biblioteca estándar) y solo lee las cabeceras (máximo 16 KB; con HEAD no hay cuerpo). Nunca manda cookies ni credenciales (solo `Host`, `User-Agent`, `Accept`), no guarda nada más que el `max-age` y los nombres de protocolo de Alt-Svc, y no sigue enlaces. Solo dominios propios o con permiso, con las mismas protecciones que `dominio` (límite de dominios, confirmación, aviso).
- Redirecciones: se sigue como máximo UNA, y solo si va al mismo host y puerto por HTTPS. Si va a otro dominio (incluido `www.`), otro puerto o HTTP, no se sigue: `PQC-WEB-006` amarillo informativo y se evalúan las cabeceras de la primera respuesta.
- `Strict-Transport-Security` (solo cuenta la primera cabecera, RFC 6797): falta = amarillo (`PQC-WEB-001`); `max-age` menor de 15552000 s (180 días) o inválido = amarillo (`-002`); si no, verde (`-003`). `Alt-Svc` con `h3` o `h3-NN` = verde informativo (`-004`): solo dice que el sitio anuncia HTTP/3; no se prueba QUIC (eso lo hace `captura` sobre una captura propia). Que no anuncie h3 no es hallazgo. Si la petición falla = `-007` amarillo.
- Confirmado en RFC 6797, 7838 y 9114 (R14.2, POR-CONFIRMAR §22): solo cuenta la primera cabecera HSTS, `Alt-Svc` y el identificador `h3`. El umbral de 180 días es decisión propia (el RFC 6797 no fija mínimo; sus ejemplos son 15768000 y 31536000).
- Pruebas: `tests/test_dominio_web.py` (HTTPS local en 127.0.0.1: con y sin HSTS, redirección al mismo sitio y a otro dominio rechazada, sin cookies, una sola petición).

### `red --lista` con CSV, `--reanudar` y resumen por grupo

- CSV: `pqc-scan red --lista servidores.csv --confirmar-objetivos`. Columnas `host`, `puerto`, `tipo` y `grupo` (las tres últimas opcionales; un puerto vacío usa el del tipo, un tipo vacío es `tls`). Con o sin encabezado (sin encabezado van en ese orden; con encabezado pueden ir en cualquier orden y `servidor` vale como `host`). Se lee como CSV un archivo `.csv` o uno de texto cuya primera línea tenga comas; el formato de texto de siempre (`host[:puerto] [tipo]`) sigue igual. `#` comenta una línea. Los duplicados se revisan una vez.
- Errores: si alguna fila está mal (tipo o puerto no válido, host vacío, columnas de más, grupo de más de 40 caracteres) NO se revisa nada y se explican todas con su número de línea.
- Mismas protecciones: más de 1 objetivo pide `--confirmar-objetivos`, `--max-objetivos`, pausa de 1 s entre servidores (`--pausa`), timeout de 3 s y el aviso de servidores propios.
- `--reanudar [CARPETA]`: guarda el avance después de cada servidor en `.pqc/red-lista/` (o en la carpeta que pongas; un archivo por lista) con permisos solo para el dueño. Lleva solo servidor, puerto, tipo, grupo y los hallazgos resumidos (regla, algoritmo, nivel); nunca llaves ni contenido. Si la corrida se corta (Ctrl-C, error, se apaga la compu), repite el mismo comando: los ya revisados no se vuelven a conectar y el resultado final los incluye. Si editas la lista, solo se reusa lo que sigue en ella; un avance roto o de otra opción (`--versiones`) se ignora. Al terminar completo, borra el avance. Sin `--reanudar` no se guarda nada. Hay que ponerlo desde la primera corrida.
- Resumen por grupo: si alguna fila tiene grupo, al final sale un renglón por grupo (por ejemplo `producción`, `oficina`; los que no tienen, `(sin grupo)`) con su semáforo, cuántos servidores, el conteo por nivel y los peores. Cada hallazgo lleva `evidencia.grupo` en el JSON.
- Pruebas: `tests/test_red_lista_csv.py` (servidores locales: cortar a la mitad con Ctrl-C y con error y reanudar, CSV con errores, permisos del avance, lista editada).

### `red --desde-nmap`: objetivos desde un escaneo nmap que ya tienes

`pqc-scan red --desde-nmap salida.xml --confirmar-objetivos` lee el XML de nmap (`-oX`) que tu empresa ya hizo de SU red y revisa los puertos abiertos con servicio reconocible (TLS, SSH, correo, bases de datos, LDAP, RDP, MQTT, AMQP, Kafka, gRPC), por nombre de servicio de nmap o, si es genérico (`unknown`, `tcpwrapped`), por número de puerto. HTTP, MQTT y AMQP en claro se omiten. Se puede combinar con `--lista archivo` y con `--reanudar`.

- Nunca corre nmap ni ningún otro programa: solo lee el archivo.
- Lector seguro: rechaza cualquier archivo con DOCTYPE o ENTITY (sin expandir entidades), tamaño máximo 50 MB y 100000 objetivos.
- Mismas protecciones que `--lista`: más de un objetivo pide `--confirmar-objetivos`, tope `--max-objetivos` (50), pausa entre objetivos y tiempo de espera.
- Hosts caídos, puertos cerrados/filtrados y UDP se ignoran. El nombre del host es el que dio el usuario, luego el PTR y al final la IP.
- Escanea solo servidores tuyos o de prueba.

### `red --desde`: armar la lista de servidores sin escribirla a mano (y sin conectarse)

`pqc-scan red --desde ARCHIVO [--desde OTRO ...] [--salida-lista lista-red.csv]` lee archivos que tu empresa YA tiene y escribe un CSV con el formato de `--lista` (`host,puerto,tipo,grupo`) para que lo revises. **No se conecta a nadie**: ni a los servidores del archivo ni a otros. Cuando el CSV esté correcto, tú corres `pqc-scan red --lista lista-red.csv --confirmar-objetivos`.

- Qué lee (se reconoce por el contenido): inventario de Ansible en INI o YAML (hosts, `ansible_host`, `ansible_port`, grupos, rangos como `web[01:05]`; `ansible_connection` `local`, `winrm` y `psrp` se saltan), `~/.ssh/config` (`Host`, `HostName`, `Port`; los patrones con `*`, `?` o `!` y los bloques `Match` se ignoran) y `known_hosts` (nombres en claro, con `[host]:puerto`; los hasheados `|1|` se cuentan pero no se pueden nombrar; los patrones con comodín se saltan). Todos salen con tipo `ssh`; el grupo es el del inventario, `ssh_config` o `known_hosts`.
- kubeconfig (`~/.kube/config` o el archivo que indiques; se reconoce por `kind: Config` y `clusters:`): toma `clusters[].cluster.server` (solo `https`; host:puerto, puerto 443 si no trae; tipo `tls`, grupo = nombre del cluster; los `http` se cuentan como saltados) y, SIN red, revisa los certificados de `certificate-authority-data` y `client-certificate-data` (base64 de PEM o DER) con el mismo lector y las mismas reglas de certificados (tipo y tamaño de llave pública, algoritmo de firma; RSA y curvas elípticas salen amarillo porque firman, y RSA de menos de 2048 bits rojo, como en cualquier certificado (criterio único O-074)). Lector mínimo propio, solo biblioteca estándar: solo busca `name`, `server`, `certificate-authority-data` y `client-certificate-data`. **Nunca lee, muestra ni guarda `client-key-data`, tokens, contraseñas, `exec` ni `auth-provider`** (la prueba revisa que no aparezcan en ninguna salida). `certificate-authority` con ruta a archivo SÍ se lee, pero solo si (resuelta contra la carpeta del kubeconfig, como hace client-go) queda dentro de la carpeta del kubeconfig; rutas que salen de ahí, symlinks hacia fuera, archivos faltantes o de más de 1 MB no se leen y salen como `Aviso:` en stderr (si hay `certificate-authority-data`, manda este, como en client-go). R24: también se lee `client-certificate` (ruta; solo el certificado público, nunca `client-key`) con la misma regla de raíz (`-data` manda). La opción `--raiz CARPETA` de `red --desde` (y `desde.leer(ruta, raiz=...)`) cambia la raíz permitida, p. ej. `--raiz ~` para un CA en `~/.minikube`; nada fuera de ella se lee. Un cluster con `insecure-skip-tls-verify: true` da el hallazgo rojo `PQC-K8S-001` (sin red; kubectl no comprueba el certificado del servidor) R25.3: es **amarillo solo si `server` es loopback literal** (127.0.0.0/8, `::1` o exactamente `localhost`; solo parseo con `ipaddress`/`urllib.parse`, no se resuelve nada) y no hay `proxy-url`; rojo en todo lo demás (IP privadas, `localhost.evil.com`, `127.0.0.1.nip.io`, server vacío/inválido, `http`). El nombre del cluster (`kind-…`, `minikube`) no cambia el nivel. El aviso amarillo advierte que un túnel por localhost puede llevar a un servidor real. `tls-server-name` se lee y va en la evidencia del hallazgo (el CSV de inventario tiene columnas fijas y no lo lleva).
- YAML: lector mínimo propio (solo biblioteca estándar). Entiende grupos, `hosts`, `children` y `vars` en bloques; no entiende anclas, listas ni plantillas Jinja (esos hosts se cuentan como saltados). `Include` de ssh_config no se sigue.
- Hallazgos SIN red (salen en el resultado y en `--json`, con los mismos niveles de `ssh.py`): de `known_hosts`, los tipos de llave de host: `ssh-rsa` y `ssh-dss` rojo (`PQC-SSH-HOSTKEY-004`), `ecdsa-*`, `ssh-ed25519` y `sk-*` amarillo como clásicas (`-005`), llaves postcuánticas como `ssh-mldsa44-ed25519` verde (`-006`); un hallazgo por tipo con cuántas líneas lo usan y hasta 5 nombres de ejemplo, nunca la llave. De `ssh_config`, `KexAlgorithms` y `HostKeyAlgorithms` del cliente con las reglas de `codigo/iac.py` (`PQC-IAC-006` a `018`), sin duplicarlas.
- Una línea `ssh-rsa` de known_hosts es la llave RSA del servidor (que hoy firma con SHA-2); se marca rojo por ser no postcuántica y RSA, igual que en la revisión en vivo.
- No sobrescribe un CSV que ya exista (usa `--sobrescribir` o `--salida-lista`). No se junta con `--lista`, `--desde-nmap` ni objetivos escritos: arma la lista y termina.
- Pruebas: `tests/test_red_desde.py` y `tests/test_red_desde_kubeconfig.py` (archivos inventados; fallan si algo abre un socket).

### TLS directo de MQTT, AMQP, Kafka y gRPC

- Tipos nuevos en `red` y en `red --lista` (texto y CSV): `mqtts` (puerto 8883), `amqps` (5671), `kafka` (9093, listener con TLS directo) y `grpc` (443 por defecto, ofrece ALPN `h2`). En la línea de comandos: `pqc-scan red --servicio mqtts broker.ejemplo.mx` (también `--servicio grpc host:50051`); los puertos 8883, 5671 y 9093 escritos como HOST normal se revisan solos con ese tipo (con una nota); gRPC no tiene puerto fijo, así que se pide con `--servicio grpc` o con el tipo `grpc` en la lista.
- Es TLS directo: se reusa la revisión de siempre (versión, certificado, sonda ML-KEM, `--versiones`). Solo cambian el puerto por defecto, el nombre del objetivo (`mqtts://host:8883`, `grpc://host:443`...), el ALPN y el nombre del servicio, que sale como `evidencia.servicio` (`MQTT`, `AMQP`, `Kafka`, `gRPC`) en cada hallazgo y como propiedades `pqc-scan:servicio` y `pqc-scan:alpn` del servicio en el CBOM.
- ALPN: solo `grpc` ofrece `h2` (en la conexión normal y en la sonda ML-KEM, porque algunos servidores gRPC exigen ALPN). Si el servidor no lo acepta (no elige ningún protocolo, o contesta la alerta `no_application_protocol`) sale `PQC-TLS-ALPN-001` amarillo y el TLS se revisa igual en una segunda conexión sin ALPN. Si lo acepta, `evidencia.alpn` = `h2`.
- Sin login ni mensajes del protocolo: nunca se manda CONNECT de MQTT, ni la cabecera AMQP, ni peticiones de Kafka, ni llamadas gRPC; solo el saludo TLS y se cierra. Mismas protecciones que `red --lista`: `--confirmar-objetivos`, `--max-objetivos`, pausa, timeout y aviso de servidores propios.
- Límite: no se sabe si lo que contesta en ese puerto es de verdad MQTT, AMQP o Kafka (el escáner no habla el protocolo); el tipo es el que tú escribes. Kafka con SASL_SSL y MQTT con ALPN propio de algún proveedor no se distinguen.
- Pruebas: `tests/test_red_servicios_tls.py` (servidores TLS locales con ALPN `h2` aceptado, ignorado y rechazado con alerta).

### `dominio --dns` y `--historial`

- `--dns`: consulta DNS armada y leída a mano (UDP, EDNS0 con bit DO, stdlib) al
  resolvedor de `/etc/resolv.conf` o al que pongas en `--resolvedor IP`. Hace
  solo 2 consultas extra: DNSKEY y DS del dominio. Algoritmos (registro IANA:
  https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml):
  confirmado en la página de IANA el 2026-12-11: 5/7 RSASHA1 (y 1, 3, 6, 12) = rojo
  (IANA: MUST NOT para firmar; 5 y 7 aún se aceptan al validar); RSA menor de 2048 = rojo;
  8/10 RSASHA, 13/14 ECDSA, 15/16 EdDSA, 17 SM2SM3, 23 GOST12 = amarillo (el 10 está
  NOT RECOMMENDED para firmar); 18/19 (ML-DSA-44, de borradores del IETF, aún no
  estándar) = verde con aviso. Texto de los amarillos: "esperar el estándar del IETF;
  nada que hacer hoy salvo quitar SHA-1 y RSA<2048", porque aún no hay algoritmo
  DNSSEC postcuántico estándar; los de borrador no cuentan como estándar). Sin DNSKEY ni DS: amarillo informativo. Si el
  resolvedor falla: amarillo "no se pudo comprobar". No sigue por TCP si la
  respuesta se trunca, ni valida la cadena de firmas (solo lee los algoritmos).
  Para hosts que son IP no se consulta. El dominio sí se le pregunta al
  resolvedor, que es parte de la red de quien lo corre.
- `--historial [CARPETA]` (por defecto `.pqc/dominios/`; solo escribe si pones la
  opción): guarda `CARPETA/HOST_PUERTO/FECHA.json` con el resultado de ese
  dominio (nada de otros) y compara con el anterior: avisa si perdió ML-KEM
  híbrido, bajó la versión de TLS, la llave del certificado es más débil, o
  empeoró el semáforo, y si el certificado vence en menos de 30 días (o ya venció).

## Qué hace la sonda de ML-KEM (grupos postcuánticos de TLS)

Manda un solo ClientHello TLS 1.3 propio que ofrece todos los grupos
postcuánticos y reporta cuál eligió el servidor. Verde = el servidor contesta
con uno de ellos (ServerHello, o HelloRetryRequest pidiendo otro de la lista);
alerta u otro grupo = no lo soporta (amarillo). El `key_share` va para
X25519MLKEM768, el más común. No termina el handshake ni envía datos. Las
llaves que manda tienen el formato correcto pero no son reales.

Códigos de los grupos postcuánticos de TLS, leídos el 2026-12-11/12 en el registro de IANA "TLS Supported Groups" (CSV: https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv):

| Código | Grupo | Tipo | Referencia en IANA | Recomendado (IANA) |
|---|---|---|---|---|
| 0x11EB (4587) | SecP256r1MLKEM768 | híbrido, estándar | RFC 10024 | N |
| 0x11EC (4588) | X25519MLKEM768 | híbrido, estándar | RFC 10024 | Y |
| 0x11ED (4589) | SecP384r1MLKEM1024 | híbrido, estándar | RFC 10024 | N |
| 0x0200 (512) | MLKEM512 | ML-KEM puro | RFC-ietf-tls-mlkem-10 (borrador) | N |
| 0x0201 (513) | MLKEM768 | ML-KEM puro | igual | N |
| 0x0202 (514) | MLKEM1024 | ML-KEM puro | igual | N |
| 0x11E9 (4585) | SecP256r1MLKEM512 | híbrido, solo borrador | draft-rosomakho-tls-ecdhe-mlkem512-00 | N |
| 0x11EA (4586) | MLKEM512X25519 | híbrido, solo borrador | igual | N |
| 0x11EE (4590) | curveSM2MLKEM768 | híbrido, solo borrador | draft-yang-tls-hybrid-sm2-mlkem-03 | N |
| 0x11EF (4591) | MLKEM1024X448 | híbrido, solo borrador | draft-preussmattsson-tls-mlkem1024-x448-01 | N |

- **Los tres híbridos 0x11EB-0x11ED ya son RFC 10024** (Proposed Standard, agosto de 2026, "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3"; el borrador `draft-ietf-tls-ecdhe-mlkem` quedó publicado con ese número). Obsoleta las entradas Kyber de borrador.
- Los de "solo borrador" (0x11E9, 0x11EA, 0x11EE, 0x11EF) están registrados por IANA pero no son estándar: la sonda los ofrece en `supported_groups` (sin `key_share`) y, si un servidor elige uno, sale verde con el aviso "solo borrador del IETF, aún no estándar" (`evidencia.grupo_borrador`). Se reconocen también en configuración (`PQC-IAC-004`, `PQC-PQ-001`).
- **Evidencia por servidor (R20.6):** si el servidor acepta un grupo postcuántico, `PQC-TLS-KEX-001` trae `grupo_preferido` (el que eligió entre todos los ofrecidos), `hrr` (si pidió reintento con HelloRetryRequest), `grupos_aceptados`, `grupos_rechazados` y `grupos_inciertos`. Para eso `pqc-scan red` (no `dominio`, que mantiene su tope de 2 o 3 conexiones) hace hasta 6 saludos más, uno por grupo (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024), cada uno ofreciendo solo ese grupo. Solo el saludo: no completa el handshake ni manda datos; mismo `--timeout` por conexión y tope total de 4 veces ese tiempo. Un HRR que pide un grupo ofrecido cuenta como aceptado; uno que pide otro grupo, una alerta o un ServerHello clásico son rechazo; basura o corte, incierto. El ML-KEM puro sale con `grupo_en_borrador` (draft-ietf-tls-mlkem).
- **Obsoletos (no se ofrecen en la sonda):** 0x6399 X25519Kyber768Draft00 y 0x639A SecP256r1Kyber768Draft00, marcados OBSOLETE en IANA; si un servidor eligiera uno, la sonda dice "no". En reglas de código, IaC y dependencias, toda mención de Kyber de borrador sale amarillo "obsoleto" (`PQC-PQ-005`, `PQC-DEP-004`); ML-KEM sigue verde.
- Fuentes leídas: ver documentación del proyecto (project docs) (R7.5), con la URL de cada dato. El orden del `key_share` (ML-KEM primero en X25519MLKEM768; curva NIST primero en los otros dos) viene de https://www.rfc-editor.org/rfc/rfc10024.html. Para los puros, en IANA la referencia es el borrador `ietf-tls-mlkem-10`, aún no RFC.
- Los key_share de los 4 grupos "solo borrador" no se arman (formato de borrador sin confirmar); por eso la sonda solo envía key_share para los 6 estándar/puros.

Para código y configuración (nginx `ssl_ecdh_curve`, Apache `Groups`, HAProxy
`curves`, etc.) todos esos nombres cuentan como verde (`PQC-IAC-004`), no solo
X25519MLKEM768. Probado: ClientHello por grupo, respuesta por grupo con un
servidor falso local (ServerHello y HelloRetryRequest) y OpenSSL 3.5 real
para X25519MLKEM768 (Python no permite fijar los otros grupos en un servidor).

## Límites

- Un servidor puede tratar distinto a clientes distintos (CDN, balanceadores);
  el resultado es lo que ve esta sonda desde donde corre.
- Si la sonda falla por red o respuesta rara, se reporta amarillo
  "no se pudo comprobar", nunca verde.
- No valida la cadena de confianza ni el nombre; solo lee los algoritmos.
- El módulo `ssl` de Python no expone el grupo negociado, por eso se usa la sonda.
- SSH: solo lo que el servidor anuncia; no prueba cuál elige realmente.
- STARTTLS solo para SMTP, IMAP y POP3; sin barrido de puertos. Los puertos con TLS directo (465, 993, 995) se escanean como HOST normal.
- Solo la versión TLS que negocia el cliente de Python/OpenSSL; no enumera
  todas las versiones aceptadas.
