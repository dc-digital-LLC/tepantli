"""Mensajes de los módulos de migración con su par ES/EN (R19.35).

`Propuesta.cambios` y `Propuesta.avisos` se quedan en español: son datos (arreglos.json,
registro, salida --json). Aquí vive el par en inglés de cada mensaje para MOSTRARLO con
`--idioma en`, sin depender del traductor de líneas (que queda solo como red de seguridad).

Cada clave es la plantilla en español con `{0}`, `{1}`... en el lugar de los valores que
cambian (archivo, línea, valor viejo y nuevo); el valor es la misma plantilla en inglés.
La prueba `tests/test_arreglar_idiomas.py` compara este catálogo contra el código fuente
de los módulos: si alguien escribe un mensaje nuevo sin su par, la prueba falla.
"""
from __future__ import annotations

import re

MENSAJES: dict[str, str] = {
    "El archivo tiene varios bloques con valores distintos: se usó el primero. Para otro, usa --perfil.":
        "The file has several blocks with different values: the first one was used. For another, use --perfil.",
    'BouncyCastle, variable {0} (línea {1}): «{2}» → «{3}»':
        'BouncyCastle, variable {0} (line {1}): «{2}» → «{3}»',
    'línea {0}: el número {1} de la variable {2} no se puede ubicar con certeza en la línea: solo guía, no se cambia. Súbela tú a {3} o más nueva.':
        'line {0}: the number {1} of variable {2} cannot be located with certainty on the line: guidance only, it is not changed. Raise it yourself to {3} or newer.',
    'línea {0}: la variable {1} ({2}) la usan también otras librerías ({3}): solo guía, no se cambia. Dale a BouncyCastle su propia variable y súbela tú a {4} o más nueva.':
        'line {0}: variable {1} ({2}) is also used by other libraries ({3}): guidance only, it is not changed. Give BouncyCastle its own variable and raise it yourself to {4} or newer.',
    'línea {0}: la versión {1} no se puede ubicar con certeza en la línea: solo guía, no se cambia. Súbela tú a {2} o más nueva.':
        'line {0}: version {1} cannot be located with certainty on the line: guidance only, it is not changed. Raise it yourself to {2} or newer.',
    'línea {0}: la versión «{1}» ({2}) la usan también otras librerías ({3}): solo guía, no se cambia. Dale a BouncyCastle su propia versión en [versions] y súbela tú a {4} o más nueva.':
        'line {0}: version «{1}» ({2}) is also used by other libraries ({3}): guidance only, it is not changed. Give BouncyCastle its own version in [versions] and raise it yourself to {4} or newer.',
    'línea {0}: la versión «{1}» ({2}) se usa también en otra parte del catálogo (por ejemplo en [plugins]): solo guía, no se cambia. Revísala y súbela tú a {3} o más nueva.':
        'line {0}: version «{1}» ({2}) is also used elsewhere in the catalog (for example in [plugins]): guidance only, it is not changed. Check it and raise it yourself to {3} or newer.',
    'línea {0}: no puedo asegurar que la variable {1} ({2}) solo la usen dependencias de BouncyCastle (se usa en otra parte o hay demasiados archivos para revisar): solo guía, no se cambia. Revísala y súbela tú a {3} o más nueva.':
        'line {0}: I cannot be sure variable {1} ({2}) is used only by BouncyCastle dependencies (it is used elsewhere or there are too many files to check): guidance only, it is not changed. Check it and raise it yourself to {3} or newer.',
    'BouncyCastle (línea {0}): «{1}» → «{2}»':
        'BouncyCastle (line {0}): «{1}» → «{2}»',
    'Subir BouncyCastle.Cryptography a 2.5.0 puede cambiar APIs (la 2.5.0 quita Kyber por completo): pruébalo en la copia con tu CI antes de aplicar. pqc-scan no ejecuta dotnet ni nuget.':
        'Moving BouncyCastle.Cryptography to 2.5.0 may change APIs (2.5.0 removes Kyber entirely): try it on the copy with your CI before applying. pqc-scan does not run dotnet or nuget.',
    'Subir rustls de una serie 0.x anterior a la 0.23 cambia su API: pruébalo en la copia con `cargo build` y tus pruebas antes de aplicar. pqc-scan no ejecuta cargo.':
        'Moving rustls from a 0.x series older than 0.23 changes its API: try it on the copy with `cargo build` and your tests before applying. pqc-scan does not run cargo.',
    'línea {0}: {1} {2} (Cargo.lock): solo guía, no se cambia: el bloqueo lo regenera cargo. Sube rustls a {3} o más nueva en Cargo.toml y corre `cargo update -p rustls` tú.':
        'line {0}: {1} {2} (Cargo.lock): guidance only, it is not changed: cargo regenerates the lock file. Raise rustls to {3} or newer in Cargo.toml and run `cargo update -p rustls` yourself.',
    'línea {0}: {1} {2}: la versión no es un número simple (rango, propiedad o comodín): solo guía, no se cambia. Súbela tú a {3} o más nueva.':
        'line {0}: {1} {2}: the version is not a simple number (range, property or wildcard): guidance only, it is not changed. Raise it yourself to {3} or newer.',
    'línea {0}: {1} {2}: la versión no es un número simple: solo guía, no se cambia. Súbela tú a {3} o más nueva.':
        'line {0}: {1} {2}: the version is not a simple number: guidance only, it is not changed. Raise it yourself to {3} or newer.',
    'línea {0}: {1} {2}: solo guía, no se cambia. Se pidió sin la función `aws_lc_rs` (no hay ML-KEM con el proveedor `ring`): agrega `features = ["aws_lc_rs"]` o el crate `rustls-post-quantum`, o ignora este aviso si ya lo pones en otro crate del proyecto. Pruébalo con tu CI.':
        'line {0}: {1} {2}: guidance only, it is not changed. It is requested without the `aws_lc_rs` feature (the `ring` provider has no ML-KEM): add `features = ["aws_lc_rs"]` or the `rustls-post-quantum` crate, or ignore this notice if you already do it in another crate of the project. Try it with your CI.',
    'línea {0}: {1}: solo guía, no se cambia. Revisa con el proveedor de la librería su plan postcuántico.':
        'line {0}: {1}: guidance only, it is not changed. Check the library vendor for its post-quantum plan.',
    'rustls (línea {0}): «{1}» → «{2}{3}»':
        'rustls (line {0}): «{1}» → «{2}{3}»',
    'Subir BouncyCastle a 1.79 puede cambiar APIs y paquetes que usa tu programa: pruébalo en la copia con tu CI antes de aplicar. pqc-scan no ejecuta pip, npm, mvn ni gradle.':
        'Moving BouncyCastle to 1.79 may change APIs and packages your program uses: try it on the copy with your CI before applying. pqc-scan does not run pip, npm, mvn or gradle.',
    'línea {0}: {1} {2}: la versión no es un número simple (rango, propiedad o `+`): solo guía, no se cambia. Súbela tú a {3} o más nueva.':
        'line {0}: {1} {2}: the version is not a plain number (range, property or `+`): guidance only, it is not changed. Raise it yourself to {3} or newer.',
    'línea {0}: {1}: solo guía, no se cambia. Es una librería Kyber (el borrador anterior a ML-KEM, obsoleto): cámbiala a mano por una con ML-KEM (FIPS 203).':
        'line {0}: {1}: guidance only, it is not changed. It is a Kyber library (the obsolete draft that preceded ML-KEM): replace it yourself with one that has ML-KEM (FIPS 203).',
    'línea {0}: {1}: solo guía, no se cambia. La familia jdk15on no recibe ML-KEM ni ML-DSA: cámbiala a mano a org.bouncycastle:bcprov-jdk18on {2} o más nueva (cambia el nombre del artefacto, no solo el número).':
        'line {0}: {1}: guidance only, it is not changed. The jdk15on family gets no ML-KEM or ML-DSA: change it yourself to org.bouncycastle:bcprov-jdk18on {2} or newer (the artifact name changes, not just the number).',
    'línea {0}: {1}: solo guía, no se cambia. Trae criptografía clásica y no hay una versión mínima postcuántica con fuente para subirla: revisa para qué la usas y planea el cambio a ML-KEM / ML-DSA (por ejemplo liboqs, o BouncyCastle 1.79+ en Java). Versión mínima: por confirmar.':
        'line {0}: {1}: guidance only, it is not changed. It brings classic cryptography and there is no sourced post-quantum minimum version to raise it to: check what you use it for and plan the move to ML-KEM / ML-DSA (for example liboqs, or BouncyCastle 1.79+ in Java). Minimum version: to be confirmed.',
    'se agrega X25519MLKEM768 a ecdh_curves':
        'adds X25519MLKEM768 to ecdh_curves',
    'se agrega X25519MLKEM768 a curvePreferences':
        'adds X25519MLKEM768 to curvePreferences',
    'No se encontró una lista de curvas que se pueda cambiar con seguridad; sigue la guía de la ficha.':
        'No list of curves was found that can be changed safely; follow the guidance in the rule card.',
    'Envoy 1.40.0 o más nuevo ya ofrece X25519MLKEM768 por defecto (changelogs/1.40.0.yaml); una lista `ecdh_curves` escrita a mano reemplaza ese valor por defecto. Desde qué versión de Envoy se puede escribir X25519MLKEM768 en la lista: por confirmar. Envoy tiene que estar compilado con BoringSSL reciente. Valida con `envoy --mode validate -c ARCHIVO` antes de recargar.':
        'Envoy 1.40.0 or newer already offers X25519MLKEM768 by default (changelogs/1.40.0.yaml); an `ecdh_curves` list written by hand replaces that default. From which Envoy version X25519MLKEM768 can be written in the list: to be confirmed. Envoy must be built with a recent BoringSSL. Validate with `envoy --mode validate -c FILE` before reloading.',
    'Traefik incorporó X25519MLKEM768 en v3.5.0 (que se pueda escribir en `curvePreferences` desde esa versión: por confirmar) y los demás nombres postcuánticos (SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024) desde v3.8.1 (CHANGELOG.md y docs/content/migrate/v3.md de traefik/traefik). Si no escribes `curvePreferences`, Traefik usa los valores por defecto de Go, que ya traen el híbrido. Las opciones TLS no se pueden poner en etiquetas (labels); solo `serversTransports`. Prueba con una copia de la configuración antes de aplicar.':
        'Traefik added X25519MLKEM768 in v3.5.0 (whether it can be written in `curvePreferences` since that version: to be confirmed) and the other post-quantum names (SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024) since v3.8.1 (CHANGELOG.md and docs/content/migrate/v3.md of traefik/traefik). If you do not write `curvePreferences`, Traefik uses the Go defaults, which already include the hybrid. TLS options cannot be set in labels; only `serversTransports` can. Test with a copy of the configuration before applying.',
    'Guía (no se cambia): con Istio 1.27 o más nuevo, `COMPLIANCE_POLICY=pqc` en pilot (y en ztunnel si usas ambient) exige TLS 1.3 y `X25519MLKEM768`; un `maxProtocolVersion` o `TLSMaxVersion` de TLS 1.2 o menos impide el híbrido.':
        'Guidance (not changed): with Istio 1.27 or newer, `COMPLIANCE_POLICY=pqc` on pilot (and on ztunnel if you use ambient) requires TLS 1.3 and `X25519MLKEM768`; a `maxProtocolVersion` or `TLSMaxVersion` of TLS 1.2 or lower prevents the hybrid.',
    'Linkerd: el proxy no tiene ninguna opción para elegir versión de TLS, cifrados ni grupos; no hay nada que cambiar en un manifiesto de Linkerd.':
        'Linkerd: the proxy has no option to choose TLS version, ciphers or groups; there is nothing to change in a Linkerd manifest.',
    'No aplico nada en tu malla: en Istio, `istioctl`/`kubectl apply` los haces tú; en Consul, `consul config write` lo haces tú.':
        'I apply nothing to your mesh: in Istio you run `istioctl`/`kubectl apply` yourself; in Consul you run `consul config write` yourself.',
    '`X25519MLKEM768` va primero y las curvas clásicas se quedan como respaldo. Solo cuenta si se negocia TLS 1.3: Istio acepta `ecdhCurves` de un Gateway desde 1.32.0 (en `meshConfig.tlsDefaults` solo para tráfico que no es ISTIO_MUTUAL) y Consul lo acepta en el config entry `mesh` desde 2.1.0. La versión mínima de Envoy que reconoce el nombre: por confirmar.':
        '`X25519MLKEM768` goes first and the classical curves stay as fallback. It only counts if TLS 1.3 is negotiated: Istio accepts a Gateway `ecdhCurves` since 1.32.0 (in `meshConfig.tlsDefaults` only for non-ISTIO_MUTUAL traffic) and Consul accepts it in the `mesh` config entry since 2.1.0. The minimum Envoy version that recognizes the name: to be confirmed.',
    'línea {0}: `{1}` no es una lista de una línea ni un bloque YAML: agrégale `{2}` al inicio a mano.':
        'line {0}: `{1}` is neither a one-line list nor a YAML block: add `{2}` at the start by hand.',
    'línea {0}: está bajo `meshMTLS`: Istio no respeta `ecdhCurves` ahí; no se cambia.':
        'line {0}: it is under `meshMTLS`: Istio does not respect `ecdhCurves` there; it is not changed.',
    '{0} (línea {1}): se agrega «{2}» al inicio de la lista':
        '{0} (line {1}): «{2}» is added at the start of the list',
    'línea {0}: {1}: solo guía, no se cambia (versión exacta, tag o SHA fijado). Cámbialo tú a OpenSSL 3.5.x y actualiza su hash si lo tiene.':
        'line {0}: {1}: guidance only, it is not changed (exact version, tag or pinned SHA). Change it yourself to OpenSSL 3.5.x and update its hash if it has one.',
    'En Conan se escribe `openssl/3.5.0` (la primera 3.5); qué versiones 3.5.x tiene tu Conan Center: por confirmar. Si usas `conan.lock`, vuelve a generarlo tú.':
        'In Conan you write `openssl/3.5.0` (the first 3.5); which 3.5.x versions your Conan Center has: to be confirmed. If you use `conan.lock`, generate it again yourself.',
    'openssl version (línea {0}): «{1}» → «{2}»':
        'openssl version (line {0}): «{1}» → «{2}»',
    'Subir OpenSSL a 3.5 puede romper la compilación o el comportamiento de tu programa (APIs retiradas, proveedores, ABI): pruébalo en la copia con tu CI antes de aplicar, y confirma que tu sistema, tu imagen o tu gestor de paquetes ofrece 3.5. pqc-scan no instala ni compila nada.':
        'Raising OpenSSL to 3.5 may break the build or the behavior of your program (removed APIs, providers, ABI): test it on the copy with your CI before applying, and confirm that your system, your image or your package manager offers 3.5. pqc-scan installs and builds nothing.',
    'openssl (línea {0}): «{1}» → «3.5.0»':
        'openssl (line {0}): «{1}» → «3.5.0»',
    'find_package(OpenSSL) (línea {0}): «{1}» → «3.5»':
        'find_package(OpenSSL) (line {0}): «{1}» → «3.5»',
    'pkg_check_modules (línea {0}): «openssl>={1}» → «openssl>=3.5»':
        'pkg_check_modules (line {0}): «openssl>={1}» → «openssl>=3.5»',
    'openssl version>= (línea {0}): «{1}» → «3.5.0»':
        'openssl version>= (line {0}): «{1}» → «3.5.0»',
    'openssl (línea {0}): «{1}» → «{2}»':
        'openssl (line {0}): «{1}» → «{2}»',
    '{0}: «{1}» → «{2}»':
        '{0}: «{1}» → «{2}»',
    'X25519MLKEM768 requiere que el controlador ingress-nginx use una imagen con OpenSSL 3.5+. Los clientes viejos siguen entrando con X25519/P-256.':
        'X25519MLKEM768 requires the ingress-nginx controller to use an image with OpenSSL 3.5+. Old clients keep connecting with X25519/P-256.',
    'Estos campos son del ConfigMap del controlador ingress-nginx (confirmado en su documentación, configmap.md). Valida con `kubectl apply --dry-run=server -f ARCHIVO`; el cambio afecta a TODOS los Ingress del controlador.':
        "These fields belong to the ConfigMap of the ingress-nginx controller (confirmed in its documentation, configmap.md). Validate with `kubectl apply --dry-run=server -f FILE`; the change affects ALL the controller's Ingress objects.",
    'No se edita: {0}. La documentación de ingress-nginx no lista `ssl-protocols` ni `ssl-ecdh-curve` como anotaciones de Ingress (solo `ssl-ciphers` y `ssl-prefer-server-ciphers`): son campos del ConfigMap del controlador (`data:`). Pásalos ahí con tu ConfigMap y vuelve a correr `arreglar`.':
        "Not edited: {0}. The ingress-nginx documentation does not list `ssl-protocols` or `ssl-ecdh-curve` as Ingress annotations (only `ssl-ciphers` and `ssl-prefer-server-ciphers`): they are fields of the controller's ConfigMap (`data:`). Put them there with your ConfigMap and run `arreglar` again.",
    'cert-manager (solo guía, NO se aplica solo): {0}. Cambiar `privateKey.algorithm` o `size` cambia la llave: cert-manager emite un certificado nuevo y, según `rotationPolicy`, rota la llave. Hazlo a mano en una ventana de cambio, con respaldo del Secret y probando los clientes. Qué algoritmo postcuántico acepta tu autoridad certificadora y desde qué versión de cert-manager: por confirmar.':
        'cert-manager (guidance only, NOT applied automatically): {0}. Changing `privateKey.algorithm` or `size` changes the key: cert-manager issues a new certificate and, depending on `rotationPolicy`, rotates the key. Do it by hand in a change window, with a backup of the Secret and testing the clients. Which post-quantum algorithm your certificate authority accepts and from which cert-manager version: to be confirmed.',
    'Recarga con la herramienta de tu instalación (los cambios de TLS en PostgreSQL pueden pedir reinicio: revisa la documentación de tu versión).':
        "Reload with your installation's tool (TLS changes in PostgreSQL may need a restart: check the documentation of your version).",
    '`ssl_groups` (grupos híbridos) existe en la rama de desarrollo y su versión está por confirmar: no se escribe solo; a mano.':
        '`ssl_groups` (hybrid groups) exists in the development branch and its version is to be confirmed: it is not written automatically; do it by hand.',
    'Recarga tú el servicio (no lo recargo yo) y prueba con un cliente viejo en un ambiente de pruebas: quien solo hable TLS 1.0/1.1 dejará de conectar.':
        'Reload the service yourself (I do not) and test with an old client in a test environment: anyone who only speaks TLS 1.0/1.1 will stop connecting.',
    'Redis solo lee `tls-protocols` al arrancar: reinicia tú el servicio; los clientes que solo hablen TLS 1.0/1.1 dejarán de conectar.':
        'Redis only reads `tls-protocols` at start-up: restart the service yourself; clients that only speak TLS 1.0/1.1 will stop connecting.',
    '`tls-groups` (grupos híbridos): la versión de Redis que lo introdujo está por confirmar; no se escribe solo, a mano.':
        '`tls-groups` (hybrid groups): the Redis version that introduced it is to be confirmed; it is not written automatically, do it by hand.',
    '{0} (línea {1}): «{2}» → «{3}»':
        '{0} (line {1}): «{2}» → «{3}»',
    'Sintaxis: `>=TLSv1.2` existe desde Postfix 3.6; en versiones anteriores se usa la forma `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1`. {0}':
        'Syntax: `>=TLSv1.2` exists since Postfix 3.6; in earlier versions the form `!SSLv2, !SSLv3, !TLSv1, !TLSv1.1` is used. {0}',
    'Si `master.cf` tiene `-o smtpd_tls_protocols=...` (o `-o smtpd_tls_mandatory_protocols=...`), eso manda sobre este archivo y aquí no se toca: revísalo. Prueba con `postfix check` antes de recargar.':
        'If `master.cf` has `-o smtpd_tls_protocols=...` (or `-o smtpd_tls_mandatory_protocols=...`), that takes precedence over this file and it is not touched here: check it. Test with `postfix check` before reloading.',
    'Curvas/grupos híbridos (`tls_eecdh_auto_curves`, desde Postfix 3.10 con OpenSSL 3.0+ acepta KEMs): depende de tu OpenSSL; no se escribe solo, a mano.':
        'Hybrid curves/groups (`tls_eecdh_auto_curves`, since Postfix 3.10 with OpenSSL 3.0+ it accepts KEMs): it depends on your OpenSSL; it is not written automatically, do it by hand.',
    'ssl_min_protocol: (nuevo) «TLSv1.2» junto a `ssl` (en Dovecot 2.3 el valor por defecto es TLSv1)':
        'ssl_min_protocol: (new) «TLSv1.2» next to `ssl` (in Dovecot 2.3 the default value is TLSv1)',
    'Prueba con `doveconf -n` antes de recargar. El ajuste de curvas/grupos de Dovecot está por confirmar: no se escribe solo, a mano.':
        'Test with `doveconf -n` before reloading. The curves/groups setting of Dovecot is to be confirmed: it is not written automatically, do it by hand.',
    'tls_version (línea {0}): «{1}» → «{2}»':
        'tls_version (line {0}): «{1}» → «{2}»',
    'MariaDB lee `tls_version` al arrancar: reinicia tú el servicio. Si no pones `tls_version`, MariaDB ya usa TLSv1.2 y TLSv1.3 por defecto (por eso no se agrega la línea).':
        'MariaDB reads `tls_version` at start-up: restart the service yourself. If you do not set `tls_version`, MariaDB already uses TLSv1.2 and TLSv1.3 by default (that is why the line is not added).',
    'Solo para MariaDB. Si tu servidor es MySQL, no uses este arreglo: el nombre y los valores de `tls_version` de MySQL no están confirmados en este proyecto y `require_secure_transport` (solo MySQL) es decisión a mano.':
        "For MariaDB only. If your server is MySQL, do not use this fix: the name and values of MySQL's `tls_version` are not confirmed in this project and `require_secure_transport` (MySQL only) is a decision to make by hand.",
    '{0} (línea {1}): agrega {2}':
        '{0} (line {1}): adds {2}',
    'Puede romper conexiones con sistemas viejos: quien solo hable TLS 1.0/1.1 o presente certificados con SHA-1 o llaves RSA menores de 2048 bits dejará de conectar. Pruébalo primero con `--copia` en un ambiente de pruebas.':
        'It may break connections with old systems: anyone who only speaks TLS 1.0/1.1 or presents certificates with SHA-1 or RSA keys smaller than 2048 bits will stop connecting. Try it first with `--copia` in a test environment.',
    'Java lee `java.security` al arrancar la máquina virtual: reinicia tú las aplicaciones (no lo hago yo). Si usas `-Djava.security.properties=...`, ese archivo puede reemplazar o sumar a esta lista.':
        'Java reads `java.security` when the virtual machine starts: restart the applications yourself (I do not). If you use `-Djava.security.properties=...`, that file may replace or add to this list.',
    'ssl_min_protocol_version: (nuevo) «{0}» junto a `ssl = on`':
        'ssl_min_protocol_version: (new) «{0}» next to `ssl = on`',
    'tls-protocols (línea {0}): «{1}» → «"TLSv1.2 TLSv1.3"»':
        'tls-protocols (line {0}): «{1}» → «"TLSv1.2 TLSv1.3"»',
    'línea {0}: `{1}` tiene un valor que no sé juzgar («{2}»): revísalo a mano.':
        'line {0}: `{1}` has a value I cannot judge («{2}»): check it by hand.',
    '{0}: (nuevo) «{1}»':
        '{0}: (new) «{1}»',
    'No encontré `smtpd_tls_security_level` ni las opciones de protocolos: no agrego nada. ¿Este main.cf tiene TLS de entrada?':
        'I did not find `smtpd_tls_security_level` or the protocol options: I add nothing. Does this main.cf have inbound TLS?',
    'línea {0}: `ssl_protocols` es el nombre viejo (Dovecot lo reemplazó por `ssl_min_protocol` en 2.3): revísalo a mano.':
        'line {0}: `ssl_protocols` is the old name (Dovecot replaced it with `ssl_min_protocol` in 2.3): check it by hand.',
    'línea {0}: `require_secure_transport` no existe en MariaDB (es de MySQL): no obliga a usar TLS. En MariaDB exige TLS por usuario (`REQUIRE SSL` en `CREATE USER`/`ALTER USER`); es decisión a mano y no se escribe aquí.':
        'line {0}: `require_secure_transport` does not exist in MariaDB (it is a MySQL setting): it does not force TLS. In MariaDB, require TLS per user (`REQUIRE SSL` in `CREATE USER`/`ALTER USER`); it is a decision to make by hand and it is not written here.',
    'línea {0}: `tls_version` tiene un valor que no reconozco («{1}»): revísalo a mano.':
        'line {0}: `tls_version` has a value I do not recognize («{1}»): check it by hand.',
    '`{0}` no está en este archivo: no la agrego (un valor nuevo REEMPLAZA la lista completa del JDK y quitaría el resto de las entradas). Si la quieres, cópiala desde el `java.security` de tu JDK y vuelve a correr `arreglar java`.':
        "`{0}` is not in this file: I do not add it (a new value REPLACES the JDK's whole list and would drop the rest of the entries). If you want it, copy it from your JDK's `java.security` and run `arreglar java` again.",
    '`{0}` aparece {1} veces: en java.security vale la última; solo se revisa y cambia esa.':
        '`{0}` appears {1} times: in java.security the last one wins; only that one is checked and changed.',
    'línea {0}: `ssl_min_protocol_version` tiene un valor que no reconozco («{1}»): revísalo a mano.':
        'line {0}: `ssl_min_protocol_version` has a value I do not recognize («{1}»): check it by hand.',
    '`ssl` está apagado: primero activa TLS (certificado y llave del servidor); no agrego nada solo.':
        '`ssl` is off: first turn on TLS (server certificate and key); I add nothing on my own.',
    'No encontré `ssl = on` ni `ssl_min_protocol_version`: no agrego nada. (El valor por defecto de PostgreSQL es TLSv1.2.)':
        "I did not find `ssl = on` or `ssl_min_protocol_version`: I add nothing. (PostgreSQL's default value is TLSv1.2.)",
    'línea {0}: `ssl_min_protocol` tiene un valor que no reconozco («{1}»): revísalo a mano.':
        'line {0}: `ssl_min_protocol` has a value I do not recognize («{1}»): check it by hand.',
    'línea {0}: `tls_version` con «{1}» está {2}, que no es una sección del servidor ([mysqld], [mariadb], [mariadbd], [server]): no lo toco.':
        'line {0}: `tls_version` with «{1}» is {2}, which is not a server section ([mysqld], [mariadb], [mariadbd], [server]): I do not touch it.',
    'ssl_min_protocol_version (línea {0}): «{1}» → «{2}»':
        'ssl_min_protocol_version (line {0}): «{1}» → «{2}»',
    'ssl_min_protocol (línea {0}): «{1}» → «TLSv1.2»':
        'ssl_min_protocol (line {0}): «{1}» → «TLSv1.2»',
    '{0} (línea {1}): «RSA keySize < {2}» → «RSA keySize < 2048»':
        '{0} (line {1}): «RSA keySize < {2}» → «RSA keySize < 2048»',
    'se agrega KexAlgorithms {0}':
        'adds KexAlgorithms {0}',
    'Hay `Include`: sus archivos no se tocaron (revísalos con este mismo comando).':
        'There is an `Include`: its files were not touched (check them with this same command).',
    'Requiere OpenSSH {0} o más nuevo en el servidor (y en el cliente que se conecte): con una versión anterior sshd no arranca por no conocer mlkem768x25519-sha256. Con OpenSSH 10.0 o más nuevo mlkem768x25519-sha256 ya es el predeterminado. Revisa con `ssh -V` y valida con `sshd -t -f ARCHIVO`.':
        'Requires OpenSSH {0} or newer on the server (and on the client that connects): with an earlier version sshd does not start because it does not know mlkem768x25519-sha256. With OpenSSH 10.0 or newer mlkem768x25519-sha256 is already the default. Check with `ssh -V` and validate with `sshd -t -f FILE`.',
    'SEGURIDAD: NO cierres la sesión SSH actual hasta probar que puedes entrar con otra sesión nueva. Si algo falla, vuelve con `--deshacer` desde la sesión que dejaste abierta. Recarga tú sshd (no lo recargo yo): `systemctl reload sshd`.':
        'SAFETY: do NOT close the current SSH session until you have tested that you can log in with another new session. If something fails, go back with `--deshacer` from the session you left open. Reload sshd yourself (I do not): `systemctl reload sshd`.',
    'Hay `Include`: ssh usa el PRIMER valor que encuentra; si un archivo incluido ya define estas palabras, ese gana. Corre este mismo comando sobre ese archivo y comprueba con `ssh -G HOST`.':
        'There is an `Include`: ssh uses the FIRST value it finds; if an included file already defines these keywords, that one wins. Run this same command on that file and check with `ssh -G HOST`.',
    'Requiere el cliente OpenSSH {0} o más nuevo (con uno anterior, ssh no arranca por no conocer mlkem768x25519-sha256). Con OpenSSH 10.0 o más nuevo ya es el predeterminado del cliente.':
        "Requires the OpenSSH client {0} or newer (with an earlier one, ssh does not start because it does not know mlkem768x25519-sha256). With OpenSSH 10.0 or newer it is already the client's default.",
    'Servidores viejos pueden dejar de conectar: los que solo ofrecen diffie-hellman-group1/group14-sha1, o que solo tienen llave de host ssh-rsa o ssh-dss, o que solo aceptan tu llave RSA con SHA-1. El respaldo curve25519 sigue disponible. Prueba con `ssh -G HOST` y entrando a tus servidores desde otra terminal; si alguno falla, agrega un bloque `Host ese-servidor` ANTES de `Host *` con los valores que necesite.':
        'Old servers may stop connecting: those that only offer diffie-hellman-group1/group14-sha1, or that only have an ssh-rsa or ssh-dss host key, or that only accept your RSA key with SHA-1. The curve25519 fallback stays available. Test with `ssh -G HOST` and by logging in to your servers from another terminal; if one fails, add a `Host that-server` block BEFORE `Host *` with the values it needs.',
    '`{0}` quedaría vacío (línea {1}): no lo cambié; revísalo a mano.':
        '`{0}` would end up empty (line {1}): I did not change it; check it by hand.',
    'Tu KexAlgorithms usa «+»: se suma a los valores por defecto de OpenSSH; con OpenSSH 10.0 o más nuevo ya incluyen mlkem768x25519-sha256 primero.':
        "Your KexAlgorithms uses «+»: it is added to OpenSSH's default values; with OpenSSH 10.0 or newer they already include mlkem768x25519-sha256 first.",
    'Hay `Include`: sshd usa el PRIMER valor que encuentra. Si un archivo incluido ya define KexAlgorithms, ese gana: corre este mismo comando sobre ese archivo y comprueba con `sshd -T | grep -i kexalgorithms`.':
        'There is an `Include`: sshd uses the FIRST value it finds. If an included file already defines KexAlgorithms, that one wins: run this same command on that file and check with `sshd -T | grep -i kexalgorithms`.',
    'Hay `{0}` en un bloque `Host` específico o `Match` (línea {1}): no lo toqué; revísalo a mano.':
        'There is `{0}` in a specific `Host` block or `Match` (line {1}): I did not touch it; check it by hand.',
    'Hay `{0}` dentro de un bloque Match (línea {1}): no lo toqué; revísalo a mano.':
        'There is `{0}` inside a Match block (line {1}): I did not touch it; check it by hand.',
    'se agrega ssl-default-bind-options ssl-min-ver TLSv1.2 en `global`':
        'adds ssl-default-bind-options ssl-min-ver TLSv1.2 in `global`',
    'ssl_ecdh_curve: «{0}» → «{1}»':
        'ssl_ecdh_curve: «{0}» → «{1}»',
    'Requiere nginx compilado con OpenSSL 3.5 o más nuevo. Revisa con `nginx -V`. Si `nginx -t` falla con un error de «curves»/«groups», tu OpenSSL es más viejo: usa --deshacer.':
        'Requires nginx built with OpenSSL 3.5 or newer. Check with `nginx -V`. If `nginx -t` fails with a «curves»/«groups» error, your OpenSSL is older: use --deshacer.',
    'Antes de recargar: `nginx -t && nginx -s reload`.':
        'Before reloading: `nginx -t && nginx -s reload`.',
    'SSLOpenSSLConfCmd {0}: «{1}» → «{2}»':
        'SSLOpenSSLConfCmd {0}: «{1}» → «{2}»',
    'Requiere Apache httpd 2.4.8 o más nuevo (existe `SSLOpenSSLConfCmd`) con mod_ssl compilado contra OpenSSL 3.5 o más nuevo (de ahí viene X25519MLKEM768; `+TLSv1.3` pide OpenSSL 1.1.1+). `Groups` y `Curves` son comandos válidos de SSL_CONF (en 3.5 los nombres no distinguen mayúsculas). Ojo: `Groups` reemplaza la lista por defecto de OpenSSL. Fuentes: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html y https://docs.openssl.org/master/man3/SSL_CONF_cmd/. Revisa con `apachectl -t` (o `apache2ctl -t`) antes de recargar.':
        "Requires Apache httpd 2.4.8 or newer (`SSLOpenSSLConfCmd` exists) with mod_ssl built against OpenSSL 3.5 or newer (that is where X25519MLKEM768 comes from; `+TLSv1.3` needs OpenSSL 1.1.1+). `Groups` and `Curves` are valid SSL_CONF commands (in 3.5 the names are case-insensitive). Note: `Groups` replaces OpenSSL's default list. Sources: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html and https://docs.openssl.org/master/man3/SSL_CONF_cmd/. Check with `apachectl -t` (or `apache2ctl -t`) before reloading.",
    'se quita «curves {0}» (bloqueaba X25519MLKEM768)':
        'removes «curves {0}» (it blocked X25519MLKEM768)',
    'Requiere Caddy 2.10 o más nuevo (compilado con Go 1.24+). Revisa con `caddy version` y valida con `caddy validate --config Caddyfile` antes de recargar.':
        'Requires Caddy 2.10 or newer (built with Go 1.24+). Check with `caddy version` and validate with `caddy validate --config Caddyfile` before reloading.',
    'No hay curvas forzadas. Caddy 2.10+ ya ofrece X25519MLKEM768 por defecto; solo confirma tu versión con `caddy version`.':
        'No curves are forced. Caddy 2.10+ already offers X25519MLKEM768 by default; just confirm your version with `caddy version`.',
    'Requiere HAProxy enlazado con OpenSSL 3.5+ (si no, no arranca o ignora X25519MLKEM768): HAProxy pasa la lista tal cual a OpenSSL y su manual solo da el ejemplo `X25519:P-256`. Versiones: `curves` en `bind` desde 1.8, `ssl-default-bind-curves` desde 2.2, `ssl-min-ver` (también en `ssl-default-bind-options`) desde 1.8 y su valor por defecto es TLSv1.2 en 2.8 y 3.x. Fuente: https://docs.haproxy.org/ (doc/configuration.txt de https://github.com/haproxy/haproxy). Valida con `haproxy -c -f ARCHIVO` antes de recargar.':
        'Requires HAProxy linked with OpenSSL 3.5+ (otherwise it does not start or ignores X25519MLKEM768): HAProxy passes the list as is to OpenSSL and its manual only gives the example `X25519:P-256`. Versions: `curves` in `bind` since 1.8, `ssl-default-bind-curves` since 2.2, `ssl-min-ver` (also in `ssl-default-bind-options`) since 1.8 and its default value is TLSv1.2 in 2.8 and 3.x. Source: https://docs.haproxy.org/ (doc/configuration.txt of https://github.com/haproxy/haproxy). Validate with `haproxy -c -f FILE` before reloading.',
    'Hay un listener HTTPS/TLS sin `ssl_policy`: AWS usa una política vieja por defecto en Terraform; requiere elegir política a mano. ALB (HTTPS): «ELBSecurityPolicy-TLS13-1-2-PQ-2025-09»; NLB (TLS): «ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09».':
        'There is an HTTPS/TLS listener without `ssl_policy`: AWS uses an old policy by default in Terraform; you must choose a policy by hand. ALB (HTTPS): «ELBSecurityPolicy-TLS13-1-2-PQ-2025-09»; NLB (TLS): «ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09».',
    'Fuente de las equivalencias: AWS, "Security policies for your Application Load Balancer": https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html':
        'Source of the equivalences: AWS, "Security policies for your Application Load Balancer": https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html',
    'Revisa con `terraform plan` y pruébalo primero en un ambiente de pruebas.':
        'Check with `terraform plan` and try it first in a test environment.',
    'ssl_protocols: «{0}» → «TLSv1.2 TLSv1.3» (se quitan SSL/TLS 1.0/1.1)':
        'ssl_protocols: «{0}» → «TLSv1.2 TLSv1.3» (SSL/TLS 1.0/1.1 are removed)',
    'se agrega ssl_ecdh_curve {0} en {1} lugar(es)':
        'adds ssl_ecdh_curve {0} in {1} place(s)',
    'No encontré ssl_protocols ni ssl_certificate_key: ¿este archivo tiene TLS?':
        'I did not find ssl_protocols or ssl_certificate_key: does this file have TLS?',
    'SSLProtocol: «{0}» → «-all +TLSv1.2 +TLSv1.3»':
        'SSLProtocol: «{0}» → «-all +TLSv1.2 +TLSv1.3»',
    'se agrega SSLOpenSSLConfCmd Groups {0} en {1} lugar(es)':
        'adds SSLOpenSSLConfCmd Groups {0} in {1} place(s)',
    'No encontré SSLProtocol ni SSLCertificateFile: ¿este archivo tiene TLS?':
        'I did not find SSLProtocol or SSLCertificateFile: does this file have TLS?',
    'bind … curves: «{0}» → «{1}»':
        'bind … curves: «{0}» → «{1}»',
    'No hay sección `global`: agrega a mano `ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1`.':
        'There is no `global` section: add `ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1` by hand.',
    'se agrega ssl-default-bind-curves {0} en `global`':
        'adds ssl-default-bind-curves {0} in `global`',
    'ssl_policy: «{0}» → «{1}» (misma política con ML-KEM híbrido)':
        'ssl_policy: «{0}» → «{1}» (same policy with hybrid ML-KEM)',
    'se agrega ssl_protocols TLSv1.2 TLSv1.3':
        'adds ssl_protocols TLSv1.2 TLSv1.3',
    'se agrega SSLProtocol -all +TLSv1.2 +TLSv1.3':
        'adds SSLProtocol -all +TLSv1.2 +TLSv1.3',
    'ssl-min-ver: versión vieja → TLSv1.2':
        'ssl-min-ver: old version → TLSv1.2',
    'ssl-default-bind-curves: «{0}» → «{1}»':
        'ssl-default-bind-curves: «{0}» → «{1}»',
    'ssl_policy usa una variable («{0}»): requiere elegir política a mano; cámbiala donde se define.':
        'ssl_policy uses a variable («{0}»): you must choose a policy by hand; change it where it is defined.',
    'ssl_policy: «{0}» → «{1}» (política PQ recomendada; NO es equivalente exacta)':
        'ssl_policy: «{0}» → «{1}» (recommended PQ policy; it is NOT an exact equivalent)',
    '«{0}» no tiene equivalente -PQ- directo. «{1}» es la recomendada por AWS, pero CAMBIA la versión mínima de TLS (TLS 1.2 como mínimo, con TLS 1.3) y la lista de cifrados: los clientes viejos (TLS 1.0/1.1 o cifrados antiguos) dejarán de conectarse. Pruébalo con tus clientes reales en un ambiente de pruebas antes de aplicar.':
        '«{0}» has no direct -PQ- equivalent. «{1}» is the one AWS recommends, but it CHANGES the minimum TLS version (TLS 1.2 at least, with TLS 1.3) and the cipher list: old clients (TLS 1.0/1.1 or old ciphers) will stop connecting. Test it with your real clients in a test environment before applying.',
    '«{0}» no tiene equivalente -PQ- directo y no puedo saber si el listener es de ALB o NLB: requiere elegir política a mano. ALB (HTTPS): «ELBSecurityPolicy-TLS13-1-2-PQ-2025-09»; NLB (TLS): «ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09».':
        '«{0}» has no direct -PQ- equivalent and I cannot know whether the listener is an ALB or an NLB: you must choose a policy by hand. ALB (HTTPS): «ELBSecurityPolicy-TLS13-1-2-PQ-2025-09»; NLB (TLS): «ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09».',
    '`groups` (confirmado en la documentación de Tomcat): existe desde Tomcat 9.0.110, 10.1.47 y 11.0.12; en una versión más vieja no se aplica: actualiza antes. Los nombres distinguen mayúsculas y minúsculas. Si no se define, vale la propiedad de sistema `jdk.tls.namedGroups`.':
        '`groups` (confirmed in the Tomcat documentation): it exists since Tomcat 9.0.110, 10.1.47 and 11.0.12; in an older version it is not applied: update first. The names are case-sensitive. If it is not defined, the system property `jdk.tls.namedGroups` applies.',
    'Qué librería manda: con los conectores NIO/NIO2 (JSSE) decide el JDK; X25519MLKEM768 está en JSSE desde JDK 27 (con un JDK anterior el grupo se ignora y se usan los clásicos). Con el conector OpenSSL hace falta OpenSSL 3.5 o más nuevo. Comprueba después con `pqc-scan red HOST:8443`.':
        'Which library decides: with the NIO/NIO2 connectors (JSSE) the JDK decides; X25519MLKEM768 is in JSSE since JDK 27 (with an earlier JDK the group is ignored and the classical ones are used). With the OpenSSL connector you need OpenSSL 3.5 or newer. Check afterwards with `pqc-scan red HOST:8443`.',
    'Los nombres clásicos de la lista (`x25519`, `secp256r1`) son los de JSSE; con el conector OpenSSL el nombre equivalente puede ser otro: por confirmar. Valida la copia y prueba en un Tomcat de pruebas antes de reiniciar (lo reinicias tú).':
        'The classical names in the list (`x25519`, `secp256r1`) are the JSSE ones; with the OpenSSL connector the equivalent name may be different: to be confirmed. Validate the copy and test on a test Tomcat before restarting (you restart it yourself).',
    'SSLHostConfig (línea {0}) groups: «{1}» → «{2}»':
        'SSLHostConfig (line {0}) groups: «{1}» → «{2}»',
    '{0} `<SSLHostConfig>` sin `protocols`: no agrego nada solo; sin él Tomcat usa `all` (incluye TLS 1.0 y 1.1): decide tú el valor.':
        '{0} `<SSLHostConfig>` without `protocols`: I add nothing on my own; without it Tomcat uses `all` (which includes TLS 1.0 and 1.1): you decide the value.',
    'SSLHostConfig (línea {0}) groups: (nuevo) «{1}»':
        'SSLHostConfig (line {0}) groups: (new) «{1}»',
    'SSLHostConfig (línea {0}) protocols: «{1}» → «{2}»':
        'SSLHostConfig (line {0}) protocols: «{1}» → «{2}»',
    'proposals (línea {0}): «{1}» → «{2}»':
        'proposals (line {0}): «{1}» → «{2}»',
    'Requiere strongSwan 6.0 o más nuevo en AMBOS extremos (NEWS: varios intercambios, RFC 9370, y ML-KEM con los plugins `ml`, `botan`, `wolfssl` u `openssl`; con `openssl` 3.5+ desde 6.0.2). Si el otro extremo no lo soporta, la propuesta clásica sigue sirviendo porque no se quitó. Recarga tú con `swanctl --load-all` (no lo hago yo) y prueba con una conexión de prueba.':
        'Requires strongSwan 6.0 or newer on BOTH ends (NEWS: several exchanges, RFC 9370, and ML-KEM with the `ml`, `botan`, `wolfssl` or `openssl` plugins; with `openssl` 3.5+ since 6.0.2). If the other end does not support it, the classical proposal still works because it was not removed. Reload yourself with `swanctl --load-all` (I do not) and test with a test connection.',
    '`esp_proposals` no se toca (solo `proposals` de IKE).':
        '`esp_proposals` is not touched (only IKE `proposals`).',
    'Si `tls-groups` no está en el archivo, no lo agrego: qué lista usa tu OpenVPN por defecto con OpenSSL 3.5 está por confirmar (V4); para fijarlo a mano: `tls-groups {0}:X25519:secp256r1`. `tls-version-min` ausente ya vale 1.2 desde OpenVPN 2.6.0.':
        'If `tls-groups` is not in the file, I do not add it: which list your OpenVPN uses by default with OpenSSL 3.5 is to be confirmed (V4); to set it by hand: `tls-groups {0}:X25519:secp256r1`. A missing `tls-version-min` already means 1.2 since OpenVPN 2.6.0.',
    'OpenVPN lee el archivo al arrancar: reinicia tú el servicio o el cliente (no lo hago yo).':
        'OpenVPN reads the file at start-up: restart the service or the client yourself (I do not).',
    'línea {0}: `default` usa las propuestas de fábrica de tu strongSwan: no se cambia solo. Escribe tus propuestas con `-ke1_{1}` si las quieres explícitas.':
        'line {0}: `default` uses the factory proposals of your strongSwan: it is not changed automatically. Write your proposals with `-ke1_{1}` if you want them explicit.',
    'línea {0}: hay un grupo modp de menos de 2048 bits (rojo). Agregar ML-KEM NO lo quita: cámbialo tú por `x25519` o `ecp256` cuando el otro extremo lo acepte.':
        'line {0}: there is a modp group smaller than 2048 bits (red). Adding ML-KEM does NOT remove it: change it yourself to `x25519` or `ecp256` when the other end accepts it.',
    '`tls-groups` con X25519MLKEM768 necesita OpenSSL 3.5+ en AMBOS extremos (con otra biblioteca TLS el nombre cambia: wolfSSL usa `X25519_ML_KEM_768`); si tu OpenVPN no lo conoce, no arranca o descarta el grupo. Revisa con `openvpn --show-groups`. La versión de OpenVPN que lo acepta: por confirmar (POR-CONFIRMAR §28, V5).':
        '`tls-groups` with X25519MLKEM768 needs OpenSSL 3.5+ on BOTH ends (with another TLS library the name changes: wolfSSL uses `X25519_ML_KEM_768`); if your OpenVPN does not know it, it does not start or drops the group. Check with `openvpn --show-groups`. The OpenVPN version that accepts it: to be confirmed (POR-CONFIRMAR §28, V5).',
    'línea {0}: quitar BF-CBC/DES puede dejar fuera a clientes o servidores viejos que solo lo hablen: actualiza esos extremos o pruébalo antes con `--copia`.':
        'line {0}: removing BF-CBC/DES may lock out old clients or servers that only speak it: update those ends or test it first with `--copia`.',
    'línea {0} (ipsec.conf `ike=`): solo guía. Para agregar ML-KEM, cada propuesta clásica llevaría al final `-ke1_{1}` (ej. «{2}»). Que `ipsec.conf` acepte el prefijo `keX_` está por confirmar (POR-CONFIRMAR §28, V1: su manual no lo menciona; `swanctl.conf` sí). Lo más seguro es pasar a `swanctl.conf`.':
        'line {0} (ipsec.conf `ike=`): guidance only. To add ML-KEM, each classical proposal would end with `-ke1_{1}` (e.g. «{2}»). Whether `ipsec.conf` accepts the `keX_` prefix is to be confirmed (POR-CONFIRMAR §28, V1: its manual does not mention it; `swanctl.conf` does). The safest is to move to `swanctl.conf`.',
    'línea {0}: la propuesta «{1}» no trae un grupo clásico reconocible: no la toco.':
        'line {0}: the proposal «{1}» has no recognizable classical group: I do not touch it.',
    'Solo guía: pqc-scan no edita tu kubeconfig. En el cluster NOMBRE_DEL_CLUSTER quita `insecure-skip-tls-verify: true` (con eso, kubectl no comprueba quién responde y alguien en medio podría hacerse pasar por tu cluster).':
        'Guidance only: pqc-scan does not edit your kubeconfig. In cluster NOMBRE_DEL_CLUSTER remove `insecure-skip-tls-verify: true` (with it, kubectl does not check who answers and someone in the middle could impersonate your cluster).',
    'Pon en su lugar la CA del cluster: `certificate-authority` (ruta a un archivo .crt/.pem) o `certificate-authority-data` (el mismo certificado en base64). Consigue esa CA por un canal de confianza (tu proveedor del cluster, tu equipo de TI o el repositorio de tu empresa) y NO la bajes del mismo servidor sin comprobar su huella SHA-256 por otro medio: si la tomas sin comprobar, aceptas lo que el servidor te diga.':
        'Put the cluster CA in its place: `certificate-authority` (path to a .crt/.pem file) or `certificate-authority-data` (the same certificate in base64). Get that CA through a trusted channel (your cluster provider, your IT team or your company repository) and do NOT download it from the same server without checking its SHA-256 fingerprint by another means: if you take it unchecked, you accept whatever the server tells you.',
    'Si el certificado del cluster no está emitido para el nombre o la dirección de `server`, usa `tls-server-name` con el nombre que sí trae el certificado, en vez de apagar la verificación.':
        'If the cluster certificate is not issued for the name or address in `server`, use `tls-server-name` with the name the certificate does carry, instead of turning verification off.',
    'No dejes `insecure-skip-tls-verify` junto con la CA: quítalo. Los nombres exactos de `kubectl config set-cluster` están por confirmar, así que no se sugiere ningún comando: edita el kubeconfig con tu editor o con el flujo de tu empresa.':
        "Do not leave `insecure-skip-tls-verify` next to the CA: remove it. The exact names of `kubectl config set-cluster` are still to be confirmed, so no command is suggested: edit the kubeconfig with your editor or your company's workflow.",
    'Después prueba con una orden de solo lectura (por ejemplo `kubectl get ns`) y vuelve a escanear con `pqc-scan red --desde TU-KUBECONFIG`: PQC-K8S-001 ya no debe salir. Respalda el archivo antes y no lo compartas: trae credenciales.':
        'Then test with a read-only command (for example `kubectl get ns`) and scan again with `pqc-scan red --desde YOUR-KUBECONFIG`: PQC-K8S-001 must no longer appear. Back up the file first and do not share it: it holds credentials.',
}

# Mensajes de codigo.py (sugerencias de código) y sus guías; mismas reglas que MENSAJES.
MENSAJES_CODIGO: dict[str, str] = {
    'Go 1.24 o más nuevo (fuente: tag go1.24.0 de golang/go; project docs, R19.16): `tls.X25519MLKEM768` existe desde Go 1.24 y `crypto/tls` YA lo incluye por defecto cuando `CurvePreferences` está vacío. Con un Go anterior este código no compila.':
        'Go 1.24 or newer (source: tag go1.24.0 of golang/go; project docs, R19.16): `tls.X25519MLKEM768` exists since Go 1.24 and `crypto/tls` ALREADY includes it by default when `CurvePreferences` is empty. With an older Go this code does not compile.',
    'Una lista explícita en `CurvePreferences` lo EXCLUYE si no lo nombras (doc de `Config.CurvePreferences`); el orden de la lista se ignora: Go elige con su propio orden de preferencia, así que basta con incluirlo. La alternativa más simple es borrar `CurvePreferences`.':
        'An explicit list in `CurvePreferences` EXCLUDES it unless you name it (doc of `Config.CurvePreferences`); the order of the list is ignored: Go picks with its own preference order, so including it is enough. The simplest alternative is to delete `CurvePreferences`.',
    'Si el `go.mod` de tu módulo dice `go 1.23` o menos, `GODEBUG=tlsmlkem=0` es el valor por defecto (tabla `internal/godebugs`: `tlsmlkem`, `Changed: 24, Old: "0"`): con ese go.mod hay que subir la directiva `go` a 1.24 para que el híbrido vuelva a ser el valor por defecto.':
        'If your module\'s `go.mod` says `go 1.23` or less, `GODEBUG=tlsmlkem=0` is the default (table `internal/godebugs`: `tlsmlkem`, `Changed: 24, Old: "0"`): with that go.mod you must raise the `go` directive to 1.24 for the hybrid to be the default again.',
    "Node con OpenSSL 3.5 (fuente: `deps/openssl/openssl/VERSION.dat` de nodejs/node en cada tag; project docs, R19.16): la primera versión de cada línea es 22.20.0, 24.5.0 y 25.0.0 (la línea 20 se quedó en OpenSSL 3.0). `ecdhCurve` acepta una lista separada por `:` y su valor por defecto es `'auto'` (doc de `tls.createSecureContext()`).":
        "Node with OpenSSL 3.5 (source: `deps/openssl/openssl/VERSION.dat` of nodejs/node at each tag; project docs, R19.16): the first version of each line is 22.20.0, 24.5.0 and 25.0.0 (line 20 stayed on OpenSSL 3.0). `ecdhCurve` accepts a `:`-separated list and its default is `'auto'` (doc of `tls.createSecureContext()`).",
    "Con una versión de Node anterior a esas, X25519MLKEM768 no existe en su OpenSSL: qué hace Node con un nombre de curva que no conoce: por confirmar; en ese caso borra `ecdhCurve` (queda `'auto'`) o súbelo a una versión de la lista. Comprueba con `pqc-scan red HOST`.":
        "With a Node older than those, X25519MLKEM768 does not exist in its OpenSSL: what Node does with a curve name it does not know: to be confirmed; in that case delete `ecdhCurve` (it becomes `'auto'`) or upgrade to a version in the list. Check with `pqc-scan red HOST`.",
    'Python 3.15 (fuente: `Doc/library/ssl.rst` del tag v3.15.0 de python/cpython; project docs, R19.16): agrega `SSLContext.set_groups(groups)` (cadena en el formato de grupos de OpenSSL, `versionadded:: 3.15`), `SSLContext.get_groups()` y `SSLSocket.group()`. En Python 3.14 y anteriores solo existe `set_ecdh_curve(curve_name)`, que fija UNA curva clásica y deja fuera a X25519MLKEM768.':
        "Python 3.15 (source: `Doc/library/ssl.rst` of tag v3.15.0 of python/cpython; project docs, R19.16): adds `SSLContext.set_groups(groups)` (string in OpenSSL's group format, `versionadded:: 3.15`), `SSLContext.get_groups()` and `SSLSocket.group()`. In Python 3.14 and earlier only `set_ecdh_curve(curve_name)` exists, which sets ONE classical curve and leaves X25519MLKEM768 out.",
    'X25519MLKEM768 en `set_groups` necesita que el OpenSSL de tu Python sea 3.5 o más nuevo. Si no necesitas fijar la curva, lo más simple es borrar la llamada y dejar la lista por defecto de OpenSSL. Comprueba con `pqc-scan red HOST` o `SSLSocket.group()`.':
        "X25519MLKEM768 in `set_groups` needs your Python's OpenSSL to be 3.5 or newer. If you do not need to pin the curve, the simplest is to delete the call and keep OpenSSL's default list. Check with `pqc-scan red HOST` or `SSLSocket.group()`.",
    'JDK 27 o más nuevo (JEP 527 «TLS 1.3 Hybrid Key Exchange», commit 8314323 de openjdk/jdk, 2026-01-20; el nombre `X25519MLKEM768` está en `NamedGroup.java` de jdk-27-ga y no en jdk-26-ga; project docs, R19.16): ahí el híbrido ya va PRIMERO en la lista por defecto de JSSE, así que una lista propia que no lo nombra lo deja fuera.':
        'JDK 27 or newer (JEP 527 "TLS 1.3 Hybrid Key Exchange", commit 8314323 of openjdk/jdk, 2026-01-20; the name `X25519MLKEM768` is in `NamedGroup.java` of jdk-27-ga and not in jdk-26-ga; project docs, R19.16): there the hybrid is already FIRST in JSSE\'s default list, so your own list that does not name it leaves it out.',
    'En jdk-21-ga, jdk-25-ga y jdk-27-ga los nombres que el JDK no conoce se ignoran (`// ignore unknown groups`) y solo falla con `IllegalArgumentException` si NINGUNO es válido: por eso ponerlo primero y dejar las clásicas detrás es seguro también en un JDK anterior (simplemente no se usa). `jdk.tls.namedGroups` es propiedad de SISTEMA (`-D`), no de `java.security`.':
        'In jdk-21-ga, jdk-25-ga and jdk-27-ga, group names the JDK does not know are ignored (`// ignore unknown groups`) and it only fails with `IllegalArgumentException` if NONE is valid: so putting it first and keeping the classical ones behind is safe on an older JDK too (it is simply not used). `jdk.tls.namedGroups` is a SYSTEM property (`-D`), not of `java.security`.',
    'Esa llamada ocupa varias líneas o no se ve sobre qué contexto es: no sugiero un diff, aplícalo tú.':
        'That call spans several lines or it is not clear which context it is on: I do not suggest a diff, apply it yourself.',
    'Esa línea ya está detrás de un `set_groups` con X25519MLKEM768: nada que cambiar.':
        'That line is already behind a `set_groups` with X25519MLKEM768: nothing to change.',
    'set_ecdh_curve(...) queda como respaldo; con `set_groups` (Python 3.15+) se ofrece {0} primero':
        'set_ecdh_curve(...) stays as a fallback; with `set_groups` (Python 3.15+) {0} is offered first',
    "CurvePreferences: {0} → {1}": "CurvePreferences: {0} → {1}",
    "`tls.X25519MLKEM768` requiere una versión de Go que lo incluya: la versión mínima está por confirmar "
    "(no consta en project docs). Si tu Go no lo trae, no compila: en ese caso la alternativa es borrar "
    "`CurvePreferences` y dejar la lista por defecto de `crypto/tls`.":
        "`tls.X25519MLKEM768` needs a Go version that includes it: the minimum version is to be confirmed "
        "(it is not in project docs). If your Go does not have it, it does not compile: in that case the alternative is to delete "
        "`CurvePreferences` and leave the default list of `crypto/tls`.",
    "Pon X25519MLKEM768 primero y deja las clásicas de respaldo para clientes viejos.":
        "Put X25519MLKEM768 first and keep the classical ones as a fallback for old clients.",
    "setNamedGroups: se antepone {0} a {1}": "setNamedGroups: {0} is put before {1}",
    "jdk.tls.namedGroups: se antepone {0} a {1}": "jdk.tls.namedGroups: {0} is put before {1}",
    "Que tu JDK reconozca `X25519MLKEM768` en `jdk.tls.namedGroups` es por confirmar (no consta la versión en "
    "project docs); si no lo reconoce, ignora el nombre o falla el arranque: pruébalo en una copia. "
    "Conserva las curvas clásicas detrás como respaldo.":
        "Whether your JDK recognizes `X25519MLKEM768` in `jdk.tls.namedGroups` is to be confirmed (the version is not in "
        "project docs); if it does not recognize it, it ignores the name or the start-up fails: test it on a copy. "
        "Keep the classical curves behind it as a fallback.",
    "ecdhCurve: «{0}» → «{1}»": "ecdhCurve: «{0}» → «{1}»",
    "Que Node acepte `X25519MLKEM768` depende de que su OpenSSL sea 3.5+ (qué versión de Node lo trae: por "
    "confirmar). Si tu Node no lo acepta, la alternativa es quitar `ecdhCurve` y dejar la lista por defecto.":
        "Whether Node accepts `X25519MLKEM768` depends on its OpenSSL being 3.5+ (which Node version ships it: to be "
        "confirmed). If your Node does not accept it, the alternative is to remove `ecdhCurve` and leave the default list.",
    "set_ecdh_curve(...) comentada: ya no fuerza una sola curva clásica":
        "set_ecdh_curve(...) commented out: it no longer forces a single classical curve",
    "`set_ecdh_curve` fija UNA curva clásica y deja fuera a X25519MLKEM768. Quitarla funciona si tu Python usa "
    "OpenSSL 3.5+ (en OpenSSL 3.5, X25519MLKEM768 va primero en la lista por defecto). Si algún Python ofrece "
    "una forma de pasar varios grupos: por confirmar.":
        "`set_ecdh_curve` sets ONE classical curve and leaves X25519MLKEM768 out. Removing it works if your Python uses "
        "OpenSSL 3.5+ (in OpenSSL 3.5, X25519MLKEM768 comes first in the default list). Whether some Python offers "
        "a way to pass several groups: to be confirmed.",
    "Para .NET no hay un cambio de código sugerido: en las fuentes del proyecto no consta una API de grupos TLS "
    "(por confirmar). El intercambio lo negocia la librería del sistema; en Linux, con OpenSSL 3.5+ el grupo "
    "X25519MLKEM768 va primero por defecto. Comprueba con `pqc-scan red HOST`.":
        "For .NET there is no suggested code change: the project sources do not show a TLS groups API "
        "(to be confirmed). The exchange is negotiated by the system library; on Linux, with OpenSSL 3.5+ the "
        "X25519MLKEM768 group comes first by default. Check with `pqc-scan red HOST`.",
    "Esa línea ya ofrece X25519MLKEM768: nada que cambiar.": "That line already offers X25519MLKEM768: nothing to change.",
    "Go 1.24 trae el paquete estándar `crypto/mlkem` (ML-KEM-768 y 1024): `mlkem.GenerateKey768()`, "
    "`ek.Encapsulate()`, `dk.Decapsulate(ct)`. ML-DSA en la biblioteca estándar: por confirmar; mientras "
    "tanto usa una implementación revisada y deja el algoritmo en configuración.":
        "Go 1.24 ships the standard package `crypto/mlkem` (ML-KEM-768 and 1024): `mlkem.GenerateKey768()`, "
        "`ek.Encapsulate()`, `dk.Decapsulate(ct)`. ML-DSA in the standard library: to be confirmed; in the meantime "
        "use a reviewed implementation and keep the algorithm in configuration.",
    "JDK 24 (JEP 496) trae ML-KEM: `KeyPairGenerator.getInstance(\"ML-KEM\")` (\"ML-KEM-768\" por defecto) y "
    "`KEM.getInstance(\"ML-KEM\")`. ML-DSA (JEP 497) también apunta a JDK 24, pero que se haya entregado ahí es "
    "por confirmar; con JDK anteriores usa BouncyCastle 1.79+.":
        "JDK 24 (JEP 496) ships ML-KEM: `KeyPairGenerator.getInstance(\"ML-KEM\")` (\"ML-KEM-768\" by default) and "
        "`KEM.getInstance(\"ML-KEM\")`. ML-DSA (JEP 497) also targets JDK 24, but whether it was delivered there is "
        "to be confirmed; with earlier JDKs use BouncyCastle 1.79+.",
    ".NET 10 trae `System.Security.Cryptography.MLKem` y `MLDsa` (más `SlhDsa`); en Linux requiere OpenSSL 3.5+ "
    "(o Windows con CNG con PQC). `MLDsa`, `SlhDsa` y `CompositeMLDsa` están marcadas [Experimental] (SYSLIB5006). "
    "Revisa `IsSupported` antes de usarlas.":
        ".NET 10 ships `System.Security.Cryptography.MLKem` and `MLDsa` (plus `SlhDsa`); on Linux it requires OpenSSL 3.5+ "
        "(or Windows with CNG with PQC). `MLDsa`, `SlhDsa` and `CompositeMLDsa` are marked [Experimental] (SYSLIB5006). "
        "Check `IsSupported` before using them.",
    "La librería `cryptography` agrega módulos ML-KEM y ML-DSA (`...hazmat.primitives.asymmetric.mlkem` y `.mldsa`) "
    "desde la versión 47.0.0 (con AWS-LC o BoringSSL) y también al compilar contra OpenSSL 3.5.0+ desde la 48.0.0; "
    "los nombres exactos de las clases: por confirmar. Alternativa: liboqs-python.":
        "The `cryptography` library adds ML-KEM and ML-DSA modules (`...hazmat.primitives.asymmetric.mlkem` and `.mldsa`) "
        "since version 47.0.0 (with AWS-LC or BoringSSL) and also when built against OpenSSL 3.5.0+ since 48.0.0; "
        "the exact class names: to be confirmed. Alternative: liboqs-python.",
    "Node no trae ML-KEM/ML-DSA estable en esta guía: por confirmar. Para código propio usa "
    "`@noble/post-quantum` (MIT) y, en TLS, deja que OpenSSL 3.5+ negocie X25519MLKEM768.":
        "Node does not ship stable ML-KEM/ML-DSA in this guide: to be confirmed. For your own code use "
        "`@noble/post-quantum` (MIT) and, in TLS, let OpenSSL 3.5+ negotiate X25519MLKEM768.",
    "Para cifrar o acordar llaves usa ML-KEM-768 (FIPS 203), de preferencia híbrido con X25519; para firmar usa "
    "ML-DSA-65 (FIPS 204) o SLH-DSA (FIPS 205). OpenSSL 3.5 trae ML-KEM, ML-DSA y SLH-DSA en su proveedor por defecto.":
        "To encrypt or agree on keys use ML-KEM-768 (FIPS 203), preferably hybrid with X25519; to sign use "
        "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205). OpenSSL 3.5 ships ML-KEM, ML-DSA and SLH-DSA in its default provider.",
}

# Trozos en español que pueden venir DENTRO de un valor (no de la plantilla).
FRAGMENTOS: dict[str, str] = {
    "(vacía)": "(empty)",
    "línea ": "line ",
    "antes de cualquier sección": "before any section",
    "Usé la que ya usa tu archivo (`>=`).": "I used the one your file already uses (`>=`).",
    "Usé la forma con `!`, que vale en todas las versiones; si tu Postfix es 3.6 o más nuevo puedes escribir `>=TLSv1.2`.":
        "I used the form with `!`, which is valid in all versions; if your Postfix is 3.6 or newer you can write `>=TLSv1.2`.",
}


def _regex(es: str) -> tuple[re.Pattern, int]:
    partes = re.split(r"\{\d+\}", es)
    huecos = re.findall(r"\{(\d+)\}", es)
    r = ""
    for i, lit in enumerate(partes):
        r += re.escape(lit)
        if i < len(huecos):
            r += "(.*?)"
    return re.compile(r, re.S), sum(len(x) for x in partes)


_COMPILADOS = sorted(((_regex(k), k, v) for k, v in {**MENSAJES, **MENSAJES_CODIGO}.items()),
                     key=lambda t: -t[0][1])


def _valor(v: str) -> str:
    for es, en in FRAGMENTOS.items():
        v = v.replace(es, en)
    return v


def _rellenar(plantilla: str, valores: list[str]) -> str:
    return re.sub(r"\{(\d+)\}", lambda m: valores[int(m.group(1))], plantilla)


def traducir(msg: str, idioma: str) -> str:
    """El mensaje en el idioma pedido; en español (o si no hay par) devuelve el original."""
    if idioma != "en":
        return msg
    for (rx, _), _es, en in _COMPILADOS:
        m = rx.fullmatch(msg)
        if m:
            return _rellenar(en, [_valor(g) for g in m.groups()])
    return msg


def tiene_par(msg: str) -> bool:
    """True si el mensaje tiene su plantilla en el catálogo (aunque el inglés sea igual)."""
    return any(rx.fullmatch(msg) for (rx, _), _es, _en in _COMPILADOS)
